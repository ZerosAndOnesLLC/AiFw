use aifw_common::geoip_policy::{self, GeoIpPlan, GeoIpVerdict, PlanMatcher};
use aifw_common::{
    AifwError, CountryCode, GeoIpAction, GeoIpDirection, GeoIpLookupResult, GeoIpRule,
    GeoIpRuleStatus, Result,
};
use aifw_pf::PfBackend;
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use ip_network::{IpNetwork, Ipv4Network, Ipv6Network};
use ip_network_table::IpNetworkTable;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqlitePool;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

/// GeoLite2 Country CSV file names, as MaxMind ships them.
pub const BLOCKS_V4_FILE: &str = "GeoLite2-Country-Blocks-IPv4.csv";
/// IPv6 blocks file name.
pub const BLOCKS_V6_FILE: &str = "GeoLite2-Country-Blocks-IPv6.csv";
/// Locations (geoname → country) file name.
pub const LOCATIONS_FILE: &str = "GeoLite2-Country-Locations-en.csv";
/// Largest archive / CSV upload accepted (the real GeoLite2 Country zip is ~6 MB).
pub const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
/// Default refresh cadence: weekly, like pfBlockerNG / OPNsense GeoIP updates.
pub const DEFAULT_UPDATE_INTERVAL_HOURS: u32 = 168;
/// After a failed refresh, wait this long before trying again.
const RETRY_AFTER_FAILURE_HOURS: i64 = 6;

// geoip_config keys
const CFG_DB_PATH: &str = "db_path";
const CFG_LICENSE_KEY: &str = "license_key";
const CFG_ACCOUNT_ID: &str = "account_id";
const CFG_INTERVAL: &str = "update_interval_hours";
const CFG_SOURCE: &str = "db_source";
const CFG_UPDATED_AT: &str = "db_updated_at";
const CFG_LAST_ATTEMPT: &str = "last_refresh_attempt";
const CFG_LAST_ERROR: &str = "last_error";
/// SHA-256 of the CSV release currently installed, so an unchanged
/// download (most scheduled refreshes) doesn't rebuild the index (#719).
const CFG_RELEASE_SHA: &str = "db_release_sha256";
/// A refresh this close to its due time counts as due, so a scheduler
/// ticking every minute doesn't slip a tick per refresh (#720).
pub const REFRESH_DUE_SLACK_SECS: i64 = 60;

/// ISO 3166 alpha-2 code stored inline in the lookup table: ~1M entries,
/// so a heap `String` per entry was ~1M allocations per reload (#719).
type Cc = [u8; 2];

fn cc_of(code: &str) -> Option<Cc> {
    let b = code.as_bytes();
    (b.len() == 2).then(|| [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()])
}

fn cc_str(cc: Cc) -> String {
    cc.iter().map(|&b| char::from(b)).collect()
}

/// State of the GeoLite2 database behind the engine, for the UI / CLI.
#[derive(Debug, Clone, Serialize)]
pub struct GeoIpDbStatus {
    /// An index is loaded in memory
    pub loaded: bool,
    /// Countries in the index
    pub countries: usize,
    /// Aggregated CIDRs in the index
    pub cidrs: usize,
    /// Directory holding the CSV files
    pub db_path: String,
    /// Where the current files came from: `maxmind` (download) or `upload`
    pub source: Option<String>,
    /// When the current files were written
    pub updated_at: Option<DateTime<Utc>>,
    /// When a download was last attempted
    pub last_refresh_attempt: Option<DateTime<Utc>>,
    /// Why the last download failed, if it did
    pub last_error: Option<String>,
    /// Scheduled refresh cadence; 0 disables
    pub update_interval_hours: u32,
    /// When the scheduler will next download (needs a license key)
    pub next_refresh: Option<DateTime<Utc>>,
    /// A MaxMind license key is stored (value never returned)
    pub has_license_key: bool,
    /// MaxMind account ID the key belongs to (not secret)
    pub account_id: Option<String>,
}

/// A rule plus the size of the country's CIDR set in the loaded index.
#[derive(Debug, Clone, Serialize)]
pub struct GeoIpRuleView {
    /// The stored rule
    #[serde(flatten)]
    pub rule: GeoIpRule,
    /// Merged pf table(s) the rule's networks go into, comma-separated
    pub table: String,
    /// CIDRs the loaded database holds for this country (0 = nothing to
    /// block until the database is loaded or the code is unknown)
    pub cidr_count: usize,
}

/// In-memory geo-IP index built once at load time.
///
/// `lookup_table` is a treebitmap (longest-prefix match trie) keyed by the
/// network → country code. A 70k-CIDR US block takes ~tens of MB of memory
/// and resolves to O(W) per lookup where W is the address bit width
/// (32 for v4, 128 for v6). The legacy code did an O(N×M) linear scan of
/// every country's CIDR list on each lookup.
struct GeoIpIndex {
    /// Treebitmap for longest-prefix match. Value is the country code.
    lookup_table: IpNetworkTable<Cc>,
    /// Per-country CIDR list — preserved for pfctl table population
    /// (get_country_cidrs / apply_rules).
    by_country: HashMap<String, Vec<(IpAddr, u8)>>,
    /// Data rows no country could be assigned to (neither the located nor
    /// the registered country is known)
    unlocated: usize,
}

impl GeoIpIndex {
    fn empty() -> Self {
        Self {
            lookup_table: IpNetworkTable::new(),
            by_country: HashMap::new(),
            unlocated: 0,
        }
    }
}

/// Country-based blocking engine. Rules live in the `geoip_rules` /
/// `geoip_config` SQLite tables and compile (`geoip_policy`) into three
/// merged root pf tables plus at most three block rules in the
/// `aifw-geoip` anchor. IP-to-country lookups hit a lock-free in-memory
/// longest-prefix-match index that reloads swap in atomically.
pub struct GeoIpEngine {
    pool: SqlitePool,
    pf: Arc<dyn PfBackend>,
    anchor: String,
    /// Atomic snapshot of the geo-IP index. Lookups acquire an Arc with no
    /// lock; reloads build a fresh index off-thread and swap.
    index: Arc<ArcSwap<GeoIpIndex>>,
    /// What the last apply pushed. The mutex also serialises applies (API
    /// handlers and the background loop can race).
    applied: tokio::sync::Mutex<AppliedState>,
    /// Blocked-traffic counters, held in RAM so UI polling never touches
    /// the database; checkpointed by [`Self::persist_traffic`]. `None`
    /// until first loaded from the last checkpoint.
    counters: tokio::sync::Mutex<Option<TrafficCounters>>,
}

/// Per-process memory of what pf holds, so unchanged tables aren't pushed
/// again (a US allow-list is ~262k entries per push).
#[derive(Default)]
struct AppliedState {
    /// Content hash of each table as last pushed
    table_hashes: HashMap<&'static str, u64>,
    /// Pre-#735 per-country tables have been emptied this process
    legacy_flushed: bool,
    /// Rules last loaded into the anchor; an identical reload is skipped
    /// (it would only zero pf's counters)
    anchor_rules: Option<Vec<String>>,
}

/// Cap on src/dst pairs killed per apply, so a huge state table can't
/// stall the apply; the rest age out.
const MAX_STATE_KILL_PAIRS: usize = 1000;
/// geoip_config key holding the persisted traffic counters.
const CFG_COUNTERS: &str = "traffic_counters";
/// geoip_config key holding a migration notice for the operator.
const CFG_NOTICE: &str = "notice";

impl GeoIpEngine {
    /// Build a geo-IP engine over the shared pool and pf backend, targeting
    /// the `aifw-geoip` anchor. The in-memory index starts empty until
    /// [`Self::load_database`] runs.
    pub fn new(pool: SqlitePool, pf: Arc<dyn PfBackend>) -> Self {
        Self {
            pool,
            pf,
            anchor: aifw_common::anchors::GEOIP.to_string(),
            index: Arc::new(ArcSwap::from_pointee(GeoIpIndex::empty())),
            applied: tokio::sync::Mutex::new(AppliedState::default()),
            counters: tokio::sync::Mutex::new(None),
        }
    }

    /// The database pool behind the engine.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Create the `geoip_rules` and `geoip_config` tables if missing
    pub async fn migrate(&self) -> Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS geoip_rules (
                id TEXT PRIMARY KEY,
                country TEXT NOT NULL,
                action TEXT NOT NULL,
                label TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS geoip_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        // #735: block direction; rows written before it were inbound-only.
        let upgraded = crate::schema::add_column_if_missing(
            &self.pool,
            "geoip_rules",
            "direction",
            "TEXT NOT NULL DEFAULT 'in'",
        )
        .await?;
        if upgraded {
            self.disable_legacy_allow_rules().await?;
        }

        // One rule per country. Enforced by a unique index where the data
        // allows it; a database that already holds duplicates (allowed
        // before #735) keeps them and is told so, rather than losing rows.
        let (dups,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM (SELECT country FROM geoip_rules GROUP BY country HAVING COUNT(*) > 1)",
        )
        .fetch_one(&self.pool)
        .await?;
        if dups == 0 {
            sqlx::query(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_geoip_rules_country ON geoip_rules(country)",
            )
            .execute(&self.pool)
            .await?;
        } else {
            tracing::warn!(
                countries = dups,
                "geo-ip: some countries have more than one rule (from before #735); delete the extras so each country has one"
            );
        }

        Ok(())
    }

    /// Before #735 an `allow` rule was a `pass` hooked after the filter
    /// rules, so it never did anything. Now it means allow-list mode, which
    /// drops inbound WAN traffic from every other country. Turning that on
    /// silently at upgrade could cut off remote admins and VPN peers, so
    /// existing allow rules are disabled and a notice explains why; the
    /// operator re-enables them on purpose (with the lockout check).
    async fn disable_legacy_allow_rules(&self) -> Result<()> {
        let countries: Vec<String> = sqlx::query_scalar(
            "SELECT country FROM geoip_rules WHERE action = 'allow' AND status = 'active' ORDER BY country",
        )
        .fetch_all(&self.pool)
        .await?;
        if countries.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "UPDATE geoip_rules SET status = 'disabled', updated_at = ?1 WHERE action = 'allow' AND status = 'active'",
        )
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?;
        tracing::warn!(countries = ?countries, "geo-ip: disabled pre-#735 allow rules (allow-list semantics changed)");
        Self::set_notice_on(&self.pool, &legacy_allow_notice(&countries, "the upgrade")).await
    }

    /// Store the operator notice inside a caller's transaction (restore).
    pub async fn set_notice_on<'e, E>(exec: E, notice: &str) -> Result<()>
    where
        E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
    {
        sqlx::query("INSERT OR REPLACE INTO geoip_config (key, value) VALUES (?1, ?2)")
            .bind(CFG_NOTICE)
            .bind(notice)
            .execute(exec)
            .await?;
        Ok(())
    }

    /// Operator-facing notice from a migration, if any.
    pub async fn notice(&self) -> Result<Option<String>> {
        self.config_get(CFG_NOTICE).await
    }

    /// Dismiss the migration notice.
    pub async fn clear_notice(&self) -> Result<()> {
        self.config_set(CFG_NOTICE, None).await
    }

    // --- Rule CRUD ---

    /// Insert a per-country block/allow rule row. pf tables aren't touched
    /// until the geo-IP rules are next applied
    pub async fn add(&self, rule: GeoIpRule) -> Result<GeoIpRule> {
        Self::validate(&rule)?;
        Self::check_conflicts(&rule, &self.list().await?)?;
        Self::insert_rule_on(&self.pool, &rule).await?;
        tracing::info!(id = %rule.id, country = %rule.country, action = %rule.action, "geo-ip rule added");
        Ok(rule)
    }

    /// Executor-generic insert. Public so the transactional restore path
    /// (#158/#535) can batch geo-IP rows with every other section.
    pub async fn insert_rule_on<'e, E>(exec: E, rule: &GeoIpRule) -> Result<()>
    where
        E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
    {
        sqlx::query(
            r#"
            INSERT INTO geoip_rules (id, country, action, direction, label, status, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
        )
        .bind(rule.id.to_string())
        .bind(&rule.country.0)
        .bind(rule.action.to_string())
        .bind(rule.direction.to_string())
        .bind(rule.label.as_deref())
        .bind(match rule.status {
            GeoIpRuleStatus::Active => "active",
            GeoIpRuleStatus::Disabled => "disabled",
        })
        .bind(rule.created_at.to_rfc3339())
        .bind(rule.updated_at.to_rfc3339())
        .execute(exec)
        .await
        .map_err(|e| unique_country(e, &rule.country))?;
        Ok(())
    }

    /// All geo-IP rules ordered by country code
    pub async fn list(&self) -> Result<Vec<GeoIpRule>> {
        let rows = sqlx::query_as::<_, GeoIpRuleRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {GEOIP_RULE_COLUMNS} FROM geoip_rules ORDER BY country ASC"
        )))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(|r| r.into_rule()).collect()
    }

    /// Fetch a geo-IP rule by id. Fails with `NotFound` if it doesn't exist
    pub async fn get(&self, id: Uuid) -> Result<GeoIpRule> {
        let row = sqlx::query_as::<_, GeoIpRuleRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {GEOIP_RULE_COLUMNS} FROM geoip_rules WHERE id = ?1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| AifwError::NotFound(format!("geo-ip rule {id} not found")))?;
        row.into_rule()
    }

    /// Field checks every write path shares (#194): the country code must
    /// be a real ISO 3166-1 alpha-2 code, the label must be safe to log
    /// and show, and an allow-list rule must be inbound (#735).
    pub fn validate(rule: &GeoIpRule) -> Result<()> {
        // Re-run the shape check even for values built from the type — a
        // deserialised snapshot can carry anything.
        CountryCode::new(&rule.country.0)?;
        if let Some(label) = rule.label.as_deref() {
            crate::validation::validate_label(label)?;
        }
        if !geoip_policy::direction_allowed(rule.action, rule.direction) {
            return Err(AifwError::Validation(format!(
                "allow-list rules are inbound only (got direction {})",
                rule.direction
            )));
        }
        Ok(())
    }

    /// Checks against the other stored rules: one rule per country, so a
    /// country can't be both allowed and blocked (the block would silently
    /// win) and duplicates can't pile up. `existing` may contain `rule`
    /// itself (update), which is skipped by id.
    pub fn check_conflicts(rule: &GeoIpRule, existing: &[GeoIpRule]) -> Result<()> {
        if let Some(other) = existing
            .iter()
            .find(|o| o.id != rule.id && o.country == rule.country)
        {
            return Err(AifwError::Validation(format!(
                "{} already has a geo-ip rule ({} {}); edit that rule instead",
                rule.country, other.action, other.direction
            )));
        }
        Ok(())
    }

    /// Update a geo-IP rule row. Fails with `NotFound` for an unknown id
    pub async fn update(&self, rule: &GeoIpRule) -> Result<()> {
        Self::validate(rule)?;
        // Only a change of country can create a conflict; an edit of a
        // rule that already shares its country (pre-#735 data) must still
        // work, or the operator couldn't even disable it.
        if self.get(rule.id).await?.country != rule.country {
            Self::check_conflicts(rule, &self.list().await?)?;
        }
        let result = sqlx::query(
            r#"UPDATE geoip_rules SET country = ?2, action = ?3, direction = ?4, label = ?5, status = ?6, updated_at = ?7 WHERE id = ?1"#,
        )
        .bind(rule.id.to_string())
        .bind(&rule.country.0)
        .bind(rule.action.to_string())
        .bind(rule.direction.to_string())
        .bind(rule.label.as_deref())
        .bind(match rule.status {
            GeoIpRuleStatus::Active => "active",
            GeoIpRuleStatus::Disabled => "disabled",
        })
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await
        .map_err(|e| unique_country(e, &rule.country))?;
        if result.rows_affected() == 0 {
            return Err(AifwError::NotFound(format!(
                "geo-ip rule {} not found",
                rule.id
            )));
        }
        tracing::info!(id = %rule.id, "geo-ip rule updated");
        Ok(())
    }

    /// Delete a geo-IP rule row. Fails with `NotFound` for an unknown id.
    /// pf changes on the next [`Self::apply_rules`].
    pub async fn delete(&self, id: Uuid) -> Result<()> {
        let result = sqlx::query("DELETE FROM geoip_rules WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AifwError::NotFound(format!("geo-ip rule {id} not found")));
        }
        tracing::info!(%id, "geo-ip rule deleted");
        Ok(())
    }

    // --- Configuration ---

    async fn config_get(&self, key: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT value FROM geoip_config WHERE key = ?1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(v,)| v))
    }

    async fn config_set(&self, key: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(v) => {
                sqlx::query(
                    "INSERT INTO geoip_config (key, value) VALUES (?1, ?2) \
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                )
                .bind(key)
                .bind(v)
                .execute(&self.pool)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM geoip_config WHERE key = ?1")
                    .bind(key)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    async fn config_time(&self, key: &str) -> Result<Option<DateTime<Utc>>> {
        Ok(self
            .config_get(key)
            .await?
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|t| t.with_timezone(&Utc)))
    }

    /// Directory the GeoLite2 CSV files live in: `db_path` from
    /// `geoip_config`, else `<db dir>/geoip` next to the secrets key
    /// (`/var/db/aifw/geoip` on an appliance, a scratch dir in dev).
    pub async fn db_dir(&self) -> PathBuf {
        match self.config_get(CFG_DB_PATH).await {
            Ok(Some(p)) if !p.is_empty() => PathBuf::from(p),
            _ => crate::secrets::key_path()
                .parent()
                .map(|d| d.join("geoip"))
                .unwrap_or_else(|| PathBuf::from("/var/db/aifw/geoip")),
        }
    }

    /// Override the database directory (tests, unusual layouts).
    pub async fn set_db_dir(&self, dir: &Path) -> Result<()> {
        self.config_set(CFG_DB_PATH, Some(&dir.display().to_string()))
            .await
    }

    /// The stored MaxMind license key (plaintext), if any.
    pub async fn license_key(&self) -> Result<Option<String>> {
        let stored = self.config_get(CFG_LICENSE_KEY).await?;
        Ok(crate::secrets::open_opt(stored)
            .map_err(crate::secrets::to_common)?
            .filter(|k| !k.is_empty()))
    }

    /// Store (sealed) or clear the MaxMind license key.
    pub async fn set_license_key(&self, key: Option<&str>) -> Result<()> {
        let key = key.map(str::trim).filter(|k| !k.is_empty());
        if let Some(k) = key
            && (k.len() > 128 || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        {
            return Err(AifwError::Validation(
                "license key must be alphanumeric (MaxMind keys are 40 characters)".into(),
            ));
        }
        let sealed = match key {
            Some(k) => Some(crate::secrets::seal(k).map_err(crate::secrets::to_common)?),
            None => None,
        };
        self.config_set(CFG_LICENSE_KEY, sealed.as_deref()).await
    }

    /// The MaxMind account ID paired with the license key, if set.
    pub async fn account_id(&self) -> Result<Option<String>> {
        Ok(self
            .config_get(CFG_ACCOUNT_ID)
            .await?
            .filter(|a| !a.is_empty()))
    }

    /// Store or clear the MaxMind account ID (digits only).
    pub async fn set_account_id(&self, id: Option<&str>) -> Result<()> {
        let id = id.map(str::trim).filter(|a| !a.is_empty());
        if let Some(a) = id
            && (a.len() > 20 || !a.chars().all(|c| c.is_ascii_digit()))
        {
            return Err(AifwError::Validation(
                "account ID must be the numeric ID shown in the MaxMind portal".into(),
            ));
        }
        self.config_set(CFG_ACCOUNT_ID, id).await
    }

    /// Scheduled refresh cadence in hours (0 = off).
    pub async fn update_interval_hours(&self) -> Result<u32> {
        Ok(self
            .config_get(CFG_INTERVAL)
            .await?
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_UPDATE_INTERVAL_HOURS))
    }

    /// Set the scheduled refresh cadence (0 disables, max 90 days).
    pub async fn set_update_interval_hours(&self, hours: u32) -> Result<()> {
        if hours > 24 * 90 {
            return Err(AifwError::Validation(
                "update interval must be at most 2160 hours (90 days)".into(),
            ));
        }
        self.config_set(CFG_INTERVAL, Some(&hours.to_string()))
            .await
    }

    /// Record the outcome of a download attempt (`Ok` = files replaced).
    pub async fn record_refresh(&self, result: std::result::Result<(), String>) -> Result<()> {
        self.config_set(CFG_LAST_ATTEMPT, Some(&Utc::now().to_rfc3339()))
            .await?;
        self.config_set(CFG_LAST_ERROR, result.as_ref().err().map(String::as_str))
            .await
    }

    /// When the scheduler should next download: `None` when disabled or
    /// without a key. A failed attempt is retried after a few hours rather
    /// than hammering MaxMind.
    pub async fn next_refresh(&self) -> Result<Option<DateTime<Utc>>> {
        let hours = self.update_interval_hours().await?;
        if hours == 0 || self.license_key().await?.is_none() {
            return Ok(None);
        }
        let updated = self.config_time(CFG_UPDATED_AT).await?;
        let attempt = self.config_time(CFG_LAST_ATTEMPT).await?;
        let failed = self.config_get(CFG_LAST_ERROR).await?.is_some();
        let mut due = match updated {
            Some(t) => t + chrono::Duration::hours(i64::from(hours)),
            None => Utc::now(),
        };
        if failed && let Some(a) = attempt {
            due = due.max(a + chrono::Duration::hours(RETRY_AFTER_FAILURE_HOURS));
        }
        Ok(Some(due))
    }

    /// Whether the scheduler should download now. Due within
    /// [`REFRESH_DUE_SLACK_SECS`] counts: the last refresh finished a few
    /// seconds after its scheduler tick, so without the slack the next one
    /// would always wait for one extra tick (#720).
    pub async fn refresh_due(&self) -> Result<bool> {
        let horizon = Utc::now() + chrono::Duration::seconds(REFRESH_DUE_SLACK_SECS);
        Ok(self.next_refresh().await?.is_some_and(|due| due <= horizon))
    }

    /// MaxMind's permalink for the GeoLite2 Country CSV edition. Needs HTTP
    /// Basic auth: account ID as the user, license key as the password.
    pub const MAXMIND_PERMALINK: &str =
        "https://download.maxmind.com/geoip/databases/GeoLite2-Country-CSV/download?suffix=zip";

    /// Legacy download URL that authenticates with the key alone. Keys
    /// created since MaxMind moved to account-based auth are refused here
    /// (HTTP 401), so it is only used when no account ID is configured.
    /// Carries the key, so never log it.
    pub fn maxmind_legacy_url(license_key: &str) -> String {
        format!(
            "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key={license_key}&suffix=zip"
        )
    }

    /// Database status for the UI / CLI.
    pub async fn status(&self) -> Result<GeoIpDbStatus> {
        let (countries, cidrs) = self.db_stats().await;
        Ok(GeoIpDbStatus {
            loaded: countries > 0,
            countries,
            cidrs,
            db_path: self.db_dir().await.display().to_string(),
            source: self.config_get(CFG_SOURCE).await?,
            updated_at: self.config_time(CFG_UPDATED_AT).await?,
            last_refresh_attempt: self.config_time(CFG_LAST_ATTEMPT).await?,
            last_error: self.config_get(CFG_LAST_ERROR).await?,
            update_interval_hours: self.update_interval_hours().await?,
            next_refresh: self.next_refresh().await?,
            has_license_key: self.license_key().await?.is_some(),
            account_id: self.account_id().await?,
        })
    }

    // --- Database loading ---

    /// Load a GeoLite2 database from CSV contents into the in-memory index.
    /// `blocks_csv` is GeoLite2-Country-Blocks-IPv4.csv (or IPv6), and
    /// `locations_csv` is GeoLite2-Country-Locations-en.csv. Returns the
    /// aggregated CIDR count.
    pub async fn load_database(&self, blocks_csv: &str, locations_csv: &str) -> Result<usize> {
        let files = HashMap::from([
            (BLOCKS_V4_FILE.to_string(), blocks_csv.to_string()),
            (LOCATIONS_FILE.to_string(), locations_csv.to_string()),
        ]);
        let built = Self::build_from_files(Arc::new(files)).await?;
        Ok(self.install_index(built))
    }

    /// Parse a release (file name → contents: the locations file plus the
    /// v4 and/or v6 blocks files) into an index, off the async threads.
    /// The contents are shared, not copied (~40 MB). Nothing is installed.
    async fn build_from_files(files: Arc<HashMap<String, String>>) -> Result<GeoIpIndex> {
        tokio::task::spawn_blocking(move || {
            let blocks: Vec<&str> = [BLOCKS_V4_FILE, BLOCKS_V6_FILE]
                .iter()
                .filter_map(|n| files.get(*n).map(String::as_str))
                .collect();
            let locations = files.get(LOCATIONS_FILE).map_or("", String::as_str);
            build_index(&blocks, locations)
        })
        .await
        .map_err(|e| AifwError::Other(format!("geo-ip index build task failed: {e}")))
    }

    fn install_index(&self, built: GeoIpIndex) -> usize {
        let aggregated: usize = built.by_country.values().map(|v| v.len()).sum();
        tracing::info!(
            countries = built.by_country.len(),
            aggregated,
            "loaded geo-ip database"
        );
        self.index.store(Arc::new(built));
        aggregated
    }

    /// Load the CSV files from the database directory, if present. `Ok(None)`
    /// when there is nothing to load yet (fresh install).
    pub async fn load_from_dir(&self) -> Result<Option<usize>> {
        let dir = self.db_dir().await;
        let read = |name: &str| {
            let p = dir.join(name);
            async move {
                match tokio::fs::read_to_string(&p).await {
                    Ok(s) => Ok(Some(s)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(AifwError::Other(format!("{}: {e}", p.display()))),
                }
            }
        };
        let (v4, v6, loc) = tokio::try_join!(
            read(BLOCKS_V4_FILE),
            read(BLOCKS_V6_FILE),
            read(LOCATIONS_FILE)
        )?;
        let Some(loc) = loc else {
            return Ok(None);
        };
        if v4.is_none() && v6.is_none() {
            return Ok(None);
        }
        let mut files = HashMap::from([(LOCATIONS_FILE.to_string(), loc)]);
        files.extend(v4.map(|c| (BLOCKS_V4_FILE.to_string(), c)));
        files.extend(v6.map(|c| (BLOCKS_V6_FILE.to_string(), c)));
        let built = Self::build_from_files(Arc::new(files)).await?;
        Ok(Some(self.install_index(built)))
    }

    /// Install a GeoLite2 Country CSV release from a MaxMind zip archive:
    /// the three CSVs are written into the database directory and the
    /// index reloaded. `source` is recorded for the status view.
    pub async fn import_archive(&self, archive: Vec<u8>, source: &str) -> Result<usize> {
        if archive.len() > MAX_ARCHIVE_BYTES {
            return Err(AifwError::Validation(format!(
                "archive larger than {} MB",
                MAX_ARCHIVE_BYTES / (1024 * 1024)
            )));
        }
        let files = tokio::task::spawn_blocking(move || extract_geolite2_zip(&archive))
            .await
            .map_err(|e| AifwError::Other(format!("archive extraction task failed: {e}")))??;
        self.import_csv_files(files, source).await
    }

    /// Install CSV files given directly (name → contents). The locations
    /// file and at least one blocks file are required; other names are
    /// refused.
    pub async fn import_csv_files(
        &self,
        files: HashMap<String, String>,
        source: &str,
    ) -> Result<usize> {
        let allowed = [BLOCKS_V4_FILE, BLOCKS_V6_FILE, LOCATIONS_FILE];
        if let Some(bad) = files.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(AifwError::Validation(format!(
                "unexpected file '{bad}'; expected {}",
                allowed.join(", ")
            )));
        }
        if !files.contains_key(LOCATIONS_FILE)
            || !(files.contains_key(BLOCKS_V4_FILE) || files.contains_key(BLOCKS_V6_FILE))
        {
            return Err(AifwError::Validation(format!(
                "a GeoLite2 Country CSV release needs {LOCATIONS_FILE} and at least one of {BLOCKS_V4_FILE} / {BLOCKS_V6_FILE}"
            )));
        }
        let files = Arc::new(files);
        let dir = self.db_dir().await;

        // Most scheduled refreshes download the same release again (MaxMind
        // publishes about twice a week): keep the loaded index rather than
        // rebuilding ~1M entries for nothing (#719).
        let sha = {
            let files = Arc::clone(&files);
            tokio::task::spawn_blocking(move || release_sha256(&files))
                .await
                .map_err(|e| AifwError::Other(format!("geo-ip hash task failed: {e}")))?
        };
        let loaded = self.db_stats().await.1;
        if loaded > 0
            && self.config_get(CFG_RELEASE_SHA).await?.as_deref() == Some(sha.as_str())
            && files.keys().all(|name| dir.join(name).exists())
        {
            self.config_set(CFG_SOURCE, Some(source)).await?;
            self.config_set(CFG_UPDATED_AT, Some(&Utc::now().to_rfc3339()))
                .await?;
            self.config_set(CFG_LAST_ERROR, None).await?;
            tracing::info!(%source, cidrs = loaded, "geo-ip release unchanged; keeping the loaded index");
            return Ok(loaded);
        }

        // Validate before touching disk or the live index: a release that
        // parses to nothing must not replace a working one.
        let built = Self::build_from_files(Arc::clone(&files)).await?;
        if built.by_country.is_empty() {
            return Err(AifwError::Validation(
                "the files parsed to zero networks; is this a GeoLite2 *Country* CSV release?"
                    .into(),
            ));
        }
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| AifwError::Other(format!("{}: {e}", dir.display())))?;
        for name in allowed {
            let target = dir.join(name);
            match files.get(name) {
                Some(content) => {
                    let tmp = dir.join(format!(".{name}.tmp"));
                    tokio::fs::write(&tmp, content)
                        .await
                        .map_err(|e| AifwError::Other(format!("{}: {e}", tmp.display())))?;
                    tokio::fs::rename(&tmp, &target)
                        .await
                        .map_err(|e| AifwError::Other(format!("{}: {e}", target.display())))?;
                }
                None => {
                    if let Err(e) = tokio::fs::remove_file(&target).await
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(path = %target.display(), error = %e, "geo-ip: stale file not removed");
                    }
                }
            }
        }
        let count = self.install_index(built);
        self.config_set(CFG_RELEASE_SHA, Some(&sha)).await?;
        self.config_set(CFG_SOURCE, Some(source)).await?;
        self.config_set(CFG_UPDATED_AT, Some(&Utc::now().to_rfc3339()))
            .await?;
        self.config_set(CFG_LAST_ERROR, None).await?;
        tracing::info!(%source, cidrs = count, dir = %dir.display(), "geo-ip database installed");
        Ok(count)
    }

    /// Lookup which country an IP belongs to. O(W) longest-prefix match.
    pub async fn lookup(&self, ip: IpAddr) -> GeoIpLookupResult {
        let index = self.index.load();
        if let Some((net, country)) = index.lookup_table.longest_match(ip) {
            let (network_ip, prefix) = match net {
                IpNetwork::V4(n) => (IpAddr::V4(n.network_address()), n.netmask()),
                IpNetwork::V6(n) => (IpAddr::V6(n.network_address()), n.netmask()),
            };
            return GeoIpLookupResult {
                ip,
                country: Some(CountryCode(cc_str(*country))),
                network: Some(format!("{network_ip}/{prefix}")),
            };
        }
        GeoIpLookupResult {
            ip,
            country: None,
            network: None,
        }
    }

    /// Get all CIDRs for a specific country
    pub async fn get_country_cidrs(&self, country: &str) -> Vec<(IpAddr, u8)> {
        let index = self.index.load();
        index
            .by_country
            .get(&country.to_uppercase())
            .cloned()
            .unwrap_or_default()
    }

    /// Rules with the size of each country's CIDR set in the loaded index.
    pub async fn list_views(&self) -> Result<Vec<GeoIpRuleView>> {
        let index = self.index.load();
        Ok(self
            .list()
            .await?
            .into_iter()
            .map(|rule| GeoIpRuleView {
                table: rule_tables(&rule).join(","),
                cidr_count: index.by_country.get(&rule.country.0).map_or(0, Vec::len),
                rule,
            })
            .collect())
    }

    /// Cheap change marker for everything the compiled policy depends on
    /// besides the database: the rules table plus the WAN interfaces and
    /// their subnets, so the background loop re-applies when the CLI or a
    /// restore wrote rules behind the API's back, an interface's role
    /// changes, or the WAN is renumbered (DHCP).
    pub async fn rules_fingerprint(&self) -> Result<String> {
        let row: (i64, Option<String>) =
            sqlx::query_as("SELECT COUNT(*), MAX(updated_at) FROM geoip_rules")
                .fetch_one(&self.pool)
                .await?;
        let wan = self.wan_interfaces().await;
        let subnets = interface_subnets(&wan);
        Ok(format!(
            "{}:{}|{}|{:?}",
            row.0,
            row.1.unwrap_or_default(),
            wan.join(","),
            subnets
        ))
    }

    /// Interfaces geo-IP rules bind to: interfaces with the WAN role plus
    /// multi-WAN gateway interfaces, sorted and de-duplicated. Empty when
    /// none is known (the rules then apply on every interface). Names that
    /// aren't valid interface names are skipped, so nothing from the
    /// database reaches pf unchecked.
    pub async fn wan_interfaces(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for (what, sql) in [
            (
                "interface roles",
                "SELECT interface_name FROM interface_roles WHERE upper(role) = 'WAN'",
            ),
            (
                "multi-WAN gateways",
                "SELECT DISTINCT interface FROM multiwan_gateways",
            ),
        ] {
            // Either table may not exist yet (fresh DB, engine-only tests).
            match sqlx::query_scalar::<_, String>(sql)
                .fetch_all(&self.pool)
                .await
            {
                Ok(rows) => names.extend(rows),
                Err(e) => tracing::debug!(error = %e, "geo-ip: reading {what} failed"),
            }
        }
        names.retain(|n| match crate::validation::validate_interface_name(n) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(interface = %n, error = %e, "geo-ip: skipping invalid WAN interface name");
                false
            }
        });
        names.sort();
        names.dedup();
        names
    }

    /// Compile the stored rules against the loaded database (#735).
    pub async fn plan(&self) -> Result<GeoIpPlan> {
        self.plan_for(self.list().await?).await
    }

    /// Compile `rules` (stored or prospective) against the loaded database.
    /// Aggregating a large allow-list is CPU work (hundreds of thousands of
    /// networks), so it runs on the blocking pool.
    pub async fn plan_for(&self, rules: Vec<GeoIpRule>) -> Result<GeoIpPlan> {
        let wan = self.wan_interfaces().await;
        let subnets = interface_subnets(&wan);
        if wan.is_empty() && rules.iter().any(|r| r.status == GeoIpRuleStatus::Active) {
            tracing::warn!(
                "geo-ip: no WAN interface known (interface roles / multi-WAN gateways); rules apply on every interface"
            );
        }
        let index = self.index.load_full();
        tokio::task::spawn_blocking(move || {
            geoip_policy::compile_policy(
                &rules,
                |cc| index.by_country.get(&cc.0).map(Vec::as_slice),
                &wan,
                &subnets,
            )
        })
        .await
        .map_err(|e| AifwError::Other(format!("geo-ip policy compile task failed: {e}")))
    }

    /// Evaluate a prospective rule set before it is saved: it must fit the
    /// box's memory ceiling, and the caller learns whether the change would
    /// newly cut off `client` (the address the request came from). A
    /// client the current policy already blocks is evidently reaching the
    /// box another way (LAN, VPN), so it isn't warned on every edit.
    pub async fn check_candidate(
        &self,
        rules: Vec<GeoIpRule>,
        client: Option<IpAddr>,
    ) -> Result<CandidateCheck> {
        let plan = self.plan_for(rules).await?;
        geoip_policy::check_memory(plan.entry_count() as u64, crate::pf_tuning::physmem().await)?;
        let locks_out = match client {
            Some(ip) => {
                let current = self.plan().await?;
                let next = plan.clone();
                tokio::task::spawn_blocking(move || {
                    PlanMatcher::new(&next).verdict(ip).blocked_in
                        && !PlanMatcher::new(&current).verdict(ip).blocked_in
                })
                .await
                .map_err(|e| AifwError::Other(format!("geo-ip verdict task failed: {e}")))?
            }
            None => false,
        };
        Ok(CandidateCheck { plan, locks_out })
    }

    /// Create a rule on behalf of an API caller: validation, the
    /// one-rule-per-country check, the memory ceiling and the lockout
    /// guard, then the insert. `Conflict` when the change would newly block
    /// the caller and they haven't confirmed.
    pub async fn add_guarded(&self, rule: GeoIpRule, by: Requester) -> Result<GeoIpRule> {
        Self::validate(&rule)?;
        let mut rules = self.list().await?;
        Self::check_conflicts(&rule, &rules)?;
        rules.push(rule.clone());
        self.guard(rules, by).await?;
        self.add(rule).await
    }

    /// Update a rule on behalf of an API caller (see [`Self::add_guarded`]).
    pub async fn update_guarded(&self, rule: &GeoIpRule, by: Requester) -> Result<()> {
        Self::validate(rule)?;
        let mut rules = self.list().await?;
        rules.retain(|r| r.id != rule.id);
        rules.push(rule.clone());
        self.guard(rules, by).await?;
        self.update(rule).await
    }

    /// Delete a rule on behalf of an API caller: removing one country from
    /// an allow-list can cut off an admin there.
    pub async fn delete_guarded(&self, id: Uuid, by: Requester) -> Result<()> {
        let mut rules = self.list().await?;
        if !rules.iter().any(|r| r.id == id) {
            return Err(AifwError::NotFound(format!("geo-ip rule {id} not found")));
        }
        rules.retain(|r| r.id != id);
        self.guard(rules, by).await?;
        self.delete(id).await
    }

    async fn guard(&self, rules: Vec<GeoIpRule>, by: Requester) -> Result<()> {
        let check = self.check_candidate(rules, by.client).await?;
        if check.locks_out && !by.confirm_lockout {
            let ip = by.client.map(|i| i.to_string()).unwrap_or_default();
            let country = match by.client {
                Some(i) => self
                    .lookup(i)
                    .await
                    .country
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default(),
                None => String::new(),
            };
            return Err(AifwError::Conflict(format!(
                "This change would block your own address {ip}{country} from reaching the firewall over the WAN. \
                 (To apply it anyway, set confirm_lockout; CLI: --confirm-lockout.)"
            )));
        }
        Ok(())
    }

    /// Apply the compiled policy to pf.
    ///
    /// Order matters: a rule must never be live over a table that doesn't
    /// hold its content yet — an allow-list rule over an empty allow table
    /// would drop every inbound WAN packet. So:
    /// 1. check memory and raise pf's `table-entries` limit if needed;
    /// 2. fill every table the new plan uses whose content changed (each
    ///    `-T replace` is atomic);
    /// 3. load the anchor (or flush it when the plan has no rules);
    /// 4. only then empty the tables the plan no longer uses;
    /// 5. cut existing connections the new tables now cover.
    ///
    /// A failure before step 3 returns with the previous rules in force.
    pub async fn apply_rules(&self) -> Result<()> {
        let mut applied = self.applied.lock().await;
        let rules = self.list().await?;
        let plan = self.plan_for(rules.clone()).await?;
        let pf_err = |e: aifw_pf::PfError| AifwError::Pf(e.to_string());

        let entries = plan.entry_count() as u64;
        geoip_policy::check_memory(entries, crate::pf_tuning::physmem().await)?;
        let before = crate::pf_tuning::table_entries_limit().await;
        let now =
            crate::pf_tuning::ensure_table_entries(geoip_policy::required_table_entries(entries))
                .await
                .map_err(|e| AifwError::Pf(format!("raising pf table-entries limit: {e}")))?;
        if now != before {
            // pf.conf.aifw was reloaded; push everything again rather than
            // trust what this process remembers.
            applied.table_hashes.clear();
            applied.anchor_rules = None;
        }

        let mut tables_changed = false;
        for (table, content) in plan.tables() {
            if content.is_empty() {
                continue;
            }
            let hash = content_hash(content);
            if applied.table_hashes.get(table) == Some(&hash) {
                continue;
            }
            self.pf
                .replace_table_entries(table, content)
                .await
                .map_err(pf_err)?;
            applied.table_hashes.insert(table, hash);
            tables_changed = true;
        }

        let pf_rules = plan.pf_rules();
        if applied.anchor_rules.as_ref() != Some(&pf_rules) {
            // Bank the live counters before the reload zeroes them.
            self.fold_counters().await;
            if pf_rules.is_empty() {
                self.pf.flush_rules(&self.anchor).await.map_err(pf_err)?;
            } else {
                self.pf
                    .load_rules(&self.anchor, &pf_rules)
                    .await
                    .map_err(pf_err)?;
            }
            self.bank_after_reload().await;
            applied.anchor_rules = Some(pf_rules.clone());
        }

        let empty = content_hash(&[]);
        for (table, content) in plan.tables() {
            if !content.is_empty() || applied.table_hashes.get(table) == Some(&empty) {
                continue;
            }
            // A table that never existed can't be flushed; either way it
            // holds nothing now.
            if let Err(e) = self.pf.flush_table(table).await {
                tracing::debug!(%table, error = %e, "geo-ip: emptying unused table");
            }
            applied.table_hashes.insert(table, empty);
        }

        if !applied.legacy_flushed {
            self.flush_legacy_tables(&rules).await;
            applied.legacy_flushed = true;
        }

        if tables_changed {
            self.kill_covered_states(&plan).await;
        }

        if let Some(why) = &plan.allowlist_suspended {
            tracing::warn!("geo-ip: {why}");
        }
        if !plan.empty_countries.is_empty() {
            tracing::warn!(
                countries = ?plan.empty_countries,
                "geo-ip: active rules whose country has no networks in the loaded database"
            );
        }
        tracing::info!(
            mode = ?plan.mode(),
            rules = pf_rules.len(),
            entries,
            wan = ?plan.wan_ifaces,
            "geo-ip policy applied"
        );
        Ok(())
    }

    /// Empty the per-country `geoip_<cc>` tables pre-#735 versions filled.
    /// Nothing references them any more; flushing frees their entries
    /// against the `table-entries` limit.
    async fn flush_legacy_tables(&self, rules: &[GeoIpRule]) {
        let mut seen: Vec<String> = Vec::new();
        for rule in rules {
            let table = rule.legacy_table_name();
            if seen.contains(&table) {
                continue;
            }
            if let Err(e) = self.pf.flush_table(&table).await {
                tracing::debug!(%table, error = %e, "geo-ip: legacy table flush");
            }
            seen.push(table);
        }
    }

    /// pf only evaluates rules for packets that don't match a state, so a
    /// connection opened before a country was blocked would live on. Kill
    /// exactly the states the new rules would have refused (see
    /// [`state_is_covered`]). Best effort: failures are logged.
    async fn kill_covered_states(&self, plan: &GeoIpPlan) {
        let states = match self.pf.get_states().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "geo-ip: could not list states to cut blocked connections");
                return;
            }
        };
        let plan = plan.clone();
        let pairs = tokio::task::spawn_blocking(move || {
            let m = PlanMatcher::new(&plan);
            let mut pairs = std::collections::BTreeSet::new();
            for st in &states {
                if state_is_covered(st, &plan.wan_ifaces, &m) {
                    pairs.insert((st.src_addr, st.dst_addr));
                }
            }
            pairs
        })
        .await;
        let pairs = match pairs {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "geo-ip: state sweep task failed");
                return;
            }
        };
        if pairs.is_empty() {
            return;
        }
        if pairs.len() > MAX_STATE_KILL_PAIRS {
            tracing::warn!(
                pairs = pairs.len(),
                cap = MAX_STATE_KILL_PAIRS,
                "geo-ip: more blocked connections than the per-apply cap; the rest expire on their own"
            );
        }
        let mut killed = 0u64;
        for (src, dst) in pairs.into_iter().take(MAX_STATE_KILL_PAIRS) {
            match self.pf.kill_states_between(src, dst).await {
                Ok(n) => killed += n,
                Err(e) => tracing::debug!(%src, %dst, error = %e, "geo-ip: state kill failed"),
            }
        }
        tracing::info!(
            killed,
            "geo-ip: cut existing connections now covered by blocks"
        );
    }

    // --- Status, verdicts and traffic counters ---

    /// What the policy does right now: mode, tables, capacity and how much
    /// it has blocked.
    pub async fn policy_status(&self) -> Result<GeoIpPolicyStatus> {
        let plan = self.plan().await?;
        let entries = plan.entry_count() as u64;
        let traffic = self.traffic().await;
        let table_entries_limit = crate::pf_tuning::table_entries_limit().await;
        Ok(GeoIpPolicyStatus {
            mode: plan.mode(),
            wan_interfaces: plan.wan_ifaces.clone(),
            tables: plan
                .tables()
                .iter()
                .map(|(name, content)| GeoIpTableStatus {
                    name: (*name).to_string(),
                    entries: content.len(),
                })
                .collect(),
            entries,
            required_table_entries: geoip_policy::required_table_entries(entries),
            table_entries_limit,
            memory_bytes: entries * geoip_policy::TABLE_ENTRY_BYTES,
            empty_countries: plan.empty_countries.iter().map(|c| c.0.clone()).collect(),
            unlocated_rows: self.index.load().unlocated,
            allowlist_suspended: plan.allowlist_suspended.clone(),
            notice: self.notice().await?,
            traffic,
        })
    }

    /// The policy's verdict for one address, with its country.
    pub async fn check(&self, ip: IpAddr) -> Result<GeoIpCheck> {
        let lookup = self.lookup(ip).await;
        let plan = self.plan().await?;
        let mode = plan.mode();
        let verdict = tokio::task::spawn_blocking(move || PlanMatcher::new(&plan).verdict(ip))
            .await
            .map_err(|e| AifwError::Other(format!("geo-ip verdict task failed: {e}")))?;
        Ok(GeoIpCheck {
            lookup,
            mode,
            verdict,
        })
    }

    /// Blocked traffic since the counters were last reset: persisted totals
    /// plus what pf counted since the anchor was last loaded.
    pub async fn traffic(&self) -> GeoIpTraffic {
        let c = self.fold_counters().await;
        GeoIpTraffic {
            inbound: c.total(&[geoip_policy::LABEL_BLOCK_IN, geoip_policy::LABEL_ALLOWLIST]),
            outbound: c.total(&[geoip_policy::LABEL_BLOCK_OUT]),
            by_rule: geoip_policy::RULE_LABELS
                .iter()
                .map(|l| GeoIpRuleTraffic {
                    label: (*l).to_string(),
                    totals: c.total(&[l]),
                })
                .collect(),
            since: c.since,
        }
    }

    /// Zero the blocked-traffic totals (checkpointed immediately).
    pub async fn reset_traffic(&self) -> Result<GeoIpTraffic> {
        let live = self.live_counters().await;
        let mut c = TrafficCounters {
            since: Some(time::OffsetDateTime::now_utc()),
            ..Default::default()
        };
        for (label, (p, b)) in live {
            let e = c.labels.entry(label).or_default();
            e.last_live = (p, b);
            e.offset = (p, b);
        }
        *self.counters.lock().await = Some(c);
        self.persist_traffic().await?;
        Ok(self.traffic().await)
    }

    /// Bring the in-memory counters up to date with pf's live label
    /// counters and return a copy. pf zeroes a rule's counters whenever the
    /// anchor is reloaded (every rule change) or pf restarts; a live value
    /// lower than the last one seen means that happened, so the last value
    /// is banked first. Runs before every reload; no database access after
    /// the first call.
    pub async fn fold_counters(&self) -> TrafficCounters {
        let live = self.live_counters().await;
        let mut guard = self.counters.lock().await;
        if guard.is_none() {
            *guard = Some(self.load_counters().await);
        }
        let c = guard.get_or_insert_with(TrafficCounters::default);
        if c.since.is_none() {
            c.since = Some(time::OffsetDateTime::now_utc());
        }
        for label in geoip_policy::RULE_LABELS {
            let now = live.get(*label).copied().unwrap_or((0, 0));
            let e = c.labels.entry((*label).to_string()).or_default();
            if now.0 < e.last_live.0 || now.1 < e.last_live.1 {
                // Counters were reset under us: bank what we last saw.
                e.base.0 += e.last_live.0.saturating_sub(e.offset.0);
                e.base.1 += e.last_live.1.saturating_sub(e.offset.1);
                e.offset = (0, 0);
            }
            e.last_live = now;
        }
        c.clone()
    }

    /// pf just reloaded the anchor, which zeroed its label counters: bank
    /// what the fold right before the reload saw and start the next
    /// generation from zero. Doing this here, rather than waiting for a
    /// later fold to notice a drop, keeps a busy reload (more packets than
    /// the old value before the next poll) from losing a generation.
    async fn bank_after_reload(&self) {
        let mut guard = self.counters.lock().await;
        if let Some(c) = guard.as_mut() {
            for e in c.labels.values_mut() {
                e.base.0 += e.last_live.0.saturating_sub(e.offset.0);
                e.base.1 += e.last_live.1.saturating_sub(e.offset.1);
                e.last_live = (0, 0);
                e.offset = (0, 0);
            }
        }
    }

    /// Checkpoint the in-memory counters to the database so totals survive
    /// an API restart or reboot (which also zeroes pf's counters). Called
    /// by the background loop once a minute — that bounds what a crash can
    /// lose — and after a reset.
    pub async fn persist_traffic(&self) -> Result<()> {
        let c = self.fold_counters().await;
        let json = serde_json::to_string(&c)
            .map_err(|e| AifwError::Other(format!("serialising traffic counters: {e}")))?;
        self.config_set(CFG_COUNTERS, Some(&json)).await
    }

    /// The last checkpoint, or fresh counters.
    async fn load_counters(&self) -> TrafficCounters {
        match self.config_get(CFG_COUNTERS).await {
            Ok(Some(json)) => serde_json::from_str(&json).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "geo-ip: stored traffic counters unreadable; starting over");
                TrafficCounters::default()
            }),
            Ok(None) => TrafficCounters::default(),
            Err(e) => {
                tracing::warn!(error = %e, "geo-ip: reading traffic counters failed");
                TrafficCounters::default()
            }
        }
    }

    async fn live_counters(&self) -> HashMap<String, (u64, u64)> {
        match self.pf.get_label_counters(&self.anchor).await {
            Ok(list) => list
                .into_iter()
                .map(|c| (c.label, (c.packets, c.bytes)))
                .collect(),
            Err(e) => {
                tracing::debug!(error = %e, "geo-ip: reading pf label counters failed");
                HashMap::new()
            }
        }
    }

    /// Verify the pf anchor holds the geo-IP rules [`Self::apply_rules`]
    /// would render right now (#535 post-apply verification). Table
    /// *contents* aren't compared. Exact comparison on backends that echo
    /// loaded rules; emptiness invariant on real pfctl, which re-renders
    /// rules (see `RuleEngine::verify_applied`).
    pub async fn verify_applied(&self) -> Result<()> {
        let expected = self.plan().await?.pf_rules();
        let actual = self
            .pf
            .get_rules(&self.anchor)
            .await
            .map_err(|e| AifwError::Pf(e.to_string()))?;
        let mismatch = if self.pf.echoes_exact_rules() {
            actual != expected
        } else {
            actual.is_empty() != expected.is_empty()
        };
        if mismatch {
            // pf changed under us: forget what this process thinks it
            // pushed so the next apply re-pushes everything.
            *self.applied.lock().await = AppliedState::default();
            return Err(AifwError::Pf(format!(
                "anchor {} holds {} geo-ip lines but {} were expected — pf does not match the database",
                self.anchor,
                actual.len(),
                expected.len()
            )));
        }
        Ok(())
    }

    /// Identity of the installed index, so tests can tell a rebuild from
    /// a kept index.
    #[cfg(test)]
    pub(crate) fn index_id(&self) -> usize {
        Arc::as_ptr(&self.index.load_full()) as usize
    }

    /// Get database statistics
    pub async fn db_stats(&self) -> (usize, usize) {
        let index = self.index.load();
        let countries = index.by_country.len();
        let total: usize = index.by_country.values().map(|v| v.len()).sum();
        (countries, total)
    }
}

/// Parse blocks + locations CSVs into an index (blocking: ~2M lines for
/// the real release). Rows are streamed; only the per-country CIDR lists
/// and the lookup table are allocated.
fn build_index(blocks: &[&str], locations_csv: &str) -> GeoIpIndex {
    let locations: HashMap<u32, Cc> =
        aifw_common::geoip::parse_geolite2_locations_csv(locations_csv)
            .into_iter()
            .filter_map(|(id, code)| Some((id, cc_of(&code)?)))
            .collect();
    let mut by_cc: HashMap<Cc, Vec<(IpAddr, u8)>> = HashMap::new();
    let mut unlocated = 0usize;
    for csv in blocks {
        let rows = csv.lines().skip(1).filter(|l| !l.trim().is_empty()).count();
        let mut placed = 0usize;
        for (ip, prefix, geoname_id, registered) in aifw_common::geoip::geolite2_blocks(csv) {
            // Located first; a location that isn't a country (continent
            // level) falls back to the registered country.
            let cc = locations
                .get(&geoname_id)
                .or_else(|| registered.and_then(|r| locations.get(&r)));
            if let Some(&cc) = cc {
                by_cc.entry(cc).or_default().push((ip, prefix));
                placed += 1;
            }
        }
        unlocated += rows.saturating_sub(placed);
    }
    let mut lookup_table: IpNetworkTable<Cc> = IpNetworkTable::new();
    let mut by_country = HashMap::with_capacity(by_cc.len());
    for (cc, cidrs) in by_cc {
        let mut cidrs = aifw_common::geoip::aggregate_cidrs(cidrs);
        cidrs.shrink_to_fit();
        for &(addr, prefix) in &cidrs {
            if let Some(net) = build_ip_network(addr, prefix) {
                lookup_table.insert(net, cc);
            }
        }
        by_country.insert(cc_str(cc), cidrs);
    }
    GeoIpIndex {
        lookup_table,
        by_country,
        unlocated,
    }
}

/// Content hash of a release (names and contents, in a fixed order).
fn release_sha256(files: &HashMap<String, String>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for name in [BLOCKS_V4_FILE, BLOCKS_V6_FILE, LOCATIONS_FILE] {
        if let Some(content) = files.get(name) {
            h.update(name.as_bytes());
            h.update((content.len() as u64).to_le_bytes());
            h.update(content.as_bytes());
        }
    }
    hex::encode(h.finalize())
}

/// Pull the three Country CSVs out of a MaxMind zip (they sit under a
/// `GeoLite2-Country-CSV_YYYYMMDD/` directory). Other entries are ignored;
/// each CSV is capped at the archive limit.
pub fn extract_geolite2_zip(bytes: &[u8]) -> Result<HashMap<String, String>> {
    use std::io::Read;
    let cursor = std::io::Cursor::new(bytes);
    let mut zip = zip::ZipArchive::new(cursor)
        .map_err(|e| AifwError::Validation(format!("not a zip archive: {e}")))?;
    let wanted = [BLOCKS_V4_FILE, BLOCKS_V6_FILE, LOCATIONS_FILE];
    let mut out = HashMap::new();
    for i in 0..zip.len() {
        let entry = zip
            .by_index(i)
            .map_err(|e| AifwError::Validation(format!("corrupt zip entry: {e}")))?;
        let raw = entry
            .name()
            .map_err(|e| AifwError::Validation(format!("corrupt zip entry name: {e}")))?
            .to_string();
        let Some(name) = Path::new(&raw)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        if !wanted.contains(&name.as_str()) || entry.is_dir() {
            continue;
        }
        if entry.size() > MAX_ARCHIVE_BYTES as u64 {
            return Err(AifwError::Validation(format!("{name} is too large")));
        }
        let mut content = String::new();
        entry
            .take(MAX_ARCHIVE_BYTES as u64 + 1)
            .read_to_string(&mut content)
            .map_err(|e| AifwError::Validation(format!("{name}: {e}")))?;
        if content.len() > MAX_ARCHIVE_BYTES {
            return Err(AifwError::Validation(format!("{name} is too large")));
        }
        out.insert(name, content);
    }
    if out.is_empty() {
        return Err(AifwError::Validation(
            "archive holds no GeoLite2 Country CSV files".into(),
        ));
    }
    Ok(out)
}

/// Build an `IpNetwork` from an (address, prefix) pair, returning `None` if
/// the prefix is out of range for the address family.
fn build_ip_network(addr: IpAddr, prefix: u8) -> Option<IpNetwork> {
    match addr {
        IpAddr::V4(v4) => Ipv4Network::new(v4, prefix).ok().map(IpNetwork::V4),
        IpAddr::V6(v6) => Ipv6Network::new(v6, prefix).ok().map(IpNetwork::V6),
    }
}

/// Notice for allow rules disabled because they predate #735 (`when`:
/// "the upgrade", "the restore").
pub fn legacy_allow_notice(countries: &[String], when: &str) -> String {
    format!(
        "Allow rules for {} were disabled during {when}: \"allow\" now means an inbound allow-list that drops \
         every other country. Re-enable them if that is what you want.",
        countries.join(", ")
    )
}

/// Who is changing the rules, for the lockout guard.
#[derive(Debug, Clone, Copy, Default)]
pub struct Requester {
    /// Address the request came from (`None`: unknown, no guard)
    pub client: Option<IpAddr>,
    /// The caller accepted that the change blocks their own address
    pub confirm_lockout: bool,
}

/// Outcome of [`GeoIpEngine::check_candidate`].
#[derive(Debug, Clone)]
pub struct CandidateCheck {
    /// The policy the candidate rules compile to
    pub plan: GeoIpPlan,
    /// The requesting client would be blocked inbound by it
    pub locks_out: bool,
}

/// One merged pf table and its size.
#[derive(Debug, Clone, Serialize)]
pub struct GeoIpTableStatus {
    /// pf table name
    pub name: String,
    /// Aggregated entries it holds
    pub entries: usize,
}

/// Packets and bytes.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficTotals {
    /// Packets blocked
    pub packets: u64,
    /// Bytes blocked
    pub bytes: u64,
}

/// Blocked traffic for one of the policy's rules.
#[derive(Debug, Clone, Serialize)]
pub struct GeoIpRuleTraffic {
    /// Rule label (`geoip-block-in`, `geoip-allowlist`, `geoip-block-out`)
    pub label: String,
    /// What it blocked
    pub totals: TrafficTotals,
}

/// How much geo-IP has blocked since the totals were last reset.
#[derive(Debug, Clone, Serialize)]
pub struct GeoIpTraffic {
    /// Inbound: country blocks plus the allow-list
    pub inbound: TrafficTotals,
    /// Outbound country blocks
    pub outbound: TrafficTotals,
    /// Per rule
    pub by_rule: Vec<GeoIpRuleTraffic>,
    /// When counting started (last reset)
    #[serde(with = "time::serde::rfc3339::option")]
    pub since: Option<time::OffsetDateTime>,
}

/// `GET /geoip/policy`: what the compiled policy is doing.
#[derive(Debug, Clone, Serialize)]
pub struct GeoIpPolicyStatus {
    /// Off / blocklist / allow-list / both
    pub mode: geoip_policy::GeoIpMode,
    /// Interfaces the rules bind to (empty = all)
    pub wan_interfaces: Vec<String>,
    /// The merged tables and their sizes
    pub tables: Vec<GeoIpTableStatus>,
    /// Total table entries geo-IP loads
    pub entries: u64,
    /// pf `table-entries` limit this policy needs
    pub required_table_entries: u64,
    /// pf `table-entries` limit configured (None off the appliance)
    pub table_entries_limit: Option<u64>,
    /// Estimated kernel memory for the tables
    pub memory_bytes: u64,
    /// Active rules whose country has no networks in the database
    pub empty_countries: Vec<String>,
    /// Database rows skipped because no country could be assigned
    pub unlocated_rows: usize,
    /// Why allow rules exist but allow-list mode isn't enforced
    pub allowlist_suspended: Option<String>,
    /// One-time operator notice (e.g. allow rules disabled at upgrade)
    pub notice: Option<String>,
    /// Blocked traffic
    pub traffic: GeoIpTraffic,
}

/// `GET /geoip/check/{ip}`: country plus the policy's verdict.
#[derive(Debug, Clone, Serialize)]
pub struct GeoIpCheck {
    /// Country lookup
    #[serde(flatten)]
    pub lookup: GeoIpLookupResult,
    /// Current policy mode
    pub mode: geoip_policy::GeoIpMode,
    /// What the policy does to the address
    pub verdict: GeoIpVerdict,
}

/// Persisted counter bookkeeping for one rule label: `base` holds what
/// earlier pf counter generations counted, `last_live` the last live value
/// seen, `offset` the live value at the last reset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LabelCounter {
    base: (u64, u64),
    last_live: (u64, u64),
    offset: (u64, u64),
}

/// All persisted traffic counters (geoip_config `traffic_counters`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficCounters {
    /// When counting started
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub since: Option<time::OffsetDateTime>,
    labels: HashMap<String, LabelCounter>,
}

impl TrafficCounters {
    /// Sum of `labels` since the last reset.
    pub fn total(&self, labels: &[&str]) -> TrafficTotals {
        let mut t = TrafficTotals::default();
        for l in labels {
            if let Some(c) = self.labels.get(*l) {
                t.packets += c.base.0 + c.last_live.0.saturating_sub(c.offset.0);
                t.bytes += c.base.1 + c.last_live.1.saturating_sub(c.offset.1);
            }
        }
        t
    }
}

/// Whether the policy's rules would have refused the packet that created
/// `st`, mirroring the rules themselves:
/// - inbound (`block … in on <wan> from <t>`): a state created by an
///   inbound packet on a WAN interface whose source is blocked. The
///   interface must be known — a LAN client's own connection is also an
///   inbound state (on the LAN side), so with floating states (no
///   interface) inbound sweeps are skipped rather than guessed;
/// - outbound (`block … out on <wan> to <t>`): a state created by an
///   outbound packet whose destination is blocked, on a WAN interface or
///   floating.
///
/// With no WAN known the block rules apply on every interface, so any
/// known interface counts.
fn state_is_covered(st: &aifw_pf::PfState, wan: &[String], m: &PlanMatcher) -> bool {
    use aifw_pf::StateDirection;
    let on_wan = |iface: &Option<String>| match iface {
        Some(i) => wan.is_empty() || wan.contains(i),
        None => false,
    };
    match st.direction {
        Some(StateDirection::In) => on_wan(&st.iface) && m.verdict(st.src_addr).blocked_in,
        Some(StateDirection::Out) => {
            (st.iface.is_none() || on_wan(&st.iface)) && m.verdict(st.dst_addr).blocked_out
        }
        None => false,
    }
}

/// The unique country index refused a write: a concurrent request created
/// a rule for the same country between the check and the insert.
fn unique_country(e: sqlx::Error, country: &CountryCode) -> AifwError {
    if e.to_string().contains("UNIQUE constraint failed") {
        AifwError::Validation(format!(
            "{country} already has a geo-ip rule; edit that rule instead"
        ))
    } else {
        e.into()
    }
}

/// Order-sensitive hash of a table's content (deterministic per process).
fn content_hash(entries: &[(IpAddr, u8)]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    entries.hash(&mut h);
    h.finish()
}

/// Merged table(s) a rule's networks go into.
fn rule_tables(rule: &GeoIpRule) -> Vec<&'static str> {
    match rule.action {
        GeoIpAction::Allow => vec![geoip_policy::TABLE_ALLOW_IN],
        GeoIpAction::Block => {
            let mut t = Vec::new();
            if rule.direction.inbound() {
                t.push(geoip_policy::TABLE_BLOCK_IN);
            }
            if rule.direction.outbound() {
                t.push(geoip_policy::TABLE_BLOCK_OUT);
            }
            t
        }
    }
}

/// Subnets configured on `ifaces` (IPv4 and global IPv6; link-local is in
/// the bypass ranges already), as `(address, prefix)` — host bits are
/// masked off by aggregation. Unknown interfaces contribute nothing.
fn interface_subnets(ifaces: &[String]) -> Vec<(IpAddr, u8)> {
    if ifaces.is_empty() {
        return Vec::new();
    }
    let addrs = match nix::ifaddrs::getifaddrs() {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = %e, "geo-ip: could not list interface addresses");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for ifa in addrs {
        if !ifaces.contains(&ifa.interface_name) {
            continue;
        }
        let (Some(addr), Some(mask)) = (ifa.address, ifa.netmask) else {
            continue;
        };
        let pair = if let (Some(a), Some(m)) = (addr.as_sockaddr_in(), mask.as_sockaddr_in()) {
            Some((IpAddr::V4(a.ip()), u32::from(m.ip()).count_ones()))
        } else if let (Some(a), Some(m)) = (addr.as_sockaddr_in6(), mask.as_sockaddr_in6()) {
            let ip = a.ip();
            (!ip.is_unicast_link_local()).then(|| (IpAddr::V6(ip), u128::from(m.ip()).count_ones()))
        } else {
            None
        };
        if let Some((ip, prefix)) = pair
            && let Ok(prefix) = u8::try_from(prefix)
        {
            out.push((ip, prefix));
        }
    }
    out.sort();
    out.dedup();
    out
}

// --- Row types ---

/// Explicit column list for `GeoIpRuleRow` selects, in schema order. Replaces
/// `SELECT *` which triggers a sqlx-sqlite column-count panic and blocks
/// column pruning (#348).
const GEOIP_RULE_COLUMNS: &str =
    "id, country, action, direction, label, status, created_at, updated_at";

#[derive(sqlx::FromRow)]
struct GeoIpRuleRow {
    id: String,
    country: String,
    action: String,
    direction: String,
    label: Option<String>,
    status: String,
    created_at: String,
    updated_at: String,
}

impl GeoIpRuleRow {
    fn into_rule(self) -> Result<GeoIpRule> {
        Ok(GeoIpRule {
            id: Uuid::parse_str(&self.id)
                .map_err(|e| AifwError::Database(format!("invalid uuid: {e}")))?,
            country: CountryCode(self.country),
            action: GeoIpAction::parse(&self.action)?,
            direction: GeoIpDirection::parse(&self.direction)?,
            label: self.label,
            status: match self.status.as_str() {
                "active" => GeoIpRuleStatus::Active,
                _ => GeoIpRuleStatus::Disabled,
            },
            created_at: DateTime::parse_from_rfc3339(&self.created_at)
                .map_err(|e| AifwError::Database(format!("invalid date: {e}")))?
                .with_timezone(&Utc),
            updated_at: DateTime::parse_from_rfc3339(&self.updated_at)
                .map_err(|e| AifwError::Database(format!("invalid date: {e}")))?
                .with_timezone(&Utc),
        })
    }
}
