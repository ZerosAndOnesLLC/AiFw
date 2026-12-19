//! DNS blocklist engine — schema, downloader, scheduler.
//!
//! HTTP handlers live in `aifw-api`; the actual work (downloads, parsing,
//! atomic file writes, rDNS reload, scheduling) lives here so the daemon
//! can own the background scheduler instead of the API process.
//!
//! ## File layout
//!
//! Each enabled source becomes one file at:
//!   `/usr/local/etc/rdns/rpz/blocklist-<id>.rpz`
//! Plus `custom.rpz` for whitelist (passthru) + admin custom blocks.
//! rDNS loads each as its own RPZ zone, so per-list hit counters are
//! reported by zone name.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Semaphore;

use crate::feed_health;
use crate::outbound_http::{
    AUTH_KEY_PLACEHOLDER, Client, Fetched, apply_auth, scrub_key, validate_auth_header,
    validate_auth_key,
};

/// Directory where per-source RPZ zone files are written for rDNS to load
pub const RPZ_DIR: &str = "/usr/local/etc/rdns/rpz";
/// Unix socket used to tell rDNS to reload its RPZ zones (`reload-rpz`)
pub const CONTROL_SOCKET: &str = "/var/run/rdns/control.sock";
const MAX_DOWNLOAD_BYTES: usize = 50 * 1024 * 1024;
const HTTP_TIMEOUT_SECS: u64 = 60;
/// A failed source is retried by the scheduler after this long instead of
/// waiting for the next cron run
const RETRY_AFTER_FAILURE_SECS: i64 = 3600;
/// Lists smaller than this skip the shrink check: small lists swing a lot
const SHRINK_CHECK_MIN_RULES: i64 = 100;
/// An enabled list with no hits for this long is flagged as idle
const IDLE_AFTER_SECS: i64 = 30 * 86_400;
/// The scheduler reads rDNS hit counters every this many 60 s ticks
const HIT_TRACK_EVERY_TICKS: u64 = 10;

// ============================================================================
// Types
// ============================================================================

/// One blocklist feed: where to download it, how to parse it, what RPZ action
/// to apply, and the last-refresh state. Backed by `dns_blocklist_source`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistSource {
    /// Row id in `dns_blocklist_source`; also names the RPZ file (`blocklist-<id>.rpz`)
    pub id: i64,
    /// Unique display name (e.g. "StevenBlack Hosts")
    pub name: String,
    /// Grouping label for the UI (ads, tracking, malware, phishing, ...)
    pub category: String,
    /// Download URL for the list (https enforced at fetch time)
    pub url: String,
    /// Input format: `hosts`, `domains`, `adblock`, or `rpz` (passed through raw)
    pub format: String,
    /// Disabled sources are skipped on refresh and their RPZ file is removed
    pub enabled: bool,
    /// RPZ action for matches: `nxdomain`, `nodata`, `drop`, or `redirect`
    pub action: String,
    /// Target IP when `action = "redirect"`. Ignored otherwise
    pub redirect_ip: Option<String>,
    /// Unix timestamp of the last successful refresh (or unchanged check)
    pub last_updated: Option<i64>,
    /// SHA-256 of the last downloaded body, used to skip rebuilds when unchanged
    pub last_sha256: Option<String>,
    /// Number of RPZ rules written on the last successful refresh
    pub rule_count: i64,
    /// Error from the last failed refresh; cleared on success
    pub last_error: Option<String>,
    /// Seeded by AiFw — can be disabled but not deleted
    pub built_in: bool,
    /// Unix timestamp of the last download attempt, successful or not
    pub last_attempt: Option<i64>,
    /// `ETag` of the body behind the current zone, sent as `If-None-Match`
    #[serde(skip)]
    pub etag: Option<String>,
    /// Whether an API key is stored. The key itself is never returned
    pub has_auth_key: bool,
    /// Header the API key is sent in, if any (the key can also go in the
    /// URL as `{auth_key}`)
    pub auth_header: Option<String>,
    /// The API key, sealed with [`crate::secrets::seal`]
    #[serde(skip)]
    pub auth_key: Option<String>,
    /// Unix timestamp of the last refresh that brought a different list
    pub last_changed: Option<i64>,
    /// Date the list declares in its own header ("Last updated: …"), if any
    pub list_date: Option<i64>,
    /// Entries no other enabled list has, as of the last refresh-all
    pub unique_count: Option<i64>,
    /// Unix timestamp of the last time rDNS reported a hit on this list
    pub last_hit_at: Option<i64>,
    /// When hit tracking started for this list (reset when it is disabled)
    pub hit_tracking_since: Option<i64>,
    /// Last rDNS hit counter seen for this list's zone
    #[serde(skip)]
    pub hits_seen: Option<i64>,
    /// The last download shrank by more than half and was held back; only
    /// a refresh by hand accepts it, so the scheduler doesn't retry it
    pub held_back: bool,
    /// Enabled, and unchanged (or self-dated) for more than 30 days
    pub stale: bool,
    /// Enabled and tracked for 30 days without blocking anything
    pub idle: bool,
}

/// Request body for creating a blocklist source (`POST` via the API).
/// `Debug` hides the API key
#[derive(Deserialize)]
pub struct NewBlocklistSource {
    /// Unique display name
    pub name: String,
    /// Grouping label for the UI (ads, tracking, malware, ...)
    pub category: String,
    /// Download URL for the list
    pub url: String,
    /// Input format: `hosts`, `domains`, `adblock`, or `rpz`
    pub format: String,
    /// Whether the source starts enabled. Defaults to true when omitted
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// RPZ action for matches. Defaults to `"nxdomain"` when omitted
    #[serde(default = "default_action")]
    pub action: String,
    /// Target IP, required when `action = "redirect"`
    pub redirect_ip: Option<String>,
    /// Provider API key, write-only. Replaces `{auth_key}` in the URL and
    /// is sent in `auth_header` when that is set
    #[serde(default)]
    pub auth_key: Option<String>,
    /// Header to send the API key in (e.g. `Auth-Key`)
    #[serde(default)]
    pub auth_header: Option<String>,
}

impl std::fmt::Debug for NewBlocklistSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewBlocklistSource")
            .field("name", &self.name)
            .field("category", &self.category)
            .field("url", &self.url)
            .field("format", &self.format)
            .field("enabled", &self.enabled)
            .field("action", &self.action)
            .field("redirect_ip", &self.redirect_ip)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "[redacted]"))
            .field("auth_header", &self.auth_header)
            .finish()
    }
}

impl std::fmt::Debug for UpdateBlocklistSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateBlocklistSource")
            .field("name", &self.name)
            .field("category", &self.category)
            .field("url", &self.url)
            .field("format", &self.format)
            .field("enabled", &self.enabled)
            .field("action", &self.action)
            .field("redirect_ip", &self.redirect_ip)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "[redacted]"))
            .field("auth_header", &self.auth_header)
            .finish()
    }
}

fn default_true() -> bool {
    true
}
fn default_action() -> String {
    "nxdomain".into()
}

/// Partial-update request for a blocklist source — `None` fields keep their
/// current value. `Debug` hides the API key
#[derive(Deserialize)]
pub struct UpdateBlocklistSource {
    /// New display name, if changing
    pub name: Option<String>,
    /// New category, if changing
    pub category: Option<String>,
    /// New download URL, if changing
    pub url: Option<String>,
    /// New input format, if changing
    pub format: Option<String>,
    /// New enabled state; disabling removes the source's RPZ file
    pub enabled: Option<bool>,
    /// New RPZ action, if changing
    pub action: Option<String>,
    /// New redirect target; empty string clears it, `None` keeps the current value
    pub redirect_ip: Option<String>,
    /// New API key; empty string clears it, `None` keeps the current one
    #[serde(default)]
    pub auth_key: Option<String>,
    /// New key header; empty string clears it, `None` keeps the current one
    #[serde(default)]
    pub auth_header: Option<String>,
}

/// Global refresh settings — a singleton row (`dns_blocklist_schedule`,
/// id = 1) driving the daemon's cron scheduler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistSchedule {
    /// 6-field cron expression for automatic refreshes (default: 03:00 daily)
    pub cron: String,
    /// Refresh all enabled sources shortly after the daemon starts
    pub on_boot: bool,
    /// Max simultaneous source downloads during a refresh sweep (1..32)
    pub concurrency: i64,
    /// Master on/off for the entire DNS blocklisting feature. When false:
    /// - scheduler skips cron-driven refreshes,
    /// - refresh endpoints return an error,
    /// - on-disk blocklist files are removed and rDNS is reloaded.
    ///
    /// Whitelist + custom blocks still apply (they are not blocklists).
    #[serde(default)]
    pub enabled: bool,
}

impl Default for BlocklistSchedule {
    fn default() -> Self {
        Self {
            cron: "0 0 3 * * *".into(),
            on_boot: true,
            concurrency: 4,
            enabled: false,
        }
    }
}

/// One row in a pattern table (`dns_whitelist` or `dns_blocklist_custom`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternEntry {
    /// Row id in the pattern table
    pub id: i64,
    /// Domain pattern, optionally wildcarded (`*.example.com`)
    pub pattern: String,
    /// Optional operator note explaining why the entry exists
    pub note: Option<String>,
}

/// Request body for adding a whitelist / custom-block pattern
#[derive(Debug, Deserialize)]
pub struct NewPatternEntry {
    /// Domain pattern, optionally wildcarded (`*.example.com`)
    pub pattern: String,
    /// Optional operator note
    pub note: Option<String>,
}

/// Result of refreshing a single blocklist source, returned to the API
#[derive(Debug, Serialize)]
pub struct RefreshOutcome {
    /// The source that was refreshed
    pub source_id: i64,
    /// True on success (including "unchanged" and "disabled, file removed")
    pub ok: bool,
    /// RPZ rules written (or kept, when the body was unchanged)
    pub rule_count: i64,
    /// Size of the downloaded body in bytes; 0 if the fetch never ran
    pub bytes: usize,
    /// SHA-256 hex digest of the downloaded body; empty if the fetch never ran
    pub sha256: String,
    /// Why the refresh failed, when `ok` is false
    pub error: Option<String>,
}

// ============================================================================
// Schema + seed
// ============================================================================

/// Create the blocklist tables (`dns_blocklist_source`, `dns_blocklist_schedule`,
/// `dns_whitelist`, `dns_blocklist_custom`), seed the singleton schedule row,
/// and seed the built-in sources (disabled). Idempotent; called once at startup
pub async fn migrate(pool: &SqlitePool) -> aifw_common::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_blocklist_source (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            name         TEXT NOT NULL UNIQUE,
            category     TEXT NOT NULL,
            url          TEXT NOT NULL,
            format       TEXT NOT NULL DEFAULT 'hosts',
            enabled      INTEGER NOT NULL DEFAULT 1,
            action       TEXT NOT NULL DEFAULT 'nxdomain',
            redirect_ip  TEXT,
            last_updated INTEGER,
            last_sha256  TEXT,
            rule_count   INTEGER NOT NULL DEFAULT 0,
            last_error   TEXT,
            built_in     INTEGER NOT NULL DEFAULT 0
        )
    "#,
    )
    .execute(pool)
    .await?;
    // #780: retry-after-failure and conditional downloads.
    crate::schema::add_column_if_missing(pool, "dns_blocklist_source", "last_attempt", "INTEGER")
        .await?;
    crate::schema::add_column_if_missing(pool, "dns_blocklist_source", "etag", "TEXT").await?;
    // Per-source provider API key (sealed) and the header it is sent in.
    crate::schema::add_column_if_missing(pool, "dns_blocklist_source", "auth_key", "TEXT").await?;
    crate::schema::add_column_if_missing(pool, "dns_blocklist_source", "auth_header", "TEXT")
        .await?;
    // List health: change/declared dates, unique entries, hit tracking.
    for column in [
        "last_changed",
        "list_date",
        "unique_count",
        "last_hit_at",
        "hit_tracking_since",
        "hits_seen",
    ] {
        crate::schema::add_column_if_missing(pool, "dns_blocklist_source", column, "INTEGER")
            .await?;
    }
    crate::schema::add_column_if_missing(
        pool,
        "dns_blocklist_source",
        "held_back",
        "INTEGER NOT NULL DEFAULT 0",
    )
    .await?;
    // Rows refreshed before last_changed existed: assume the last refresh
    // was the last change, so they don't all show as stale at once.
    sqlx::query(
        "UPDATE dns_blocklist_source SET last_changed = last_updated \
         WHERE last_changed IS NULL AND last_updated IS NOT NULL",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_blocklist_schedule (
            id          INTEGER PRIMARY KEY CHECK (id = 1),
            cron        TEXT NOT NULL DEFAULT '0 0 3 * * *',
            on_boot     INTEGER NOT NULL DEFAULT 1,
            concurrency INTEGER NOT NULL DEFAULT 4,
            enabled     INTEGER NOT NULL DEFAULT 0
        )
    "#,
    )
    .execute(pool)
    .await?;
    // Deployments that predate the `enabled` flag (#193: probe, then alter).
    crate::schema::add_column_if_missing(
        pool,
        "dns_blocklist_schedule",
        "enabled",
        "INTEGER NOT NULL DEFAULT 0",
    )
    .await?;
    sqlx::query(
        r#"
        INSERT OR IGNORE INTO dns_blocklist_schedule (id, cron, on_boot, concurrency, enabled)
        VALUES (1, '0 0 3 * * *', 1, 4, 0)
    "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_whitelist (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern TEXT NOT NULL UNIQUE,
            note    TEXT
        )
    "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_blocklist_custom (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern TEXT NOT NULL UNIQUE,
            note    TEXT
        )
    "#,
    )
    .execute(pool)
    .await?;

    crate::feed_catalog::migrate(pool).await?;
    sync_builtin_sources(pool).await?;
    Ok(())
}

/// Make the built-in rows match the feed catalog in use
/// ([`crate::feed_catalog::current`]). New lists are inserted disabled. An
/// existing built-in takes the catalog's URL/format/category, so a catalog
/// fix reaches installs; its enabled/action settings are left alone, and
/// the stored hash and ETag are cleared so the next refresh rebuilds the
/// zone. Lists the catalog marks retired are deleted with their zone file.
/// Rows a user added under the same name (`built_in = 0`) are never touched
pub async fn sync_builtin_sources(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let catalog = crate::feed_catalog::current();
    for l in catalog.dns_blocklists.iter().filter(|l| !l.retired) {
        sqlx::query(
            r#"
            INSERT INTO dns_blocklist_source
                (name, category, url, format, enabled, action, built_in)
            VALUES (?, ?, ?, ?, 0, 'nxdomain', 1)
            ON CONFLICT(name) DO UPDATE SET
                category    = excluded.category,
                url         = excluded.url,
                format      = excluded.format,
                last_sha256 = NULL,
                etag        = NULL,
                last_error  = NULL
            WHERE dns_blocklist_source.built_in = 1
              AND (dns_blocklist_source.url <> excluded.url
                   OR dns_blocklist_source.format <> excluded.format
                   OR dns_blocklist_source.category <> excluded.category)
        "#,
        )
        .bind(&l.name)
        .bind(&l.category)
        .bind(&l.url)
        .bind(&l.format)
        .execute(pool)
        .await?;
    }

    let mut removed = 0usize;
    for l in catalog.dns_blocklists.iter().filter(|l| l.retired) {
        let ids: Vec<i64> = sqlx::query_scalar(
            "DELETE FROM dns_blocklist_source WHERE built_in = 1 AND name = ? RETURNING id",
        )
        .bind(&l.name)
        .fetch_all(pool)
        .await?;
        for id in ids {
            remove_blocklist_file(&rpz_path_for(id)).await;
            tracing::info!(
                "dns blocklists: retired built-in source {:?} (id {id})",
                l.name
            );
            removed += 1;
        }
    }
    if removed > 0
        && let Err(e) = trigger_rdns_reload().await
    {
        tracing::debug!("rdns reload after retiring sources: {e}");
    }
    Ok(())
}

// ============================================================================
// Validation
// ============================================================================

/// Quick static check on a blocklist URL: http/https scheme required, and
/// obvious loopback / link-local / RFC 1918 literals are rejected. The full
/// SSRF guard (DNS-resolving) runs later in `net_safety::validate_outbound_url`
pub fn validate_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("URL must use http or https".into());
    }
    let lower = url.to_ascii_lowercase();
    for bad in [
        "://127.",
        "://localhost",
        "://0.0.0.0",
        "://169.254.",
        "://[::1]",
        "://10.",
        "://192.168.",
        "://172.16.",
        "://172.17.",
        "://172.18.",
        "://172.19.",
        "://172.20.",
        "://172.21.",
        "://172.22.",
        "://172.23.",
        "://172.24.",
        "://172.25.",
        "://172.26.",
        "://172.27.",
        "://172.28.",
        "://172.29.",
        "://172.30.",
        "://172.31.",
    ] {
        if lower.contains(bad) {
            return Err(format!("URL targets a private or loopback address: {bad}"));
        }
    }
    Ok(())
}

/// Validate a source's key settings and seal the key for storage. A URL
/// with `{auth_key}` needs a key; an empty header means none
fn check_auth(
    url: &str,
    key: Option<&str>,
    header: Option<&str>,
) -> Result<(Option<String>, Option<String>), String> {
    let key = key.map(str::trim).filter(|k| !k.is_empty());
    let header = header.map(str::trim).filter(|h| !h.is_empty());
    if let Some(k) = key {
        validate_auth_key(k)?;
    }
    if let Some(h) = header {
        validate_auth_header(h)?;
    }
    if url.contains(AUTH_KEY_PLACEHOLDER) && key.is_none() {
        return Err(format!(
            "the URL contains {AUTH_KEY_PLACEHOLDER}; set the provider's API key"
        ));
    }
    let sealed = key
        .map(|k| crate::secrets::seal(k).map_err(|e| format!("could not store the API key: {e}")))
        .transpose()?;
    Ok((sealed, header.map(str::to_string)))
}

/// Accept only the supported list formats: hosts, domains, adblock, rpz
pub fn validate_format(format: &str) -> Result<(), String> {
    match format {
        "hosts" | "domains" | "adblock" | "rpz" => Ok(()),
        _ => Err("format must be one of: hosts, domains, adblock, rpz".into()),
    }
}

/// Accept only the supported RPZ actions: nxdomain, nodata, drop, redirect
pub fn validate_action(action: &str) -> Result<(), String> {
    match action {
        "nxdomain" | "nodata" | "drop" | "redirect" => Ok(()),
        _ => Err("action must be one of: nxdomain, nodata, drop, redirect".into()),
    }
}

/// When `action` is `redirect`, require a parseable IPv4/IPv6 target.
/// Any other action passes regardless of `ip`
pub fn validate_redirect_ip(action: &str, ip: Option<&str>) -> Result<(), String> {
    if action != "redirect" {
        return Ok(());
    }
    let ip = ip.ok_or_else(|| "redirect_ip required when action=redirect".to_string())?;
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err("redirect_ip must be a valid IPv4 or IPv6 address".into());
    }
    Ok(())
}

/// Validate a whitelist / custom-block domain pattern: RFC 1035 labels,
/// at least one dot, optional leading `*.` wildcard
pub fn validate_pattern(p: &str) -> Result<(), String> {
    let p = p.trim().trim_end_matches('.');
    let body = p.strip_prefix("*.").unwrap_or(p);
    if body.is_empty() || body.len() > 253 {
        return Err("pattern length out of range".into());
    }
    for label in body.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid label length".into());
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err("labels must be alphanumeric or hyphen".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("labels must not start or end with hyphen".into());
        }
    }
    if !p.contains('.') {
        return Err("pattern must contain at least one dot".into());
    }
    Ok(())
}

// ============================================================================
// Loaders
// ============================================================================

/// Explicit column list for `dns_blocklist_source` selects (PERF-H4 #348).
/// `SELECT *` here triggers a sqlx-sqlite column-count panic that blocks
/// pruning; an explicit list keeps the count deterministic. Columns are in
/// `CREATE TABLE` schema order and cover every field `row_to_source` reads.
const DNS_BLOCKLIST_SOURCE_COLUMNS: &str = "id, name, category, url, format, enabled, \
    action, redirect_ip, last_updated, last_sha256, rule_count, last_error, built_in, \
    last_attempt, etag, auth_key, auth_header, last_changed, list_date, unique_count, \
    last_hit_at, hit_tracking_since, hits_seen, held_back";

fn row_to_source(row: &sqlx::sqlite::SqliteRow) -> BlocklistSource {
    let mut src = BlocklistSource {
        id: row.get("id"),
        name: row.get("name"),
        category: row.get("category"),
        url: row.get("url"),
        format: row.get("format"),
        enabled: row.get::<i64, _>("enabled") != 0,
        action: row.get("action"),
        redirect_ip: row.get("redirect_ip"),
        last_updated: row.get("last_updated"),
        last_sha256: row.get("last_sha256"),
        rule_count: row.get("rule_count"),
        last_error: row.get("last_error"),
        built_in: row.get::<i64, _>("built_in") != 0,
        last_attempt: row.get("last_attempt"),
        etag: row.get("etag"),
        has_auth_key: row
            .get::<Option<String>, _>("auth_key")
            .is_some_and(|k| !k.is_empty()),
        auth_header: row.get("auth_header"),
        auth_key: row.get("auth_key"),
        last_changed: row.get("last_changed"),
        list_date: row.get("list_date"),
        unique_count: row.get("unique_count"),
        last_hit_at: row.get("last_hit_at"),
        hit_tracking_since: row.get("hit_tracking_since"),
        hits_seen: row.get("hits_seen"),
        held_back: row.get::<Option<i64>, _>("held_back").unwrap_or(0) != 0,
        stale: false,
        idle: false,
    };
    set_health_flags(&mut src, unix_now());
    src
}

/// Fill in the derived `stale` / `idle` flags as of `now`. Only enabled
/// lists that have been loaded are judged
fn set_health_flags(s: &mut BlocklistSource, now: i64) {
    let active = s.enabled && s.rule_count > 0;
    s.stale = active && feed_health::is_stale(s.last_changed, s.list_date, now);
    s.idle = active
        && s.last_hit_at
            .or(s.hit_tracking_since)
            .is_some_and(|t| now - t > IDLE_AFTER_SECS);
}

/// Fetch one blocklist source by row id. None if missing or on a query error
pub async fn load_source(pool: &SqlitePool, id: i64) -> Option<BlocklistSource> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {DNS_BLOCKLIST_SOURCE_COLUMNS} FROM dns_blocklist_source WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .map(|r| row_to_source(&r))
}

/// Fetch every blocklist source ordered by category then name. Empty on
/// query error
pub async fn load_all_sources(pool: &SqlitePool) -> Vec<BlocklistSource> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {DNS_BLOCKLIST_SOURCE_COLUMNS} FROM dns_blocklist_source ORDER BY category, name"
    )))
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .iter()
    .map(row_to_source)
    .collect()
}

/// Read the singleton schedule row, clamping concurrency to at least 1.
/// Falls back to defaults if the row is missing or the query fails
pub async fn load_schedule(pool: &SqlitePool) -> BlocklistSchedule {
    sqlx::query_as::<_, (String, i64, i64, i64)>(
        "SELECT cron, on_boot, concurrency, COALESCE(enabled, 0) FROM dns_blocklist_schedule WHERE id = 1"
    )
    .fetch_optional(pool).await.ok().flatten()
    .map(|(cron, on_boot, concurrency, enabled)| BlocklistSchedule {
        cron,
        on_boot: on_boot != 0,
        concurrency: concurrency.max(1),
        enabled: enabled != 0,
    })
    .unwrap_or_default()
}

/// Validate and persist the singleton schedule row. Fails if the cron
/// expression doesn't parse or concurrency is outside 1..32
pub async fn put_schedule(pool: &SqlitePool, s: &BlocklistSchedule) -> Result<(), String> {
    cron::Schedule::try_from(s.cron.as_str()).map_err(|e| format!("invalid cron: {e}"))?;
    if s.concurrency < 1 || s.concurrency > 32 {
        return Err("concurrency must be 1..32".into());
    }
    sqlx::query(
        r#"
        UPDATE dns_blocklist_schedule
           SET cron=?, on_boot=?, concurrency=?, enabled=?
         WHERE id=1
    "#,
    )
    .bind(&s.cron)
    .bind(s.on_boot as i64)
    .bind(s.concurrency)
    .bind(s.enabled as i64)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Toggle blocklisting on/off. When disabling, removes every blocklist RPZ
/// file so rDNS matches drop to zero on reload. When enabling, refreshes
/// every enabled source immediately.
pub async fn set_enabled(pool: &SqlitePool, enabled: bool) -> Result<(), String> {
    sqlx::query("UPDATE dns_blocklist_schedule SET enabled = ? WHERE id = 1")
        .bind(enabled as i64)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;

    if enabled {
        // Kick off a refresh of all enabled sources. Returns the outcomes but
        // we don't surface them here — the UI polls `list_sources` afterwards.
        refresh_all(pool).await;
    } else {
        // Wipe all per-source files; custom.rpz (whitelist/custom) stays.
        for src in load_all_sources(pool).await {
            remove_blocklist_file(&rpz_path_for(src.id)).await;
        }
        let _ = trigger_rdns_reload().await;
    }
    Ok(())
}

/// All whitelist (passthru) patterns from `dns_whitelist`. Empty on query error
pub async fn load_whitelist(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_as::<_, (String,)>("SELECT pattern FROM dns_whitelist")
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(p,)| p)
        .collect()
}

/// All admin custom-block patterns from `dns_blocklist_custom`. Empty on
/// query error
pub async fn load_custom_blocks(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_as::<_, (String,)>("SELECT pattern FROM dns_blocklist_custom")
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(p,)| p)
        .collect()
}

// ============================================================================
// CRUD
// ============================================================================

/// Validate and insert a new (non-built-in) blocklist source, returning the
/// stored row. Does not download the list — that happens on the next refresh
pub async fn create_source(
    pool: &SqlitePool,
    req: NewBlocklistSource,
) -> Result<BlocklistSource, String> {
    validate_url(&req.url)?;
    validate_format(&req.format)?;
    validate_action(&req.action)?;
    validate_redirect_ip(&req.action, req.redirect_ip.as_deref())?;
    if req.name.trim().is_empty() {
        return Err("name required".into());
    }
    // Only the sealed key is stored.
    let (auth_key, auth_header) = check_auth(
        &req.url,
        req.auth_key.as_deref(),
        req.auth_header.as_deref(),
    )?;
    let res = sqlx::query(
        r#"
        INSERT INTO dns_blocklist_source
            (name, category, url, format, enabled, action, redirect_ip, built_in,
             auth_key, auth_header)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
    "#,
    )
    .bind(&req.name)
    .bind(&req.category)
    .bind(&req.url)
    .bind(&req.format)
    .bind(req.enabled as i64)
    .bind(&req.action)
    .bind(&req.redirect_ip)
    .bind(&auth_key)
    .bind(&auth_header)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    let id = res.last_insert_rowid();
    load_source(pool, id)
        .await
        .ok_or_else(|| "post-insert read failed".into())
}

/// Apply a partial update to a source (unset fields keep current values),
/// re-validating the merged result. Disabling removes the source's RPZ file
/// and reloads rDNS
pub async fn update_source(
    pool: &SqlitePool,
    id: i64,
    req: UpdateBlocklistSource,
) -> Result<BlocklistSource, String> {
    let existing = load_source(pool, id)
        .await
        .ok_or_else(|| "not found".to_string())?;

    let name = req.name.unwrap_or(existing.name.clone());
    let category = req.category.unwrap_or(existing.category.clone());
    let url = req.url.unwrap_or(existing.url.clone());
    let format = req.format.unwrap_or(existing.format.clone());
    let enabled = req.enabled.unwrap_or(existing.enabled);
    let action = req.action.unwrap_or(existing.action.clone());
    let redirect_ip = match req.redirect_ip {
        Some(v) if v.is_empty() => None,
        Some(v) => Some(v),
        None => existing.redirect_ip.clone(),
    };

    validate_url(&url)?;
    validate_format(&format)?;
    validate_action(&action)?;
    validate_redirect_ip(&action, redirect_ip.as_deref())?;
    // Built-in rows follow the feed catalog, which would put these back on
    // the next start (and keep sending any key to the catalog's URL).
    if existing.built_in
        && (url != existing.url || format != existing.format || category != existing.category)
    {
        return Err(
            "built-in lists follow the feed catalog, so their URL, format and \
                    category can't be changed; add your own list instead"
                .into(),
        );
    }

    // Keys: `None` keeps the stored one, "" clears it.
    let key_changed = req.auth_key.is_some();
    let (auth_key, auth_header) = {
        let current_key = match &req.auth_key {
            Some(k) => Some(k.clone()),
            None => existing
                .auth_key
                .as_deref()
                .map(crate::secrets::open)
                .transpose()
                .map_err(|_| "the stored API key can't be read; set it again".to_string())?,
        };
        let header = req.auth_header.clone().or(existing.auth_header.clone());
        check_auth(&url, current_key.as_deref(), header.as_deref())?
    };
    // A different list (or credentials) must not be answered with the old
    // list's "not modified", nor skipped as unchanged.
    let refetch = url != existing.url
        || format != existing.format
        || key_changed
        || auth_header != existing.auth_header;

    sqlx::query(
        r#"
        UPDATE dns_blocklist_source
           SET name=?, category=?, url=?, format=?, enabled=?, action=?, redirect_ip=?,
               auth_key=?, auth_header=?,
               etag = CASE WHEN ? THEN NULL ELSE etag END,
               last_sha256 = CASE WHEN ? THEN NULL ELSE last_sha256 END
         WHERE id=?
    "#,
    )
    .bind(&name)
    .bind(&category)
    .bind(&url)
    .bind(&format)
    .bind(enabled as i64)
    .bind(&action)
    .bind(&redirect_ip)
    .bind(&auth_key)
    .bind(&auth_header)
    .bind(refetch)
    .bind(refetch)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;

    if !enabled {
        // Idle time is measured from when the list is next enabled.
        let _ = sqlx::query(
            "UPDATE dns_blocklist_source \
             SET hit_tracking_since = NULL, hits_seen = NULL, last_hit_at = NULL WHERE id = ?",
        )
        .bind(id)
        .execute(pool)
        .await;
        remove_blocklist_file(&rpz_path_for(id)).await;
        let _ = trigger_rdns_reload().await;
    }
    load_source(pool, id)
        .await
        .ok_or_else(|| "post-update read failed".into())
}

/// Delete a user-added source, remove its RPZ file, and reload rDNS.
/// Fails for built-in sources — those can only be disabled
pub async fn delete_source(pool: &SqlitePool, id: i64) -> Result<(), String> {
    let existing = load_source(pool, id)
        .await
        .ok_or_else(|| "not found".to_string())?;
    if existing.built_in {
        return Err("cannot delete built-in source — disable it instead".into());
    }
    sqlx::query("DELETE FROM dns_blocklist_source WHERE id=?")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    remove_blocklist_file(&rpz_path_for(id)).await;
    let _ = trigger_rdns_reload().await;
    Ok(())
}

// ============================================================================
// Pattern table CRUD (whitelist / custom)
// ============================================================================

/// List all entries of a pattern table (`dns_whitelist` or
/// `dns_blocklist_custom`), sorted by pattern. `table` is interpolated into
/// SQL — callers must pass a fixed table name, never user input
pub async fn list_patterns(pool: &SqlitePool, table: &str) -> Vec<PatternEntry> {
    let q = format!("SELECT id, pattern, note FROM {table} ORDER BY pattern");
    sqlx::query_as::<_, (i64, String, Option<String>)>(sqlx::AssertSqlSafe(q))
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(id, pattern, note)| PatternEntry { id, pattern, note })
        .collect()
}

/// Validate and insert a pattern into a pattern table, returning the stored
/// entry. `table` is interpolated into SQL — callers must pass a fixed table
/// name, never user input
pub async fn insert_pattern(
    pool: &SqlitePool,
    table: &str,
    req: NewPatternEntry,
) -> Result<PatternEntry, String> {
    validate_pattern(&req.pattern)?;
    let q = format!("INSERT INTO {table} (pattern, note) VALUES (?, ?)");
    let res = sqlx::query(sqlx::AssertSqlSafe(q))
        .bind(&req.pattern)
        .bind(&req.note)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(PatternEntry {
        id: res.last_insert_rowid(),
        pattern: req.pattern,
        note: req.note,
    })
}

/// Delete a pattern row by id from a pattern table. No error if the id
/// doesn't exist. `table` must be a fixed table name, never user input
pub async fn delete_pattern(pool: &SqlitePool, table: &str, id: i64) -> Result<(), String> {
    let q = format!("DELETE FROM {table} WHERE id=?");
    sqlx::query(sqlx::AssertSqlSafe(q))
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

// ============================================================================
// Downloader / parser / writer
// ============================================================================

/// Client for list downloads: public https destinations only (SSRF guard,
/// SEC-H3 #288), every redirect re-checked, body size capped
fn http_client() -> Client {
    Client::new(
        "dns-blocklists",
        Duration::from_secs(HTTP_TIMEOUT_SECS),
        false,
    )
}

/// Download `url`, sending `etag` as `If-None-Match`. Errors carry the HTTP
/// status and, for plain-text error bodies, what the server said
async fn fetch(
    client: &Client,
    url: &str,
    etag: Option<&str>,
    headers: &[(String, String)],
) -> Result<Fetched, String> {
    client
        .get_text(url, etag, headers, MAX_DOWNLOAD_BYTES)
        .await
        .map_err(|e| e.to_string())
}

/// Checks on a fresh download before it replaces a source's zone. An `Err`
/// keeps the previous zone in place and is shown as the source's error.
/// `prev_rules` is the rule count of the zone on disk (0 when none);
/// `accept_shrink` is set for operator-started refreshes, which take a
/// shrunken list as deliberate.
/// Why [`check_download`] refused a download
#[derive(Debug, Clone, PartialEq, Eq)]
enum Rejected {
    /// Broken download (web page, empty list): retried like any failure
    Bad(String),
    /// The list shrank a lot. Only an operator-started refresh accepts it,
    /// so the scheduler doesn't download it again every hour
    Shrank(String),
}

impl Rejected {
    fn message(&self) -> &str {
        match self {
            Self::Bad(m) | Self::Shrank(m) => m,
        }
    }
}

fn check_download(
    text: &str,
    content_type: Option<&str>,
    new_rules: i64,
    prev_rules: i64,
    accept_shrink: bool,
) -> Result<(), Rejected> {
    let head: String = text
        .trim_start()
        .chars()
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    let html = head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || (content_type == Some("text/html") && head.starts_with('<'));
    if html {
        return Err(Rejected::Bad(
            "the server sent a web page, not a list (the list has probably moved or now \
             needs a login); kept the previous version"
                .into(),
        ));
    }
    if new_rules == 0 {
        return Err(Rejected::Bad(
            "no domains found in the download (has the list format changed?); kept the \
             previous version"
                .into(),
        ));
    }
    if !accept_shrink && prev_rules >= SHRINK_CHECK_MIN_RULES && new_rules * 2 < prev_rules {
        return Err(Rejected::Shrank(format!(
            "list shrank from {prev_rules} to {new_rules} entries; kept the previous version. \
             Refresh it by hand to accept the new list"
        )));
    }
    Ok(())
}

/// Whether the scheduler should retry a failed source now
fn retry_due(s: &BlocklistSource, now: i64) -> bool {
    s.enabled
        && s.last_error.is_some()
        && !s.held_back
        && s.last_attempt
            .is_none_or(|t| now - t >= RETRY_AFTER_FAILURE_SECS)
}

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Extract the set of blocked domains from a downloaded list body according
/// to its `format` (hosts / adblock / domains). Comments, localhost entries,
/// and non-domain junk are dropped; domains are lowercased and de-wildcarded.
/// `rpz` bodies return an empty set — they're written through verbatim
pub fn parse_body(body: &[u8], format: &str) -> HashSet<String> {
    let body = String::from_utf8_lossy(body);
    let mut domains = HashSet::new();

    for raw_line in body.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        let candidates: Vec<&str> = match format {
            "hosts" => {
                let mut it = line.split_whitespace();
                let first = it.next().unwrap_or("");
                if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" {
                    vec![it.next().unwrap_or("")]
                } else {
                    vec![first]
                }
            }
            "adblock" => {
                if let Some(rest) = line.strip_prefix("||") {
                    let end = rest.find(['^', '/', '*']).unwrap_or(rest.len());
                    vec![&rest[..end]]
                } else {
                    vec![]
                }
            }
            "domains" => vec![line.split_whitespace().next().unwrap_or("")],
            "rpz" => vec![],
            _ => vec![line],
        };

        for c in candidates {
            let d = c.trim().trim_end_matches('.').trim_start_matches("*.");
            if d.is_empty() || d == "localhost" || d == "local" || d == "broadcasthost" {
                continue;
            }
            if !d.contains('.') || d.contains(char::is_whitespace) {
                continue;
            }
            // An address is not a name: a hosts file read as `domains`
            // would otherwise yield "0.0.0.0" and nothing else.
            if d.parse::<std::net::IpAddr>().is_ok() {
                continue;
            }
            domains.insert(d.to_ascii_lowercase());
        }
    }
    domains
}

/// Render a set of domains into an RPZ zone file body (SOA + NS header, then
/// one record per domain sorted alphabetically). The record type follows
/// `action`: CNAME `.` (nxdomain), CNAME `*.` (nodata), CNAME `rpz-drop.`
/// (drop), or an A/AAAA record pointing at `redirect_ip` (redirect)
pub fn build_rpz(
    domains: &HashSet<String>,
    action: &str,
    redirect_ip: Option<&str>,
    zone: &str,
) -> String {
    let serial = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut out = format!(
        "$TTL 300\n@ IN SOA {zone}. admin.{zone}. {serial} 3600 900 604800 300\n  IN NS  localhost.\n"
    );
    let mut sorted: Vec<&String> = domains.iter().collect();
    sorted.sort();
    let action_line: Box<dyn Fn(&str) -> String> = match action {
        "redirect" => {
            let ip = redirect_ip.unwrap_or("0.0.0.0").to_string();
            if ip.contains(':') {
                Box::new(move |d| format!("{d} AAAA {ip}\n"))
            } else {
                Box::new(move |d| format!("{d} A {ip}\n"))
            }
        }
        "nodata" => Box::new(|d| format!("{d} CNAME *.\n")),
        "drop" => Box::new(|d| format!("{d} CNAME rpz-drop.\n")),
        _ => Box::new(|d| format!("{d} CNAME .\n")),
    };
    for d in sorted {
        out.push_str(&action_line(d));
    }
    out
}

/// Write `body` to `path` via `sudo /usr/bin/install` — matches the existing
/// AiFw pattern in `dns_resolver.rs` because the API/daemon both run as the
/// `aifw` user, which has no direct write access to `/usr/local/etc/rdns/`.
///
/// Steps: write to `/tmp/aifw_blocklist_<basename>.tmp` as aifw, then
/// `sudo /usr/bin/install -m 0644` it into place. Final rename inside
/// `install(1)` is atomic on the destination filesystem.
async fn atomic_write(path: &std::path::Path, body: &str) -> std::io::Result<()> {
    let basename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("blocklist.rpz");
    let tmp = format!("/tmp/aifw_blocklist_{basename}.tmp");

    // Best-effort mkdir of parent (narrow aifw-sudo-mkdir helper — SEC-C2).
    if let Some(parent) = path.parent()
        && let Some(parent_str) = parent.to_str()
    {
        let _ = crate::sudo::mkdir(&["-p", parent_str]).await;
    }

    tokio::fs::write(&tmp, body).await?;

    let dest = path
        .to_str()
        .ok_or_else(|| std::io::Error::other("non-utf8 path"))?;
    let out = crate::sudo::install(Some("0644"), None, None, &tmp, dest).await?;
    let _ = tokio::fs::remove_file(&tmp).await;
    if !out.status.success() {
        return Err(std::io::Error::other(format!(
            "sudo install failed for {dest}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Remove a blocklist file via sudo. The sudoers entry restricts `rm` to the
/// rdns rpz directory.
async fn remove_blocklist_file(path: &std::path::Path) {
    use tokio::process::Command;
    if let Some(p) = path.to_str() {
        let res = Command::new("/usr/local/bin/sudo")
            .args(["/bin/rm", "-f", p])
            .output()
            .await;
        crate::sudo::warn_on_fail("dns blocklists: remove RPZ file", &res);
    }
}

/// Path of the RPZ zone file for a source id (`<RPZ_DIR>/blocklist-<id>.rpz`)
pub fn rpz_path_for(id: i64) -> PathBuf {
    PathBuf::from(format!("{RPZ_DIR}/blocklist-{id}.rpz"))
}

/// Path of the shared whitelist/custom-blocks zone (`<RPZ_DIR>/custom.rpz`)
pub fn custom_rpz_path() -> PathBuf {
    PathBuf::from(format!("{RPZ_DIR}/custom.rpz"))
}

/// Download, parse, and write one source's RPZ file, persisting the result
/// (timestamp, sha, rule count, or error) on the row. Skips the rebuild when
/// the server answers 304 or the body's SHA-256 matches the last run, and
/// keeps the current zone when the download fails [`check_download`].
/// Operator-started: a shrunken list is accepted. Errors if blocklisting is
/// globally disabled; a disabled source just gets its file removed.
/// Does NOT reload rDNS — callers do that after a batch
pub async fn refresh_source(pool: &SqlitePool, id: i64) -> RefreshOutcome {
    refresh_source_with(pool, id, true).await
}

async fn refresh_source_with(pool: &SqlitePool, id: i64, accept_shrink: bool) -> RefreshOutcome {
    let mut outcome = RefreshOutcome {
        source_id: id,
        ok: false,
        rule_count: 0,
        bytes: 0,
        sha256: String::new(),
        error: None,
    };

    let sched = load_schedule(pool).await;
    if !sched.enabled {
        outcome.error = Some("blocklisting globally disabled — turn it on first".into());
        return outcome;
    }

    let Some(src) = load_source(pool, id).await else {
        outcome.error = Some("source not found".into());
        return outcome;
    };
    if !src.enabled {
        remove_blocklist_file(&rpz_path_for(id)).await;
        outcome.ok = true;
        return outcome;
    }

    record_attempt(pool, id).await;
    let have_zone = rpz_path_for(id).exists();
    // Only ask "changed since?" about a body whose zone is still on disk.
    let etag = src.etag.as_deref().filter(|_| have_zone);
    let key = match src
        .auth_key
        .as_deref()
        .map(crate::secrets::open)
        .transpose()
    {
        Ok(k) => k,
        Err(_) => {
            let e = "the stored API key can't be read; set it again".to_string();
            record_error(pool, id, &e).await;
            outcome.error = Some(e);
            return outcome;
        }
    };
    let (url, headers) = match apply_auth(&src.url, key.as_deref(), src.auth_header.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            record_error(pool, id, &e).await;
            outcome.error = Some(e);
            return outcome;
        }
    };
    let fetched = fetch(&http_client(), &url, etag, &headers)
        .await
        .map_err(|e| scrub_key(&e, key.as_deref()));
    let (text, new_etag, content_type) = match fetched {
        Ok(Fetched::NotModified) => {
            record_unchanged(pool, id).await;
            outcome.ok = true;
            outcome.rule_count = src.rule_count;
            return outcome;
        }
        Ok(Fetched::Body {
            text,
            etag,
            content_type,
        }) => (text, etag, content_type),
        Err(e) => {
            record_error(pool, id, &e).await;
            outcome.error = Some(e);
            return outcome;
        }
    };
    let body = text.as_bytes();
    outcome.bytes = body.len();

    let sha = {
        let mut h = Sha256::new();
        h.update(body);
        hex::encode(h.finalize())
    };
    outcome.sha256 = sha.clone();

    if Some(sha.as_str()) == src.last_sha256.as_deref() && have_zone {
        record_unchanged(pool, id).await;
        outcome.ok = true;
        outcome.rule_count = src.rule_count;
        return outcome;
    }

    // Rules = names blocked, never the zone's SOA/NS header lines, so an
    // empty list counts as 0 and is caught by `check_download`.
    let (zone_body, rule_count) = if src.format == "rpz" {
        (text.clone(), rpz_rule_count(&text))
    } else {
        let mut domains = parse_body(body, &src.format);
        for w in load_whitelist(pool).await {
            let w = w.trim().trim_end_matches('.').to_ascii_lowercase();
            domains.remove(&w);
        }
        let zone = format!("rpz.blocklist-{id}");
        let n = domains.len() as i64;
        (
            build_rpz(&domains, &src.action, src.redirect_ip.as_deref(), &zone),
            n,
        )
    };

    let prev_rules = if have_zone { src.rule_count } else { 0 };
    if let Err(e) = check_download(
        &text,
        content_type.as_deref(),
        rule_count,
        prev_rules,
        accept_shrink,
    ) {
        record_error(pool, id, e.message()).await;
        if matches!(e, Rejected::Shrank(_)) {
            let _ = sqlx::query("UPDATE dns_blocklist_source SET held_back = 1 WHERE id = ?")
                .bind(id)
                .execute(pool)
                .await;
        }
        outcome.error = Some(e.message().to_string());
        return outcome;
    }

    if let Err(e) = atomic_write(&rpz_path_for(id), &zone_body).await {
        record_error(pool, id, &format!("write rpz: {e}")).await;
        outcome.error = Some(format!("write rpz: {e}"));
        return outcome;
    }

    let list_date = feed_health::declared_date(&text, unix_now());
    record_success(pool, id, rule_count, &sha, new_etag.as_deref(), list_date).await;
    outcome.ok = true;
    outcome.rule_count = rule_count;
    outcome
}

/// A new list body was written. `last_changed` moves when the body differs
/// from the one behind the previous zone (a URL change clears that hash, so
/// the first download of a new URL counts as a change)
async fn record_success(
    pool: &SqlitePool,
    id: i64,
    rules: i64,
    sha: &str,
    etag: Option<&str>,
    list_date: Option<i64>,
) {
    let now = unix_now();
    let _ = sqlx::query(
        r#"
        UPDATE dns_blocklist_source
           SET last_updated = ?, rule_count = ?, last_error = NULL, held_back = 0, etag = ?,
               list_date = ?,
               last_changed = CASE WHEN last_sha256 IS ? THEN last_changed ELSE ? END,
               last_sha256 = ?
         WHERE id = ?
    "#,
    )
    .bind(now)
    .bind(rules)
    .bind(etag)
    .bind(list_date)
    .bind(sha)
    .bind(now)
    .bind(sha)
    .bind(id)
    .execute(pool)
    .await;
}

async fn record_attempt(pool: &SqlitePool, id: i64) {
    let _ = sqlx::query("UPDATE dns_blocklist_source SET last_attempt = ? WHERE id = ?")
        .bind(unix_now())
        .bind(id)
        .execute(pool)
        .await;
}

async fn record_unchanged(pool: &SqlitePool, id: i64) {
    let now = unix_now();
    let _ = sqlx::query(
        "UPDATE dns_blocklist_source SET last_updated = ?, last_error = NULL, held_back = 0 \
         WHERE id = ?",
    )
    .bind(now)
    .bind(id)
    .execute(pool)
    .await;
}

async fn record_error(pool: &SqlitePool, id: i64, err: &str) {
    let _ =
        sqlx::query("UPDATE dns_blocklist_source SET last_error = ?, held_back = 0 WHERE id = ?")
            .bind(err)
            .bind(id)
            .execute(pool)
            .await;
}

/// Names DNS host and domain overrides make pass every blocklist, as RPZ
/// patterns (sorted, deduplicated). Written into `custom.rpz` ahead of
/// everything else, and honoured by [`lookup_domain`].
async fn override_passthroughs(pool: &SqlitePool) -> Vec<String> {
    // DNS host/domain overrides MUST resolve to the operator's chosen
    // target — a blocklist that happens to match the same name (or a
    // wildcard parent) would silently break internal services. Pull
    // every override hostname here and emit an implicit passthru so the
    // override path always wins. No separate whitelist row to maintain;
    // removing the override removes the implicit passthru on the next
    // rebuild.
    let mut implicit: Vec<String> = Vec::new();
    if let Ok(rows) = sqlx::query_as::<_, (String, String)>(
        "SELECT hostname, domain FROM dns_host_overrides WHERE enabled = 1",
    )
    .fetch_all(pool)
    .await
    {
        for (host, domain) in rows {
            let h = host.trim().trim_matches('.');
            let d = domain.trim().trim_matches('.');
            if h.is_empty() && d.is_empty() {
                continue;
            }
            let fqdn = if d.is_empty() {
                h.to_string()
            } else if h.is_empty() || h == "@" {
                d.to_string()
            } else {
                format!("{h}.{d}")
            };
            if !fqdn.is_empty() {
                implicit.push(fqdn);
            }
        }
    }
    if let Ok(rows) =
        sqlx::query_as::<_, (String,)>("SELECT domain FROM dns_domain_overrides WHERE enabled = 1")
            .fetch_all(pool)
            .await
    {
        for (d,) in rows {
            let d = d.trim().trim_matches('.');
            if !d.is_empty() {
                // Cover both the apex AND every subdomain — domain
                // overrides forward an entire zone to a different
                // resolver, so blocklists matching anything under it
                // would also break the override.
                implicit.push(d.to_string());
                implicit.push(format!("*.{d}"));
            }
        }
    }
    implicit.sort();
    implicit.dedup();
    implicit
}

/// Regenerate `custom.rpz` from the whitelist, admin custom blocks, and
/// implicit passthrus for enabled DNS host/domain overrides (so overrides
/// always win over blocklists). Writes the file via sudo install and returns
/// the number of entries emitted. Does not reload rDNS
pub async fn rebuild_custom_rpz(pool: &SqlitePool) -> std::io::Result<i64> {
    let whitelist = load_whitelist(pool).await;
    let custom = load_custom_blocks(pool).await;

    let implicit = override_passthroughs(pool).await;

    let serial = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut out = format!(
        "$TTL 300\n@ IN SOA rpz.custom. admin.rpz.custom. {serial} 3600 900 604800 300\n  IN NS  localhost.\n"
    );

    // Implicit passthroughs from host/domain overrides come first so any
    // explicit whitelist or custom-block entries below them only apply
    // when there's no override — keeps the precedence unambiguous.
    for d in &implicit {
        out.push_str(&format!("{d} CNAME rpz-passthru.\n"));
    }
    for w in &whitelist {
        let d = w.trim().trim_end_matches('.');
        if d.is_empty() {
            continue;
        }
        out.push_str(&format!("{d} CNAME rpz-passthru.\n"));
    }
    for c in &custom {
        let d = c.trim().trim_end_matches('.');
        if d.is_empty() {
            continue;
        }
        out.push_str(&format!("{d} CNAME .\n"));
    }
    atomic_write(&custom_rpz_path(), &out).await?;
    Ok((whitelist.len() + custom.len() + implicit.len()) as i64)
}

/// Refresh every enabled source concurrently (bounded by the schedule's
/// `concurrency`), rebuild `custom.rpz`, then reload rDNS once at the end.
/// Returns immediately with no work if blocklisting is globally disabled
pub async fn refresh_all(pool: &SqlitePool) -> Vec<RefreshOutcome> {
    refresh_all_with(pool, true).await
}

/// [`refresh_all`] for the scheduler: a list that shrank by more than half
/// is held back until the operator refreshes it by hand
async fn refresh_all_with(pool: &SqlitePool, accept_shrink: bool) -> Vec<RefreshOutcome> {
    let sched = load_schedule(pool).await;
    if !sched.enabled {
        tracing::debug!("refresh_all: blocklisting globally disabled — skipping");
        return Vec::new();
    }
    let permits = Arc::new(Semaphore::new(sched.concurrency.max(1) as usize));
    let sources = load_all_sources(pool).await;

    let mut handles = Vec::new();
    for s in sources {
        if !s.enabled {
            continue;
        }
        let pool = pool.clone();
        let permits = permits.clone();
        handles.push(tokio::spawn(async move {
            let _p = permits.acquire().await.ok();
            refresh_source_with(&pool, s.id, accept_shrink).await
        }));
    }

    let mut out = Vec::new();
    for h in handles {
        if let Ok(o) = h.await {
            out.push(o);
        }
    }
    if let Err(e) = rebuild_custom_rpz(pool).await {
        tracing::warn!("rebuild custom.rpz failed: {}", e);
    }
    update_unique_counts(pool).await;
    if let Err(e) = trigger_rdns_reload().await {
        tracing::warn!("rdns reload failed: {}", e);
    }
    out
}

/// Send `reload-rpz` to the rDNS control socket and return the response.
pub async fn trigger_rdns_reload() -> std::io::Result<String> {
    rdns_control("reload-rpz").await
}

// ============================================================================
// Scheduler — owned by the daemon, not the API
// ============================================================================

/// Records in a raw RPZ zone: lines that start with an owner name.
/// Header lines (`$TTL`, `@ SOA`, indented `IN NS`) and comments don't count
fn rpz_rule_count(text: &str) -> i64 {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with(['$', '@', ' ', '\t', ';']))
        .count() as i64
}

/// Domains in one RPZ zone file, in file order. Zone files written by
/// [`build_rpz`] are sorted, which [`unique_counts`] relies on
fn zone_domains(path: &std::path::Path) -> std::io::Result<impl Iterator<Item = String> + use<>> {
    use std::io::BufRead;
    let file = std::io::BufReader::new(std::fs::File::open(path)?);
    Ok(file.lines().map_while(Result::ok).filter_map(|l| {
        if l.starts_with(['$', '@', ' ', '\t', ';']) {
            return None;
        }
        l.split_whitespace().next().map(str::to_string)
    }))
}

/// For each sorted domain stream, how many of its domains appear in no other
/// stream. A k-way merge, so memory stays O(streams) however big the lists
fn unique_counts<I: Iterator<Item = String>>(streams: Vec<I>) -> Vec<i64> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    let mut counts = vec![0i64; streams.len()];
    let mut streams = streams;
    let mut heap = BinaryHeap::new();
    for (i, s) in streams.iter_mut().enumerate() {
        if let Some(d) = s.next() {
            heap.push(Reverse((d, i)));
        }
    }
    while let Some(Reverse((domain, i))) = heap.pop() {
        let mut holders = vec![i];
        while heap.peek().is_some_and(|Reverse((d, _))| *d == domain) {
            if let Some(Reverse((_, j))) = heap.pop() {
                holders.push(j);
            }
        }
        // A list can repeat a domain only in hand-written rpz zones; count
        // distinct lists.
        holders.sort_unstable();
        holders.dedup();
        if let [only] = holders[..] {
            counts[only] += 1;
        }
        for j in holders {
            // Skip repeats of the same domain within one stream.
            for next in streams[j].by_ref() {
                if next != domain {
                    heap.push(Reverse((next, j)));
                    break;
                }
            }
        }
    }
    counts
}

/// Recompute `unique_count` for every enabled, loaded source whose zone
/// AiFw built (raw `rpz` sources are skipped: their files aren't sorted)
pub async fn update_unique_counts(pool: &SqlitePool) {
    let sources: Vec<i64> = load_all_sources(pool)
        .await
        .into_iter()
        .filter(|s| s.enabled && s.format != "rpz" && rpz_path_for(s.id).exists())
        .map(|s| s.id)
        .collect();
    let ids = sources.clone();
    let counts = tokio::task::spawn_blocking(move || {
        let streams: std::io::Result<Vec<_>> = ids
            .iter()
            .map(|id| zone_domains(&rpz_path_for(*id)))
            .collect();
        streams.map(unique_counts)
    })
    .await;
    let counts = match counts {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::warn!("unique blocklist entries: reading zones failed: {e}");
            return;
        }
        Err(e) => {
            tracing::warn!("unique blocklist entries: task failed: {e}");
            return;
        }
    };
    let _ = sqlx::query("UPDATE dns_blocklist_source SET unique_count = NULL")
        .execute(pool)
        .await;
    for (id, n) in sources.into_iter().zip(counts) {
        let _ = sqlx::query("UPDATE dns_blocklist_source SET unique_count = ? WHERE id = ?")
            .bind(n)
            .bind(id)
            .execute(pool)
            .await;
    }
}

// ============================================================================
// Lookup + presets
// ============================================================================

/// Whether an RPZ owner name matches `domain`: exact, or `*.parent`
/// matching any name strictly below `parent` (RPZ semantics)
fn pattern_matches(pattern: &str, domain: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    match p.strip_prefix("*.") {
        Some(parent) => domain
            .strip_suffix(parent)
            .is_some_and(|head| head.ends_with('.') && head.len() > 1),
        None => p == domain,
    }
}

/// One list that blocks a looked-up domain
#[derive(Debug, Clone, Serialize)]
pub struct LookupHit {
    /// Source id
    pub id: i64,
    /// Source name
    pub name: String,
    /// Source category
    pub category: String,
}

/// Why a domain is (or isn't) blocked
#[derive(Debug, Clone, Serialize)]
pub struct LookupResult {
    /// The normalized domain that was looked up
    pub domain: String,
    /// Enabled lists that contain the domain
    pub lists: Vec<LookupHit>,
    /// Custom-block pattern that matches, if any
    pub custom_block: Option<String>,
    /// Whitelist pattern, or DNS host/domain override, that matches, if
    /// any. These names pass every list
    pub whitelisted: Option<String>,
    /// Net result: listed (by a list or custom block) and not whitelisted
    pub blocked: bool,
}

/// Whether `domain` is in a zone file. AiFw-built zones are sorted, so the
/// scan stops once it passes the name; raw `rpz` zones are read in full and
/// may hold `*.` wildcards
fn zone_contains(path: &std::path::Path, domain: &str, sorted: bool) -> std::io::Result<bool> {
    for name in zone_domains(path)? {
        if sorted {
            match name.as_str().cmp(domain) {
                std::cmp::Ordering::Less => continue,
                std::cmp::Ordering::Equal => return Ok(true),
                std::cmp::Ordering::Greater => return Ok(false),
            }
        } else if pattern_matches(&name, domain) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Explain whether `domain` would be blocked: which enabled lists contain
/// it, and whether a custom block or whitelist pattern applies
pub async fn lookup_domain(pool: &SqlitePool, domain: &str) -> Result<LookupResult, String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    validate_pattern(&domain)?;
    if domain.starts_with("*.") {
        return Err("look up a full name, not a wildcard".into());
    }
    let whitelisted = match override_passthroughs(pool)
        .await
        .into_iter()
        .find(|p| pattern_matches(p, &domain))
    {
        Some(p) => Some(format!("{p} (DNS override)")),
        None => load_whitelist(pool)
            .await
            .into_iter()
            .find(|p| pattern_matches(p, &domain)),
    };
    let custom_block = load_custom_blocks(pool)
        .await
        .into_iter()
        .find(|p| pattern_matches(p, &domain));

    let sources: Vec<BlocklistSource> = load_all_sources(pool)
        .await
        .into_iter()
        .filter(|s| s.enabled && rpz_path_for(s.id).exists())
        .collect();
    let needle = domain.clone();
    let lists = tokio::task::spawn_blocking(move || {
        sources
            .into_iter()
            .filter(|s| {
                zone_contains(&rpz_path_for(s.id), &needle, s.format != "rpz").unwrap_or(false)
            })
            .map(|s| LookupHit {
                id: s.id,
                name: s.name,
                category: s.category,
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| format!("lookup failed: {e}"))?;

    let blocked = whitelisted.is_none() && (!lists.is_empty() || custom_block.is_some());
    Ok(LookupResult {
        domain,
        lists,
        custom_block,
        whitelisted,
        blocked,
    })
}

/// A named set of built-in lists to enable in one step
#[derive(Debug, Clone, Serialize)]
pub struct Preset {
    /// Stable id (`basic`, `balanced`, `strict`)
    pub id: &'static str,
    /// Display name
    pub name: &'static str,
    /// One-line description
    pub description: &'static str,
    /// Built-in source names the preset enables
    pub sources: &'static [&'static str],
}

/// Curated presets. Adult and social lists are personal choices, so no
/// preset turns them on
pub const PRESETS: &[Preset] = &[
    Preset {
        id: "basic",
        name: "Basic",
        description: "Malware, phishing and the most common ads. Very few false positives.",
        sources: &["StevenBlack Hosts", "URLhaus", "Phishing Army"],
    },
    Preset {
        id: "balanced",
        name: "Balanced",
        description: "Broad ad, tracker, malware and phishing coverage. Recommended.",
        sources: &[
            "OISD Big",
            "URLhaus",
            "Prigent Malware",
            "Phishing Army",
            "EasyPrivacy",
        ],
    },
    Preset {
        id: "strict",
        name: "Strict",
        description: "Everything in Balanced plus more ad and smart-TV lists. \
                      Expect to whitelist the odd site.",
        sources: &[
            "OISD Big",
            "URLhaus",
            "Prigent Malware",
            "Phishing Army",
            "EasyPrivacy",
            "StevenBlack Hosts",
            "AdGuard DNS",
            "EasyList",
            "Smart-TV Tracking",
        ],
    },
];

/// Enable exactly the built-in lists in preset `id` (other built-ins are
/// disabled, their zone files removed; lists the operator added are left
/// alone). Returns the names enabled. Does not download anything: callers
/// refresh afterwards
pub async fn apply_preset(pool: &SqlitePool, id: &str) -> Result<Vec<String>, String> {
    let preset = PRESETS
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| format!("unknown preset '{id}'"))?;
    let mut enabled = Vec::new();
    for src in load_all_sources(pool)
        .await
        .into_iter()
        .filter(|s| s.built_in)
    {
        let on = preset.sources.contains(&src.name.as_str());
        if on == src.enabled {
            if on {
                enabled.push(src.name);
            }
            continue;
        }
        let req = UpdateBlocklistSource {
            name: None,
            category: None,
            url: None,
            format: None,
            enabled: Some(on),
            action: None,
            redirect_ip: None,
            auth_key: None,
            auth_header: None,
        };
        update_source(pool, src.id, req).await?;
        if on {
            enabled.push(src.name);
        }
    }
    Ok(enabled)
}

/// Source id behind an rDNS zone name (`rpz.blocklist-7` or `…-7.`)
fn zone_source_id(zone: &str) -> Option<i64> {
    zone.trim_end_matches('.')
        .strip_prefix("rpz.blocklist-")?
        .parse()
        .ok()
}

/// New hit-tracking state for a source given the zone's current rDNS hit
/// counter: `(hit_tracking_since, hits_seen, last_hit_at)`. rDNS counters
/// restart at zero, so a lower count than last time means a reset
fn next_hit_state(
    since: Option<i64>,
    seen: Option<i64>,
    last_hit: Option<i64>,
    hits: i64,
    now: i64,
) -> (i64, i64, Option<i64>) {
    let hit = match seen {
        None => hits > 0,
        Some(prev) if hits < prev => hits > 0,
        Some(prev) => hits > prev,
    };
    (
        since.unwrap_or(now),
        hits,
        if hit { Some(now) } else { last_hit },
    )
}

/// Read per-zone hit counters from rDNS and record when each list last
/// blocked something. Quietly does nothing when rDNS can't be reached
pub async fn track_hits(pool: &SqlitePool) {
    let Ok(line) = rdns_control("stats-json").await else {
        return;
    };
    let Ok(stats) = serde_json::from_str::<serde_json::Value>(&line) else {
        return;
    };
    let Some(zones) = stats["rpz"]["per_zone"].as_array() else {
        return;
    };
    let now = unix_now();
    for z in zones {
        let (Some(id), Some(hits)) = (
            z["name"].as_str().and_then(zone_source_id),
            z["hits"].as_i64(),
        ) else {
            continue;
        };
        let Some(src) = load_source(pool, id).await.filter(|s| s.enabled) else {
            continue;
        };
        let (since, seen, last_hit) = next_hit_state(
            src.hit_tracking_since,
            src.hits_seen,
            src.last_hit_at,
            hits,
            now,
        );
        let _ = sqlx::query(
            "UPDATE dns_blocklist_source \
             SET hit_tracking_since = ?, hits_seen = ?, last_hit_at = ? WHERE id = ?",
        )
        .bind(since)
        .bind(seen)
        .bind(last_hit)
        .bind(id)
        .execute(pool)
        .await;
    }
}

/// Send one command to the rDNS control socket and return its reply line
async fn rdns_control(cmd: &str) -> std::io::Result<String> {
    let stream = tokio::net::UnixStream::connect(CONTROL_SOCKET).await?;
    let (reader, mut writer) = stream.into_split();
    writer.write_all(cmd.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    let mut br = BufReader::new(reader);
    let mut line = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), br.read_line(&mut line)).await;
    Ok(line.trim().to_string())
}

/// Retry sources whose last refresh failed at least an hour ago, then
/// reload rDNS if any of them recovered
async fn retry_failed(pool: &SqlitePool) {
    if !load_schedule(pool).await.enabled {
        return;
    }
    let now = unix_now();
    let due: Vec<i64> = load_all_sources(pool)
        .await
        .into_iter()
        .filter(|s| retry_due(s, now))
        .map(|s| s.id)
        .collect();
    if due.is_empty() {
        return;
    }
    tracing::info!(
        count = due.len(),
        "blocklist scheduler: retrying failed sources"
    );
    let mut recovered = false;
    for id in due {
        recovered |= refresh_source_with(pool, id, false).await.ok;
    }
    if recovered && let Err(e) = trigger_rdns_reload().await {
        tracing::warn!("rdns reload failed: {}", e);
    }
}

/// Spawn the cron-driven background scheduler. Call this from `aifw-daemon`.
/// Ticks every 60 s, runs jobs whose next-fire time has passed since the last
/// tick. Also runs all enabled sources on boot when `on_boot=1`.
pub fn spawn_scheduler(pool: SqlitePool) {
    tokio::spawn(async move {
        let sched = load_schedule(&pool).await;
        if sched.on_boot {
            tokio::time::sleep(Duration::from_secs(15)).await;
            tracing::info!("blocklist scheduler: running on-boot refresh");
            refresh_all_with(&pool, false).await;
        }

        let mut last_check = chrono::Utc::now();
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.tick().await;
        let mut ticks: u64 = 0;
        loop {
            tick.tick().await;
            ticks += 1;
            let sched = load_schedule(&pool).await;
            if sched.enabled && ticks.is_multiple_of(HIT_TRACK_EVERY_TICKS) {
                track_hits(&pool).await;
            }
            let Ok(parsed) = cron::Schedule::try_from(sched.cron.as_str()) else {
                tracing::warn!(cron = %sched.cron, "invalid cron expression — skipping");
                continue;
            };
            let now = chrono::Utc::now();
            let due = parsed.after(&last_check).take_while(|t| t <= &now).count();
            last_check = now;
            if due > 0 {
                tracing::info!("blocklist scheduler: cron fire — refreshing all enabled sources");
                refresh_all_with(&pool, false).await;
            } else {
                retry_failed(&pool).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-H3 (#288): fetch() must reject SSRF / local-file URLs before it
    /// sends anything. All cases below fail validation without a network or
    /// DNS round-trip (bad scheme or literal internal IP).
    #[tokio::test]
    async fn fetch_rejects_unsafe_urls() {
        for bad in [
            "file:///etc/passwd",
            "http://example.com/list.txt",
            "https://127.0.0.1/list.txt",
            "https://10.0.0.1/list.txt",
            "https://169.254.169.254/latest/meta-data/",
        ] {
            assert!(
                fetch(&http_client(), bad, None, &[]).await.is_err(),
                "should reject {bad}"
            );
        }
    }

    async fn memory_pool() -> SqlitePool {
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap()
    }

    /// #780: an install seeded with the old catalog gets the new URLs,
    /// loses the retired lists, and keeps the operator's own settings and
    /// any user-added row that shares a retired name.
    #[tokio::test]
    async fn reseed_updates_and_retires_builtins() {
        let pool = memory_pool().await;
        migrate(&pool).await.unwrap();
        // Recreate the pre-#780 state: old URLhaus URL (enabled, custom
        // action) plus two retired built-ins and a user row named CoinBlocker.
        sqlx::query(
            "UPDATE dns_blocklist_source SET url = 'https://urlhaus.abuse.ch/downloads/hostfile/', \
             enabled = 1, action = 'drop', last_sha256 = 'abc' WHERE name = 'URLhaus'",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO dns_blocklist_source (name, category, url, format, enabled, built_in) VALUES \
             ('DigitalSide Threat', 'malware', 'https://osint.digitalside.it/x', 'domains', 1, 1), \
             ('Disconnect Tracking', 'tracking', 'https://v.firebog.net/x', 'domains', 0, 1), \
             ('CoinBlocker', 'crypto', 'https://mirror.example/coin', 'hosts', 1, 0)",
        )
        .execute(&pool)
        .await
        .unwrap();

        migrate(&pool).await.unwrap();

        let all = load_all_sources(&pool).await;
        let by_name = |n: &str| all.iter().find(|s| s.name == n);
        let urlhaus = by_name("URLhaus").unwrap();
        assert!(urlhaus.url.contains("malware-filter.gitlab.io"));
        assert!(urlhaus.enabled, "operator's enabled flag survives");
        assert_eq!(urlhaus.action, "drop", "operator's action survives");
        assert!(
            urlhaus.last_sha256.is_none(),
            "hash cleared to force a rebuild"
        );
        assert!(by_name("DigitalSide Threat").is_none());
        assert!(by_name("Disconnect Tracking").is_none());
        let coin = by_name("CoinBlocker").expect("user row kept");
        assert!(!coin.built_in);
        assert_eq!(coin.url, "https://mirror.example/coin");
        assert!(by_name("Prigent Malware").is_some_and(|s| !s.enabled));

        // A third start changes nothing more.
        migrate(&pool).await.unwrap();
        assert_eq!(load_all_sources(&pool).await.len(), all.len());
    }

    fn new_source(url: &str, key: Option<&str>, header: Option<&str>) -> NewBlocklistSource {
        NewBlocklistSource {
            name: "Keyed".into(),
            category: "malware".into(),
            url: url.into(),
            format: "hosts".into(),
            enabled: false,
            action: "nxdomain".into(),
            redirect_ip: None,
            auth_key: key.map(str::to_string),
            auth_header: header.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn api_keys_are_sealed_write_only_and_required_by_the_placeholder() {
        let pool = memory_pool().await;
        migrate(&pool).await.unwrap();
        let url = "https://feeds.example.com/v2/{auth_key}/hosts.txt";

        let e = create_source(&pool, new_source(url, None, None))
            .await
            .unwrap_err();
        assert!(e.contains("{auth_key}"), "{e}");
        assert!(
            create_source(&pool, new_source(url, Some("bad key"), None))
                .await
                .is_err()
        );
        assert!(
            create_source(&pool, new_source(url, Some("k1"), Some("Host")))
                .await
                .is_err()
        );

        let src = create_source(&pool, new_source(url, Some("s3cret-k1"), Some("Auth-Key")))
            .await
            .unwrap();
        assert!(src.has_auth_key);
        let stored = src.auth_key.clone().unwrap();
        assert!(crate::secrets::is_sealed(&stored), "key stored unsealed");
        assert_eq!(crate::secrets::open(&stored).unwrap(), "s3cret-k1");
        let json = serde_json::to_string(&src).unwrap();
        assert!(
            !json.contains("s3cret") && !json.contains(&stored),
            "{json}"
        );
        assert!(json.contains("\"has_auth_key\":true"), "{json}");
        let dbg = format!("{:?}", new_source(url, Some("s3cret-k1"), None));
        assert!(!dbg.contains("s3cret"), "{dbg}");

        // Keeping the key across an unrelated edit, then clearing it.
        let upd = |name: Option<&str>, key: Option<&str>| UpdateBlocklistSource {
            name: name.map(str::to_string),
            category: None,
            url: None,
            format: None,
            enabled: None,
            action: None,
            redirect_ip: None,
            auth_key: key.map(str::to_string),
            auth_header: None,
        };
        let src = update_source(&pool, src.id, upd(Some("Renamed"), None))
            .await
            .unwrap();
        assert!(src.has_auth_key && src.name == "Renamed");
        assert!(
            update_source(&pool, src.id, upd(None, Some("")))
                .await
                .is_err(),
            "the URL still needs a key"
        );
    }

    #[tokio::test]
    async fn built_in_lists_keep_their_catalog_url() {
        let pool = memory_pool().await;
        migrate(&pool).await.unwrap();
        let urlhaus = load_all_sources(&pool)
            .await
            .into_iter()
            .find(|s| s.name == "URLhaus")
            .unwrap();
        let upd = |url: Option<&str>, enabled: Option<bool>| UpdateBlocklistSource {
            name: None,
            category: None,
            url: url.map(str::to_string),
            format: None,
            enabled,
            action: None,
            redirect_ip: None,
            auth_key: None,
            auth_header: None,
        };
        let e = update_source(
            &pool,
            urlhaus.id,
            upd(Some("https://mirror.example/h"), None),
        )
        .await
        .unwrap_err();
        assert!(e.contains("feed catalog"), "{e}");
        // Other edits still work, and re-sending the same URL is fine.
        let s = update_source(&pool, urlhaus.id, upd(Some(&urlhaus.url), Some(true)))
            .await
            .unwrap();
        assert!(s.enabled);
    }

    #[tokio::test]
    async fn changing_the_url_forgets_the_old_lists_etag_and_hash() {
        let pool = memory_pool().await;
        migrate(&pool).await.unwrap();
        let src = create_source(&pool, new_source("https://a.example.com/l", None, None))
            .await
            .unwrap();
        sqlx::query("UPDATE dns_blocklist_source SET etag = 'e1', last_sha256 = 'h1' WHERE id = ?")
            .bind(src.id)
            .execute(&pool)
            .await
            .unwrap();
        let rename = UpdateBlocklistSource {
            name: Some("Other".into()),
            category: None,
            url: None,
            format: None,
            enabled: None,
            action: None,
            redirect_ip: None,
            auth_key: None,
            auth_header: None,
        };
        let s = update_source(&pool, src.id, rename).await.unwrap();
        assert_eq!(s.etag.as_deref(), Some("e1"), "a rename keeps the cache");
        let moved = UpdateBlocklistSource {
            name: None,
            category: None,
            url: Some("https://b.example.com/l".into()),
            format: None,
            enabled: None,
            action: None,
            redirect_ip: None,
            auth_key: None,
            auth_header: None,
        };
        let s = update_source(&pool, src.id, moved).await.unwrap();
        assert!(s.etag.is_none() && s.last_sha256.is_none());
    }

    fn stream(v: &[&str]) -> std::vec::IntoIter<String> {
        v.iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn unique_counts_merge_sorted_streams() {
        let counts = unique_counts(vec![
            stream(&["a.test", "b.test", "c.test", "d.test"]),
            stream(&["b.test", "e.test"]),
            stream(&["c.test", "c.test", "f.test"]),
            stream(&[]),
        ]);
        assert_eq!(counts, [2, 1, 1, 0]);
    }

    #[test]
    fn zone_files_round_trip_through_the_reader() {
        let domains: HashSet<String> = ["b.test", "a.test", "c.test"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let dir = std::env::temp_dir().join(format!("aifw-zone-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("z.rpz");
        std::fs::write(
            &path,
            build_rpz(&domains, "nxdomain", None, "rpz.blocklist-1"),
        )
        .unwrap();
        let read: Vec<String> = zone_domains(&path).unwrap().collect();
        assert_eq!(read, ["a.test", "b.test", "c.test"]);
        let redirect = dir.join("r.rpz");
        std::fs::write(&redirect, build_rpz(&domains, "redirect", Some("::1"), "z")).unwrap();
        assert_eq!(zone_domains(&redirect).unwrap().count(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hit_tracking_survives_rdns_restarts() {
        // First sighting starts tracking; existing hits count as recent.
        assert_eq!(next_hit_state(None, None, None, 0, 100), (100, 0, None));
        assert_eq!(
            next_hit_state(None, None, None, 5, 100),
            (100, 5, Some(100))
        );
        // Counter grew: a hit. Unchanged: no hit.
        assert_eq!(
            next_hit_state(Some(1), Some(5), Some(50), 9, 200),
            (1, 9, Some(200))
        );
        assert_eq!(
            next_hit_state(Some(1), Some(9), Some(200), 9, 300),
            (1, 9, Some(200))
        );
        // rDNS restarted: counter went down.
        assert_eq!(
            next_hit_state(Some(1), Some(9), Some(200), 0, 400),
            (1, 0, Some(200))
        );
        assert_eq!(
            next_hit_state(Some(1), Some(9), Some(200), 2, 400),
            (1, 2, Some(400))
        );
        assert_eq!(zone_source_id("rpz.blocklist-12."), Some(12));
        assert_eq!(zone_source_id("rpz.custom."), None);
    }

    #[tokio::test]
    async fn health_flags_follow_dates_hits_and_enabled_state() {
        let pool = memory_pool().await;
        migrate(&pool).await.unwrap();
        let src = create_source(&pool, new_source("https://a.example.com/l", None, None))
            .await
            .unwrap();
        let now = unix_now();
        let old = now - 40 * 86_400;
        sqlx::query(
            "UPDATE dns_blocklist_source SET enabled = 1, rule_count = 10, last_changed = ?, \
             hit_tracking_since = ? WHERE id = ?",
        )
        .bind(old)
        .bind(old)
        .bind(src.id)
        .execute(&pool)
        .await
        .unwrap();
        let s = load_source(&pool, src.id).await.unwrap();
        assert!(s.stale && s.idle);
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["stale"], true);
        assert!(json.get("hits_seen").is_none());

        sqlx::query(
            "UPDATE dns_blocklist_source SET last_changed = ?, last_hit_at = ? WHERE id = ?",
        )
        .bind(now)
        .bind(now)
        .bind(src.id)
        .execute(&pool)
        .await
        .unwrap();
        let s = load_source(&pool, src.id).await.unwrap();
        assert!(!s.stale && !s.idle);

        // Disabled lists are never flagged.
        sqlx::query("UPDATE dns_blocklist_source SET enabled = 0, last_changed = ? WHERE id = ?")
            .bind(old)
            .bind(src.id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(!load_source(&pool, src.id).await.unwrap().stale);
    }

    #[test]
    fn patterns_follow_rpz_wildcard_rules() {
        assert!(pattern_matches("ads.example.com", "ads.example.com"));
        assert!(pattern_matches("ADS.example.com.", "ads.example.com"));
        assert!(!pattern_matches("example.com", "ads.example.com"));
        assert!(pattern_matches("*.example.com", "ads.example.com"));
        assert!(pattern_matches("*.example.com", "a.b.example.com"));
        assert!(!pattern_matches("*.example.com", "example.com"));
        assert!(!pattern_matches("*.example.com", "badexample.com"));
    }

    #[test]
    fn presets_only_name_built_in_lists() {
        let builtins = [
            "StevenBlack Hosts",
            "OISD Big",
            "OISD NSFW",
            "AdGuard DNS",
            "EasyList",
            "EasyPrivacy",
            "URLhaus",
            "Prigent Malware",
            "Phishing Army",
            "NoCoin Mining",
            "Smart-TV Tracking",
            "Facebook (social)",
        ];
        for p in PRESETS {
            for name in p.sources {
                assert!(builtins.contains(name), "{}: {name}", p.id);
            }
        }
    }

    #[tokio::test]
    async fn presets_switch_built_ins_and_leave_custom_lists_alone() {
        let pool = memory_pool().await;
        migrate(&pool).await.unwrap();
        // Every name a preset uses must exist as a seeded built-in.
        let seeded: Vec<String> = load_all_sources(&pool)
            .await
            .into_iter()
            .map(|s| s.name)
            .collect();
        for p in PRESETS {
            for name in p.sources {
                assert!(
                    seeded.iter().any(|s| s == name),
                    "{}: {name} not seeded",
                    p.id
                );
            }
        }
        let mut custom = new_source("https://a.example.com/l", None, None);
        custom.enabled = true;
        let custom = create_source(&pool, custom).await.unwrap();

        let on = apply_preset(&pool, "strict").await.unwrap();
        assert_eq!(on.len(), 9);
        let on = apply_preset(&pool, "basic").await.unwrap();
        assert_eq!(on.len(), 3);
        let all = load_all_sources(&pool).await;
        let enabled: Vec<&str> = all
            .iter()
            .filter(|s| s.enabled && s.built_in)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(enabled.len(), 3, "{enabled:?}");
        assert!(all.iter().find(|s| s.id == custom.id).unwrap().enabled);
        assert!(apply_preset(&pool, "nope").await.is_err());
    }

    #[tokio::test]
    async fn lookup_reports_whitelist_and_custom_blocks() {
        let pool = memory_pool().await;
        migrate(&pool).await.unwrap();
        for (table, p) in [
            ("dns_blocklist_custom", "*.tracker.test"),
            ("dns_whitelist", "ok.tracker.test"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO {table} (pattern) VALUES (?)"
            )))
            .bind(p)
            .execute(&pool)
            .await
            .unwrap();
        }
        let r = lookup_domain(&pool, "Ads.Tracker.test.").await.unwrap();
        assert_eq!(r.domain, "ads.tracker.test");
        assert_eq!(r.custom_block.as_deref(), Some("*.tracker.test"));
        assert!(r.blocked && r.lists.is_empty());
        let r = lookup_domain(&pool, "ok.tracker.test").await.unwrap();
        assert!(!r.blocked && r.whitelisted.is_some());
        // A domain override passes the whole zone, like rDNS does.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS dns_domain_overrides (domain TEXT, enabled INTEGER)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO dns_domain_overrides VALUES ('tracker.test', 1)")
            .execute(&pool)
            .await
            .unwrap();
        let r = lookup_domain(&pool, "ads.tracker.test").await.unwrap();
        assert!(!r.blocked, "{r:?}");
        assert_eq!(
            r.whitelisted.as_deref(),
            Some("*.tracker.test (DNS override)")
        );
        assert!(!lookup_domain(&pool, "clean.test").await.unwrap().blocked);
        assert!(lookup_domain(&pool, "*.tracker.test").await.is_err());
        assert!(lookup_domain(&pool, "not a domain").await.is_err());
    }

    #[test]
    fn sorted_zone_scan_stops_early_and_raw_zones_match_wildcards() {
        let dir = std::env::temp_dir().join(format!("aifw-lookup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let built = dir.join("b.rpz");
        let domains: HashSet<String> = ["a.test", "m.test", "z.test"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        std::fs::write(&built, build_rpz(&domains, "nxdomain", None, "z")).unwrap();
        assert!(zone_contains(&built, "m.test", true).unwrap());
        assert!(!zone_contains(&built, "n.test", true).unwrap());
        let raw = dir.join("r.rpz");
        std::fs::write(
            &raw,
            "$TTL 300\n@ IN SOA a. b. 1 1 1 1 1\n*.bad.test CNAME .\n",
        )
        .unwrap();
        assert!(zone_contains(&raw, "x.bad.test", false).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rule_counts_skip_zone_headers() {
        let empty = build_rpz(&HashSet::new(), "nxdomain", None, "z");
        assert_eq!(rpz_rule_count(&empty), 0, "{empty}");
        let one: HashSet<String> = ["a.test".to_string()].into_iter().collect();
        assert_eq!(rpz_rule_count(&build_rpz(&one, "nxdomain", None, "z")), 1);
        let raw = "$TTL 300\n@ IN SOA a. b. 1 1 1 1 1\n  IN NS localhost.\n; c\n*.x.test CNAME .\n";
        assert_eq!(rpz_rule_count(raw), 1);
    }

    #[test]
    fn check_download_keeps_the_previous_zone_on_bad_bodies() {
        let list = "0.0.0.0 a.test\n";
        assert!(check_download(list, Some("text/plain"), 10, 0, false).is_ok());
        // Error and login pages, whatever the declared type.
        for page in ["<!DOCTYPE html><html>", "  <html lang=en>"] {
            let e = check_download(page, Some("text/plain"), 3, 500, true).unwrap_err();
            assert!(matches!(e, Rejected::Bad(_)) && e.message().contains("web page"));
        }
        assert!(check_download("<p>hi</p>", Some("text/html"), 3, 0, true).is_err());
        // A list that happens to be labelled text/html but isn't markup.
        assert!(check_download(list, Some("text/html"), 10, 0, false).is_ok());
        let e = check_download(list, None, 0, 0, true).unwrap_err();
        assert!(e.message().contains("no domains"), "{e:?}");
    }

    #[test]
    fn check_download_holds_back_big_shrinks_unless_operator_started() {
        let list = "a.test\n";
        let e = check_download(list, None, 400, 1000, false).unwrap_err();
        assert!(matches!(e, Rejected::Shrank(_)), "{e:?}");
        assert!(e.message().contains("shrank from 1000 to 400"), "{e:?}");
        assert!(check_download(list, None, 400, 1000, true).is_ok());
        assert!(
            check_download(list, None, 500, 1000, false).is_ok(),
            "half is fine"
        );
        assert!(
            check_download(list, None, 1, 50, false).is_ok(),
            "small lists"
        );
        assert!(
            check_download(list, None, 1, 0, false).is_ok(),
            "no zone yet"
        );
    }

    #[test]
    fn failed_sources_are_retried_after_an_hour() {
        let src = |enabled: bool, err: Option<&str>, attempt: Option<i64>| BlocklistSource {
            id: 1,
            name: "x".into(),
            category: "ads".into(),
            url: "https://example.com/x".into(),
            format: "domains".into(),
            enabled,
            action: "nxdomain".into(),
            redirect_ip: None,
            last_updated: None,
            last_sha256: None,
            rule_count: 0,
            last_error: err.map(str::to_string),
            built_in: false,
            last_attempt: attempt,
            etag: None,
            has_auth_key: false,
            auth_header: None,
            auth_key: None,
            last_changed: None,
            list_date: None,
            unique_count: None,
            last_hit_at: None,
            hit_tracking_since: None,
            hits_seen: None,
            held_back: false,
            stale: false,
            idle: false,
        };
        let now = 10_000;
        assert!(retry_due(
            &src(true, Some("HTTP 503"), Some(now - 3600)),
            now
        ));
        assert!(retry_due(&src(true, Some("HTTP 503"), None), now));
        assert!(!retry_due(
            &src(true, Some("HTTP 503"), Some(now - 60)),
            now
        ));
        assert!(!retry_due(&src(true, None, Some(now - 7200)), now));
        assert!(!retry_due(&src(false, Some("HTTP 503"), None), now));
        let mut held = src(true, Some("list shrank"), Some(now - 7200));
        held.held_back = true;
        assert!(
            !retry_due(&held, now),
            "only a refresh by hand accepts a shrink"
        );
    }

    #[test]
    fn parses_hosts_format() {
        let body = b"# comment\n0.0.0.0 ads.example.com\n127.0.0.1 tracker.test\nlocalhost\n";
        let set = parse_body(body, "hosts");
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.test"));
        assert!(!set.contains("localhost"));
    }

    #[test]
    fn addresses_are_never_taken_for_domains() {
        // A hosts file mislabelled as `domains` (#780: the Facebook list).
        let set = parse_body(
            b"0.0.0.0 a.facebook.com\n0.0.0.0 b.facebook.com\n",
            "domains",
        );
        assert!(set.is_empty(), "{set:?}");
        let set = parse_body(b"0.0.0.0 a.facebook.com\n", "hosts");
        assert!(set.contains("a.facebook.com"));
    }

    #[test]
    fn parses_adblock_format() {
        let body = b"||example.com^\n||ads.test/\n!comment\n";
        let set = parse_body(body, "adblock");
        assert!(set.contains("example.com"));
        assert!(set.contains("ads.test"));
    }

    #[test]
    fn parses_domains_format() {
        let body = b"a.test\nb.test\n#skip\n*.wild.test\n";
        let set = parse_body(body, "domains");
        assert!(set.contains("a.test"));
        assert!(set.contains("b.test"));
        assert!(set.contains("wild.test"));
    }

    #[test]
    fn validates_pattern_basic() {
        assert!(validate_pattern("example.com").is_ok());
        assert!(validate_pattern("*.example.com").is_ok());
        assert!(validate_pattern("sub.example.com").is_ok());
        assert!(validate_pattern("nopd").is_err());
        assert!(validate_pattern("-bad.com").is_err());
        assert!(validate_pattern("bad-.com").is_err());
        assert!(validate_pattern("bad..com").is_err());
    }

    #[test]
    fn validates_url_basic() {
        assert!(validate_url("https://example.com/list.txt").is_ok());
        assert!(validate_url("http://foo.test/").is_ok());
        assert!(validate_url("ftp://x.test").is_err());
        assert!(validate_url("https://127.0.0.1/list").is_err());
        assert!(validate_url("https://192.168.1.1/list").is_err());
        assert!(validate_url("https://localhost/list").is_err());
    }

    #[test]
    fn rpz_build_basic() {
        let mut s = HashSet::new();
        s.insert("a.test".to_string());
        s.insert("b.test".to_string());
        let body = build_rpz(&s, "nxdomain", None, "rpz.x");
        assert!(body.contains("a.test CNAME .\n"));
        assert!(body.contains("b.test CNAME .\n"));
    }

    #[test]
    fn rpz_build_redirect_v4() {
        let mut s = HashSet::new();
        s.insert("a.test".into());
        let body = build_rpz(&s, "redirect", Some("0.0.0.0"), "rpz.x");
        assert!(body.contains("a.test A 0.0.0.0\n"));
    }
}

/// Live check of every DNS list in the built-in catalog — run with
/// `cargo test -p aifw-core live_catalog -- --ignored`. The weekly
/// feed-health workflow runs it and opens an issue when it fails.
#[cfg(test)]
mod live {
    use super::*;

    /// Lists known to be out of date that we keep offering for now. A new
    /// stale list fails the check; remove an entry once it's fixed or retired.
    const KNOWN_STALE: &[&str] = &["NoCoin Mining"];

    #[tokio::test]
    #[ignore = "downloads every catalog DNS list from the internet"]
    async fn live_catalog_lists_download_and_parse() {
        let client = http_client();
        let now = unix_now();
        let mut problems = Vec::new();
        for l in aifw_catalog::builtin()
            .dns_blocklists
            .iter()
            .filter(|l| !l.retired)
        {
            let text = match fetch(&client, &l.url, None, &[]).await {
                Ok(Fetched::Body { text, .. }) => text,
                Ok(Fetched::NotModified) => {
                    problems.push(format!("{}: unexpected 304", l.name));
                    continue;
                }
                Err(e) => {
                    problems.push(format!("{}: {e}", l.name));
                    continue;
                }
            };
            let n = parse_body(text.as_bytes(), &l.format).len();
            let date = feed_health::declared_date(&text, now);
            let stale = feed_health::is_stale(None, date, now);
            println!(
                "{:<28} {:>8} domains  list date {:<12} {}",
                l.name,
                n,
                date.map(|d| d.to_string()).unwrap_or_else(|| "-".into()),
                if stale { "STALE" } else { "" }
            );
            if n < 10 {
                problems.push(format!(
                    "{}: only {n} domains parsed (wrong format in the catalog?)",
                    l.name
                ));
            }
            if stale && !KNOWN_STALE.contains(&l.name.as_str()) {
                problems.push(format!("{}: list says it is more than 30 days old", l.name));
            }
        }
        assert!(
            problems.is_empty(),
            "feed problems:\n{}",
            problems.join("\n")
        );
    }
}
