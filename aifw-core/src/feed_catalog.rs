//! The live feed catalog (#780): the built-in [`aifw_catalog`] catalog,
//! replaced by a newer signed one fetched from the AiFw site. The daemon
//! fetches daily; every process reads the applied catalog from the
//! database, so the API's plugin settings follow the daemon's updates.
//!
//! A remote catalog is applied only when its ML-DSA-65 signature verifies
//! against a key built into this binary and its serial is higher than the
//! one in use. Without a trusted key, nothing is fetched.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use aifw_catalog::{Catalog, TRUSTED_KEYS, TrustedKey};
use arc_swap::ArcSwap;
use serde::Serialize;
use sqlx::SqlitePool;

use crate::outbound_http::{Client, Fetched};

/// Where the published catalog lives
pub const CATALOG_URL: &str = "https://aifw.zerosandones.us/catalog/v1/catalog.json";
/// Its signature
pub const SIGNATURE_URL: &str = "https://aifw.zerosandones.us/catalog/v1/catalog.json.sig";
const MAX_CATALOG_BYTES: usize = 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const FETCH_EVERY: Duration = Duration::from_secs(24 * 3600);
const RELOAD_EVERY: Duration = Duration::from_secs(600);

static CURRENT: LazyLock<ArcSwap<Catalog>> =
    LazyLock::new(|| ArcSwap::from_pointee(aifw_catalog::builtin().clone()));

/// The catalog in use by this process
pub fn current() -> Arc<Catalog> {
    CURRENT.load_full()
}

/// What the catalog updater last did, for the UI and logs
#[derive(Debug, Clone, Serialize)]
pub struct CatalogStatus {
    /// Serial of the catalog in use
    pub serial: u64,
    /// Whether it came from the AiFw site (false: built into this binary)
    pub remote: bool,
    /// Unix time of the last fetch attempt
    pub last_attempt: Option<i64>,
    /// Why the last fetch didn't apply a catalog, if it failed
    pub last_error: Option<String>,
    /// Whether this build trusts any signing key (no key: no fetching)
    pub updates_enabled: bool,
}

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Create the catalog table and load a stored catalog newer than the
/// built-in one. Idempotent; called at startup by every process
pub async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS feed_catalog (
            id           INTEGER PRIMARY KEY CHECK (id = 1),
            serial       INTEGER,
            json         TEXT,
            last_attempt INTEGER,
            last_error   TEXT
        )
    "#,
    )
    .execute(pool)
    .await?;
    sqlx::query("INSERT OR IGNORE INTO feed_catalog (id) VALUES (1)")
        .execute(pool)
        .await?;
    reload(pool).await;
    Ok(())
}

/// Switch to the stored catalog if it is newer than the one in use.
/// Returns whether the catalog changed
pub async fn reload(pool: &SqlitePool) -> bool {
    let Ok(Some((Some(json),))) =
        sqlx::query_as::<_, (Option<String>,)>("SELECT json FROM feed_catalog WHERE id = 1")
            .fetch_optional(pool)
            .await
    else {
        return false;
    };
    // Stored catalogs were verified before they were stored.
    match aifw_catalog::parse(json.as_bytes()) {
        Ok(c) if c.serial > current().serial => {
            tracing::info!(serial = c.serial, "feed catalog: using stored catalog");
            CURRENT.store(Arc::new(c));
            true
        }
        Ok(_) => false,
        Err(e) => {
            tracing::warn!("feed catalog: stored catalog unreadable: {e}");
            false
        }
    }
}

/// Current status (serial, source, last fetch)
pub async fn status(pool: &SqlitePool) -> CatalogStatus {
    let row = sqlx::query_as::<_, (Option<i64>, Option<String>)>(
        "SELECT last_attempt, last_error FROM feed_catalog WHERE id = 1",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or((None, None));
    let cur = current();
    CatalogStatus {
        serial: cur.serial,
        remote: cur.serial > aifw_catalog::builtin().serial,
        last_attempt: row.0,
        last_error: row.1,
        updates_enabled: !TRUSTED_KEYS.is_empty(),
    }
}

/// Verify a downloaded catalog and decide whether to apply it: `Ok(None)`
/// when it is not newer than `current_serial`
pub fn accept(
    catalog: &[u8],
    signature: &[u8],
    keys: &[TrustedKey],
    current_serial: u64,
) -> Result<Option<Catalog>, String> {
    let c = aifw_catalog::verify(catalog, signature, keys).map_err(|e| e.to_string())?;
    Ok((c.serial > current_serial).then_some(c))
}

async fn download(client: &Client, url: &str) -> Result<Vec<u8>, String> {
    match client
        .get_text(url, None, &[], MAX_CATALOG_BYTES)
        .await
        .map_err(|e| format!("{url}: {e}"))?
    {
        Fetched::Body { text, .. } => Ok(text.into_bytes()),
        Fetched::NotModified => Err(format!("{url}: unexpected 304")),
    }
}

/// Fetch, verify and apply the published catalog. Returns the new serial
/// when a newer catalog was applied
pub async fn update(pool: &SqlitePool) -> Result<Option<u64>, String> {
    if TRUSTED_KEYS.is_empty() {
        return Ok(None);
    }
    let client = Client::new("feed-catalog", FETCH_TIMEOUT, false);
    let result = async {
        let catalog = download(&client, CATALOG_URL).await?;
        let signature = download(&client, SIGNATURE_URL).await?;
        accept(&catalog, &signature, TRUSTED_KEYS, current().serial)
            .map(|c| c.map(|c| (c, catalog)))
    }
    .await;

    let error = result.as_ref().err().cloned();
    let _ = sqlx::query("UPDATE feed_catalog SET last_attempt = ?, last_error = ? WHERE id = 1")
        .bind(unix_now())
        .bind(&error)
        .execute(pool)
        .await;
    let Some((catalog, raw)) = result? else {
        return Ok(None);
    };
    let serial = catalog.serial;
    sqlx::query("UPDATE feed_catalog SET serial = ?, json = ? WHERE id = 1")
        .bind(serial as i64)
        .bind(String::from_utf8_lossy(&raw).into_owned())
        .execute(pool)
        .await
        .map_err(|e| format!("store catalog: {e}"))?;
    CURRENT.store(Arc::new(catalog));
    crate::dns_blocklists::sync_builtin_sources(pool)
        .await
        .map_err(|e| format!("apply catalog: {e}"))?;
    tracing::info!(serial, "feed catalog: applied");
    Ok(Some(serial))
}

/// Daemon: fetch the catalog shortly after start, then daily
pub fn spawn_updater(pool: SqlitePool) {
    if TRUSTED_KEYS.is_empty() {
        tracing::info!("feed catalog: no signing key built in; using the built-in catalog");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(120)).await;
        loop {
            match update(&pool).await {
                Ok(Some(serial)) => tracing::info!(serial, "feed catalog updated"),
                Ok(None) => tracing::debug!("feed catalog: up to date"),
                Err(e) => tracing::warn!("feed catalog update failed: {e}"),
            }
            tokio::time::sleep(FETCH_EVERY).await;
        }
    });
}

/// Other processes (the API): pick up catalogs the daemon applied, and
/// run `on_change(previous, new)` after each one
pub fn spawn_reloader<F, Fut>(pool: SqlitePool, on_change: F)
where
    F: Fn(Arc<Catalog>, Arc<Catalog>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(RELOAD_EVERY).await;
            let previous = current();
            if reload(&pool).await {
                on_change(previous, current()).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leak(s: String) -> &'static str {
        Box::leak(s.into_boxed_str())
    }

    fn signed(serial: u64) -> (Vec<u8>, Vec<u8>, TrustedKey, String) {
        let (seed, public) = aifw_catalog::keygen().unwrap();
        let key = TrustedKey {
            key_id: "t",
            alg: aifw_catalog::ALG_ML_DSA_65,
            public_key_b64: leak(public),
        };
        let mut c = aifw_catalog::builtin().clone();
        c.serial = serial;
        let json = serde_json::to_vec(&c).unwrap();
        let sig = serde_json::to_vec(&aifw_catalog::sign(&json, &seed, "t").unwrap()).unwrap();
        (json, sig, key, seed)
    }

    #[test]
    fn only_newer_validly_signed_catalogs_are_accepted() {
        let (json, sig, key, _) = signed(10);
        assert_eq!(accept(&json, &sig, &[key], 9).unwrap().unwrap().serial, 10);
        assert!(accept(&json, &sig, &[key], 10).unwrap().is_none(), "replay");
        assert!(accept(&json, &sig, &[], 1).is_err(), "no trusted key");
        let mut bad = json.clone();
        bad[10] ^= 1;
        assert!(accept(&bad, &sig, &[key], 1).is_err(), "tampered");
    }

    #[tokio::test]
    async fn a_stored_newer_catalog_is_loaded_at_startup() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate(&pool).await.unwrap();
        let base = current().serial;
        let (json, _, _, _) = signed(base + 1);
        sqlx::query("UPDATE feed_catalog SET serial = ?, json = ? WHERE id = 1")
            .bind((base + 1) as i64)
            .bind(String::from_utf8(json).unwrap())
            .execute(&pool)
            .await
            .unwrap();
        assert!(reload(&pool).await);
        assert_eq!(current().serial, base + 1);
        assert!(!reload(&pool).await, "nothing newer the second time");
        let st = status(&pool).await;
        assert!(st.remote);
        // Put the process-wide catalog back for other tests.
        CURRENT.store(Arc::new(aifw_catalog::builtin().clone()));
    }
}
