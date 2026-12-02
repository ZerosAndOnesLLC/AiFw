//! TrafficCop 2.0 support for the reverse-proxy control plane.
//!
//! TrafficCop 2.0 is a security release: configuration that 1.x silently
//! ignored is now enforced, and configuration that used to fail open now
//! fails at load. This module holds everything AiFw needs for that:
//!
//! - **Backend TLS** (`http.serversTransports`): HTTPS backends are now
//!   verified, so services need a way to name the CA / server name to verify
//!   against (or explicitly opt out). Stored in `tc_servers_transports`.
//! - **Write-time middleware rules**: `buffering` is rejected at load, and
//!   basicAuth accepts only htpasswd hashes — plaintext passwords are hashed
//!   with bcrypt on save.
//! - **One-time upgrade migration** so existing 1.x configs keep working.
//! - **Validation** with the real binary before a config is applied.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::sqlite::SqlitePool;

use crate::AppState;

/// Binary the rc.d script runs (`trafficcop_binary`).
pub const TRAFFICCOP_BINARY: &str = "/usr/local/sbin/trafficcop";

/// `tc_config` key recording that the 2.0 compatibility pass has run.
const COMPAT_KEY: &str = "compat_v2_migrated";

/// Middleware types TrafficCop 2.0 refuses to load.
pub const REJECTED_MIDDLEWARES: &[&str] = &["buffering"];

type Rejection = (StatusCode, Json<Msg>);

#[derive(Debug, Serialize)]
pub struct Msg {
    pub message: String,
}

fn reject(status: StatusCode, message: impl Into<String>) -> Rejection {
    (
        status,
        Json(Msg {
            message: message.into(),
        }),
    )
}

fn db_error(e: sqlx::Error, what: &str) -> Rejection {
    if e.as_database_error()
        .is_some_and(|d| d.is_unique_violation())
    {
        return reject(
            StatusCode::CONFLICT,
            format!("{what} with that name already exists"),
        );
    }
    tracing::error!(error = %e, "reverse proxy: {what} write failed");
    reject(
        StatusCode::INTERNAL_SERVER_ERROR,
        "operation failed; see the API log",
    )
}

// ============================================================
// Middleware rules (applied on create/update)
// ============================================================

/// Validate and normalize a middleware before it is stored. Rejects types
/// TrafficCop 2.0 won't load and hashes plaintext basicAuth passwords.
pub fn normalize_middleware(middleware_type: &str, config_json: &str) -> Result<String, String> {
    if REJECTED_MIDDLEWARES.contains(&middleware_type) {
        return Err(format!(
            "the '{middleware_type}' middleware isn't supported by TrafficCop 2.0 and would stop the proxy from loading"
        ));
    }
    if middleware_type == "basicAuth" {
        return hash_basic_auth_users(config_json);
    }
    Ok(config_json.to_string())
}

/// Whether a basicAuth password field is already a hash TrafficCop accepts
/// or looks like one (`$...`, `{SHA}...`). Anything hash-shaped is left
/// alone so an unsupported format surfaces at validation instead of being
/// silently double-hashed.
fn looks_hashed(password: &str) -> bool {
    password.starts_with('$') || password.starts_with('{')
}

/// Hash any plaintext `user:password` entries in a basicAuth config with
/// bcrypt. Entries already in hash form are kept verbatim.
pub fn hash_basic_auth_users(config_json: &str) -> Result<String, String> {
    let mut config: Value =
        serde_json::from_str(config_json).map_err(|e| format!("invalid basicAuth config: {e}"))?;
    let Some(users) = config.get_mut("users").and_then(Value::as_array_mut) else {
        return Ok(config_json.to_string());
    };
    for entry in users.iter_mut() {
        let Some(line) = entry.as_str() else {
            return Err("basicAuth users must be strings like user:password".to_string());
        };
        let Some((user, password)) = line.split_once(':') else {
            return Err(format!(
                "basicAuth user '{line}' must be user:password or user:hash"
            ));
        };
        if user.is_empty() || password.is_empty() {
            return Err(format!(
                "basicAuth user '{user}' has an empty name or password"
            ));
        }
        if looks_hashed(password) {
            continue;
        }
        let hash = bcrypt::hash(password, bcrypt::DEFAULT_COST)
            .map_err(|e| format!("hashing basicAuth password for '{user}' failed: {e}"))?;
        *entry = Value::String(format!("{user}:{hash}"));
    }
    serde_json::to_string(&config).map_err(|e| e.to_string())
}

// ============================================================
// Servers transports (backend TLS)
// ============================================================

#[derive(Debug, Serialize, Deserialize)]
pub struct ServersTransportRow {
    pub id: String,
    pub name: String,
    pub config_json: String,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct ServersTransportReq {
    pub name: String,
    pub config_json: String,
}

pub async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS tc_servers_transports (
            id TEXT PRIMARY KEY,
            name TEXT UNIQUE NOT NULL,
            config_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    "#,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// `(name, config)` for every transport, for the config generator.
pub async fn fetch_servers_transports(pool: &SqlitePool) -> Vec<(String, Value)> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT name, config_json FROM tc_servers_transports ORDER BY name",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, "reverse proxy: reading servers transports failed");
        Vec::new()
    })
    .into_iter()
    .map(|(name, cfg)| (name, serde_json::from_str(&cfg).unwrap_or(json!({}))))
    .collect()
}

fn validate_transport(req: &ServersTransportReq) -> Result<String, Rejection> {
    let name = req.name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "name must be letters, digits, '-', '_' or '.'",
        ));
    }
    let config: Value = serde_json::from_str(&req.config_json)
        .map_err(|e| reject(StatusCode::BAD_REQUEST, format!("invalid config JSON: {e}")))?;
    let Some(obj) = config.as_object() else {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "config must be a JSON object",
        ));
    };
    if let Some(cas) = obj.get("rootCAs")
        && !cas.as_array().is_some_and(|a| {
            a.iter()
                .all(|v| v.as_str().is_some_and(|s| s.starts_with('/')))
        })
    {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "rootCAs must be a list of absolute file paths",
        ));
    }
    Ok(name.to_string())
}

pub async fn list_servers_transports(
    State(state): State<AppState>,
) -> Result<Json<Vec<ServersTransportRow>>, StatusCode> {
    let rows = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT id, name, config_json, created_at FROM tc_servers_transports ORDER BY name",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "reverse proxy: listing servers transports failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, name, config_json, created_at)| ServersTransportRow {
                id,
                name,
                config_json,
                created_at,
            })
            .collect(),
    ))
}

pub async fn create_servers_transport(
    State(state): State<AppState>,
    Json(req): Json<ServersTransportReq>,
) -> Result<Json<ServersTransportRow>, Rejection> {
    let name = validate_transport(&req)?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO tc_servers_transports (id, name, config_json, created_at) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&req.config_json)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(|e| db_error(e, "a backend TLS profile"))?;
    Ok(Json(ServersTransportRow {
        id,
        name,
        config_json: req.config_json,
        created_at: now,
    }))
}

pub async fn update_servers_transport(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ServersTransportReq>,
) -> Result<Json<Msg>, Rejection> {
    let name = validate_transport(&req)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| db_error(e, "a backend TLS profile"))?;
    let old: Option<String> =
        sqlx::query_scalar("SELECT name FROM tc_servers_transports WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| db_error(e, "a backend TLS profile"))?;
    let Some(old) = old else {
        return Err(reject(
            StatusCode::NOT_FOUND,
            "backend TLS profile not found",
        ));
    };
    sqlx::query("UPDATE tc_servers_transports SET name = ?1, config_json = ?2 WHERE id = ?3")
        .bind(&name)
        .bind(&req.config_json)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_error(e, "a backend TLS profile"))?;
    // Keep services pointing at it across a rename.
    if old != name {
        rename_service_transport_refs(&mut tx, &old, &name).await?;
    }
    tx.commit()
        .await
        .map_err(|e| db_error(e, "a backend TLS profile"))?;
    Ok(Json(Msg {
        message: "Updated".to_string(),
    }))
}

pub async fn delete_servers_transport(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Msg>, Rejection> {
    let name: Option<String> =
        sqlx::query_scalar("SELECT name FROM tc_servers_transports WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| db_error(e, "a backend TLS profile"))?;
    let Some(name) = name else {
        return Err(reject(
            StatusCode::NOT_FOUND,
            "backend TLS profile not found",
        ));
    };
    let users = services_using_transport(&state.pool, &name).await;
    if !users.is_empty() {
        return Err(reject(
            StatusCode::CONFLICT,
            format!(
                "backend TLS profile '{name}' is used by service(s): {}",
                users.join(", ")
            ),
        ));
    }
    sqlx::query("DELETE FROM tc_servers_transports WHERE id = ?1")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|e| db_error(e, "a backend TLS profile"))?;
    Ok(Json(Msg {
        message: "Deleted".to_string(),
    }))
}

/// HTTP services whose load balancer names `transport`.
async fn services_using_transport(pool: &SqlitePool, transport: &str) -> Vec<String> {
    sqlx::query_as::<_, (String, String)>("SELECT name, config_json FROM tc_http_services")
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, cfg)| {
            serde_json::from_str::<Value>(cfg)
                .ok()
                .and_then(|v| {
                    v.get("serversTransport")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .is_some_and(|t| t == transport)
        })
        .map(|(name, _)| name)
        .collect()
}

async fn rename_service_transport_refs(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    old: &str,
    new: &str,
) -> Result<(), Rejection> {
    let rows =
        sqlx::query_as::<_, (String, String)>("SELECT id, config_json FROM tc_http_services")
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| db_error(e, "a service"))?;
    for (id, cfg) in rows {
        let Ok(mut v) = serde_json::from_str::<Value>(&cfg) else {
            continue;
        };
        if v.get("serversTransport").and_then(Value::as_str) == Some(old) {
            v["serversTransport"] = json!(new);
            sqlx::query("UPDATE tc_http_services SET config_json = ?1 WHERE id = ?2")
                .bind(v.to_string())
                .bind(&id)
                .execute(&mut **tx)
                .await
                .map_err(|e| db_error(e, "a service"))?;
        }
    }
    Ok(())
}

// ============================================================
// One-time 1.x -> 2.0 compatibility migration
// ============================================================

/// What the compatibility pass changed (for logs and tests).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CompatReport {
    /// HTTPS services given a transport that keeps 1.x's unverified behaviour
    pub legacy_tls_services: Vec<String>,
    /// basicAuth middlewares whose plaintext passwords were hashed
    pub hashed_basic_auth: Vec<String>,
    /// buffering middlewares disabled and removed from routers
    pub disabled_middlewares: Vec<String>,
}

impl CompatReport {
    pub fn changed(&self) -> bool {
        !(self.legacy_tls_services.is_empty()
            && self.hashed_basic_auth.is_empty()
            && self.disabled_middlewares.is_empty())
    }
}

fn has_https_server(service_cfg: &Value) -> bool {
    service_cfg
        .get("servers")
        .and_then(Value::as_array)
        .is_some_and(|servers| {
            servers.iter().any(|s| {
                s.get("url")
                    .and_then(Value::as_str)
                    .is_some_and(|u| u.to_ascii_lowercase().starts_with("https://"))
            })
        })
}

/// Make a 1.x configuration load and behave the same under TrafficCop 2.0.
/// Runs once (recorded in `tc_config`), in one transaction:
///
/// - HTTPS load-balancer services without a `serversTransport` get a
///   `<service>-legacy-tls` transport with `insecureSkipVerify: true` — 1.x
///   never verified backends, so this keeps them working; the UI flags these
///   so the operator can switch to verification.
/// - Plaintext basicAuth passwords are bcrypt-hashed.
/// - `buffering` middlewares (rejected by 2.0) are disabled and removed from
///   routers that referenced them.
pub async fn migrate_v2_compat(pool: &SqlitePool) -> Result<CompatReport, sqlx::Error> {
    let done: Option<String> = sqlx::query_scalar("SELECT value FROM tc_config WHERE key = ?1")
        .bind(COMPAT_KEY)
        .fetch_optional(pool)
        .await?;
    if done.is_some() {
        return Ok(CompatReport::default());
    }

    let mut report = CompatReport::default();
    let mut tx = pool.begin().await?;
    let now = Utc::now().to_rfc3339();

    let services = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT id, name, service_type, config_json FROM tc_http_services ORDER BY name",
    )
    .fetch_all(&mut *tx)
    .await?;
    for (id, name, service_type, cfg) in services {
        if service_type != "loadBalancer" {
            continue;
        }
        let Ok(mut v) = serde_json::from_str::<Value>(&cfg) else {
            continue;
        };
        // The UI saves "" for "no transport"; only a real name counts.
        let has_transport = v
            .get("serversTransport")
            .and_then(Value::as_str)
            .is_some_and(|t| !t.trim().is_empty());
        if !has_https_server(&v) || has_transport {
            continue;
        }
        let transport = format!("{name}-legacy-tls");
        sqlx::query(
            "INSERT OR IGNORE INTO tc_servers_transports (id, name, config_json, created_at) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&transport)
        .bind(json!({ "insecureSkipVerify": true }).to_string())
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        v["serversTransport"] = json!(transport);
        sqlx::query("UPDATE tc_http_services SET config_json = ?1 WHERE id = ?2")
            .bind(v.to_string())
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        report.legacy_tls_services.push(name);
    }

    let middlewares = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT id, name, middleware_type, config_json FROM tc_http_middlewares ORDER BY name",
    )
    .fetch_all(&mut *tx)
    .await?;
    for (id, name, mtype, cfg) in middlewares {
        if REJECTED_MIDDLEWARES.contains(&mtype.as_str()) {
            sqlx::query("UPDATE tc_http_middlewares SET enabled = 0 WHERE id = ?1")
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            strip_router_middleware(&mut tx, &name).await?;
            report.disabled_middlewares.push(name);
            continue;
        }
        if mtype == "basicAuth" {
            match hash_basic_auth_users(&cfg) {
                Ok(hashed) if hashed != cfg => {
                    sqlx::query("UPDATE tc_http_middlewares SET config_json = ?1 WHERE id = ?2")
                        .bind(&hashed)
                        .bind(&id)
                        .execute(&mut *tx)
                        .await?;
                    report.hashed_basic_auth.push(name);
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(middleware = %name, error = %e,
                    "trafficcop 2.0 compat: basicAuth users left as-is"),
            }
        }
    }

    sqlx::query("INSERT OR REPLACE INTO tc_config (key, value) VALUES (?1, ?2)")
        .bind(COMPAT_KEY)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    if report.changed() {
        tracing::info!(
            ?report,
            "trafficcop 2.0 compat: migrated reverse-proxy config"
        );
    }
    Ok(report)
}

async fn strip_router_middleware(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    middleware: &str,
) -> Result<(), sqlx::Error> {
    let routers =
        sqlx::query_as::<_, (String, String)>("SELECT id, middlewares FROM tc_http_routers")
            .fetch_all(&mut **tx)
            .await?;
    for (id, mws) in routers {
        let list: Vec<String> = serde_json::from_str(&mws).unwrap_or_default();
        if list.iter().any(|m| m == middleware) {
            let kept: Vec<&String> = list.iter().filter(|m| *m != middleware).collect();
            sqlx::query("UPDATE tc_http_routers SET middlewares = ?1 WHERE id = ?2")
                .bind(json!(kept).to_string())
                .bind(&id)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(())
}

// ============================================================
// Validation with the real binary
// ============================================================

/// Outcome of validating a generated config.
#[derive(Debug, PartialEq, Eq)]
pub enum Validation {
    Valid,
    Invalid(String),
    /// The binary isn't installed (dev hosts); nothing was checked.
    Unavailable,
}

/// Run `trafficcop -c <tmp> --validate` on a generated config. The temp file
/// is created 0600 / create-new (#67) because it can carry TLS material.
pub async fn validate_yaml(yaml: &str) -> anyhow::Result<Validation> {
    if !std::path::Path::new(TRAFFICCOP_BINARY).exists() {
        return Ok(Validation::Unavailable);
    }
    let tmp = format!("/tmp/trafficcop-validate-{}.yaml", uuid::Uuid::new_v4());
    aifw_common::secure_fs::write_private_new(&tmp, yaml.as_bytes()).await?;
    let out = tokio::process::Command::new(TRAFFICCOP_BINARY)
        .args(["-c", &tmp, "--validate"])
        .output()
        .await;
    if let Err(e) = tokio::fs::remove_file(&tmp).await {
        tracing::warn!(error = %e, path = %tmp, "reverse proxy: removing validation temp file failed");
    }
    let out = out?;
    if out.status.success() {
        return Ok(Validation::Valid);
    }
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(Validation::Invalid(clean_validation_output(&text)))
}

/// Strip ANSI colour codes and log prefixes so the reason reads cleanly in
/// the UI.
fn clean_validation_output(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // skip "ESC [ ... letter"
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains("Loading configuration from"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_plaintext_is_hashed_and_hashes_are_kept() {
        let cfg =
            json!({"users": ["alice:s3cret", "bob:$apr1$abc$def", "carol:{SHA}xyz"]}).to_string();
        let out: Value = serde_json::from_str(&hash_basic_auth_users(&cfg).unwrap()).unwrap();
        let users: Vec<&str> = out["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let (user, hash) = users[0].split_once(':').unwrap();
        assert_eq!(user, "alice");
        assert!(hash.starts_with("$2"), "{hash}");
        assert!(bcrypt::verify("s3cret", hash).unwrap());
        assert_eq!(users[1], "bob:$apr1$abc$def");
        assert_eq!(users[2], "carol:{SHA}xyz");

        assert!(hash_basic_auth_users(&json!({"users": ["nopassword"]}).to_string()).is_err());
        assert!(hash_basic_auth_users(&json!({"users": [":x"]}).to_string()).is_err());
        // No users key: untouched
        assert_eq!(
            hash_basic_auth_users("{\"realm\":\"r\"}").unwrap(),
            "{\"realm\":\"r\"}"
        );
    }

    #[test]
    fn buffering_is_rejected() {
        let e = normalize_middleware("buffering", "{}").unwrap_err();
        assert!(e.contains("buffering"));
        assert_eq!(
            normalize_middleware("headers", "{\"a\":1}").unwrap(),
            "{\"a\":1}"
        );
    }

    #[test]
    fn validation_output_is_cleaned() {
        let raw = "\u{1b}[2m2026\u{1b}[0m INFO Loading configuration from \"x\"\nERROR service 'a': bad\n";
        assert_eq!(clean_validation_output(raw), "ERROR service 'a': bad");
    }
}
