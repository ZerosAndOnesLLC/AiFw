//! One-time TrafficCop 1.x -> 2.0 compatibility migration of stored
//! reverse-proxy config, so an upgraded appliance keeps proxying.

use serde_json::{Value, json};
use sqlx::sqlite::SqlitePool;
use std::collections::HashSet;

use super::auth::{MalformedPolicy, rewrite_basic_auth, rewrite_digest_auth};
use super::common::{REJECTED_MIDDLEWARES, bare_name, now_rfc3339, sanitize_name};

/// `tc_config` key recording that the compatibility pass has run.
pub const COMPAT_KEY: &str = "compat_v2_migrated";

/// `tc_config` key set when stored config changed and config.yaml must be
/// regenerated; cleared only after a successful write (retried each start).
pub const REWRITE_PENDING_KEY: &str = "config_rewrite_pending";

/// What the compatibility pass changed (for logs and tests).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CompatReport {
    /// HTTPS services given a transport that keeps 1.x's unverified behaviour
    pub legacy_tls_services: Vec<String>,
    /// Services whose empty or unknown `serversTransport` was dropped
    pub dropped_transport_refs: Vec<String>,
    /// basicAuth middlewares rewritten (plaintext hashed / dead hashes locked)
    pub rewritten_basic_auth: Vec<String>,
    /// digestAuth middlewares converted to htdigest `user:realm:HA1`
    pub rewritten_digest_auth: Vec<String>,
    /// buffering middlewares disabled and removed from routers, chains and
    /// entrypoints
    pub disabled_middlewares: Vec<String>,
}

impl CompatReport {
    pub fn changed(&self) -> bool {
        !(self.legacy_tls_services.is_empty()
            && self.dropped_transport_refs.is_empty()
            && self.rewritten_basic_auth.is_empty()
            && self.rewritten_digest_auth.is_empty()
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
                    .is_some_and(|u| u.trim().to_ascii_lowercase().starts_with("https://"))
            })
        })
}

/// Make a 1.x configuration load and behave the same under TrafficCop 2.0.
/// Runs once (recorded in `tc_config`), in one transaction:
///
/// - HTTPS load-balancer services without a usable `serversTransport` get a
///   `<service>-legacy-tls` profile with `insecureSkipVerify: true` (1.x
///   never verified backends; the UI flags these). Empty or unknown
///   transport names on other services are dropped — 2.0 refuses to start
///   on a reference to a missing transport.
/// - basicAuth: plaintext is bcrypt-hashed; malformed hashes (never matched
///   under 1.x) are replaced with an unusable hash so the account stays
///   locked.
/// - digestAuth: 1.x `user:password` entries become htdigest
///   `user:realm:HA1` with 1.x's default realm pinned.
/// - `buffering` (rejected by 2.0) is disabled and removed from routers,
///   chain middlewares and entrypoint middleware lists.
pub async fn migrate_v2_compat(pool: &SqlitePool) -> anyhow::Result<CompatReport> {
    let done: Option<String> = sqlx::query_scalar("SELECT value FROM tc_config WHERE key = ?1")
        .bind(COMPAT_KEY)
        .fetch_optional(pool)
        .await?;
    if done.is_some() {
        return Ok(CompatReport::default());
    }

    let mut report = CompatReport::default();
    let mut tx = pool.begin().await?;
    let now = now_rfc3339();

    let mut transports: HashSet<String> =
        sqlx::query_scalar::<_, String>("SELECT name FROM tc_servers_transports")
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();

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
        let current = v
            .get("serversTransport")
            .and_then(Value::as_str)
            .map(|t| t.trim().to_string());
        let usable = current.as_deref().is_some_and(|t| transports.contains(t));
        if usable {
            continue;
        }
        if has_https_server(&v) {
            let transport = format!("{}-legacy-tls", sanitize_name(&name));
            if transports.insert(transport.clone()) {
                sqlx::query(
                    "INSERT INTO tc_servers_transports (id, name, config_json, created_at) VALUES (?1, ?2, ?3, ?4)",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(&transport)
                .bind(json!({ "insecureSkipVerify": true }).to_string())
                .bind(&now)
                .execute(&mut *tx)
                .await?;
            }
            v["serversTransport"] = json!(transport);
            report.legacy_tls_services.push(name);
        } else if current.is_some() {
            if let Some(obj) = v.as_object_mut() {
                obj.remove("serversTransport");
            }
            report.dropped_transport_refs.push(name);
        } else {
            continue;
        }
        sqlx::query("UPDATE tc_http_services SET config_json = ?1 WHERE id = ?2")
            .bind(v.to_string())
            .bind(&id)
            .execute(&mut *tx)
            .await?;
    }

    let middlewares = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT id, name, middleware_type, config_json FROM tc_http_middlewares ORDER BY name",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut rejected: Vec<String> = Vec::new();
    for (id, name, mtype, cfg) in &middlewares {
        if REJECTED_MIDDLEWARES.contains(&mtype.as_str()) {
            sqlx::query("UPDATE tc_http_middlewares SET enabled = 0 WHERE id = ?1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            rejected.push(name.clone());
            continue;
        }
        let rewritten = match mtype.as_str() {
            "basicAuth" => rewrite_basic_auth(cfg, MalformedPolicy::Lock).await,
            // 1.x defaulted the digest realm to "Restricted".
            "digestAuth" => rewrite_digest_auth(cfg, "Restricted", true),
            _ => continue,
        };
        match rewritten {
            Ok((new_cfg, true)) => {
                sqlx::query("UPDATE tc_http_middlewares SET config_json = ?1 WHERE id = ?2")
                    .bind(&new_cfg)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                if mtype == "basicAuth" {
                    report.rewritten_basic_auth.push(name.clone());
                } else {
                    report.rewritten_digest_auth.push(name.clone());
                }
            }
            Ok((_, false)) => {}
            // Left as-is; preflight reports it before anything is applied.
            Err(e) => tracing::warn!(middleware = %name, error = %e,
                "trafficcop 2.0 compat: middleware users left as-is"),
        }
    }
    if !rejected.is_empty() {
        strip_middleware_refs(&mut tx, &rejected).await?;
        report.disabled_middlewares = rejected;
    }

    sqlx::query("INSERT OR REPLACE INTO tc_config (key, value) VALUES (?1, ?2)")
        .bind(COMPAT_KEY)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    if report.changed() {
        sqlx::query("INSERT OR REPLACE INTO tc_config (key, value) VALUES (?1, '1')")
            .bind(REWRITE_PENDING_KEY)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    if report.changed() {
        tracing::info!(
            ?report,
            "trafficcop 2.0 compat: migrated reverse-proxy config"
        );
    }
    Ok(report)
}

/// Remove references to `names` from routers, chain middlewares and
/// entrypoint `http.middlewares` (2.0 fails on references to missing ones).
async fn strip_middleware_refs(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    names: &[String],
) -> Result<(), sqlx::Error> {
    let drop = |list: &[Value]| -> Option<Vec<Value>> {
        let kept: Vec<Value> = list
            .iter()
            .filter(|m| {
                !m.as_str()
                    .is_some_and(|s| names.iter().any(|n| n == bare_name(s)))
            })
            .cloned()
            .collect();
        (kept.len() != list.len()).then_some(kept)
    };

    let routers =
        sqlx::query_as::<_, (String, String)>("SELECT id, middlewares FROM tc_http_routers")
            .fetch_all(&mut **tx)
            .await?;
    for (id, mws) in routers {
        let list: Vec<Value> = serde_json::from_str(&mws).unwrap_or_default();
        if let Some(kept) = drop(&list) {
            sqlx::query("UPDATE tc_http_routers SET middlewares = ?1 WHERE id = ?2")
                .bind(Value::Array(kept).to_string())
                .bind(&id)
                .execute(&mut **tx)
                .await?;
        }
    }

    let chains = sqlx::query_as::<_, (String, String)>(
        "SELECT id, config_json FROM tc_http_middlewares WHERE middleware_type = 'chain'",
    )
    .fetch_all(&mut **tx)
    .await?;
    for (id, cfg) in chains {
        let Ok(mut v) = serde_json::from_str::<Value>(&cfg) else {
            continue;
        };
        let list = v
            .get("middlewares")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(kept) = drop(&list) {
            v["middlewares"] = Value::Array(kept);
            sqlx::query("UPDATE tc_http_middlewares SET config_json = ?1 WHERE id = ?2")
                .bind(v.to_string())
                .bind(&id)
                .execute(&mut **tx)
                .await?;
        }
    }

    let eps = sqlx::query_as::<_, (String, String)>("SELECT id, config_json FROM tc_entrypoints")
        .fetch_all(&mut **tx)
        .await?;
    for (id, cfg) in eps {
        let Ok(mut v) = serde_json::from_str::<Value>(&cfg) else {
            continue;
        };
        let list = v
            .pointer("/http/middlewares")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(kept) = drop(&list) {
            v["http"]["middlewares"] = Value::Array(kept);
            sqlx::query("UPDATE tc_entrypoints SET config_json = ?1 WHERE id = ?2")
                .bind(v.to_string())
                .bind(&id)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(())
}
