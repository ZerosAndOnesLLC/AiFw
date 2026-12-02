//! Backend TLS profiles (TrafficCop `http.serversTransports`): how HTTPS
//! backends are verified. Stored in `tc_servers_transports`.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::sqlite::SqlitePool;

use super::common::{Msg, Rejection, db_error, is_valid_name, now_rfc3339, reject};
use crate::AppState;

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

/// `(name, config)` for every transport, for the config generator. A row
/// whose JSON doesn't parse is skipped (and logged) rather than silently
/// turned into "verify with system CAs"; preflight then reports any service
/// still pointing at it.
pub async fn fetch_servers_transports(
    pool: &SqlitePool,
) -> Result<Vec<(String, Value)>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT name, config_json FROM tc_servers_transports ORDER BY name",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(name, cfg)| match serde_json::from_str::<Value>(&cfg) {
            Ok(v) if v.is_object() => Some((name, v)),
            Ok(_) | Err(_) => {
                tracing::error!(transport = %name, "reverse proxy: backend TLS profile has invalid JSON; left out of the config");
                None
            }
        })
        .collect())
}

fn validate_transport(req: &ServersTransportReq) -> Result<String, Rejection> {
    let name = req.name.trim();
    if !is_valid_name(name) {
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
    if let Some(sn) = obj.get("serverName")
        && !sn
            .as_str()
            .is_some_and(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
    {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "serverName must be a hostname or IP without spaces",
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
    let now = now_rfc3339();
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
    // A failed read must not look like "unused": deleting an in-use
    // profile would stop the proxy from starting.
    let users = services_using_transport(&state.pool, &name)
        .await
        .map_err(|e| db_error(e, "a backend TLS profile"))?;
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
async fn services_using_transport(
    pool: &SqlitePool,
    transport: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let rows =
        sqlx::query_as::<_, (String, String)>("SELECT name, config_json FROM tc_http_services")
            .fetch_all(pool)
            .await?;
    Ok(rows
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
        .collect())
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
