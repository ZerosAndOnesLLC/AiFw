//! Shared helpers for the TrafficCop 2.0 support modules.

use axum::{Json, http::StatusCode};
use serde::Serialize;

/// Binary the rc.d script runs (`trafficcop_binary`).
pub const TRAFFICCOP_BINARY: &str = "/usr/local/sbin/trafficcop";

/// Log the rc.d script writes (`daemon -o`).
pub const TRAFFICCOP_LOG: &str = "/var/log/trafficcop/trafficcop.log";

/// Middleware types TrafficCop 2.0 refuses to load.
pub const REJECTED_MIDDLEWARES: &[&str] = &["buffering"];

/// `tc_config` key: the last problem that kept a config from being applied
/// (shown on the reverse-proxy status page); cleared on a good apply.
pub const PROBLEM_KEY: &str = "config_problem";

/// A refusal with a reason the UI/CLI can show.
pub type Rejection = (StatusCode, Json<Msg>);

#[derive(Debug, Serialize)]
pub struct Msg {
    pub message: String,
}

pub fn reject(status: StatusCode, message: impl Into<String>) -> Rejection {
    (
        status,
        Json(Msg {
            message: message.into(),
        }),
    )
}

pub fn db_error(e: sqlx::Error, what: &str) -> Rejection {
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

/// RFC 3339 timestamp for `created_at` columns.
pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "formatting timestamp failed");
            String::new()
        })
}

/// Middleware name without a provider suffix (`auth@file` -> `auth`).
pub fn bare_name(reference: &str) -> &str {
    reference.split_once('@').map_or(reference, |(n, _)| n)
}

/// A name safe for TrafficCop object keys (letters, digits, `-_.`).
pub fn sanitize_name(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if s.is_empty() {
        "service".to_string()
    } else {
        s
    }
}

pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}
