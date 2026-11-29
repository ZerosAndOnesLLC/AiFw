//! `/api/v1/geoip` handlers — country-based blocking rules, the GeoLite2
//! database behind them, and a reverse lookup. Extracted from the legacy
//! 4000-line `routes.rs` God module (#187).
//!
//! Every rule write re-applies the anchor, so pf always reflects the
//! database. Shared helpers (`bad_request`, `internal`) live in `super`
//! (`routes/mod.rs`) and are imported via the wildcard at the top.

use super::*;
use aifw_common::{CountryCode, GeoIpAction, GeoIpDirection, GeoIpRule, GeoIpRuleStatus};
use aifw_core::geoip::{GeoIpCheck, GeoIpDbStatus, GeoIpPolicyStatus, GeoIpRuleView, GeoIpTraffic};
use axum::Extension;
use axum::extract::{Multipart, Query};
use std::collections::HashMap;

use crate::auth::AuthUser;

#[derive(Debug, Deserialize)]
pub struct CreateGeoIpRuleRequest {
    /// ISO 3166-1 alpha-2; `country` is accepted too (docs used that name)
    #[serde(alias = "country")]
    pub country_code: String,
    /// `block` or `allow` (allow-list)
    pub action: String,
    /// `in` (default), `out` or `both`; allow-list rules are `in` only
    pub direction: Option<String>,
    pub status: Option<String>,
    pub label: Option<String>,
    /// Go ahead even though the change blocks the address this request
    /// came from (the API answers 409 otherwise)
    #[serde(default)]
    pub confirm_lockout: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct DeleteGeoIpRuleQuery {
    #[serde(default)]
    pub confirm_lockout: bool,
}

/// Error with a message body the UI / CLI can show (geo-IP refusals need
/// explaining). Engine errors go through [`engine_error_body`]; `api_err`
/// is only for request-shape problems caught before the engine.
type ApiErr = (StatusCode, Json<MessageResponse>);

fn api_err(code: StatusCode, message: impl Into<String>) -> ApiErr {
    (
        code,
        Json(MessageResponse {
            message: message.into(),
        }),
    )
}

/// Who is asking, for the engine's lockout guard.
fn requester(
    client: Option<Extension<crate::client_ip::ClientIp>>,
    confirm_lockout: bool,
) -> aifw_core::geoip::Requester {
    aifw_core::geoip::Requester {
        client: client.and_then(|c| c.0.0),
        confirm_lockout,
    }
}

/// Settings for the database: `null` clears the key; absent fields are
/// left alone.
#[derive(Debug, Deserialize)]
pub struct GeoIpDatabaseSettings {
    #[serde(default, deserialize_with = "deserialize_some")]
    pub license_key: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub account_id: Option<Option<String>>,
    pub update_interval_hours: Option<u32>,
}

/// Distinguish "absent" from "null" for a nullable field.
fn deserialize_some<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Serialize)]
pub struct GeoIpRefreshResponse {
    pub cidrs: usize,
    pub status: GeoIpDbStatus,
}

async fn audit(state: &AppState, user: &AuthUser, details: String) {
    if let Err(e) = aifw_core::audit::AuditLog::new(state.pool.clone())
        .log(
            aifw_core::audit::AuditAction::ConfigChanged,
            None,
            &format!("{details} (by {})", user.username),
            "geoip",
        )
        .await
    {
        tracing::warn!(error = %e, "geoip: audit log write failed");
    }
}

/// Push the current rules to pf. The rule row is already saved, so a pf
/// failure is reported as 500 with the row intact; the periodic
/// re-apply loop retries.
async fn apply(state: &AppState) -> Result<(), ApiErr> {
    state.geoip_engine.apply_rules().await.map_err(|e| {
        tracing::error!(error = %e, "geoip: applying rules to pf failed");
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("rule saved, but applying it to pf failed: {e}"),
        )
    })
}

fn parse_direction(d: Option<&str>) -> Result<GeoIpDirection, ApiErr> {
    match d {
        Some(d) => GeoIpDirection::parse(d).map_err(engine_error_body),
        // Allow-list entries are inbound; blocks default to inbound too.
        None => Ok(GeoIpDirection::In),
    }
}

pub async fn list_geoip_rules(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<GeoIpRuleView>>>, StatusCode> {
    let rules = state
        .geoip_engine
        .list_views()
        .await
        .map_err(|_| internal())?;
    Ok(Json(ApiResponse { data: rules }))
}

pub async fn create_geoip_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    client: Option<Extension<crate::client_ip::ClientIp>>,
    Json(req): Json<CreateGeoIpRuleRequest>,
) -> Result<(StatusCode, Json<ApiResponse<GeoIpRule>>), ApiErr> {
    let country = CountryCode::new(&req.country_code).map_err(engine_error_body)?;
    let action = GeoIpAction::parse(&req.action).map_err(engine_error_body)?;
    let mut rule = GeoIpRule::new(country, action);
    rule.direction = parse_direction(req.direction.as_deref())?;
    rule.label = req
        .label
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty());
    if let Some(s) = req.status.as_deref() {
        rule.status = parse_status(s)?;
    }
    let rule = state
        .geoip_engine
        .add_guarded(rule, requester(client, req.confirm_lockout))
        .await
        .map_err(engine_error_body)?;
    apply(&state).await?;
    audit(
        &state,
        &user,
        format!(
            "geo-ip rule added: {} {} ({})",
            rule.action, rule.country, rule.direction
        ),
    )
    .await;
    Ok((StatusCode::CREATED, Json(ApiResponse { data: rule })))
}

fn parse_status(s: &str) -> Result<GeoIpRuleStatus, ApiErr> {
    match s {
        "active" => Ok(GeoIpRuleStatus::Active),
        "disabled" => Ok(GeoIpRuleStatus::Disabled),
        _ => Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("unknown status {s} (expected active or disabled)"),
        )),
    }
}

pub async fn update_geoip_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    client: Option<Extension<crate::client_ip::ClientIp>>,
    Path(id): Path<String>,
    Json(req): Json<CreateGeoIpRuleRequest>,
) -> Result<Json<ApiResponse<GeoIpRule>>, ApiErr> {
    let uuid =
        Uuid::parse_str(&id).map_err(|_| api_err(StatusCode::BAD_REQUEST, "invalid rule id"))?;
    let mut rule = state
        .geoip_engine
        .get(uuid)
        .await
        .map_err(engine_error_body)?;
    rule.country = CountryCode::new(&req.country_code).map_err(engine_error_body)?;
    rule.action = GeoIpAction::parse(&req.action).map_err(engine_error_body)?;
    rule.direction = match req.direction.as_deref() {
        Some(d) => GeoIpDirection::parse(d).map_err(engine_error_body)?,
        // Switching to allow-list resets the direction to inbound.
        None if rule.action == GeoIpAction::Allow => GeoIpDirection::In,
        None => rule.direction,
    };
    if let Some(ref s) = req.status {
        rule.status = parse_status(s)?;
    }
    if let Some(label) = req.label {
        rule.label = Some(label.trim().to_string()).filter(|l| !l.is_empty());
    }
    state
        .geoip_engine
        .update_guarded(&rule, requester(client, req.confirm_lockout))
        .await
        .map_err(engine_error_body)?;
    apply(&state).await?;
    audit(
        &state,
        &user,
        format!(
            "geo-ip rule updated: {} {} {} ({})",
            rule.action,
            rule.country,
            rule.direction,
            match rule.status {
                GeoIpRuleStatus::Active => "active",
                GeoIpRuleStatus::Disabled => "disabled",
            }
        ),
    )
    .await;
    Ok(Json(ApiResponse { data: rule }))
}

pub async fn delete_geoip_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    client: Option<Extension<crate::client_ip::ClientIp>>,
    Path(id): Path<String>,
    Query(q): Query<DeleteGeoIpRuleQuery>,
) -> Result<Json<MessageResponse>, ApiErr> {
    let uuid =
        Uuid::parse_str(&id).map_err(|_| api_err(StatusCode::BAD_REQUEST, "invalid rule id"))?;
    state
        .geoip_engine
        .delete_guarded(uuid, requester(client, q.confirm_lockout))
        .await
        .map_err(engine_error_body)?;
    apply(&state).await?;
    audit(&state, &user, format!("geo-ip rule {id} deleted")).await;
    Ok(Json(MessageResponse {
        message: format!("Geo-IP rule {id} deleted"),
    }))
}

/// What the compiled policy is doing: mode, tables, capacity, blocked traffic.
pub async fn get_geoip_policy(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<GeoIpPolicyStatus>>, ApiErr> {
    let data = state
        .geoip_engine
        .policy_status()
        .await
        .map_err(engine_error_body)?;
    Ok(Json(ApiResponse { data }))
}

/// Country and the policy's verdict for one address.
pub async fn geoip_check(
    State(state): State<AppState>,
    Path(ip_str): Path<String>,
) -> Result<Json<ApiResponse<GeoIpCheck>>, ApiErr> {
    let ip: std::net::IpAddr = ip_str.parse().map_err(|_| {
        api_err(
            StatusCode::BAD_REQUEST,
            format!("not an IP address: {ip_str}"),
        )
    })?;
    let data = state
        .geoip_engine
        .check(ip)
        .await
        .map_err(engine_error_body)?;
    Ok(Json(ApiResponse { data }))
}

/// Dismiss the one-time operator notice.
pub async fn dismiss_geoip_notice(
    State(state): State<AppState>,
) -> Result<Json<MessageResponse>, ApiErr> {
    state
        .geoip_engine
        .clear_notice()
        .await
        .map_err(engine_error_body)?;
    Ok(Json(MessageResponse {
        message: "Notice dismissed".into(),
    }))
}

/// Zero the blocked-traffic totals.
pub async fn reset_geoip_traffic(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<ApiResponse<GeoIpTraffic>>, ApiErr> {
    let data = state
        .geoip_engine
        .reset_traffic()
        .await
        .map_err(engine_error_body)?;
    audit(
        &state,
        &user,
        "geo-ip blocked-traffic counters reset".into(),
    )
    .await;
    Ok(Json(ApiResponse { data }))
}

pub async fn geoip_lookup(
    State(state): State<AppState>,
    Path(ip_str): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let ip: std::net::IpAddr = ip_str.parse().map_err(|_| bad_request())?;
    let result = state.geoip_engine.lookup(ip).await;
    Ok(Json(serde_json::to_value(result).unwrap_or_default()))
}

// ---- database ---------------------------------------------------------------

pub async fn get_geoip_database(
    State(state): State<AppState>,
) -> Result<Json<GeoIpDbStatus>, StatusCode> {
    state
        .geoip_engine
        .status()
        .await
        .map(Json)
        .map_err(|_| internal())
}

pub async fn update_geoip_database(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<GeoIpDatabaseSettings>,
) -> Result<Json<GeoIpDbStatus>, StatusCode> {
    let mut changed = Vec::new();
    if let Some(key) = req.license_key {
        state
            .geoip_engine
            .set_license_key(key.as_deref())
            .await
            .map_err(engine_error)?;
        changed.push(if key.is_some() {
            "license key set"
        } else {
            "license key cleared"
        });
    }
    if let Some(acct) = req.account_id {
        state
            .geoip_engine
            .set_account_id(acct.as_deref())
            .await
            .map_err(engine_error)?;
        changed.push(if acct.is_some() {
            "account ID set"
        } else {
            "account ID cleared"
        });
    }
    if let Some(hours) = req.update_interval_hours {
        state
            .geoip_engine
            .set_update_interval_hours(hours)
            .await
            .map_err(engine_error)?;
        changed.push("update interval changed");
    }
    if !changed.is_empty() {
        audit(
            &state,
            &user,
            format!("geo-ip database settings: {}", changed.join(", ")),
        )
        .await;
    }
    get_geoip_database(State(state)).await
}

/// Download the GeoLite2 Country CSV release from MaxMind now.
pub async fn refresh_geoip_database(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<GeoIpRefreshResponse>, (StatusCode, Json<MessageResponse>)> {
    let cidrs = crate::geoip_db::refresh(&state).await.map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(MessageResponse {
                message: e.to_string(),
            }),
        )
    })?;
    audit(
        &state,
        &user,
        format!("geo-ip database refreshed ({cidrs} networks)"),
    )
    .await;
    let status = state.geoip_engine.status().await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(MessageResponse {
                message: "status unavailable".into(),
            }),
        )
    })?;
    Ok(Json(GeoIpRefreshResponse { cidrs, status }))
}

/// Upload a GeoLite2 Country CSV release: either the MaxMind zip as one
/// field, or the CSV files as separate fields. Field names don't matter;
/// file names do.
pub async fn upload_geoip_database(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    mut multipart: Multipart,
) -> Result<Json<GeoIpRefreshResponse>, (StatusCode, Json<MessageResponse>)> {
    let bad = |m: String| {
        (
            StatusCode::BAD_REQUEST,
            Json(MessageResponse { message: m }),
        )
    };
    let mut archive: Option<Vec<u8>> = None;
    let mut csvs: HashMap<String, String> = HashMap::new();
    let mut total = 0usize;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| bad(format!("malformed upload: {e}")))?
    {
        let name = field
            .file_name()
            .map(str::to_string)
            .or_else(|| field.name().map(str::to_string))
            .unwrap_or_default();
        let data = field
            .bytes()
            .await
            .map_err(|e| bad(format!("reading '{name}': {e}")))?;
        total += data.len();
        if total > aifw_core::geoip::MAX_ARCHIVE_BYTES {
            return Err(bad("upload too large".into()));
        }
        if name.to_ascii_lowercase().ends_with(".zip") || data.starts_with(b"PK\x03\x04") {
            archive = Some(data.to_vec());
        } else if name.ends_with(".csv") {
            let text = String::from_utf8(data.to_vec())
                .map_err(|_| bad(format!("'{name}' is not UTF-8 text")))?;
            csvs.insert(name, text);
        } else {
            return Err(bad(format!(
                "'{name}': expected the GeoLite2 Country CSV zip or its .csv files"
            )));
        }
    }
    let cidrs = match (archive, csvs.is_empty()) {
        (Some(zip), true) => state.geoip_engine.import_archive(zip, "upload").await,
        (None, false) => state.geoip_engine.import_csv_files(csvs, "upload").await,
        (None, true) => return Err(bad("no file in the upload".into())),
        (Some(_), false) => {
            return Err(bad("send either the zip or the CSV files, not both".into()));
        }
    }
    .map_err(|e| match e {
        aifw_common::AifwError::Validation(m) => bad(m),
        other => {
            tracing::error!(error = %other, "geoip: database import failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(MessageResponse {
                    message: "import failed; see the API log".into(),
                }),
            )
        }
    })?;
    if let Err(e) = state.geoip_engine.apply_rules().await {
        tracing::warn!(error = %e, "geoip: re-apply after upload failed");
    }
    audit(
        &state,
        &user,
        format!("geo-ip database uploaded ({cidrs} networks)"),
    )
    .await;
    let status = state.geoip_engine.status().await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(MessageResponse {
                message: "status unavailable".into(),
            }),
        )
    })?;
    Ok(Json(GeoIpRefreshResponse { cidrs, status }))
}
