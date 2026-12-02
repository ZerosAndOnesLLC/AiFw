//! `/api/v1/schedules` handlers — time-of-day windows that AiFw rules
//! can reference. Extracted from the legacy 4000-line `routes.rs` God
//! module (#187).

use super::*;
use aifw_common::schedule;

#[derive(Debug, Serialize, Deserialize)]
pub struct Schedule {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub time_ranges: String, // e.g. "08:00-17:00" or "08:00-12:00,13:00-17:00"
    pub days_of_week: String, // e.g. "mon,tue,wed,thu,fri"
    pub enabled: bool,
    pub created_at: String,
    /// Whether the schedule's window covers the firewall's clock right now
    /// (always false when disabled). Read-only; ignored on input.
    #[serde(default)]
    pub active_now: bool,
}

/// The firewall's wall clock: the system timezone (TZ / /etc/localtime),
/// the same clock the rule engine evaluates schedules against.
fn firewall_now() -> jiff::ZonedDateTime {
    jiff::ZonedDateTime::now()
}

/// Whether a stored schedule is inside its window at `now` — the same
/// evaluation the rule engine uses.
fn active_at(time_ranges: &str, days: &str, enabled: bool, now: &jiff::ZonedDateTime) -> bool {
    let weekday = now.weekday().to_monday_zero_offset() as u8;
    let minute = (now.hour() as u16) * 60 + now.minute() as u16;
    enabled
        && schedule::ScheduleSpec::parse(time_ranges, days, enabled)
            .is_some_and(|s| s.is_active_on(weekday, minute))
}

/// `GET /api/v1/schedules/clock` — the clock schedules are evaluated
/// against, so the UI can say "times are in UTC" and convert to the
/// viewer's local time.
#[derive(Debug, Serialize)]
pub struct ScheduleClock {
    /// The timezone the firewall's clock is running in, e.g. "UTC" or
    /// "America/New_York" (falls back to Settings → General when the
    /// system zone has no IANA name)
    pub timezone: String,
    /// Offset the firewall's clock is running at, in minutes east of UTC
    pub utc_offset_minutes: i32,
    /// Firewall local time now, RFC 3339 with offset
    pub now: String,
    /// Firewall local weekday now (`mon`..`sun`)
    pub weekday: String,
}

pub async fn schedule_clock(State(state): State<AppState>) -> Json<ApiResponse<ScheduleClock>> {
    let now = firewall_now();
    // Name and offset both come from the clock schedules actually use, so
    // the banner can't show one zone's name with another's offset.
    let timezone = match now.time_zone().iana_name() {
        Some(name) => name.to_string(),
        None => crate::system::get_kv(&state.pool, "timezone")
            .await
            .unwrap_or_else(|| "UTC".to_string()),
    };
    let weekday = schedule::DAYS_OF_WEEK[now.weekday().to_monday_zero_offset() as usize];
    Json(ApiResponse {
        data: ScheduleClock {
            timezone,
            utc_offset_minutes: now.offset().seconds() / 60,
            now: now.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            weekday: weekday.to_string(),
        },
    })
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum StringOrVec {
    Single(String),
    Multiple(Vec<String>),
}

impl StringOrVec {
    fn into_string(self) -> String {
        match self {
            StringOrVec::Single(s) => s,
            StringOrVec::Multiple(v) => v.join(","),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateScheduleRequest {
    pub name: String,
    pub description: Option<String>,
    pub time_ranges: StringOrVec,
    pub days_of_week: Option<StringOrVec>,
    pub enabled: Option<bool>,
}

type Rejection = (StatusCode, Json<MessageResponse>);

fn reject(status: StatusCode, message: impl Into<String>) -> Rejection {
    (
        status,
        Json(MessageResponse {
            message: message.into(),
        }),
    )
}

fn server_error() -> Rejection {
    reject(internal(), "operation failed; see the API log")
}

/// A validated, storage-normalized schedule write.
struct ScheduleInput {
    name: String,
    description: Option<String>,
    time_ranges: String,
    days_of_week: String,
    enabled: bool,
}

/// Validate and normalize a create/update body. Day names are accepted in
/// any case ("Mon", "mon") and stored lowercase; the refusal reason goes
/// back to the caller so the UI/CLI can show it.
fn normalize(req: CreateScheduleRequest) -> Result<ScheduleInput, Rejection> {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(reject(StatusCode::BAD_REQUEST, "name is required"));
    }
    let time_ranges = schedule::normalize_time_ranges(&req.time_ranges.into_string())
        .map_err(|m| reject(StatusCode::BAD_REQUEST, m))?;
    let days_of_week = match req.days_of_week {
        Some(d) => schedule::normalize_days_of_week(&d.into_string())
            .map_err(|m| reject(StatusCode::BAD_REQUEST, m))?,
        None => schedule::DAYS_OF_WEEK.join(","),
    };
    let description = req
        .description
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty());
    Ok(ScheduleInput {
        name,
        description,
        time_ranges,
        days_of_week,
        enabled: req.enabled.unwrap_or(true),
    })
}

/// Map a write failure: a duplicate name is the caller's conflict (409),
/// anything else is logged and reported as a server error.
fn write_error(e: sqlx::Error, name: &str) -> Rejection {
    if e.as_database_error()
        .is_some_and(|d| d.is_unique_violation())
    {
        return reject(
            StatusCode::CONFLICT,
            format!("a schedule named '{name}' already exists"),
        );
    }
    tracing::error!(error = %e, "schedule write failed");
    server_error()
}

fn now_rfc3339() -> Result<String, Rejection> {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| {
            tracing::error!(error = %e, "formatting schedule timestamp failed");
            server_error()
        })
}

/// Reload the pf anchor after a schedule mutation so the change is enforced
/// immediately (#537) — apply_rules re-evaluates schedule windows.
async fn reapply_rules(state: &AppState) -> Result<(), Rejection> {
    match state.vpn_engine.collect_vpn_rules().await {
        Ok(extras) => state.rule_engine.set_extra_rules(extras).await,
        Err(e) => tracing::warn!(error = %e, "schedule change: collecting vpn rules failed"),
    }
    state.rule_engine.apply_rules().await.map_err(|e| {
        tracing::error!(error = %e, "schedule change: rules reapply failed");
        server_error()
    })
}

pub async fn list_schedules(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<Schedule>>>, StatusCode> {
    let rows = sqlx::query_as::<_, (String, String, Option<String>, String, String, bool, String)>(
        "SELECT id, name, description, time_ranges, days_of_week, enabled, created_at FROM schedules ORDER BY name ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "listing schedules failed");
        internal()
    })?;
    let now = firewall_now();
    let schedules: Vec<Schedule> = rows
        .into_iter()
        .map(|(id, name, desc, tr, dow, en, ca)| Schedule {
            active_now: active_at(&tr, &dow, en, &now),
            id,
            name,
            description: desc,
            time_ranges: tr,
            days_of_week: dow,
            enabled: en,
            created_at: ca,
        })
        .collect();
    Ok(Json(ApiResponse { data: schedules }))
}

pub async fn create_schedule(
    State(state): State<AppState>,
    Json(req): Json<CreateScheduleRequest>,
) -> Result<(StatusCode, Json<ApiResponse<Schedule>>), Rejection> {
    let input = normalize(req)?;
    let active_now = active_at(
        &input.time_ranges,
        &input.days_of_week,
        input.enabled,
        &firewall_now(),
    );
    let id = uuid::Uuid::new_v4().to_string();
    let now = now_rfc3339()?;
    sqlx::query("INSERT INTO schedules (id, name, description, time_ranges, days_of_week, enabled, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)")
        .bind(&id)
        .bind(&input.name)
        .bind(input.description.as_deref())
        .bind(&input.time_ranges)
        .bind(&input.days_of_week)
        .bind(input.enabled)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(|e| write_error(e, &input.name))?;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse {
            data: Schedule {
                id,
                name: input.name,
                description: input.description,
                time_ranges: input.time_ranges,
                active_now,
                days_of_week: input.days_of_week,
                enabled: input.enabled,
                created_at: now,
            },
        }),
    ))
}

pub async fn update_schedule(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<CreateScheduleRequest>,
) -> Result<Json<ApiResponse<Schedule>>, Rejection> {
    let input = normalize(req)?;
    let active_now = active_at(
        &input.time_ranges,
        &input.days_of_week,
        input.enabled,
        &firewall_now(),
    );
    let created_at: Option<String> = sqlx::query_scalar(
        "UPDATE schedules SET name=?2, description=?3, time_ranges=?4, days_of_week=?5, enabled=?6 WHERE id=?1 RETURNING created_at",
    )
    .bind(&id)
    .bind(&input.name)
    .bind(input.description.as_deref())
    .bind(&input.time_ranges)
    .bind(&input.days_of_week)
    .bind(input.enabled)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| write_error(e, &input.name))?;
    let Some(created_at) = created_at else {
        return Err(reject(
            StatusCode::NOT_FOUND,
            format!("schedule {id} not found"),
        ));
    };
    reapply_rules(&state).await?;
    Ok(Json(ApiResponse {
        data: Schedule {
            id,
            name: input.name,
            description: input.description,
            time_ranges: input.time_ranges,
            active_now,
            days_of_week: input.days_of_week,
            enabled: input.enabled,
            created_at,
        },
    }))
}

pub async fn delete_schedule(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<MessageResponse>, Rejection> {
    // Delete + unlink in one transaction: a rule must never be left
    // pointing at a deleted schedule (it would fail open and run 24/7).
    let id_ref = id.as_str();
    let fail = |step: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!(schedule_id = %id_ref, error = %e, "schedule delete: {step} failed");
            server_error()
        }
    };
    let mut tx = state.pool.begin().await.map_err(fail("begin"))?;
    let result = sqlx::query("DELETE FROM schedules WHERE id=?1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(fail("delete"))?;
    if result.rows_affected() == 0 {
        return Err(reject(
            StatusCode::NOT_FOUND,
            format!("schedule {id} not found"),
        ));
    }
    sqlx::query("UPDATE rules SET schedule_id = NULL WHERE schedule_id = ?1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(fail("rules unlink"))?;
    tx.commit().await.map_err(fail("commit"))?;
    reapply_rules(&state).await?;
    Ok(Json(MessageResponse {
        message: format!("Schedule {id} deleted"),
    }))
}

/// The `schedules` config section for backups, commit-confirm snapshots and
/// HA sync. Errors propagate: an empty section on restore means "delete every
/// schedule", so a failed read must never masquerade as one.
pub(crate) async fn export_section(
    pool: &sqlx::SqlitePool,
) -> Result<Vec<aifw_core::config::ScheduleConfig>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, String, Option<String>, String, String, bool, String)>(
        "SELECT id, name, description, time_ranges, days_of_week, enabled, created_at FROM schedules ORDER BY name ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, name, description, time_ranges, days_of_week, enabled, created_at)| {
                aifw_core::config::ScheduleConfig {
                    id,
                    name,
                    description,
                    time_ranges,
                    days_of_week,
                    enabled,
                    created_at: Some(created_at),
                }
            },
        )
        .collect())
}

/// Replace every schedule with `section` inside the restore transaction.
/// Values are re-normalized (backups from older builds may hold "Mon");
/// `FirewallConfig::validate` has already rejected anything unparseable.
/// Returns the number of rows inserted.
pub(crate) async fn restore_section(
    conn: &mut sqlx::SqliteConnection,
    section: &[aifw_core::config::ScheduleConfig],
) -> Result<i64, String> {
    sqlx::query("DELETE FROM schedules")
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("clearing schedules: {e}"))?;
    let fallback_created = now_rfc3339().map_err(|_| "formatting timestamp".to_string())?;
    let mut inserted = 0;
    for sc in section {
        let time_ranges = schedule::normalize_time_ranges(&sc.time_ranges)
            .map_err(|e| format!("schedule {}: {e}", sc.name))?;
        let days = schedule::normalize_days_of_week(&sc.days_of_week)
            .map_err(|e| format!("schedule {}: {e}", sc.name))?;
        sqlx::query("INSERT INTO schedules (id, name, description, time_ranges, days_of_week, enabled, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)")
            .bind(sc.id.trim())
            .bind(sc.name.trim())
            .bind(sc.description.as_deref())
            .bind(&time_ranges)
            .bind(&days)
            .bind(sc.enabled)
            .bind(sc.created_at.as_deref().unwrap_or(&fallback_created))
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("schedule {} restore: {e}", sc.name))?;
        inserted += 1;
    }
    Ok(inserted)
}
