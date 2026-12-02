//! Schedule window evaluation (#537). Pure time logic the rule engine uses
//! to decide whether a rule referencing a schedule is inside its active
//! window. Persistence lives in `aifw-core::db`; HTTP CRUD and storage-format
//! validation live in `aifw-api` (`routes::schedules`).
//!
//! Evaluation runs against the appliance's **local time** (callers pass
//! `Local::now().naive_local()`), so windows follow the configured system
//! timezone including DST shifts.

use chrono::{Datelike, NaiveDateTime, Timelike};
use std::collections::HashMap;

/// A parsed schedule: a day-of-week set plus minute-of-day ranges.
///
/// Storage format (from the `schedules` table):
/// - `time_ranges`: `"08:00-17:00"` or comma-separated `"08:00-12:00,13:00-17:00"`
/// - `days_of_week`: `"mon,tue,wed,thu,fri"`
///
/// Range semantics:
/// - `start < end` — active on a listed day within `[start, end)`
/// - `start > end` — overnight window: `[start, midnight)` on a listed day,
///   continuing through `[midnight, end)` of the following day (the day check
///   applies to the day the window *started*)
/// - `start == end` — full-day window on listed days
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleSpec {
    /// A disabled schedule never constrains a rule (rule behaves unscheduled)
    pub enabled: bool,
    /// Active days, indexed by `Weekday::num_days_from_monday()`
    days: [bool; 7],
    /// Minute-of-day ranges
    ranges: Vec<(u16, u16)>,
}

impl ScheduleSpec {
    /// Parse the stored representation. Returns `None` if either field is
    /// malformed (callers treat unparseable schedules as non-constraining
    /// and log, mirroring the dangling-reference case).
    pub fn parse(time_ranges: &str, days_of_week: &str, enabled: bool) -> Option<Self> {
        let mut days = [false; 7];
        for d in days_of_week.split(',') {
            let d = d.trim();
            if d.is_empty() {
                continue;
            }
            // Case-insensitive: rows written before the API normalized input
            // may hold "Mon" (the UI sent capitalized day names).
            days[day_index(d)?] = true;
        }
        let mut ranges = Vec::new();
        for range in time_ranges.split(',') {
            let range = range.trim();
            if range.is_empty() {
                continue;
            }
            let (start, end) = range.split_once('-')?;
            ranges.push((parse_minute(start)?, parse_minute(end)?));
        }
        Some(Self {
            enabled,
            days,
            ranges,
        })
    }

    /// Whether the schedule's window covers the given local time
    pub fn is_active_at(&self, now: NaiveDateTime) -> bool {
        let minute = (now.hour() * 60 + now.minute()) as u16;
        self.is_active_on(now.weekday().num_days_from_monday() as u8, minute)
    }

    /// Clock-agnostic form of [`Self::is_active_at`]: `weekday` is days from
    /// Monday (0..=6), `minute` the minute of the day (0..1440).
    pub fn is_active_on(&self, weekday: u8, minute: u16) -> bool {
        let day = usize::from(weekday % 7);
        let prev = (day + 6) % 7;
        for &(start, end) in &self.ranges {
            let active = if start < end {
                self.days[day] && minute >= start && minute < end
            } else if start > end {
                // Overnight wrap: the pre-midnight half belongs to the listed
                // day; the post-midnight half to the day after it.
                (self.days[day] && minute >= start) || (self.days[prev] && minute < end)
            } else {
                self.days[day]
            };
            if active {
                return true;
            }
        }
        false
    }
}

/// Canonical day tokens, Monday first (index = `num_days_from_monday`).
pub const DAYS_OF_WEEK: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

/// Index of a day token in [`DAYS_OF_WEEK`], case-insensitive.
fn day_index(d: &str) -> Option<usize> {
    DAYS_OF_WEEK
        .iter()
        .position(|v| v.eq_ignore_ascii_case(d.trim()))
}

/// Normalize a comma-separated day list to the storage format: lowercase,
/// trimmed, de-duplicated, Monday-first (`"Fri, mon,FRI"` → `"mon,fri"`).
/// Errors name the offending token so callers can show it.
pub fn normalize_days_of_week(days: &str) -> Result<String, String> {
    let mut set = [false; 7];
    for d in days.split(',').map(str::trim).filter(|d| !d.is_empty()) {
        let idx = day_index(d).ok_or_else(|| {
            format!(
                "invalid day '{d}': expected one of {}",
                DAYS_OF_WEEK.join(", ")
            )
        })?;
        set[idx] = true;
    }
    if !set.contains(&true) {
        return Err("at least one day of the week is required".to_string());
    }
    Ok(DAYS_OF_WEEK
        .iter()
        .zip(set)
        .filter_map(|(d, on)| on.then_some(*d))
        .collect::<Vec<_>>()
        .join(","))
}

/// Normalize a comma-separated time-range list to the storage format:
/// zero-padded `HH:MM-HH:MM` entries (`" 8:00-17:00"` → `"08:00-17:00"`).
pub fn normalize_time_ranges(ranges: &str) -> Result<String, String> {
    let mut out = Vec::new();
    for range in ranges.split(',').map(str::trim).filter(|r| !r.is_empty()) {
        let invalid = || format!("invalid time range '{range}': expected HH:MM-HH:MM (24-hour)");
        let (start, end) = range.split_once('-').ok_or_else(invalid)?;
        let start = parse_minute(start).ok_or_else(invalid)?;
        let end = parse_minute(end).ok_or_else(invalid)?;
        out.push(format!(
            "{:02}:{:02}-{:02}:{:02}",
            start / 60,
            start % 60,
            end / 60,
            end % 60
        ));
    }
    if out.is_empty() {
        return Err("at least one time range is required".to_string());
    }
    Ok(out.join(","))
}

fn parse_minute(hm: &str) -> Option<u16> {
    let (h, m) = hm.trim().split_once(':')?;
    // Digits only: `u16::from_str` would also accept a leading '+'.
    let digits = |s: &str| !s.is_empty() && s.len() <= 2 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(h) || !digits(m) {
        return None;
    }
    let h: u16 = h.parse().ok()?;
    let m: u16 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

/// Whether a rule with the given optional schedule reference is currently
/// inside its active window.
///
/// Missing or unparseable schedule references **fail open** (rule stays
/// loaded, identical to an unscheduled rule): rules can be `block` as well as
/// `pass`, so silently unloading on a dangling reference could open the
/// firewall rather than close it. Callers log dangling references.
pub fn rule_schedule_active(
    schedule_id: Option<&str>,
    schedules: &HashMap<String, ScheduleSpec>,
    now: NaiveDateTime,
) -> bool {
    match schedule_id {
        None => true,
        Some(id) => match schedules.get(id) {
            None => true,
            Some(s) if !s.enabled => true,
            Some(s) => s.is_active_at(now),
        },
    }
}
