//! Health checks shared by DNS blocklists and IP threat feeds: when a list
//! says it was last updated, and when a list counts as stale (#780).

use time::{Date, Month};

/// A list counts as stale when it hasn't changed, or says it hasn't been
/// updated, for this long
pub const STALE_AFTER_SECS: i64 = 30 * 86_400;

/// How many leading lines are searched for a "last updated" header
const HEADER_LINES: usize = 40;

/// The date a list declares in its comment header ("Last updated:",
/// "Last modified:", "Updated:", "Date:", "Generated:"), as a Unix
/// timestamp at 00:00 UTC. Understands `YYYY-MM-DD…` and `D Month YYYY`;
/// anything else (or a date more than two days ahead) gives `None`.
pub fn declared_date(text: &str, now: i64) -> Option<i64> {
    for line in text.lines().take(HEADER_LINES) {
        let line = line.trim_start();
        let Some(body) = line
            .strip_prefix('#')
            .or_else(|| line.strip_prefix('!'))
            .or_else(|| line.strip_prefix(';'))
        else {
            continue;
        };
        let lower = body.to_ascii_lowercase();
        let Some(at) = [
            "last updated",
            "last modified",
            "updated",
            "date",
            "generated",
        ]
        .iter()
        .find_map(|k| lower.find(k).map(|i| i + k.len())) else {
            continue;
        };
        let rest = body[at..].trim_start_matches([':', ' ', '\t']);
        if let Some(ts) = iso_date(rest).or_else(|| day_month_year(rest))
            && ts <= now + 2 * 86_400
        {
            return Some(ts);
        }
    }
    None
}

/// Whether a list is stale: unchanged since `last_changed`, or declaring
/// a date of `list_date`, more than [`STALE_AFTER_SECS`] ago
pub fn is_stale(last_changed: Option<i64>, list_date: Option<i64>, now: i64) -> bool {
    [last_changed, list_date]
        .into_iter()
        .flatten()
        .any(|t| now - t > STALE_AFTER_SECS)
}

fn midnight(d: Date) -> i64 {
    d.midnight().assume_utc().unix_timestamp()
}

/// `2026-03-04 14:28:39 UTC`, `2026-12-19T16:08:26+0000`, `2026-12-19`
fn iso_date(s: &str) -> Option<i64> {
    let s = s.get(..10)?;
    let mut parts = s.split('-');
    let y: i32 = parts.next()?.parse().ok()?;
    let m: u8 = parts.next()?.parse().ok()?;
    let d: u8 = parts.next()?.parse().ok()?;
    let date = Date::from_calendar_date(y, Month::try_from(m).ok()?, d).ok()?;
    Some(midnight(date))
}

/// `18 December 2026 03:38:43 (UTC)`, `05 March 2025`, `5 Mar 2025`
fn day_month_year(s: &str) -> Option<i64> {
    let mut words = s.split_whitespace();
    let d: u8 = words.next()?.trim_end_matches(',').parse().ok()?;
    let month = words.next()?.trim_end_matches(',').to_ascii_lowercase();
    let y: i32 = words.next()?.trim_end_matches(',').parse().ok()?;
    const NAMES: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let idx = NAMES.iter().position(|n| month.starts_with(n))?;
    let m = Month::try_from(idx as u8 + 1).ok()?;
    Some(midnight(Date::from_calendar_date(y, m, d).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_797_638_400; // 2026-12-19 00:00 UTC

    fn day(y: i32, m: u8, d: u8) -> i64 {
        midnight(Date::from_calendar_date(y, Month::try_from(m).unwrap(), d).unwrap())
    }

    #[test]
    fn reads_the_header_dates_real_lists_use() {
        let cases = [
            // abuse.ch Feodo Tracker
            (
                "#####\n# Last updated: 2026-03-04 14:28:39 UTC  #\n#\n1.2.3.4\n",
                day(2026, 3, 4),
            ),
            // OISD
            (
                "# Last modified: 2026-12-19T16:08:26+0000\nx.test\n",
                day(2026, 12, 19),
            ),
            // StevenBlack
            (
                "# Title: x\n# Date: 18 December 2026 03:38:43 (UTC)\n",
                day(2026, 12, 18),
            ),
            // NoCoin
            ("# Last modified: 05 March 2025\n", day(2025, 3, 5)),
            // malware-filter
            ("! Updated: 2026-12-19T12:08:28Z\n", day(2026, 12, 19)),
            // DShield
            ("# updated: 2026-12-19T18:00:48.272952\n", day(2026, 12, 19)),
        ];
        for (text, want) in cases {
            assert_eq!(declared_date(text, NOW), Some(want), "{text}");
        }
    }

    #[test]
    fn ignores_bodies_undated_headers_and_future_dates() {
        assert_eq!(
            declared_date("a.test\n# Updated 19DEC26 from x\n", NOW),
            None
        );
        assert_eq!(declared_date("2026-01-01.example.com\n", NOW), None);
        assert_eq!(declared_date("# Updated: 2031-01-01\n", NOW), None);
        let late = format!("{}# Updated: 2026-01-01\n", "a.test\n".repeat(50));
        assert_eq!(declared_date(&late, NOW), None, "only the header is read");
    }

    #[test]
    fn staleness_uses_either_date() {
        let old = NOW - STALE_AFTER_SECS - 1;
        assert!(is_stale(Some(old), None, NOW));
        assert!(is_stale(Some(NOW), Some(old), NOW));
        assert!(!is_stale(Some(NOW - 86_400), Some(NOW - 86_400), NOW));
        assert!(!is_stale(None, None, NOW));
    }
}
