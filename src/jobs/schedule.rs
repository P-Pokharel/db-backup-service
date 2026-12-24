//! Daily schedules: a local wall-clock time (`run_at`, "HH:MM") in an IANA
//! timezone, turned into the UTC instants stored in `backup_jobs.next_run_at`.

use crate::error::{AppError, AppResult};
use chrono::{DateTime, Days, LocalResult, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;

/// Parses "HH:MM" (24-hour, zero-padded), matching the schema's CHECK.
pub fn parse_run_at(run_at: &str) -> AppResult<NaiveTime> {
    let bad = || AppError::BadRequest("run_at must be a 24-hour time like \"02:30\"".into());
    let b = run_at.as_bytes();
    if b.len() != 5 || b[2] != b':' {
        return Err(bad());
    }
    let hours: u32 = run_at[..2].parse().map_err(|_| bad())?;
    let minutes: u32 = run_at[3..].parse().map_err(|_| bad())?;
    if !run_at[..2].bytes().chain(run_at[3..].bytes()).all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    NaiveTime::from_hms_opt(hours, minutes, 0).ok_or_else(bad)
}

pub fn parse_timezone(timezone: &str) -> AppResult<Tz> {
    timezone.parse().map_err(|_| {
        AppError::BadRequest(format!(
            "timezone must be an IANA name like \"Asia/Kathmandu\" or \"UTC\", not {timezone:?}"
        ))
    })
}

/// The first daily run strictly after `after`.
pub fn next_run_after(run_at: NaiveTime, tz: Tz, after: DateTime<Utc>) -> DateTime<Utc> {
    let today = after.with_timezone(&tz).date_naive();
    // Today's slot may have passed; tomorrow's can't have. The third day only
    // matters if a DST shift pushed tomorrow's slot back before `after`.
    (0..3)
        .filter_map(|d| today.checked_add_days(Days::new(d)))
        .map(|date| resolve_local(tz, date.and_time(run_at)))
        .find(|t| *t > after)
        .expect("one of three consecutive daily slots is in the future")
}

/// Maps a local time to UTC across DST changes: an hour that happens twice
/// runs the first time; an hour that is skipped runs at the first valid
/// minute after the gap.
fn resolve_local(tz: Tz, local: NaiveDateTime) -> DateTime<Utc> {
    let mut candidate = local;
    for _ in 0..=(24 * 60) {
        match tz.from_local_datetime(&candidate) {
            LocalResult::Single(t) | LocalResult::Ambiguous(t, _) => return t.with_timezone(&Utc),
            LocalResult::None => candidate += chrono::Duration::minutes(1),
        }
    }
    // No real timezone has a gap this long; fall back to treating it as UTC.
    Utc.from_utc_datetime(&local)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[test]
    fn parses_run_at() {
        assert_eq!(parse_run_at("02:30").unwrap(), NaiveTime::from_hms_opt(2, 30, 0).unwrap());
        assert!(parse_run_at("23:59").is_ok());
        for bad in ["24:00", "2:30", "02:60", "0230", "ab:cd", "+1:00", "02:3 "] {
            assert!(parse_run_at(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn later_today_or_tomorrow() {
        let tz: Tz = "Asia/Kathmandu".parse().unwrap(); // UTC+05:45
        let at = parse_run_at("02:00").unwrap();
        // 2026-12-24 01:00 local = 2026-12-23T19:15Z: today's 02:00 is still ahead.
        assert_eq!(next_run_after(at, tz, utc("2026-12-23T19:15:00Z")), utc("2026-12-23T20:15:00Z"));
        // Exactly at the slot: the next one is tomorrow.
        assert_eq!(next_run_after(at, tz, utc("2026-12-23T20:15:00Z")), utc("2026-12-24T20:15:00Z"));
    }

    #[test]
    fn dst_gap_runs_after_the_gap() {
        // New York skips 02:00-03:00 on 2026-03-08.
        let tz: Tz = "America/New_York".parse().unwrap();
        let at = parse_run_at("02:30").unwrap();
        let next = next_run_after(at, tz, utc("2026-03-08T00:00:00Z"));
        assert_eq!(next, utc("2026-03-08T07:00:00Z")); // 03:00 EDT
    }

    #[test]
    fn dst_overlap_runs_once_at_first_occurrence() {
        // New York repeats 01:00-02:00 on 2026-11-01.
        let tz: Tz = "America/New_York".parse().unwrap();
        let at = parse_run_at("01:30").unwrap();
        let first = next_run_after(at, tz, utc("2026-11-01T00:00:00Z"));
        assert_eq!(first, utc("2026-11-01T05:30:00Z")); // 01:30 EDT
        let second = next_run_after(at, tz, first);
        assert_eq!(second, utc("2026-11-02T06:30:00Z")); // next day, 01:30 EST
    }
}
