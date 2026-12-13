//! Wall-clock timestamps on std types.
//!
//! Instants are [`std::time::SystemTime`] and spans [`std::time::Duration`];
//! a timestamp that goes on the wire is an [`Rfc3339Timestamp`], which keeps
//! the exact text it was given. `affinidi-time` does the RFC 3339 work and
//! keeps its date library private, so no third-party time type crosses this
//! crate's API.
//!
//! The forms written here are the ones `chrono` wrote before this crate
//! moved off it, so stored and exchanged data does not change: a
//! whole-second time is `2026-01-01T00:00:00Z`, and the current time is UTC
//! with as many fractional digits as it needs (none, 3, 6 or 9).

use std::time::{SystemTime, UNIX_EPOCH};

use affinidi_time::Rfc3339Timestamp;

/// `secs` seconds after the Unix epoch, to whole seconds in UTC
/// (`2026-01-01T00:00:00Z`). A time RFC 3339 cannot write (after the year
/// 9999) is the epoch, as it was before.
pub fn timestamp_at(secs: u64) -> Rfc3339Timestamp {
    i64::try_from(secs)
        .ok()
        .and_then(affinidi_time::from_unix_seconds)
        .and_then(|t| Rfc3339Timestamp::from_system_time_secs(t).ok())
        .unwrap_or_else(epoch)
}

/// [`timestamp_at`] as text.
pub fn rfc3339_at(secs: u64) -> String {
    timestamp_at(secs).into_string()
}

/// The current time, UTC, with as many fractional digits as it needs.
///
/// # Panics
///
/// Only if the system clock reads a year outside 0000–9999, which RFC 3339
/// cannot write (as `trust_tasks_rs::issued_at_now`).
pub fn now_timestamp() -> Rfc3339Timestamp {
    match Rfc3339Timestamp::from_system_time(affinidi_time::now()) {
        Ok(now) => now,
        Err(e) => panic!("the system clock cannot be written as RFC 3339: {e}"),
    }
}

/// [`now_timestamp`] as text.
pub fn now_rfc3339() -> String {
    now_timestamp().into_string()
}

/// The current time as `chrono`'s `to_rfc3339()` wrote it, with UTC as
/// `+00:00` rather than `Z` (`2026-01-01T00:00:00.123+00:00`): the form a
/// backup's `created_at` has always had.
pub fn now_rfc3339_numeric_utc() -> String {
    let mut text = now_rfc3339();
    text.pop(); // the `Z` `now_rfc3339` always ends with
    text.push_str("+00:00");
    text
}

/// Today in UTC, `YYYY-MM-DD`.
pub fn today() -> String {
    let mut text = now_rfc3339();
    text.truncate("YYYY-MM-DD".len());
    text
}

/// Seconds after the Unix epoch of an RFC 3339 `date-time`; a time before
/// the epoch is `0`.
pub fn parse_epoch_secs(text: &str) -> Result<u64, affinidi_time::TimeError> {
    let at = affinidi_time::parse_rfc3339(text)?;
    Ok(u64::try_from(affinidi_time::unix_seconds(at)).unwrap_or(0))
}

/// Seconds after the Unix epoch of `at`; a time before the epoch is `0`.
pub fn epoch_secs(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn epoch() -> Rfc3339Timestamp {
    Rfc3339Timestamp::from_system_time_secs(UNIX_EPOCH).expect("the Unix epoch is RFC 3339")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The forms `chrono` serialised a `DateTime<Utc>` as, which stored and
    /// exchanged data already holds.
    #[test]
    fn writes_what_chrono_wrote() {
        assert_eq!(rfc3339_at(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(rfc3339_at(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_at(u64::MAX), "1970-01-01T00:00:00Z");
        let now = now_rfc3339();
        assert!(now.ends_with('Z'), "{now}");
        let fraction = now.split_once('.').map_or(0, |(_, f)| f.len() - 1);
        assert!([0, 3, 6, 9].contains(&fraction), "{now}");
        assert_eq!(today().len(), 10);
        let numeric = now_rfc3339_numeric_utc();
        assert!(numeric.ends_with("+00:00"), "{numeric}");
        affinidi_time::parse_rfc3339(&numeric).unwrap();
        assert_eq!(&now[..10], today());
    }

    /// Text written by `chrono` (any precision, any offset) reads back as
    /// the same instant.
    #[test]
    fn reads_what_chrono_wrote() {
        for text in [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:00.123456789Z",
            "2026-01-01T05:30:00+05:30",
            "2026-01-01T00:00:00+00:00",
        ] {
            assert_eq!(parse_epoch_secs(text).unwrap(), 1_767_225_600, "{text}");
        }
        assert_eq!(parse_epoch_secs("1969-12-31T23:59:59Z").unwrap(), 0);
        assert!(parse_epoch_secs("2026-01-01").is_err());
        assert_eq!(
            epoch_secs(UNIX_EPOCH + Duration::from_millis(1_500)),
            1,
            "a fraction is dropped"
        );
    }
}
