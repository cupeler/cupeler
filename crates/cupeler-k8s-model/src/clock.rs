//! Injectable clock abstraction, value-owned [`ManualClock`], and pure-std
//! RFC 3339 formatting.

use std::time::{SystemTime, UNIX_EPOCH};

/// Source of UTC timestamps for controllers, harnesses, and ESR models.
pub trait Clock: Send + Sync {
    /// Returns the current Unix timestamp in whole seconds.
    fn now_unix_secs(&self) -> u64;

    /// Returns the current UTC time formatted as `YYYY-MM-DDTHH:MM:SSZ`.
    fn now_rfc3339(&self) -> String {
        format_unix_secs_rfc3339(self.now_unix_secs())
    }
}

/// Formats a Unix timestamp in seconds as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's `civil_from_days` algorithm with zero external dependencies.
#[must_use]
pub fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Converts days since `1970-01-01` (proleptic Gregorian calendar) into
/// `(year, month, day)` using Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Production [`Clock`] backed by [`SystemTime::now`].
#[derive(Copy, Clone, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

/// Value-owned deterministic [`Clock`] for bounded ESR exploration and tests.
///
/// Stores the timestamp directly with no `Arc`/`Mutex` interior mutability so
/// states can be cloned, compared, ordered, and hashed cleanly.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ManualClock(u64);

impl ManualClock {
    /// Creates a [`ManualClock`] initialized to `secs` since the Unix epoch.
    #[must_use]
    pub const fn new(secs: u64) -> Self {
        Self(secs)
    }

    /// Returns the stored Unix timestamp in seconds.
    #[must_use]
    pub const fn unix_secs(&self) -> u64 {
        self.0
    }

    /// Sets the stored Unix timestamp in seconds.
    pub fn set_secs(&mut self, secs: u64) {
        self.0 = secs;
    }

    /// Advances the stored Unix timestamp by `delta` seconds using saturating addition.
    pub fn advance_secs(&mut self, delta: u64) {
        self.0 = self.0.saturating_add(delta);
    }
}

impl Clock for ManualClock {
    fn now_unix_secs(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_unix_secs_rfc3339_matches_known_dates_and_leap_years() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_secs_rfc3339(86_399), "1970-01-01T23:59:59Z");
        assert_eq!(
            format_unix_secs_rfc3339(951_782_400),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            format_unix_secs_rfc3339(1_709_164_800),
            "2024-02-29T00:00:00Z"
        );
        assert_eq!(
            format_unix_secs_rfc3339(1_709_251_200),
            "2024-03-01T00:00:00Z"
        );
        assert_eq!(
            format_unix_secs_rfc3339(1_798_243_200),
            "2026-12-26T00:00:00Z"
        );
        // 2100 is not a leap year: 2100-02-28 -> 2100-03-01.
        assert_eq!(
            format_unix_secs_rfc3339(4_107_456_000),
            "2100-02-28T00:00:00Z"
        );
        assert_eq!(
            format_unix_secs_rfc3339(4_107_542_400),
            "2100-03-01T00:00:00Z"
        );
    }

    #[test]
    fn manual_clock_is_value_owned_and_saturates() {
        let mut c = ManualClock::new(100);
        let snap = c;
        assert_eq!(c.unix_secs(), 100);
        assert_eq!(c.now_unix_secs(), 100);
        assert_eq!(c.now_rfc3339(), "1970-01-01T00:01:40Z");

        c.advance_secs(45);
        assert_eq!(c.unix_secs(), 145);
        assert_eq!(snap.unix_secs(), 100);
        assert!(snap < c);

        c.set_secs(u64::MAX - 5);
        c.advance_secs(100);
        assert_eq!(c.unix_secs(), u64::MAX);
    }

    #[test]
    fn system_clock_returns_rfc3339_timestamp() {
        let sys = SystemClock;
        let ts = sys.now_rfc3339();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));
        assert!(sys.now_unix_secs() > 1_700_000_000);
    }
}
