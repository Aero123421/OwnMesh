//! Monotonic estimate of control-plane time, independent of the host clock.
//!
//! The clock stores one anchor: a server timestamp paired with the
//! [`Instant`] at which the server most likely produced it (the midpoint of
//! the request round trip). `server_now_ms` advances that anchor with the
//! monotonic clock, so a host wall clock that is minutes off, or that jumps
//! while the daemon runs, never moves deadline checks.
//!
//! Samples with a round trip of [`MAX_CALIBRATION_RTT`] or more are ignored:
//! their midpoint error would exceed the calibrated grace.

use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Round trips at or above this bound never calibrate the clock.
pub const MAX_CALIBRATION_RTT: Duration = Duration::from_secs(2);
/// Deadline grace while only the host wall clock is available.
pub const UNCALIBRATED_GRACE: Duration = Duration::from_secs(30);
/// Deadline grace once a server time sample has been accepted.
pub const CALIBRATED_GRACE: Duration = Duration::from_secs(5);

type HostClock = Box<dyn Fn() -> u64 + Send + Sync>;

#[derive(Debug, Clone, Copy)]
struct Anchor {
    server_ms: u64,
    at: Instant,
}

/// Server-time estimate anchored to the monotonic clock.
pub struct CalibratedClock {
    anchor: Option<Anchor>,
    host_clock: HostClock,
}

impl fmt::Debug for CalibratedClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalibratedClock")
            .field("calibrated", &self.anchor.is_some())
            .field("skew_ms", &self.skew_ms())
            .finish_non_exhaustive()
    }
}

impl Default for CalibratedClock {
    fn default() -> Self {
        Self::new()
    }
}

impl CalibratedClock {
    /// Uncalibrated clock backed by the host wall clock.
    #[must_use]
    pub fn new() -> Self {
        Self::with_host_clock(system_now_ms)
    }

    /// Uncalibrated clock with an injected host wall clock (Unix ms).
    #[must_use]
    pub fn with_host_clock(host_clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self {
            anchor: None,
            host_clock: Box::new(host_clock),
        }
    }

    /// Feed a server timestamp (`server_time_ms`, `pong.t`) observed in a
    /// response to a request sent at `sent` and received at `received`.
    ///
    /// Returns `true` when the sample was accepted (round trip under
    /// [`MAX_CALIBRATION_RTT`]).
    pub fn observe_server_time(
        &mut self,
        server_ms: u64,
        sent: Instant,
        received: Instant,
    ) -> bool {
        let rtt = received.saturating_duration_since(sent);
        if server_ms == 0 || rtt >= MAX_CALIBRATION_RTT {
            return false;
        }
        self.anchor = Some(Anchor {
            server_ms,
            at: sent + rtt / 2,
        });
        true
    }

    /// Feed an HTTP `Date` header (IMF-fixdate, one-second precision).
    ///
    /// Returns `true` when the header parsed and the sample was accepted.
    pub fn observe_http_date(&mut self, date: &str, sent: Instant, received: Instant) -> bool {
        // The server truncated to the second: assume the middle of it.
        parse_http_date_ms(date)
            .is_some_and(|ms| self.observe_server_time(ms.saturating_add(500), sent, received))
    }

    /// `true` once a server sample has been accepted.
    #[must_use]
    pub const fn is_calibrated(&self) -> bool {
        self.anchor.is_some()
    }

    /// Best estimate of the control plane's current Unix time in ms.
    #[must_use]
    pub fn server_now_ms(&self) -> u64 {
        match self.anchor {
            Some(anchor) => {
                let elapsed = u64::try_from(anchor.at.elapsed().as_millis()).unwrap_or(u64::MAX);
                anchor.server_ms.saturating_add(elapsed)
            }
            None => (self.host_clock)(),
        }
    }

    /// Server minus host wall-clock time in ms (`0` while uncalibrated).
    #[must_use]
    pub fn skew_ms(&self) -> i64 {
        let server = i128::from(self.server_now_ms());
        let host = i128::from((self.host_clock)());
        i64::try_from(server - host).unwrap_or(if server > host { i64::MAX } else { i64::MIN })
    }

    /// Grace applied to deadline checks: 5 s calibrated, 30 s otherwise.
    #[must_use]
    pub const fn grace(&self) -> Duration {
        if self.anchor.is_some() {
            CALIBRATED_GRACE
        } else {
            UNCALIBRATED_GRACE
        }
    }

    /// `true` when `deadline_ms` (Unix ms) has passed in server time, after grace.
    #[must_use]
    pub fn deadline_passed(&self, deadline_ms: u64) -> bool {
        let grace = u64::try_from(self.grace().as_millis()).unwrap_or(u64::MAX);
        self.server_now_ms() > deadline_ms.saturating_add(grace)
    }
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Parse an RFC 9110 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix ms.
#[must_use]
pub fn parse_http_date_ms(raw: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = raw.split_ascii_whitespace().collect();
    let [weekday, day, month, year, clock, "GMT"] = parts.as_slice() else {
        return None;
    };
    if weekday.len() != 4 || !weekday.ends_with(',') || day.len() != 2 || year.len() != 4 {
        return None;
    }
    let number = |text: &str| -> Option<i64> {
        text.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse().ok())
            .flatten()
    };
    let month = i64::try_from(MONTHS.iter().position(|name| name == month)? + 1).ok()?;
    let (day, year) = (number(day)?, number(year)?);
    let mut hms = clock.split(':');
    let (hour, minute, second) = (
        number(hms.next()?)?,
        number(hms.next()?)?,
        number(hms.next()?)?,
    );
    if hms.next().is_some() || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    u64::try_from(seconds).ok()?.checked_mul(1_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEN_MINUTES_MS: u64 = 10 * 60 * 1_000;

    /// Host clock skewed by `offset_ms` relative to the real (server) time.
    fn skewed_clock(offset_ms: i64) -> CalibratedClock {
        CalibratedClock::with_host_clock(move || system_now_ms().saturating_add_signed(offset_ms))
    }

    fn calibrate(clock: &mut CalibratedClock) {
        let sent = Instant::now();
        assert!(clock.observe_server_time(system_now_ms(), sent, Instant::now()));
    }

    #[test]
    fn ten_minute_host_skew_still_validates_deadlines() {
        let offset = i64::try_from(TEN_MINUTES_MS).unwrap();
        for host_offset in [offset, -offset] {
            let mut clock = skewed_clock(host_offset);
            calibrate(&mut clock);
            let server_now = system_now_ms();
            // A deadline 60 s ahead in server time is live, even when the
            // host believes it is 10 minutes later.
            assert!(!clock.deadline_passed(server_now + 60_000), "{host_offset}");
            // A deadline 60 s ago is expired, even when the host is 10 minutes behind.
            assert!(clock.deadline_passed(server_now - 60_000), "{host_offset}");
            let skew = clock.skew_ms();
            assert!(
                (skew + host_offset).abs() < 1_000,
                "skew {skew} for {host_offset}"
            );
        }
    }

    #[test]
    fn uncalibrated_clock_uses_host_time_with_wider_grace() {
        let clock = skewed_clock(0);
        assert!(!clock.is_calibrated());
        assert_eq!(clock.grace(), UNCALIBRATED_GRACE);
        assert_eq!(clock.skew_ms(), 0);
        let now = system_now_ms();
        assert!(!clock.deadline_passed(now - 20_000), "inside 30 s grace");
        assert!(clock.deadline_passed(now - 40_000));
    }

    #[test]
    fn calibrated_grace_is_five_seconds() {
        let mut clock = skewed_clock(0);
        calibrate(&mut clock);
        assert_eq!(clock.grace(), CALIBRATED_GRACE);
        let now = system_now_ms();
        assert!(!clock.deadline_passed(now - 3_000));
        assert!(clock.deadline_passed(now - 8_000));
    }

    #[test]
    fn slow_round_trips_never_calibrate() {
        let mut clock = skewed_clock(i64::try_from(TEN_MINUTES_MS).unwrap());
        let sent = Instant::now();
        let received = sent + MAX_CALIBRATION_RTT;
        assert!(!clock.observe_server_time(system_now_ms(), sent, received));
        assert!(!clock.observe_server_time(0, sent, sent));
        assert!(!clock.is_calibrated());
    }

    #[test]
    fn http_date_calibrates_and_parses_strictly() {
        assert_eq!(
            parse_http_date_ms("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777_000)
        );
        for bad in [
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 25:49:37 GMT",
        ] {
            assert_eq!(parse_http_date_ms(bad), None, "{bad}");
        }
        let mut clock = skewed_clock(-i64::try_from(TEN_MINUTES_MS).unwrap());
        let now = Instant::now();
        assert!(clock.observe_http_date("Mon, 30 Nov 2026 00:00:00 GMT", now, now));
        let estimate = clock.server_now_ms();
        assert!((1_795_996_800_000..1_795_996_802_000).contains(&estimate));
    }
}
