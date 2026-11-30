//! Human duration parsing for CLI flags (`--ttl 15m`, `--timeout 30s`).
//!
//! Accepted forms: a positive integer followed by one unit (`s`, `m`, `h`,
//! `d`), or bare digits meaning seconds. Whitespace, signs, fractions,
//! compound forms (`1h30m`), and zero are rejected so a typo cannot silently
//! become a different lifetime.

use std::time::Duration;

/// Errors from [`parse_human_duration`] and [`parse_bounded_duration`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DurationError {
    /// The text is not `<digits>[s|m|h|d]`.
    #[error("invalid duration `{0}`: use a positive whole number with an optional unit s, m, h, or d (e.g. 30s, 15m, 1h, 2d)")]
    Syntax(String),
    /// The value is outside the allowed range.
    #[error("duration `{value}` is out of range ({min}..={max} seconds)")]
    OutOfRange {
        /// The text as given.
        value: String,
        /// Minimum seconds.
        min: u64,
        /// Maximum seconds.
        max: u64,
    },
}

/// Parse `30s`, `15m`, `1h`, `2d`, or bare seconds into a [`Duration`].
///
/// # Errors
///
/// Returns [`DurationError::Syntax`] for malformed, zero, or overflowing input.
pub fn parse_human_duration(raw: &str) -> Result<Duration, DurationError> {
    let syntax = || DurationError::Syntax(raw.to_owned());
    let (digits, multiplier) = match raw.as_bytes().last() {
        Some(b's') => (&raw[..raw.len() - 1], 1),
        Some(b'm') => (&raw[..raw.len() - 1], 60),
        Some(b'h') => (&raw[..raw.len() - 1], 3_600),
        Some(b'd') => (&raw[..raw.len() - 1], 86_400),
        Some(b'0'..=b'9') => (raw, 1),
        _ => return Err(syntax()),
    };
    if digits.is_empty() || digits.len() > 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(syntax());
    }
    let value: u64 = digits.parse().map_err(|_| syntax())?;
    let seconds = value.checked_mul(multiplier).ok_or_else(syntax)?;
    if seconds == 0 {
        return Err(syntax());
    }
    Ok(Duration::from_secs(seconds))
}

/// [`parse_human_duration`] constrained to `min..=max`.
///
/// # Errors
///
/// Returns [`DurationError::OutOfRange`] outside the bounds.
pub fn parse_bounded_duration(
    raw: &str,
    min: Duration,
    max: Duration,
) -> Result<Duration, DurationError> {
    let value = parse_human_duration(raw)?;
    if value < min || value > max {
        return Err(DurationError::OutOfRange {
            value: raw.to_owned(),
            min: min.as_secs(),
            max: max.as_secs(),
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_unit_and_bare_seconds() {
        assert_eq!(parse_human_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_human_duration("15m"), Ok(Duration::from_secs(900)));
        assert_eq!(parse_human_duration("1h"), Ok(Duration::from_secs(3_600)));
        assert_eq!(parse_human_duration("2d"), Ok(Duration::from_secs(172_800)));
        assert_eq!(parse_human_duration("1800"), Ok(Duration::from_secs(1_800)));
    }

    #[test]
    fn rejects_ambiguous_or_malformed_input() {
        for bad in [
            "",
            "s",
            "0",
            "0s",
            "-5m",
            "+5m",
            "1.5h",
            "1h30m",
            " 5m",
            "5m ",
            "5M",
            "5w",
            "5 m",
            "１m",
            "99999999999999d",
        ] {
            assert!(parse_human_duration(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn bounds_are_inclusive_and_enforced() {
        let min = Duration::from_secs(60);
        let max = Duration::from_secs(86_400);
        assert_eq!(parse_bounded_duration("1m", min, max), Ok(min));
        assert_eq!(parse_bounded_duration("1d", min, max), Ok(max));
        assert!(matches!(
            parse_bounded_duration("59s", min, max),
            Err(DurationError::OutOfRange { min: 60, .. })
        ));
        assert!(parse_bounded_duration("2d", min, max).is_err());
    }
}
