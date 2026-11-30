//! Device protocol envelope (specification §21.3).

use crate::json_limits::check_json_limits;
use ownmesh_domain::{DomainError, ErrorCode, Expiry, MessageId, Timestamp, DEFAULT_CLOCK_SKEW};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

/// Canonical protocol identifier for OwnMesh device channel 1.0.
pub const PROTOCOL_DEVICE_V1: &str = "ownmesh.device/1.0";

/// Largest integer a JSON number carries exactly in JavaScript (2^53 - 1).
///
/// Matches `maximum` in `operation-envelope.schema.json` and
/// `Number.isSafeInteger` in the TypeScript parsers.
pub const MAX_SAFE_JSON_INTEGER: u64 = 9_007_199_254_740_991;

/// Longest envelope frame accepted by the parser (1 MiB).
const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
/// Longest `protocol` string (characters). The only valid value is far shorter.
const MAX_PROTOCOL_LEN: usize = 64;
/// Longest `type` string (characters). Matches the 128-character caps on
/// capabilities and event types; the longest type emitted today has 22.
const MAX_MESSAGE_TYPE_LEN: usize = 128;
/// Longest `correlation_id` (characters). Operation ids are capped at 128 by
/// the schema; 256 leaves room for non-operation correlation values.
const MAX_CORRELATION_ID_LEN: usize = 256;

/// Longest allowed `expires_at - sent_at` window: 25 hours.
///
/// The control plane's longest legitimate lifetime is 24 hours: detached
/// `command.run` (`MCP_DETACHED_OPERATION_TTL_MS`, `mcp.ts:128`) and transfer
/// plans (`ttl_seconds` maximum 86 400, `mcp.ts:1665`; `TRANSFER_MAX_TTL_MS`).
/// Ordinary dispatch uses 60 seconds to 1 hour. The extra hour is margin.
pub const MAX_ENVELOPE_TTL: Duration = Duration::from_secs(25 * 60 * 60);

/// WebSocket JSON envelope between Agent and Control Plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub protocol: String,
    pub message_id: MessageId,
    #[serde(rename = "type")]
    pub message_type: String,
    pub device_id: ownmesh_domain::DeviceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    pub seq: u64,
    pub sent_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Expiry>,
    pub payload: Value,
}

impl Envelope {
    /// Serialize to canonical JSON bytes (UTF-8).
    pub fn to_vec(&self) -> Result<Vec<u8>, DomainError> {
        serde_json::to_vec(self).map_err(|e| {
            DomainError::new(
                ErrorCode::BadEnvelope,
                format!("failed to serialize envelope: {e}"),
            )
        })
    }

    /// Serialize to a pretty JSON string (fixtures / diagnostics).
    pub fn to_pretty_json(&self) -> Result<String, DomainError> {
        serde_json::to_string_pretty(self).map_err(|e| {
            DomainError::new(
                ErrorCode::BadEnvelope,
                format!("failed to serialize envelope: {e}"),
            )
        })
    }

    /// Parse from UTF-8 JSON bytes without temporal validation.
    pub fn parse_slice(data: &[u8]) -> Result<Self, DomainError> {
        check_frame(data)?;
        let env: Self = serde_json::from_slice(data).map_err(|e| {
            DomainError::new(
                ErrorCode::BadEnvelope,
                format!("invalid envelope JSON: {e}"),
            )
        })?;
        env.validate_structure()?;
        Ok(env)
    }

    /// Parse from a JSON string without temporal validation.
    pub fn parse_str(data: &str) -> Result<Self, DomainError> {
        Self::parse_slice(data.as_bytes())
    }

    /// Structural checks independent of wall clock.
    pub fn validate_structure(&self) -> Result<(), DomainError> {
        if exceeds_chars(&self.protocol, MAX_PROTOCOL_LEN) {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                format!("protocol exceeds {MAX_PROTOCOL_LEN} characters"),
            ));
        }
        if self.protocol != PROTOCOL_DEVICE_V1 {
            return Err(DomainError::new(
                ErrorCode::UnsupportedProtocol,
                format!(
                    "unsupported protocol '{}', expected '{PROTOCOL_DEVICE_V1}'",
                    self.protocol
                ),
            ));
        }
        if self.message_type.trim().is_empty() {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                "message type must not be empty",
            ));
        }
        if exceeds_chars(&self.message_type, MAX_MESSAGE_TYPE_LEN) {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                format!("message type exceeds {MAX_MESSAGE_TYPE_LEN} characters"),
            ));
        }
        if let Some(correlation) = &self.correlation_id {
            if correlation.trim().is_empty() || exceeds_chars(correlation, MAX_CORRELATION_ID_LEN) {
                return Err(DomainError::new(
                    ErrorCode::BadEnvelope,
                    format!(
                        "correlation_id must be 1 to {MAX_CORRELATION_ID_LEN} characters when present"
                    ),
                ));
            }
        }
        if self.seq > MAX_SAFE_JSON_INTEGER {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                "seq exceeds the JSON safe-integer range",
            ));
        }
        if !self.payload.is_object() {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                "payload must be a JSON object",
            ));
        }
        Ok(())
    }

    /// Validate `expires_at` against `now` with the given skew.
    ///
    /// This checks expiry only. Use [`Envelope::validate_temporal_at`] to also
    /// check `sent_at` and the lifetime window.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the envelope is expired at `now` after applying
    /// `skew`.
    pub fn validate_expiry_at(&self, now: Timestamp, skew: Duration) -> Result<(), DomainError> {
        if let Some(exp) = self.expires_at {
            exp.check_at(now, skew).map_err(|e| {
                DomainError::new(
                    ErrorCode::Expired,
                    format!("envelope {}: {}", self.message_id, e.message),
                )
            })?;
        }
        Ok(())
    }

    /// Validate expiry with default skew against current time.
    pub fn validate_expiry_now(&self) -> Result<(), DomainError> {
        self.validate_expiry_at(Timestamp::now(), DEFAULT_CLOCK_SKEW)
    }

    /// Validate every wall-clock rule against `now` with the given skew.
    ///
    /// Expiry is checked first, so an expired envelope reports
    /// [`ErrorCode::Expired`]. The remaining rules report
    /// [`ErrorCode::BadEnvelope`]:
    ///
    /// - `sent_at` is no more than `skew` ahead of `now`;
    /// - `expires_at` is not earlier than `sent_at`;
    /// - `expires_at - sent_at` is at most [`MAX_ENVELOPE_TTL`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on the first rule the envelope breaks.
    pub fn validate_temporal_at(&self, now: Timestamp, skew: Duration) -> Result<(), DomainError> {
        self.validate_expiry_at(now, skew)?;
        let bad = |what: &str| {
            DomainError::new(
                ErrorCode::BadEnvelope,
                format!("envelope {}: {what}", self.message_id),
            )
        };
        // On overflow compare against `now` itself, the strictest reading.
        if self.sent_at > now.checked_add(skew).unwrap_or(now) {
            return Err(bad("sent_at is in the future beyond the allowed skew"));
        }
        if let Some(expiry) = self.expires_at {
            if expiry.at < self.sent_at {
                return Err(bad("expires_at is earlier than sent_at"));
            }
            let within_ttl = self
                .sent_at
                .checked_add(MAX_ENVELOPE_TTL)
                .is_ok_and(|latest| expiry.at <= latest);
            if !within_ttl {
                return Err(bad("expires_at exceeds the maximum envelope lifetime"));
            }
        }
        Ok(())
    }

    /// [`Envelope::validate_temporal_at`] with the current time and default skew.
    pub fn validate_temporal_now(&self) -> Result<(), DomainError> {
        self.validate_temporal_at(Timestamp::now(), DEFAULT_CLOCK_SKEW)
    }

    /// Full parse + structure + temporal validation.
    pub fn parse_and_validate_at(
        data: &[u8],
        now: Timestamp,
        skew: Duration,
    ) -> Result<Self, DomainError> {
        let env = Self::parse_slice(data)?;
        env.validate_temporal_at(now, skew)?;
        Ok(env)
    }
}

/// Reject empty, oversized, or too-complex frames before building any tree.
pub(crate) fn check_frame(data: &[u8]) -> Result<(), DomainError> {
    if data.is_empty() {
        return Err(DomainError::new(
            ErrorCode::BadEnvelope,
            "envelope is empty",
        ));
    }
    if data.len() > MAX_ENVELOPE_BYTES {
        return Err(DomainError::new(
            ErrorCode::BadEnvelope,
            format!("envelope exceeds {MAX_ENVELOPE_BYTES} bytes"),
        ));
    }
    check_json_limits(data)
}

/// Whether `value` has more than `max` characters, without counting past `max + 1`.
fn exceeds_chars(value: &str, max: usize) -> bool {
    value.chars().nth(max).is_some()
}

/// Fuzz / adversarial entry point: never panics on input bytes.
pub fn fuzz_parse_envelope(data: &[u8]) {
    let _ = Envelope::parse_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json_limits::{MAX_JSON_DEPTH, MAX_JSON_NODES};
    use ownmesh_domain::{DeviceId, ExitCode};
    use time::macros::datetime;

    fn sample() -> Envelope {
        Envelope {
            protocol: PROTOCOL_DEVICE_V1.into(),
            message_id: MessageId::parse("msg_01SAMPLE").unwrap(),
            message_type: "operation.request".into(),
            device_id: DeviceId::parse("dev_windows-01").unwrap(),
            correlation_id: Some("op_01SAMPLE".into()),
            seq: 123,
            sent_at: Timestamp::from_offset(datetime!(2026-08-06 00:00:00 UTC)),
            expires_at: Some(Expiry::new(Timestamp::from_offset(datetime!(
                2026-08-06 00:01:00 UTC
            )))),
            payload: serde_json::json!({ "capability": "read_file" }),
        }
    }

    #[test]
    fn envelope_roundtrip() {
        let env = sample();
        let bytes = env.to_vec().unwrap();
        let back = Envelope::parse_slice(&bytes).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn bad_json_is_bad_envelope() {
        let err = Envelope::parse_str("{not json").unwrap_err();
        assert_eq!(err.code, ErrorCode::BadEnvelope);
        assert_eq!(err.exit_code(), ExitCode::UsageConfig);
    }

    #[test]
    fn empty_is_bad_envelope() {
        let err = Envelope::parse_slice(b"").unwrap_err();
        assert_eq!(err.code, ErrorCode::BadEnvelope);
    }

    #[test]
    fn wrong_protocol_rejected() {
        let mut env = sample();
        env.protocol = "ownmesh.device/0.9".into();
        let bytes = serde_json::to_vec(&env).unwrap();
        let err = Envelope::parse_slice(&bytes).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnsupportedProtocol);
    }

    #[test]
    fn invalid_device_id_rejected() {
        let raw = r#"{
            "protocol": "ownmesh.device/1.0",
            "message_id": "msg_ok",
            "type": "ping",
            "device_id": "not_a_device",
            "seq": 1,
            "sent_at": "2026-08-06T00:00:00Z",
            "payload": {}
        }"#;
        let err = Envelope::parse_str(raw).unwrap_err();
        assert_eq!(err.code, ErrorCode::BadEnvelope);
    }

    #[test]
    fn expired_envelope_taxonomy() {
        let env = sample();
        let now = Timestamp::from_offset(datetime!(2026-08-06 00:05:00 UTC));
        let err = env
            .validate_expiry_at(now, Duration::from_secs(0))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Expired);
        assert_eq!(err.exit_code(), ExitCode::TimeoutCancelled);
    }

    fn parse_err(env: &Envelope) -> DomainError {
        Envelope::parse_slice(&serde_json::to_vec(env).unwrap()).unwrap_err()
    }

    #[test]
    fn seq_is_bounded_by_the_json_safe_integer() {
        let mut env = sample();
        env.seq = MAX_SAFE_JSON_INTEGER;
        Envelope::parse_slice(&serde_json::to_vec(&env).unwrap()).unwrap();
        env.seq = MAX_SAFE_JSON_INTEGER + 1;
        assert_eq!(parse_err(&env).code, ErrorCode::BadEnvelope);
    }

    #[test]
    fn overlong_protocol_is_bad_envelope_but_short_mismatch_stays_unsupported() {
        let mut env = sample();
        env.protocol = "p".repeat(MAX_PROTOCOL_LEN + 1);
        assert_eq!(parse_err(&env).code, ErrorCode::BadEnvelope);
        env.protocol = "p".repeat(MAX_PROTOCOL_LEN);
        assert_eq!(parse_err(&env).code, ErrorCode::UnsupportedProtocol);
    }

    #[test]
    fn message_type_length_is_bounded() {
        let mut env = sample();
        env.message_type = "t".repeat(MAX_MESSAGE_TYPE_LEN);
        Envelope::parse_slice(&serde_json::to_vec(&env).unwrap()).unwrap();
        env.message_type = "t".repeat(MAX_MESSAGE_TYPE_LEN + 1);
        assert_eq!(parse_err(&env).code, ErrorCode::BadEnvelope);
        // Characters, not bytes: multibyte types at the limit are accepted.
        env.message_type = "é".repeat(MAX_MESSAGE_TYPE_LEN);
        Envelope::parse_slice(&serde_json::to_vec(&env).unwrap()).unwrap();
    }

    #[test]
    fn correlation_id_must_be_non_empty_and_bounded_when_present() {
        let mut env = sample();
        env.correlation_id = Some("c".repeat(MAX_CORRELATION_ID_LEN));
        Envelope::parse_slice(&serde_json::to_vec(&env).unwrap()).unwrap();
        for bad in [
            String::new(),
            "  ".into(),
            "c".repeat(MAX_CORRELATION_ID_LEN + 1),
        ] {
            env.correlation_id = Some(bad);
            assert_eq!(parse_err(&env).code, ErrorCode::BadEnvelope);
        }
        env.correlation_id = None;
        Envelope::parse_slice(&serde_json::to_vec(&env).unwrap()).unwrap();
    }

    #[test]
    fn pathological_json_is_rejected_before_parsing() {
        let mut deep = br#"{"payload":"#.to_vec();
        deep.extend(std::iter::repeat_n(b'[', MAX_JSON_DEPTH + 1));
        let error = Envelope::parse_slice(&deep).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadEnvelope);
        assert!(error.message.contains("nests deeper"), "{error}");

        let wide = format!(r#"{{"payload":[{}]}}"#, vec!["0"; MAX_JSON_NODES].join(","));
        let error = Envelope::parse_str(&wide).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadEnvelope);
        assert!(error.message.contains("more than"), "{error}");
    }

    fn at(offset_secs: i64) -> Timestamp {
        let base = datetime!(2026-08-06 00:00:00 UTC);
        Timestamp::from_offset(base + time::Duration::seconds(offset_secs))
    }

    const SKEW: Duration = Duration::from_secs(60);

    #[test]
    fn temporal_accepts_a_live_envelope() {
        sample().validate_temporal_at(at(30), SKEW).unwrap();
        // sent_at exactly `skew` ahead of now is still accepted.
        sample().validate_temporal_at(at(-60), SKEW).unwrap();
    }

    #[test]
    fn temporal_rejects_sent_at_beyond_skew_in_the_future() {
        let error = sample().validate_temporal_at(at(-61), SKEW).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadEnvelope);
        // The expiry-only check does not look at sent_at.
        sample().validate_expiry_at(at(-61), SKEW).unwrap();
    }

    #[test]
    fn temporal_rejects_expiry_before_sent_at() {
        let mut env = sample();
        env.expires_at = Some(Expiry::new(at(-1)));
        let error = env.validate_temporal_at(at(-30), SKEW).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadEnvelope);
        assert!(error.message.contains("earlier than sent_at"), "{error}");
    }

    #[test]
    fn temporal_bounds_the_envelope_lifetime() {
        let ttl = i64::try_from(MAX_ENVELOPE_TTL.as_secs()).unwrap();
        let mut env = sample();
        env.expires_at = Some(Expiry::new(at(ttl)));
        env.validate_temporal_at(at(30), SKEW).unwrap();
        env.expires_at = Some(Expiry::new(at(ttl + 1)));
        let error = env.validate_temporal_at(at(30), SKEW).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadEnvelope);
        assert!(
            error.message.contains("maximum envelope lifetime"),
            "{error}"
        );
    }

    #[test]
    fn temporal_reports_expiry_before_other_rules() {
        let mut env = sample();
        env.expires_at = Some(Expiry::new(at(-1)));
        let error = env.validate_temporal_at(at(300), SKEW).unwrap_err();
        assert_eq!(error.code, ErrorCode::Expired);
    }

    #[test]
    fn parse_and_validate_applies_the_temporal_rules() {
        let mut env = sample();
        let bytes = serde_json::to_vec(&env).unwrap();
        Envelope::parse_and_validate_at(&bytes, at(30), SKEW).unwrap();
        let error = Envelope::parse_and_validate_at(&bytes, at(-3600), SKEW).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadEnvelope);
        env.expires_at = Some(Expiry::new(at(1_000_000)));
        let bytes = serde_json::to_vec(&env).unwrap();
        let error = Envelope::parse_and_validate_at(&bytes, at(30), SKEW).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadEnvelope);
    }

    #[test]
    fn fuzz_entry_does_not_panic() {
        for data in [
            &b""[..],
            b"{",
            b"null",
            b"[]",
            br#"{"protocol":"x"}"#,
            &[0xff, 0xfe, 0x00][..],
        ] {
            fuzz_parse_envelope(data);
        }
    }
}
