//! Cheap pre-parse complexity limits for untrusted envelope JSON.
//!
//! `serde_json` bounds recursion at 128 levels but happily builds a tree with
//! hundreds of thousands of nodes out of one 1 MiB frame. [`check_json_limits`]
//! walks the raw bytes once, without allocating, so pathological input is
//! rejected before any tree exists.

use ownmesh_domain::{DomainError, ErrorCode};

/// Maximum container nesting depth in an envelope (stricter than the 128
/// levels `serde_json` allows).
///
/// Real envelopes nest a handful of levels (envelope, payload, arguments or
/// result, bound action facts). 32 leaves wide headroom while keeping parse and
/// canonicalization recursion shallow.
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum number of JSON values in an envelope: containers, strings,
/// numbers, booleans, and nulls. Object keys are not counted.
///
/// The largest legitimate payload is a list result capped at 500 entries
/// (`MCP_MAX_LIST_ENTRIES` in the control plane) with a few dozen values each,
/// about 10 000 values. 20 000 doubles that and bounds the parsed tree to
/// roughly 640 KB (32 bytes per `serde_json::Value`).
pub const MAX_JSON_NODES: usize = 20_000;

/// Reject `data` when its nesting depth or value count exceeds the limits.
///
/// The scan is exact for valid JSON, which is the only input `serde_json`
/// accepts. Malformed input may be miscounted, but it is rejected by the real
/// parser afterwards.
pub(crate) fn check_json_limits(data: &[u8]) -> Result<(), DomainError> {
    let mut depth = 0_usize;
    let mut nodes = 0_usize;
    // Bit `d - 1` is set while the open container at depth `d` is an object.
    let mut object_at = 0_u32;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_scalar = false;
    let mut expect_key = false;
    for &byte in data {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => {
                in_scalar = false;
                in_string = true;
                if expect_key {
                    expect_key = false;
                } else {
                    nodes += 1;
                }
            }
            b'{' | b'[' => {
                in_scalar = false;
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(limit_error(format!(
                        "envelope JSON nests deeper than {MAX_JSON_DEPTH} levels"
                    )));
                }
                let bit = 1_u32 << (depth - 1);
                if byte == b'{' {
                    object_at |= bit;
                } else {
                    object_at &= !bit;
                }
                expect_key = byte == b'{';
                nodes += 1;
            }
            b'}' | b']' => {
                in_scalar = false;
                expect_key = false;
                depth = depth.saturating_sub(1);
            }
            b',' => {
                in_scalar = false;
                expect_key = depth > 0 && object_at & (1_u32 << (depth - 1)) != 0;
            }
            b':' => {
                in_scalar = false;
                expect_key = false;
            }
            b' ' | b'\t' | b'\n' | b'\r' => in_scalar = false,
            _ => {
                if !in_scalar {
                    in_scalar = true;
                    nodes += 1;
                }
                expect_key = false;
            }
        }
        if nodes > MAX_JSON_NODES {
            return Err(limit_error(format!(
                "envelope JSON has more than {MAX_JSON_NODES} values"
            )));
        }
    }
    Ok(())
}

fn limit_error(message: String) -> DomainError {
    DomainError::new(ErrorCode::BadEnvelope, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(depth: usize) -> Vec<u8> {
        let mut raw = "[".repeat(depth).into_bytes();
        raw.extend(std::iter::repeat_n(b']', depth));
        raw
    }

    #[test]
    fn depth_limit_is_inclusive() {
        check_json_limits(&nested(MAX_JSON_DEPTH)).unwrap();
        let error = check_json_limits(&nested(MAX_JSON_DEPTH + 1)).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadEnvelope);
    }

    #[test]
    fn unbalanced_closers_do_not_underflow() {
        check_json_limits(b"]]]}}},,,:::").unwrap();
    }

    #[test]
    fn node_limit_counts_values_not_keys() {
        let object = |count: usize| {
            let members: Vec<String> = (0..count).map(|i| format!("\"k{i}\":1")).collect();
            format!("{{{}}}", members.join(",")).into_bytes()
        };
        // One container plus `count` values; keys are free.
        check_json_limits(&object(MAX_JSON_NODES - 1)).unwrap();
        assert!(check_json_limits(&object(MAX_JSON_NODES)).is_err());
    }

    #[test]
    fn node_limit_counts_every_scalar_kind() {
        let array = |scalar: &str| {
            let items = vec![scalar; MAX_JSON_NODES];
            format!("[{}]", items.join(",")).into_bytes()
        };
        for scalar in ["1", "-1.5e+3", "true", "null", "\"s\""] {
            assert!(check_json_limits(&array(scalar)).is_err(), "{scalar}");
        }
        check_json_limits(&b"[1,2,3]"[..]).unwrap();
    }

    #[test]
    fn brackets_inside_strings_are_ignored() {
        let mut raw = b"{\"k\":\"".to_vec();
        raw.extend(std::iter::repeat_n(b'[', MAX_JSON_DEPTH * 4));
        raw.extend_from_slice(b"\\\"[[[\"}");
        check_json_limits(&raw).unwrap();
    }

    #[test]
    fn escaped_backslash_before_quote_ends_the_string() {
        // The string is `\`, so the following `[` characters are structural.
        let mut raw = b"[\"\\\\\"".to_vec();
        raw.extend(std::iter::repeat_n(b'[', MAX_JSON_DEPTH));
        assert!(check_json_limits(&raw).is_err());
    }
}
