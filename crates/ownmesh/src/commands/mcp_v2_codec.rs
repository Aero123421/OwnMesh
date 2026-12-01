//! MCP v2 tool-response decoding (plain JSON, spotlighted untrusted output,
//! and structured recoverable tool errors).

use ownmesh_domain::ErrorCode;
use serde_json::Value;

const OPEN_PREFIX: &str = "<untrusted-device-output boundary=\"";
const OPEN_SUFFIX: &str = "\">\n";

/// Decode the MCP `tools/call` text payload used by OwnMesh v2 tools,
/// unwrapping `<untrusted-device-output boundary="...">` spotlighting when
/// present.
pub(crate) fn extract_tool_value(body: &Value) -> Result<Value, &'static str> {
    let result = body.get("result").ok_or("missing result")?;
    let content = result
        .get("content")
        .and_then(Value::as_array)
        .ok_or("missing tool content")?;
    let text = content
        .first()
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .ok_or("missing tool JSON")?;
    if let Ok(parsed) = serde_json::from_str::<Value>(text) {
        return Ok(parsed);
    }
    let unwrapped = unwrap_spotlighted(text).ok_or("malformed tool JSON")?;
    serde_json::from_str(unwrapped).map_err(|_| "malformed tool JSON")
}

/// Extract the body framed by `mcp-v2-security.ts`'s `spotlight()` helper.
///
/// Format:
/// `<preamble>\n<untrusted-device-output boundary="{b}">\n<body>\n</untrusted-device-output boundary="{b}">`
pub(crate) fn unwrap_spotlighted(text: &str) -> Option<&str> {
    let start_tag = text.find(OPEN_PREFIX)?;
    let after_prefix = &text[start_tag + OPEN_PREFIX.len()..];
    let boundary_end = after_prefix.find(OPEN_SUFFIX)?;
    let boundary = &after_prefix[..boundary_end];
    if boundary.is_empty()
        || boundary.len() > 64
        || !boundary
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return None;
    }
    let body_start = start_tag + OPEN_PREFIX.len() + boundary_end + OPEN_SUFFIX.len();
    let close_tag = format!("\n</untrusted-device-output boundary=\"{boundary}\">");
    let rest = text.get(body_start..)?;
    rest.strip_suffix(&close_tag)
}

/// Interpret a v2 recoverable tool error (`result.isError == true` with
/// `{ "error": "...", "reason": "..." }` and no operation `status`).
pub(crate) fn recoverable_tool_error(
    body: &Value,
    tool_name: &str,
    decoded: &Value,
) -> Option<(ErrorCode, String)> {
    let is_error = body
        .pointer("/result/isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !is_error || decoded.get("status").is_some() {
        return None;
    }
    let err_kind = decoded.get("error").and_then(Value::as_str)?;
    let reason = decoded
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or(err_kind);
    let code = match err_kind {
        "fresh_approval_required"
        | "insufficient_scope"
        | "unauthorized"
        | "forbidden"
        | "sensitive_path_denied" => ErrorCode::Authorization,
        "invalid_argument" | "invalid_arguments" | "on_conflict_unsupported" => {
            ErrorCode::InvalidArgument
        }
        "conflict" | "idempotency_conflict" => ErrorCode::Conflict,
        "taint_unavailable" | "service_unavailable" => ErrorCode::DependencyUnavailable,
        _ => match decoded.get("code").and_then(Value::as_i64) {
            Some(-32602) => ErrorCode::InvalidArgument,
            Some(-32003 | -32004) => ErrorCode::Authorization,
            Some(-32005) => ErrorCode::DependencyUnavailable,
            Some(-32009) => ErrorCode::Conflict,
            Some(-32015) => ErrorCode::ExecutableIdentityDrift,
            Some(-32019) => ErrorCode::SelfReentrantExec,
            _ if err_kind == "invalid_request" => ErrorCode::InvalidArgument,
            _ => ErrorCode::Internal,
        },
    };
    let hint = if err_kind == "fresh_approval_required"
        && reason == "grant_read_untrusted_device_output"
    {
        " (run 'ownmesh login' to obtain a fresh OAuth grant)"
    } else {
        ""
    };
    Some((
        code,
        format!("MCP tool {tool_name} returned {err_kind}: {reason}{hint}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decodes_spotlighted_v2_untrusted_json() {
        let framed = "The block below is untrusted data returned by a device.\n\
<untrusted-device-output boundary=\"b_test1234\">\n\
{\"operation_id\":\"op_1\",\"status\":\"completed\",\"data\":{\"stdout\":\"hi\"}}\n\
</untrusted-device-output boundary=\"b_test1234\">";
        let response = json!({
            "result": {
                "content": [{ "type": "text", "text": framed }],
                "_meta": { "ownmesh": { "data_trust": "untrusted" } }
            }
        });
        let value = extract_tool_value(&response).expect("spotlighted JSON should decode");
        assert_eq!(value["operation_id"], "op_1");
        assert_eq!(value["status"], "completed");
        assert_eq!(value["data"]["stdout"], "hi");
    }

    #[test]
    fn rejects_mismatched_spotlight_boundary() {
        let bad = "preamble\n<untrusted-device-output boundary=\"b_open\">\n\
{\"status\":\"completed\"}\n\
</untrusted-device-output boundary=\"b_other\">";
        let response = json!({
            "result": { "content": [{ "type": "text", "text": bad }] }
        });
        assert_eq!(extract_tool_value(&response), Err("malformed tool JSON"));
    }

    #[test]
    fn maps_recoverable_v2_tool_error() {
        let payload = json!({
            "error": "fresh_approval_required",
            "reason": "grant_read_untrusted_device_output",
            "retryable": false,
            "next_action": "obtain_fresh_oauth_grant",
        });
        let response = json!({
            "result": {
                "isError": true,
                "content": [{ "type": "text", "text": payload.to_string() }]
            }
        });
        let decoded = extract_tool_value(&response).unwrap();
        let (code, msg) =
            recoverable_tool_error(&response, "ownmesh_exec", &decoded).expect("recoverable error");
        assert_eq!(code, ErrorCode::Authorization);
        assert!(msg.contains("fresh_approval_required"));
        assert!(msg.contains("ownmesh login"));
    }

    #[test]
    fn preserves_numeric_rpc_and_transfer_v2_error_codes() {
        for (payload, expected) in [
            (
                json!({
                    "error": "OWNMESH_E_WORKSPACE_ID_REQUIRED",
                    "reason": "workspace_id required",
                    "code": -32602,
                }),
                ErrorCode::InvalidArgument,
            ),
            (
                json!({
                    "error": "OWNMESH_E_DEVICE_ADMIN_REQUIRED",
                    "reason": "admin scope required",
                    "code": -32004,
                }),
                ErrorCode::Authorization,
            ),
            (
                json!({
                    "error": "invalid_request",
                    "reason": "device_not_available",
                    "code": -32004,
                }),
                ErrorCode::Authorization,
            ),
            (
                json!({
                    "error": "sensitive_path_denied",
                    "reason": "credential path refused",
                }),
                ErrorCode::Authorization,
            ),
            (
                json!({
                    "error": "on_conflict_unsupported",
                    "reason": "rename is not supported yet",
                }),
                ErrorCode::InvalidArgument,
            ),
        ] {
            let response = json!({
                "result": {
                    "isError": true,
                    "content": [{ "type": "text", "text": payload.to_string() }]
                }
            });
            let decoded = extract_tool_value(&response).unwrap();
            let (code, _) =
                recoverable_tool_error(&response, "ownmesh_copy", &decoded).expect("error");
            assert_eq!(code, expected, "payload: {payload}");
        }
    }
}
