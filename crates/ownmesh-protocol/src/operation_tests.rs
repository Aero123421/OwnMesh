//! Tests for the typed operation envelope parser.

use super::*;
use crate::json_limits::{MAX_JSON_DEPTH, MAX_JSON_NODES};
use crate::SHARED_FIXTURES_DIR;
use std::fs;
use std::path::Path;

#[test]
fn operation_contract_constant_matches_wire_enum() {
    assert_eq!(
        serde_json::to_value(OperationContract::V1).unwrap(),
        Value::String(OPERATION_CONTRACT_V1.into())
    );
}

#[test]
fn rejects_mismatched_operation_binding() {
    let path = Path::new(SHARED_FIXTURES_DIR).join("operation_request_envelope.json");
    let mut value: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    value["correlation_id"] = Value::String("op_different".into());
    let error = OperationEnvelope::parse_slice(&serde_json::to_vec(&value).unwrap()).unwrap_err();
    assert_eq!(error.code, ErrorCode::BadEnvelope);
}

#[test]
fn rejects_request_without_expiry() {
    let path = Path::new(SHARED_FIXTURES_DIR).join("operation_request_envelope.json");
    let mut value: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    value.as_object_mut().unwrap().remove("expires_at");
    let error = OperationEnvelope::parse_slice(&serde_json::to_vec(&value).unwrap()).unwrap_err();
    assert_eq!(error.code, ErrorCode::BadEnvelope);
}

#[test]
fn rejects_unknown_outer_field() {
    let path = Path::new(SHARED_FIXTURES_DIR).join("operation_request_envelope.json");
    let mut value: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    value["force_allow"] = Value::Bool(true);
    let error = OperationEnvelope::parse_slice(&serde_json::to_vec(&value).unwrap()).unwrap_err();
    assert_eq!(error.code, ErrorCode::BadEnvelope);
}

#[test]
fn rejects_completed_result_with_error() {
    let path = Path::new(SHARED_FIXTURES_DIR).join("operation_result_envelope.json");
    let mut value: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    value["payload"]["error"] = serde_json::json!({
        "code": "OWNMESH_E_INTERNAL",
        "message": "must not accompany success",
        "retryable": false
    });
    let error = OperationEnvelope::parse_slice(&serde_json::to_vec(&value).unwrap()).unwrap_err();
    assert_eq!(error.code, ErrorCode::BadEnvelope);
}

#[test]
fn rejects_null_expiry_and_unsafe_seq() {
    let path = Path::new(SHARED_FIXTURES_DIR).join("operation_request_envelope.json");
    let original: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();

    let mut null_expiry = original.clone();
    null_expiry["expires_at"] = Value::Null;
    assert!(OperationEnvelope::parse_slice(&serde_json::to_vec(&null_expiry).unwrap()).is_err());

    let mut unsafe_seq = original.clone();
    unsafe_seq["seq"] = Value::from(MAX_SAFE_JSON_INTEGER + 1);
    assert!(OperationEnvelope::parse_slice(&serde_json::to_vec(&unsafe_seq).unwrap()).is_err());

    for timestamp in ["2026-02-30T00:00:00Z", "2026-01-01T24:00:00Z"] {
        let mut invalid = original.clone();
        invalid["sent_at"] = Value::String(timestamp.into());
        assert!(OperationEnvelope::parse_slice(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }
}

#[test]
fn rejects_explicit_null_optional_payload_fields() {
    let request_path = Path::new(SHARED_FIXTURES_DIR).join("operation_request_envelope.json");
    let request: Value = serde_json::from_str(&fs::read_to_string(request_path).unwrap()).unwrap();
    let mut null_workspace = request;
    null_workspace["payload"]["workspace_id"] = Value::Null;
    assert!(OperationEnvelope::parse_slice(&serde_json::to_vec(&null_workspace).unwrap()).is_err());

    let progress_path = Path::new(SHARED_FIXTURES_DIR).join("operation_progress_envelope.json");
    let progress: Value =
        serde_json::from_str(&fs::read_to_string(progress_path).unwrap()).unwrap();
    for field in ["summary", "details"] {
        let mut invalid = progress.clone();
        invalid["payload"][field] = Value::Null;
        assert!(OperationEnvelope::parse_slice(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }

    let result_path = Path::new(SHARED_FIXTURES_DIR).join("operation_result_envelope.json");
    let result: Value = serde_json::from_str(&fs::read_to_string(result_path).unwrap()).unwrap();
    for field in ["result", "error"] {
        let mut invalid = result.clone();
        invalid["payload"][field] = Value::Null;
        assert!(OperationEnvelope::parse_slice(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }
}

#[test]
fn preserves_null_error_details_as_intentional_json() {
    let path = Path::new(SHARED_FIXTURES_DIR).join("operation_result_envelope.json");
    let mut value: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    value["payload"] = serde_json::json!({
        "operation_contract": OPERATION_CONTRACT_V1,
        "operation_id": value["correlation_id"],
        "status": "failed",
        "error": {
            "code": "OWNMESH_E_INTERNAL",
            "message": "failed",
            "retryable": false,
            "details": null
        }
    });
    let parsed = OperationEnvelope::parse_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
    let serialized: Value = serde_json::from_slice(&parsed.to_vec().unwrap()).unwrap();
    assert!(serialized["payload"]["error"]["details"].is_null());
}

#[test]
fn typed_serialization_rechecks_message_type() {
    let path = Path::new(SHARED_FIXTURES_DIR).join("operation_request_envelope.json");
    let raw = fs::read_to_string(path).unwrap();
    let mut typed = OperationEnvelope::parse_str(&raw).unwrap();
    typed.envelope.message_type = "operation.result".into();
    assert!(typed.to_vec().is_err());
    assert_eq!(
        typed.envelope.device_id,
        DeviceId::parse("dev_windows-01").unwrap()
    );
}

fn fixture(name: &str) -> Value {
    let path = Path::new(SHARED_FIXTURES_DIR).join(name);
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn parse(value: &Value) -> Result<OperationEnvelope, DomainError> {
    OperationEnvelope::parse_slice(&serde_json::to_vec(value).unwrap())
}

#[test]
fn fixtures_parse_to_the_same_envelope_as_the_generic_parser() {
    for name in [
        "operation_request_envelope.json",
        "operation_progress_envelope.json",
        "operation_event_envelope.json",
        "operation_result_envelope.json",
    ] {
        let raw = fs::read_to_string(Path::new(SHARED_FIXTURES_DIR).join(name)).unwrap();
        let typed = OperationEnvelope::parse_str(&raw).unwrap();
        assert_eq!(typed.envelope, Envelope::parse_str(&raw).unwrap(), "{name}");
    }
}

#[test]
fn rejects_duplicate_outer_keys() {
    let raw =
        fs::read_to_string(Path::new(SHARED_FIXTURES_DIR).join("operation_request_envelope.json"))
            .unwrap();
    let duplicated = raw.replacen("\"seq\": 124,", "\"seq\": 124, \"seq\": 1,", 1);
    assert_ne!(duplicated, raw);
    let error = OperationEnvelope::parse_str(&duplicated).unwrap_err();
    assert_eq!(error.code, ErrorCode::BadEnvelope);
}

#[test]
fn rejects_unknown_outer_field_and_null_expiry_with_bad_envelope() {
    let original = fixture("operation_request_envelope.json");
    let mut unknown = original.clone();
    unknown["force_allow"] = Value::Bool(true);
    let mut null_expiry = original;
    null_expiry["expires_at"] = Value::Null;
    for value in [unknown, null_expiry] {
        assert_eq!(parse(&value).unwrap_err().code, ErrorCode::BadEnvelope);
    }
}

#[test]
fn depth_limit_applies_to_the_whole_envelope() {
    // Envelope and payload take two levels; `arguments` nests the rest.
    let with_arguments_depth = |levels: usize| {
        let mut value = fixture("operation_request_envelope.json");
        let mut nested = Value::Null;
        for _ in 0..levels {
            nested = serde_json::json!({ "n": nested });
        }
        value["payload"]["arguments"] = nested;
        parse(&value)
    };
    with_arguments_depth(MAX_JSON_DEPTH - 2).unwrap();
    let error = with_arguments_depth(MAX_JSON_DEPTH - 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::BadEnvelope);
    assert!(error.message.contains("nests deeper"), "{error}");
}

#[test]
fn rejects_payloads_beyond_the_node_limit() {
    let mut value = fixture("operation_request_envelope.json");
    value["payload"]["arguments"] = serde_json::json!({ "items": vec![1; MAX_JSON_NODES] });
    let error = parse(&value).unwrap_err();
    assert_eq!(error.code, ErrorCode::BadEnvelope);
    assert!(error.message.contains("more than"), "{error}");
}

#[test]
fn accepts_realistic_nesting_and_size() {
    let mut value = fixture("operation_request_envelope.json");
    let entries: Vec<Value> = (0..500)
        .map(|i| serde_json::json!({ "name": format!("f{i}"), "size": i, "dir": false }))
        .collect();
    value["payload"]["arguments"] = serde_json::json!({ "entries": entries });
    parse(&value).unwrap();
}
