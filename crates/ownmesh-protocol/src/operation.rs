//! Versioned operation payload contract carried by device protocol envelopes.

use crate::envelope::{check_frame, MAX_SAFE_JSON_INTEGER};
use crate::Envelope;
use ownmesh_domain::{
    DeviceId, DomainError, ErrorCode, Expiry, MessageId, OperationId, Timestamp, WorkspaceId,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Independent version identifier for operation payloads.
pub const OPERATION_CONTRACT_V1: &str = "ownmesh.operation/1.0";

/// Operation payload contract version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationContract {
    #[serde(rename = "ownmesh.operation/1.0")]
    V1,
}

/// Non-terminal operation state reported by an Agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationProgressStatus {
    Queued,
    PendingApproval,
    Running,
}

/// Terminal operation state reported by an Agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationResultStatus {
    Completed,
    Failed,
    Cancelled,
    TimedOut,
    DeviceOffline,
}

/// Stable error body for terminal operation failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_json_value"
    )]
    pub details: Option<Value>,
}

fn deserialize_optional_json_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

/// Server-issued exact-action binding carried with operation.request.
///
/// The Agent recomputes `sha256(stable_json(bound_action))` and rejects the
/// request before any side effect when it does not equal `payload_hash`, or when
/// request/envelope facts disagree with `bound_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationAuthorizationBinding {
    /// Full bound canonical action object (server-built).
    pub bound_action: Value,
}

/// Control Plane to Agent request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRequestPayload {
    pub operation_contract: OperationContract,
    pub operation_id: OperationId,
    pub capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    pub idempotency_key: String,
    /// Server-computed SHA-256 hex of the canonical authorized action.
    /// Client-supplied values are never authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hash: Option<String>,
    /// Exact-action binding facts. Required for remote MCP side effects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<OperationAuthorizationBinding>,
    pub arguments: Value,
}

/// Agent to Control Plane non-terminal progress payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationProgressPayload {
    pub operation_contract: OperationContract,
    pub operation_id: OperationId,
    pub status: OperationProgressStatus,
    pub progress_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

/// Agent to Control Plane ordered operation event payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationEventPayload {
    pub operation_contract: OperationContract,
    pub operation_id: OperationId,
    pub event_seq: u64,
    pub event_type: String,
    pub data: Value,
}

/// Agent to Control Plane terminal result payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationResultPayload {
    pub operation_contract: OperationContract,
    pub operation_id: OperationId,
    pub status: OperationResultStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OperationError>,
}

/// Typed payload selected by the outer device-envelope message type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationPayload {
    Request(OperationRequestPayload),
    Progress(OperationProgressPayload),
    Event(OperationEventPayload),
    Result(OperationResultPayload),
}

impl OperationPayload {
    fn message_type(&self) -> &'static str {
        match self {
            Self::Request(_) => "operation.request",
            Self::Progress(_) => "operation.progress",
            Self::Event(_) => "operation.event",
            Self::Result(_) => "operation.result",
        }
    }

    fn operation_id(&self) -> &OperationId {
        match self {
            Self::Request(payload) => &payload.operation_id,
            Self::Progress(payload) => &payload.operation_id,
            Self::Event(payload) => &payload.operation_id,
            Self::Result(payload) => &payload.operation_id,
        }
    }

    fn to_value(&self) -> Result<Value, DomainError> {
        let result = match self {
            Self::Request(payload) => serde_json::to_value(payload),
            Self::Progress(payload) => serde_json::to_value(payload),
            Self::Event(payload) => serde_json::to_value(payload),
            Self::Result(payload) => serde_json::to_value(payload),
        };
        result.map_err(|error| {
            DomainError::new(
                ErrorCode::BadEnvelope,
                format!("failed to serialize operation payload: {error}"),
            )
        })
    }

    fn validate(&self) -> Result<(), DomainError> {
        match self {
            Self::Request(payload) => validate_request(payload),
            Self::Progress(payload) => validate_progress(payload),
            Self::Event(payload) => validate_event(payload),
            Self::Result(payload) => validate_result(payload),
        }
    }
}

fn bad_envelope(message: &'static str) -> DomainError {
    DomainError::new(ErrorCode::BadEnvelope, message)
}

fn reject_explicit_nulls(
    payload: &Value,
    fields: &[&str],
    label: &'static str,
) -> Result<(), DomainError> {
    let object = payload
        .as_object()
        .ok_or_else(|| bad_envelope("operation payload must be a JSON object"))?;
    if let Some(field) = fields
        .iter()
        .find(|field| object.get(**field).is_some_and(Value::is_null))
    {
        return Err(DomainError::new(
            ErrorCode::BadEnvelope,
            format!("{label} field '{field}' must not be null"),
        ));
    }
    Ok(())
}

fn validate_request(payload: &OperationRequestPayload) -> Result<(), DomainError> {
    if payload.capability.trim().is_empty()
        || payload.capability.chars().count() > 128
        || payload.idempotency_key.trim().is_empty()
        || payload.idempotency_key.chars().count() > 256
        || !payload.arguments.is_object()
    {
        return Err(bad_envelope(
            "operation.request requires non-empty capability/idempotency_key and object arguments",
        ));
    }
    if let Some(hash) = payload.payload_hash.as_deref() {
        let valid = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid {
            return Err(bad_envelope(
                "operation.request payload_hash must be a 64-char hex SHA-256 digest",
            ));
        }
    }
    if let Some(authorization) = payload.authorization.as_ref() {
        if !authorization.bound_action.is_object() {
            return Err(bad_envelope(
                "operation.request authorization.bound_action must be an object",
            ));
        }
        // Remote MCP side effects always carry both; partial bindings are rejected.
        if payload.payload_hash.is_none() {
            return Err(bad_envelope(
                "operation.request authorization requires payload_hash",
            ));
        }
    }
    Ok(())
}

fn validate_progress(payload: &OperationProgressPayload) -> Result<(), DomainError> {
    if payload.progress_seq > MAX_SAFE_JSON_INTEGER {
        return Err(bad_envelope(
            "operation.progress progress_seq exceeds the JSON safe-integer range",
        ));
    }
    if payload
        .summary
        .as_ref()
        .is_some_and(|value| value.trim().is_empty() || value.chars().count() > 1024)
    {
        return Err(bad_envelope("operation.progress summary must not be empty"));
    }
    if payload
        .details
        .as_ref()
        .is_some_and(|value| !value.is_object())
    {
        return Err(bad_envelope("operation.progress details must be an object"));
    }
    Ok(())
}

fn validate_event(payload: &OperationEventPayload) -> Result<(), DomainError> {
    if payload.event_seq > MAX_SAFE_JSON_INTEGER
        || payload.event_type.trim().is_empty()
        || payload.event_type.chars().count() > 128
        || !payload.data.is_object()
    {
        return Err(bad_envelope(
            "operation.event requires a safe event_seq, non-empty event_type, and object data",
        ));
    }
    Ok(())
}

fn valid_error(error: &OperationError) -> bool {
    !error.code.trim().is_empty()
        && error.code.chars().count() <= 128
        && !error.message.trim().is_empty()
        && error.message.chars().count() <= 4096
}

fn validate_result(payload: &OperationResultPayload) -> Result<(), DomainError> {
    match payload.status {
        OperationResultStatus::Completed => {
            if payload
                .result
                .as_ref()
                .is_none_or(|value| !value.is_object())
                || payload.error.is_some()
            {
                return Err(bad_envelope(
                    "completed operation.result requires object result and forbids error",
                ));
            }
        }
        OperationResultStatus::Failed
        | OperationResultStatus::TimedOut
        | OperationResultStatus::DeviceOffline => {
            if payload
                .error
                .as_ref()
                .is_none_or(|error| !valid_error(error))
                || payload.result.is_some()
            {
                return Err(bad_envelope(
                    "failed operation.result requires error and forbids result",
                ));
            }
        }
        OperationResultStatus::Cancelled => {
            if payload.result.is_some() {
                return Err(bad_envelope("cancelled operation.result forbids result"));
            }
            if payload
                .error
                .as_ref()
                .is_some_and(|error| !valid_error(error))
            {
                return Err(bad_envelope(
                    "cancelled operation.result error fields must not be empty",
                ));
            }
        }
    }
    Ok(())
}

/// Outer envelope as it appears on the wire for operation messages.
///
/// Unlike [`Envelope`], serde itself rejects unknown outer fields and an
/// explicit `expires_at: null`, and still rejects duplicate outer keys, so one
/// pass over the bytes enforces the strict operation contract. Converting to
/// [`Envelope`] constructs every field, so adding one to `Envelope` fails to
/// compile until this struct carries it too.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationEnvelopeWire {
    protocol: String,
    message_id: MessageId,
    #[serde(rename = "type")]
    message_type: String,
    device_id: DeviceId,
    #[serde(default)]
    correlation_id: Option<String>,
    seq: u64,
    sent_at: Timestamp,
    #[serde(default, deserialize_with = "deserialize_present_expiry")]
    expires_at: Option<Expiry>,
    payload: Value,
}

/// Runs only when the key is present, so an explicit `null` is an error.
fn deserialize_present_expiry<'de, D>(deserializer: D) -> Result<Option<Expiry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Expiry::deserialize(deserializer).map(Some)
}

impl From<OperationEnvelopeWire> for Envelope {
    fn from(wire: OperationEnvelopeWire) -> Self {
        Self {
            protocol: wire.protocol,
            message_id: wire.message_id,
            message_type: wire.message_type,
            device_id: wire.device_id,
            correlation_id: wire.correlation_id,
            seq: wire.seq,
            sent_at: wire.sent_at,
            expires_at: wire.expires_at,
            payload: wire.payload,
        }
    }
}

fn typed_payload<T: DeserializeOwned>(payload: &Value) -> Result<T, DomainError> {
    T::deserialize(payload).map_err(|error| {
        DomainError::new(
            ErrorCode::BadEnvelope,
            format!("invalid operation payload: {error}"),
        )
    })
}

/// A device envelope whose operation payload has been parsed and validated.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationEnvelope {
    pub envelope: Envelope,
    pub payload: OperationPayload,
}

impl OperationEnvelope {
    /// Parse and validate a typed operation envelope.
    ///
    /// The bytes are parsed once. The typed payload is read from the envelope's
    /// own `payload` value by reference, so only `Value`-typed leaves such as
    /// `arguments` are copied (the result holds both forms).
    pub fn parse_slice(data: &[u8]) -> Result<Self, DomainError> {
        check_frame(data)?;
        let wire: OperationEnvelopeWire = serde_json::from_slice(data).map_err(|error| {
            DomainError::new(
                ErrorCode::BadEnvelope,
                format!("invalid operation envelope JSON: {error}"),
            )
        })?;
        let envelope = Envelope::from(wire);
        envelope.validate_structure()?;
        let payload = match envelope.message_type.as_str() {
            "operation.request" => {
                reject_explicit_nulls(
                    &envelope.payload,
                    &["workspace_id"],
                    "operation.request payload",
                )?;
                typed_payload(&envelope.payload).map(OperationPayload::Request)?
            }
            "operation.progress" => {
                reject_explicit_nulls(
                    &envelope.payload,
                    &["summary", "details"],
                    "operation.progress payload",
                )?;
                typed_payload(&envelope.payload).map(OperationPayload::Progress)?
            }
            "operation.event" => typed_payload(&envelope.payload).map(OperationPayload::Event)?,
            "operation.result" => {
                reject_explicit_nulls(
                    &envelope.payload,
                    &["result", "error"],
                    "operation.result payload",
                )?;
                typed_payload(&envelope.payload).map(OperationPayload::Result)?
            }
            other => {
                return Err(DomainError::new(
                    ErrorCode::BadEnvelope,
                    format!("unsupported operation envelope type '{other}'"),
                ));
            }
        };

        let typed = Self { envelope, payload };
        typed.validate_contract()?;
        Ok(typed)
    }

    /// Parse and validate a typed operation envelope from JSON text.
    pub fn parse_str(data: &str) -> Result<Self, DomainError> {
        Self::parse_slice(data.as_bytes())
    }

    /// Serialize the typed envelope to compact JSON bytes.
    pub fn to_vec(&self) -> Result<Vec<u8>, DomainError> {
        self.validate_contract()?;
        let mut envelope = self.envelope.clone();
        envelope.payload = self.payload.to_value()?;
        envelope.to_vec()
    }

    /// Serialize the typed envelope to pretty fixture JSON.
    pub fn to_pretty_json(&self) -> Result<String, DomainError> {
        self.validate_contract()?;
        let mut envelope = self.envelope.clone();
        envelope.payload = self.payload.to_value()?;
        envelope.to_pretty_json()
    }

    /// Validate cross-field bindings that JSON Schema cannot express portably.
    pub fn validate_contract(&self) -> Result<(), DomainError> {
        if self.envelope.message_type != self.payload.message_type() {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                "operation payload does not match envelope type",
            ));
        }
        let correlation = self.envelope.correlation_id.as_deref().ok_or_else(|| {
            DomainError::new(
                ErrorCode::BadEnvelope,
                "operation envelope requires correlation_id",
            )
        })?;
        if correlation != self.payload.operation_id().as_str() {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                "correlation_id must equal payload operation_id",
            ));
        }
        if self.envelope.seq > MAX_SAFE_JSON_INTEGER {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                "operation envelope seq exceeds the JSON safe-integer range",
            ));
        }
        if matches!(self.payload, OperationPayload::Request(_))
            && self.envelope.expires_at.is_none()
        {
            return Err(DomainError::new(
                ErrorCode::BadEnvelope,
                "operation.request requires expires_at",
            ));
        }

        self.payload.validate()
    }
}

#[cfg(test)]
#[path = "operation_tests.rs"]
mod tests;
