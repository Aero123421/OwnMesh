//! Parsing of untrusted identifiers, hashes, relative paths, and the
//! owner-only lease and source-reservation records kept beside journals.

use crate::{TransferError, TransferPlan, TransferResult};
use std::path::{Component, Path};
use uuid::Uuid;

const SHA256_HEX_LEN: usize = 64;

pub(crate) struct SourceReservation {
    pub(crate) expires_at_unix: u64,
    pub(crate) bytes: u64,
}

fn canonical_uuid(value: &str) -> bool {
    Uuid::parse_str(value)
        .map(|parsed| parsed.hyphenated().to_string() == value)
        .unwrap_or(false)
}

pub(crate) fn lease_record(plan_id: &str, expires_at_unix: u64) -> Vec<u8> {
    format!(
        "{plan_id}\n{expires_at_unix}\n{}\n",
        Uuid::new_v4().hyphenated()
    )
    .into_bytes()
}

pub(crate) fn parse_lease_expiry(bytes: &[u8], plan_id: &str) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split_terminator('\n');
    let record_plan = lines.next()?;
    let expiry = lines.next()?.parse::<u64>().ok()?;
    let nonce = lines.next()?;
    if record_plan != plan_id || !canonical_uuid(nonce) || lines.next().is_some() {
        return None;
    }
    (text == format!("{record_plan}\n{expiry}\n{nonce}\n")).then_some(expiry)
}

pub(crate) fn source_reservation_record(plan: &TransferPlan) -> Vec<u8> {
    format!(
        "{}\n{}\n{}\n{}\n",
        plan.id(),
        plan.grant().expires_at_unix,
        plan.size_bytes,
        Uuid::new_v4().hyphenated()
    )
    .into_bytes()
}

pub(crate) fn parse_source_reservation(bytes: &[u8], plan_id: &str) -> Option<SourceReservation> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split_terminator('\n');
    let record_plan = lines.next()?;
    let expires_at_unix = lines.next()?.parse::<u64>().ok()?;
    let bytes = lines.next()?.parse::<u64>().ok()?;
    let nonce = lines.next()?;
    if record_plan != plan_id || !canonical_uuid(nonce) || lines.next().is_some() {
        return None;
    }
    (text == format!("{record_plan}\n{expires_at_unix}\n{bytes}\n{nonce}\n")).then_some(
        SourceReservation {
            expires_at_unix,
            bytes,
        },
    )
}

pub(crate) fn valid_id(value: &str, field: &str) -> TransferResult<()> {
    if value.is_empty() || value.len() > 256 || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(TransferError::InvalidBinding(field.into()));
    }
    Ok(())
}

pub(crate) fn validate_hash(value: &str, field: &str) -> TransferResult<()> {
    if value.len() != SHA256_HEX_LEN
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        || value.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return Err(TransferError::InvalidPlan(field.into()));
    }
    Ok(())
}

/// Relative paths use `/` on every OS. A backslash is rejected everywhere: on
/// Unix `a\..\b` is one harmless name, so a Unix check would pass a path that a
/// Windows peer reads as `..` traversal.
pub(crate) fn validate_relative_path(value: &str, field: &str) -> TransferResult<()> {
    if value.is_empty() || value.len() > 4096 || value.contains(['\0', '\\']) {
        return Err(TransferError::InvalidBinding(field.into()));
    }
    let path = Path::new(value);
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(TransferError::InvalidBinding(field.into()));
    }
    Ok(())
}
