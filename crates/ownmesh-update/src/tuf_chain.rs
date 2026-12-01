//! TUF (§5.2–5.5) root rotation chain and freeze-attack checks, Ed25519 only.
//!
//! The client starts from a locally trusted root (`N.root.json`) and walks
//! `N+1.root.json`, `N+2.root.json`, … Each step must be signed by a threshold
//! of the *previous* root's root keys **and** a threshold of its *own* root
//! keys, and its version must be exactly one greater. Expiry is checked only
//! on the final root, so a long-expired shipped `1.root.json` still chains
//! forward safely. Timestamp and snapshot metadata are then verified against
//! the final root with monotonic versions and expiry (freeze protection).
//! Every role's version must be at least 1, and when `timestamp.json` lists
//! the snapshot's `length` / `hashes.sha256`, the raw snapshot bytes must
//! match them before any signature is checked (§5.5.2).
//!
//! Signatures cover OLPC canonical JSON of `signed` (sorted keys, no
//! whitespace, integers only). Key IDs must equal the SHA-256 of the
//! canonical key object, and thresholds count unique public keys.

#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Maximum root rotations walked in one update (bounds work on hostile mirrors).
pub const MAX_ROOT_ROTATIONS: usize = 64;

/// TUF verification failures (all fail closed).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TufError {
    /// JSON shape, encoding, or field validation failed.
    #[error("malformed {role} metadata: {detail}")]
    Malformed {
        /// Role whose metadata was malformed.
        role: &'static str,
        /// Short reason.
        detail: String,
    },
    /// Fewer than `threshold` distinct trusted keys signed.
    #[error("{role} signature threshold not met ({valid}/{threshold})")]
    Threshold {
        /// Role being verified.
        role: &'static str,
        /// Distinct valid signatures found.
        valid: usize,
        /// Required threshold.
        threshold: usize,
    },
    /// Version was not the expected monotonic successor.
    #[error("{role} version {found} refused (expected {expected})")]
    Version {
        /// Role being verified.
        role: &'static str,
        /// Version demanded by the chain.
        expected: String,
        /// Version found in metadata.
        found: u64,
    },
    /// Metadata expired (freeze attack or stale mirror).
    #[error("{role} metadata expired at {expires}")]
    Expired {
        /// Role being verified.
        role: &'static str,
        /// RFC 3339 expiry from metadata.
        expires: String,
    },
    /// Chain longer than [`MAX_ROOT_ROTATIONS`].
    #[error("root chain exceeds {MAX_ROOT_ROTATIONS} rotations")]
    TooManyRotations,
}

type TufResult<T> = Result<T, TufError>;

fn malformed(role: &'static str, detail: impl Into<String>) -> TufError {
    TufError::Malformed {
        role,
        detail: detail.into(),
    }
}

#[derive(Debug, Deserialize)]
struct SignedEnvelope {
    signed: Value,
    signatures: Vec<SignatureEntry>,
}

#[derive(Debug, Deserialize)]
struct SignatureEntry {
    keyid: String,
    sig: String,
}

#[derive(Debug, Deserialize)]
struct RoleSpec {
    keyids: Vec<String>,
    threshold: usize,
}

#[derive(Debug, Deserialize)]
struct RootSigned {
    #[serde(rename = "_type")]
    kind: String,
    version: u64,
    expires: String,
    keys: BTreeMap<String, Value>,
    roles: BTreeMap<String, RoleSpec>,
}

#[derive(Debug, Deserialize)]
struct VersionedSigned {
    #[serde(rename = "_type")]
    kind: String,
    version: u64,
    expires: String,
    #[serde(default)]
    meta: BTreeMap<String, Value>,
}

/// A role's accepted keys and threshold inside a trusted root.
#[derive(Debug, Clone)]
struct TrustedRole {
    keys: BTreeMap<String, VerifyingKey>,
    threshold: usize,
}

/// A root whose signatures and chain position have been verified.
#[derive(Debug, Clone)]
pub struct TrustedRoot {
    version: u64,
    expires: String,
    expires_unix: i64,
    roles: BTreeMap<String, TrustedRole>,
}

impl TrustedRoot {
    /// Load the locally shipped root (trust on install), checking it is
    /// self-consistent and self-signed by its own root threshold.
    ///
    /// Expiry is deliberately not checked here (TUF §5.2); see
    /// [`update_root_chain`].
    ///
    /// # Errors
    ///
    /// Returns [`TufError`] when the root is malformed or not self-signed.
    pub fn from_initial(bytes: &[u8]) -> TufResult<Self> {
        let (envelope, canonical) = parse_envelope(bytes, "root")?;
        let root = Self::from_signed(&envelope.signed)?;
        root.verify_role("root", &canonical, &envelope.signatures)?;
        Ok(root)
    }

    /// Trusted root version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// RFC 3339 expiry of this root.
    #[must_use]
    pub fn expires(&self) -> &str {
        &self.expires
    }

    fn from_signed(signed: &Value) -> TufResult<Self> {
        let parsed: RootSigned = serde_json::from_value(signed.clone())
            .map_err(|err| malformed("root", err.to_string()))?;
        if parsed.kind != "root" {
            return Err(malformed("root", "_type must be root"));
        }
        require_positive_version("root", parsed.version)?;
        let mut keys = BTreeMap::new();
        for (keyid, key) in &parsed.keys {
            keys.insert(keyid.clone(), parse_ed25519_key(keyid, key)?);
        }
        let mut roles = BTreeMap::new();
        for name in ["root", "timestamp", "snapshot", "targets"] {
            let spec = parsed
                .roles
                .get(name)
                .ok_or_else(|| malformed("root", format!("missing role {name}")))?;
            let unique: BTreeSet<&String> = spec.keyids.iter().collect();
            if spec.threshold == 0 || unique.len() != spec.keyids.len() {
                return Err(malformed("root", format!("invalid {name} role")));
            }
            let mut role_keys = BTreeMap::new();
            for keyid in &spec.keyids {
                let key = keys
                    .get(keyid)
                    .ok_or_else(|| malformed("root", format!("{name} names unknown key")))?;
                role_keys.insert(keyid.clone(), *key);
            }
            if role_keys.len() < spec.threshold {
                return Err(malformed("root", format!("{name} threshold unreachable")));
            }
            roles.insert(
                name.to_owned(),
                TrustedRole {
                    keys: role_keys,
                    threshold: spec.threshold,
                },
            );
        }
        Ok(Self {
            version: parsed.version,
            expires_unix: parse_utc_timestamp("root", &parsed.expires)?,
            expires: parsed.expires,
            roles,
        })
    }

    fn verify_role(
        &self,
        role: &'static str,
        canonical: &[u8],
        signatures: &[SignatureEntry],
    ) -> TufResult<()> {
        let spec = self
            .roles
            .get(role)
            .ok_or_else(|| malformed(role, "role missing from trusted root"))?;
        let mut valid: BTreeSet<[u8; 32]> = BTreeSet::new();
        for entry in signatures {
            let Some(key) = spec.keys.get(&entry.keyid) else {
                continue;
            };
            let signature = hex::decode(&entry.sig)
                .ok()
                .and_then(|raw| Signature::from_slice(&raw).ok());
            if signature.is_some_and(|sig| key.verify_strict(canonical, &sig).is_ok()) {
                valid.insert(key.to_bytes());
            }
        }
        if valid.len() < spec.threshold {
            return Err(TufError::Threshold {
                role,
                valid: valid.len(),
                threshold: spec.threshold,
            });
        }
        Ok(())
    }
}

/// Walk `N+1.root.json … M.root.json` from `trusted` (TUF §5.3) and return
/// the final root after checking that it has not expired at `now_unix`.
///
/// # Errors
///
/// Returns [`TufError`] on any forged, skipped, replayed, or expired root.
pub fn update_root_chain(
    trusted: TrustedRoot,
    updates: &[&[u8]],
    now_unix: i64,
) -> TufResult<TrustedRoot> {
    if updates.len() > MAX_ROOT_ROTATIONS {
        return Err(TufError::TooManyRotations);
    }
    let mut current = trusted;
    for bytes in updates {
        let (envelope, canonical) = parse_envelope(bytes, "root")?;
        // Signed by the previous root first, so untrusted key material in the
        // candidate is never consulted before the old keys vouch for it.
        current.verify_role("root", &canonical, &envelope.signatures)?;
        let candidate = TrustedRoot::from_signed(&envelope.signed)?;
        candidate.verify_role("root", &canonical, &envelope.signatures)?;
        let expected = current
            .version
            .checked_add(1)
            .ok_or_else(|| malformed("root", "version overflow"))?;
        if candidate.version != expected {
            return Err(TufError::Version {
                role: "root",
                expected: expected.to_string(),
                found: candidate.version,
            });
        }
        current = candidate;
    }
    if now_unix >= current.expires_unix {
        let expires = current.expires;
        return Err(TufError::Expired {
            role: "root",
            expires,
        });
    }
    Ok(current)
}

/// Verified `timestamp.json` facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimestampInfo {
    /// Timestamp metadata version.
    pub version: u64,
    /// Snapshot version the timestamp commits to.
    pub snapshot_version: u64,
    /// Snapshot file length, when the timestamp lists it.
    pub snapshot_length: Option<u64>,
    /// Snapshot file SHA-256, when the timestamp lists `hashes`.
    pub snapshot_sha256: Option<[u8; 32]>,
}

/// Verify `timestamp.json` (TUF §5.4): threshold, no rollback below
/// `previous_version`, and not expired.
///
/// # Errors
///
/// Returns [`TufError`] on bad signatures, rollback, or freeze.
pub fn verify_timestamp(
    root: &TrustedRoot,
    bytes: &[u8],
    previous_version: Option<u64>,
    now_unix: i64,
) -> TufResult<TimestampInfo> {
    let signed = verify_versioned(root, "timestamp", bytes, previous_version, now_unix)?;
    let entry = signed
        .meta
        .get("snapshot.json")
        .ok_or_else(|| malformed("timestamp", "missing meta.snapshot.json"))?;
    let snapshot_version = entry
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("timestamp", "missing meta.snapshot.json.version"))?;
    // Present-but-malformed length or hashes fail closed.
    let snapshot_length = entry
        .get("length")
        .map(|length| {
            length
                .as_u64()
                .ok_or_else(|| malformed("timestamp", "invalid meta.snapshot.json.length"))
        })
        .transpose()?;
    let snapshot_sha256 = entry
        .get("hashes")
        .map(|hashes| {
            hashes
                .get("sha256")
                .and_then(Value::as_str)
                .and_then(|digest| hex::decode(digest).ok())
                .and_then(|raw| <[u8; 32]>::try_from(raw.as_slice()).ok())
                .ok_or_else(|| malformed("timestamp", "invalid meta.snapshot.json.hashes.sha256"))
        })
        .transpose()?;
    Ok(TimestampInfo {
        version: signed.version,
        snapshot_version,
        snapshot_length,
        snapshot_sha256,
    })
}

/// Verify `snapshot.json` (TUF §5.5) against a verified timestamp: the raw
/// `bytes` must match the timestamp's listed length and SHA-256 first.
///
/// # Errors
///
/// Returns [`TufError`] on a length/hash mismatch, bad signatures, version
/// mismatch, rollback, or freeze.
pub fn verify_snapshot(
    root: &TrustedRoot,
    bytes: &[u8],
    timestamp: &TimestampInfo,
    previous_version: Option<u64>,
    now_unix: i64,
) -> TufResult<u64> {
    if timestamp
        .snapshot_length
        .is_some_and(|length| u64::try_from(bytes.len()) != Ok(length))
    {
        return Err(malformed(
            "snapshot",
            "length does not match timestamp meta",
        ));
    }
    if timestamp
        .snapshot_sha256
        .is_some_and(|digest| <[u8; 32]>::from(Sha256::digest(bytes)) != digest)
    {
        return Err(malformed(
            "snapshot",
            "sha256 does not match timestamp meta",
        ));
    }
    let signed = verify_versioned(root, "snapshot", bytes, previous_version, now_unix)?;
    if signed.version != timestamp.snapshot_version {
        return Err(TufError::Version {
            role: "snapshot",
            expected: timestamp.snapshot_version.to_string(),
            found: signed.version,
        });
    }
    Ok(signed.version)
}

fn verify_versioned(
    root: &TrustedRoot,
    role: &'static str,
    bytes: &[u8],
    previous_version: Option<u64>,
    now_unix: i64,
) -> TufResult<VersionedSigned> {
    let (envelope, canonical) = parse_envelope(bytes, role)?;
    root.verify_role(role, &canonical, &envelope.signatures)?;
    let signed: VersionedSigned =
        serde_json::from_value(envelope.signed).map_err(|err| malformed(role, err.to_string()))?;
    if signed.kind != role {
        return Err(malformed(role, format!("_type must be {role}")));
    }
    require_positive_version(role, signed.version)?;
    if let Some(previous) = previous_version {
        if signed.version < previous {
            return Err(TufError::Version {
                role,
                expected: format!(">= {previous}"),
                found: signed.version,
            });
        }
    }
    if now_unix >= parse_utc_timestamp(role, &signed.expires)? {
        return Err(TufError::Expired {
            role,
            expires: signed.expires,
        });
    }
    Ok(signed)
}

/// TUF metadata versions start at 1.
fn require_positive_version(role: &'static str, version: u64) -> TufResult<()> {
    if version == 0 {
        return Err(TufError::Version {
            role,
            expected: ">= 1".into(),
            found: 0,
        });
    }
    Ok(())
}

fn parse_envelope(bytes: &[u8], role: &'static str) -> TufResult<(SignedEnvelope, Vec<u8>)> {
    let envelope: SignedEnvelope =
        serde_json::from_slice(bytes).map_err(|err| malformed(role, err.to_string()))?;
    let canonical = canonical_json(&envelope.signed).map_err(|detail| malformed(role, detail))?;
    Ok((envelope, canonical))
}

fn parse_ed25519_key(keyid: &str, key: &Value) -> TufResult<VerifyingKey> {
    let canonical = canonical_json(key).map_err(|detail| malformed("root", detail))?;
    if hex::encode(Sha256::digest(&canonical)) != keyid {
        return Err(malformed("root", "keyid is not sha256(canonical key)"));
    }
    let field = |name: &str| key.get(name).and_then(Value::as_str);
    if field("keytype") != Some("ed25519") || field("scheme") != Some("ed25519") {
        return Err(malformed("root", "only ed25519 keys are accepted"));
    }
    let public = key
        .get("keyval")
        .and_then(|keyval| keyval.get("public"))
        .and_then(Value::as_str)
        .and_then(|hex_key| hex::decode(hex_key).ok())
        .and_then(|raw| <[u8; 32]>::try_from(raw.as_slice()).ok())
        .ok_or_else(|| malformed("root", "invalid ed25519 public key"))?;
    VerifyingKey::from_bytes(&public).map_err(|_| malformed("root", "invalid ed25519 point"))
}

/// Serialize `value` as OLPC canonical JSON (sorted keys, no whitespace).
///
/// # Errors
///
/// Returns a message when `value` contains a non-integer number.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(flag) => out.extend_from_slice(if *flag { b"true" } else { b"false" }),
        Value::Number(number) => {
            if !(number.is_i64() || number.is_u64()) {
                return Err("canonical JSON forbids floating-point numbers".into());
            }
            out.extend_from_slice(number.to_string().as_bytes());
        }
        Value::String(text) => write_canonical_string(text, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical_string(key, out);
                out.push(b':');
                write_canonical(&map[key], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_canonical_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for byte in text.bytes() {
        if matches!(byte, b'"' | b'\\') {
            out.push(b'\\');
        }
        out.push(byte);
    }
    out.push(b'"');
}

/// Parse a strict `YYYY-MM-DDTHH:MM:SSZ` timestamp into Unix seconds.
fn parse_utc_timestamp(role: &'static str, raw: &str) -> TufResult<i64> {
    let bad = || malformed(role, format!("invalid expires '{raw}'"));
    let bytes = raw.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return Err(bad());
    }
    let field = |start: usize, len: usize| -> TufResult<i64> {
        let text = raw.get(start..start + len).ok_or_else(bad)?;
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        text.parse::<i64>().map_err(|_| bad())
    };
    let (year, month, day) = (field(0, 4)?, field(5, 2)?, field(8, 2)?);
    let (hour, minute, second) = (field(11, 2)?, field(14, 2)?, field(17, 2)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad()),
    };
    if !(1..=month_days).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return Err(bad());
    }
    // Howard Hinnant's days_from_civil.
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}
