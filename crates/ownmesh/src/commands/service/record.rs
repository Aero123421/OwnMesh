//! Persisted user-service install record under `state_dir/service/`.

use ownmesh_config::OwnMeshPaths;
use ownmesh_persist::write_atomically;
use serde::Serialize;
use std::fs;
use std::path::PathBuf;

/// Bump whenever a descriptor renderer changes in a behaviorally relevant way.
/// A record written by an older version is drift: existing installations are
/// migrated instead of being reported as idempotently current (#153).
pub const DESCRIPTOR_SCHEMA_VERSION: u32 = 2;

/// Persisted install record under the user state directory (not secrets).
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct UserServiceRecord {
    pub schema_version: u32,
    pub installed: bool,
    pub platform: String,
    pub executable: String,
    pub unit_path: Option<String>,
    pub installed_at_unix: i64,
    pub label: String,
    /// Descriptor renderer generation this install was produced by.
    /// Absent in records written before #153; treated as drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_version: Option<u32>,
    /// SHA-256 of the generated descriptor body, so a changed renderer or a
    /// changed bound path is detectable without re-reading the OS descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_digest: Option<String>,
}

/// Digest of a rendered descriptor body, line-ending normalized.
#[must_use]
pub fn descriptor_digest(body: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(body.replace("\r\n", "\n").as_bytes());
    hasher
        .finalize()
        .iter()
        .fold(String::new(), |mut acc, byte| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{byte:02x}");
            acc
        })
}

impl UserServiceRecord {
    fn record_path(paths: &OwnMeshPaths) -> PathBuf {
        paths.state_dir.join("service").join("user-service.json")
    }
}

/// Write install record atomically under state_dir/service/.
pub fn write_service_record(
    paths: &OwnMeshPaths,
    record: &UserServiceRecord,
) -> Result<(), String> {
    let path = UserServiceRecord::record_path(paths);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create service state dir: {e}"))?;
    }
    let bytes = serde_json::to_vec_pretty(record).map_err(|e| e.to_string())?;
    write_atomically(&path, &bytes).map_err(|e| format!("write service record: {e}"))
}

/// Read install record if present.
pub fn read_service_record(paths: &OwnMeshPaths) -> Option<UserServiceRecord> {
    let path = UserServiceRecord::record_path(paths);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Remove install record (idempotent).
pub fn remove_service_record(paths: &OwnMeshPaths) -> Result<(), String> {
    let path = UserServiceRecord::record_path(paths);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove service record: {e}")),
    }
}
