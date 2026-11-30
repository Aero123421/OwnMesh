//! Hash-chained JSONL audit writer with size-based rotation.
//!
//! Each line is one [`AuditRecord`]:
//! `{"seq":N,"ts_ms":T,"prev":"<hex>","event":"<json text>","hash":"<hex>"}`.
//! `hash = SHA-256("ownmesh-audit-v1\n{seq}\n{ts_ms}\n{prev}\n{event}")` and
//! `prev` is the previous record's `hash` ([`AUDIT_GENESIS_HASH`] for seq 1).
//! The event is stored as its exact JSON text, so verification hashes the bytes
//! that were written instead of a re-serialization (floats need not round-trip).
//!
//! Rotation keeps at most [`AUDIT_MAX_FILES`] files of about
//! [`AUDIT_MAX_FILE_BYTES`] each: `audit.jsonl` (active), then `audit.jsonl.1`
//! (newest rotated) through `audit.jsonl.4` (oldest). The chain continues across
//! files. Once the oldest file is pruned, verification anchors on the first
//! surviving record and reports `anchored_at_genesis = false`.
//!
//! The writer assumes it is the only writer of the file.

use crate::sha256::sha256_hex;
use crate::{LogError, LogResult};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Rotate once the active file would exceed this many bytes (10 MiB).
pub const AUDIT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Files kept in total: the active file plus `AUDIT_MAX_FILES - 1` rotated ones.
pub const AUDIT_MAX_FILES: usize = 5;
/// `prev` of the first record in a chain.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Rotated-file suffixes scanned during verification. Gaps inside this range
/// are found by the seq/prev continuity check.
const MAX_SCANNED_ROTATIONS: usize = 64;
const HASH_DOMAIN: &str = "ownmesh-audit-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditRecord {
    seq: u64,
    ts_ms: u64,
    prev: String,
    event: String,
    hash: String,
}

impl AuditRecord {
    fn expected_hash(&self) -> String {
        record_hash(self.seq, self.ts_ms, &self.prev, &self.event)
    }
}

fn record_hash(seq: u64, ts_ms: u64, prev: &str, event: &str) -> String {
    sha256_hex(format!("{HASH_DOMAIN}\n{seq}\n{ts_ms}\n{prev}\n{event}").as_bytes())
}

/// Result of one [`AuditChainWriter::append`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAppend {
    pub seq: u64,
    pub hash: String,
}

/// Summary of a successful [`verify_audit_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChainReport {
    /// Records verified across all files.
    pub records: u64,
    /// Files that were read (active plus rotated).
    pub files: usize,
    /// `seq` of the first surviving record (0 when the chain is empty).
    pub first_seq: u64,
    /// `seq` of the last record (0 when the chain is empty).
    pub last_seq: u64,
    /// Hash of the last record ([`AUDIT_GENESIS_HASH`] when empty).
    pub last_hash: String,
    /// True when the chain starts at seq 1 with the genesis `prev`; false when
    /// the oldest records were rotated away.
    pub anchored_at_genesis: bool,
}

/// Append-only, hash-chained audit log writer.
#[derive(Debug)]
pub struct AuditChainWriter {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    seq: u64,
    last_hash: String,
    max_file_bytes: u64,
    max_files: usize,
}

impl AuditChainWriter {
    /// Open (or create) the chain at `path` with the default rotation limits.
    pub fn open(path: impl Into<PathBuf>) -> LogResult<Self> {
        Self::open_with_limits(path, AUDIT_MAX_FILE_BYTES, AUDIT_MAX_FILES)
    }

    /// Open with explicit limits. The last record (in the active file, or the
    /// newest rotated file when the active one is empty) must verify, so a
    /// corrupt or truncated tail fails closed instead of starting a new chain.
    pub fn open_with_limits(
        path: impl Into<PathBuf>,
        max_file_bytes: u64,
        max_files: usize,
    ) -> LogResult<Self> {
        if max_file_bytes == 0 || max_files == 0 {
            return Err(LogError::InvalidArgument(
                "audit rotation limits must be non-zero".into(),
            ));
        }
        let path = path.into();
        let file = open_append(&path)?;
        let size = file.metadata()?.len();
        let tail = match last_record(&path)? {
            Some(record) => Some(record),
            None => last_record(&rotated_path(&path, 1))?,
        };
        let (seq, last_hash) =
            tail.map_or_else(|| (0, AUDIT_GENESIS_HASH.to_string()), |r| (r.seq, r.hash));
        Ok(Self {
            path,
            file: Some(file),
            size,
            seq,
            last_hash,
            max_file_bytes,
            max_files,
        })
    }

    /// `seq` of the last written record (0 for an empty chain).
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Hash of the last written record.
    #[must_use]
    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    /// Serialize `event`, chain it, and durably append it (`fsync` per record).
    pub fn append<T: Serialize + ?Sized>(&mut self, event: &T) -> LogResult<AuditAppend> {
        let event = serde_json::to_string(event)
            .map_err(|e| LogError::AuditChain(format!("serialize event: {e}")))?;
        let seq = self.seq + 1;
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let hash = record_hash(seq, ts_ms, &self.last_hash, &event);
        let record = AuditRecord {
            seq,
            ts_ms,
            prev: self.last_hash.clone(),
            event,
            hash,
        };
        let mut line = serde_json::to_string(&record)
            .map_err(|e| LogError::AuditChain(format!("serialize record: {e}")))?;
        line.push('\n');
        let len = line.len() as u64;
        if len > self.max_file_bytes {
            return Err(LogError::AuditChain(format!(
                "record of {len} bytes exceeds the {}-byte file limit",
                self.max_file_bytes
            )));
        }
        if self.size > 0 && self.size + len > self.max_file_bytes {
            self.rotate()?;
        }
        if self.file.is_none() {
            let reopened = open_append(&self.path)?;
            self.size = reopened.metadata()?.len();
            self.file = Some(reopened);
        }
        let file = self.file.as_mut().expect("audit file open after guard");
        file.write_all(line.as_bytes())?;
        file.sync_data()?;
        self.size += len;
        self.seq = seq;
        self.last_hash.clone_from(&record.hash);
        Ok(AuditAppend {
            seq,
            hash: record.hash,
        })
    }

    /// Shift `path.N` → `path.N+1` (dropping the oldest), `path` → `path.1`,
    /// then start a fresh active file.
    fn rotate(&mut self) -> LogResult<()> {
        // Drop the active handle before removing or renaming so Windows never
        // hits STATUS_DELETE_PENDING / sharing violations and a partial error
        // can never leave `self.file` attached to a rotated `.1` file.
        self.file = None;
        self.size = 0;
        let rotated = self.max_files - 1;
        if rotated == 0 {
            remove_if_exists(&self.path)?;
        } else {
            remove_if_exists(&rotated_path(&self.path, rotated))?;
            for n in (1..rotated).rev() {
                let from = rotated_path(&self.path, n);
                if from.exists() {
                    std::fs::rename(&from, rotated_path(&self.path, n + 1))?;
                }
            }
            if self.path.exists() {
                std::fs::rename(&self.path, rotated_path(&self.path, 1))?;
            }
        }
        self.file = Some(open_append(&self.path)?);
        Ok(())
    }
}

/// Verify every record in the active file and its rotated predecessors.
///
/// Checks, oldest to newest: each line parses, each `hash` matches its
/// contents, `seq` increases by exactly 1, and each `prev` equals the previous
/// record's `hash`. A chain starting at seq 1 must start from the genesis hash.
/// A missing middle file, an edited, inserted, removed, or reordered line, or
/// a partial last line fails with [`LogError::AuditChain`].
pub fn verify_audit_chain(path: impl AsRef<Path>) -> LogResult<AuditChainReport> {
    let path = path.as_ref();
    let mut files: Vec<PathBuf> = (1..=MAX_SCANNED_ROTATIONS)
        .rev()
        .map(|n| rotated_path(path, n))
        .filter(|p| p.exists())
        .collect();
    if path.exists() {
        files.push(path.to_path_buf());
    }
    let mut report = AuditChainReport {
        records: 0,
        files: files.len(),
        first_seq: 0,
        last_seq: 0,
        last_hash: AUDIT_GENESIS_HASH.to_string(),
        anchored_at_genesis: true,
    };
    for file in &files {
        for (line_no, record) in read_records(file)?.into_iter().enumerate() {
            let at = || format!("{}:{}", file.display(), line_no + 1);
            if record.expected_hash() != record.hash {
                return Err(LogError::AuditChain(format!("{}: hash mismatch", at())));
            }
            if report.records == 0 {
                report.first_seq = record.seq;
                report.anchored_at_genesis = record.seq == 1;
                if record.seq == 1 && record.prev != AUDIT_GENESIS_HASH {
                    return Err(LogError::AuditChain(format!(
                        "{}: seq 1 must start from the genesis hash",
                        at()
                    )));
                }
                if record.seq == 0 || !is_hex_digest(&record.prev) {
                    return Err(LogError::AuditChain(format!("{}: invalid anchor", at())));
                }
            } else if record.seq != report.last_seq + 1 || record.prev != report.last_hash {
                return Err(LogError::AuditChain(format!(
                    "{}: chain broken (expected seq {} after {})",
                    at(),
                    report.last_seq + 1,
                    report.last_hash
                )));
            }
            report.records += 1;
            report.last_seq = record.seq;
            report.last_hash = record.hash;
        }
    }
    Ok(report)
}

fn is_hex_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn rotated_path(path: &Path, n: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

fn remove_if_exists(path: &Path) -> LogResult<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn open_append(path: &Path) -> LogResult<File> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(LogError::InvalidArgument(format!(
                "refusing to follow audit log symlink {}",
                path.display()
            )));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(LogError::InvalidArgument(format!(
                    "refusing to follow audit log reparse point {}",
                    path.display()
                )));
            }
        }
    }
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        let nofollow = if cfg!(all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            )
        )) {
            0o100_000
        } else if cfg!(target_os = "linux") {
            0o400_000
        } else if cfg!(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
        )) {
            0x100
        } else {
            0
        };
        if nofollow != 0 {
            options.custom_flags(nofollow);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(LogError::InvalidArgument(format!(
            "audit log {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(LogError::InvalidArgument(format!(
                "refusing to follow audit log reparse point {}",
                path.display()
            )));
        }
    }
    Ok(file)
}

/// Parse every line of `path`. A missing file has no records; a final line
/// without `\n` is a torn write and fails closed.
fn read_records(path: &Path) -> LogResult<Vec<AuditRecord>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    // Rotation keeps files near the limit; the extra headroom only exists so a
    // hostile multi-gigabyte file cannot exhaust memory.
    let mut reader = BufReader::new(file.take(AUDIT_MAX_FILE_BYTES.saturating_mul(4)));
    let mut records = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let Some(body) = line.strip_suffix('\n') else {
            return Err(LogError::AuditChain(format!(
                "{}: partial last record (torn write or oversized file)",
                path.display()
            )));
        };
        let record: AuditRecord = serde_json::from_str(body).map_err(|e| {
            LogError::AuditChain(format!(
                "{}:{}: malformed record: {e}",
                path.display(),
                records.len() + 1
            ))
        })?;
        records.push(record);
    }
    Ok(records)
}

/// The last record of `path`, which must hash correctly.
fn last_record(path: &Path) -> LogResult<Option<AuditRecord>> {
    let Some(record) = read_records(path)?.pop() else {
        return Ok(None);
    };
    if record.expected_hash() != record.hash {
        return Err(LogError::AuditChain(format!(
            "{}: last record does not verify; refusing to extend the chain",
            path.display()
        )));
    }
    Ok(Some(record))
}

#[cfg(test)]
#[path = "audit_chain_tests.rs"]
mod tests;
