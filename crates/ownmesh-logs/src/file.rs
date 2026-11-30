//! File-backed log provider (exact byte-offset cursor with rotation detection).
//!
//! The cursor `offset` packs a 13-bit file-identity fingerprint above a 40-bit
//! byte offset, so it stays an opaque integer below 2^53 (JSON-safe) and a
//! stateless caller can still detect rotation:
//!
//! - the path now names a different file (Unix `dev`/`ino` fingerprint
//!   changed) → [`LogError::InvalidCursor`];
//! - the file is shorter than the cursor (truncated) → [`LogError::InvalidCursor`].
//!
//! Windows has no stable file id in std, so only truncation is detected there
//! (fingerprint 0 = "identity unknown").
//!
//! Opening never follows a final-component symlink or blocks on a FIFO
//! (`O_NOFOLLOW | O_NONBLOCK`, then `is_file()` on the open handle).

use crate::{
    check_cursor, log_line, page_limit, LogCursor, LogError, LogPage, LogProvider, LogResult,
};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Longest line returned; the rest of the line is skipped (cursor stays exact).
pub(crate) const MAX_LINE_BYTES: usize = 64 * 1024;
/// Most line bytes returned in one page; the page ends early past this.
pub(crate) const MAX_PAGE_BYTES: usize = 1024 * 1024;
const TRUNCATED_MARKER: &str = " [truncated]";

const OFFSET_BITS: u32 = 40;
const MAX_BYTE_OFFSET: u64 = (1 << OFFSET_BITS) - 1;
/// Fingerprints are `1..=FINGERPRINT_MAX`, so they fit 13 bits and are never 0.
const FINGERPRINT_MAX: u64 = (1 << 13) - 1;

/// Simple rotating-friendly file tail provider.
#[derive(Debug, Clone)]
pub struct FileLogProvider {
    id: String,
    path: PathBuf,
}

impl FileLogProvider {
    #[must_use]
    pub fn new(id: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            id: id.into(),
            path: path.into(),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl LogProvider for FileLogProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn query(&self, cursor: Option<&LogCursor>, limit: usize) -> LogResult<LogPage> {
        let (cursor_fingerprint, start) = unpack_cursor(check_cursor(&self.id, cursor)?)?;
        let limit = page_limit(limit)?;
        let file = match open_regular(&self.path) {
            Ok(file) => file,
            Err(LogError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(empty_page());
            }
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        let fingerprint = identity_fingerprint(&meta);
        if cursor_fingerprint != 0 && fingerprint != 0 && cursor_fingerprint != fingerprint {
            return Err(LogError::InvalidCursor(
                "log file was rotated; restart without a cursor".into(),
            ));
        }
        if start > meta.len() {
            return Err(LogError::InvalidCursor(
                "log file was truncated; restart without a cursor".into(),
            ));
        }

        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(start))?;
        let mut lines = Vec::new();
        let mut offset = start;
        let mut page_bytes = 0usize;
        let mut line_no = 0u64;
        while lines.len() < limit && page_bytes < MAX_PAGE_BYTES {
            let Some(line) = read_line_capped(&mut reader)? else {
                break;
            };
            offset = offset.saturating_add(line.consumed);
            if offset > MAX_BYTE_OFFSET {
                return Err(LogError::Backend(
                    "log file is larger than the 1 TiB cursor range".into(),
                ));
            }
            page_bytes += line.text.len();
            line_no += 1;
            lines.push(log_line(
                &self.id,
                line_no,
                &line.text,
                pack_cursor(fingerprint, offset),
            ));
        }
        let exhausted = reader.fill_buf()?.is_empty();
        let next_cursor = lines.last().map(|l| l.cursor_after.clone());
        Ok(LogPage {
            lines,
            next_cursor,
            exhausted,
        })
    }
}

fn empty_page() -> LogPage {
    LogPage {
        lines: vec![],
        next_cursor: None,
        exhausted: true,
    }
}

fn pack_cursor(fingerprint: u64, byte_offset: u64) -> u64 {
    (fingerprint << OFFSET_BITS) | byte_offset
}

fn unpack_cursor(raw: u64) -> LogResult<(u64, u64)> {
    let fingerprint = raw >> OFFSET_BITS;
    if fingerprint > FINGERPRINT_MAX {
        return Err(LogError::InvalidCursor("file cursor out of range".into()));
    }
    Ok((fingerprint, raw & MAX_BYTE_OFFSET))
}

#[cfg(unix)]
fn identity_fingerprint(meta: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    // FNV-1a over (dev, ino), folded into 1..=FINGERPRINT_MAX.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in meta
        .dev()
        .to_le_bytes()
        .into_iter()
        .chain(meta.ino().to_le_bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash % FINGERPRINT_MAX + 1
}

#[cfg(not(unix))]
fn identity_fingerprint(_meta: &Metadata) -> u64 {
    0
}

/// `O_NOFOLLOW | O_NONBLOCK` for the target. std does not expose libc
/// constants and the crate takes no FFI dependency; `nofollow_and_fifo_are_refused`
/// proves the values on every host that runs the tests.
#[cfg(unix)]
const fn nofollow_nonblock_flags() -> i32 {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        if cfg!(any(target_arch = "mips", target_arch = "mips64")) {
            0x2_0000 | 0x80
        } else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
            0x2_0000 | 0x4000
        } else if cfg!(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )) {
            0o100_000 | 0o4000
        } else {
            0o400_000 | 0o4000
        }
    } else if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )) {
        0x100 | 0x4
    } else {
        // Unknown Unix: the lstat and is_file checks below still apply.
        0
    }
}

/// Open `path` read-only, refusing symlinks, FIFOs, devices, and directories.
fn open_regular(path: &Path) -> LogResult<File> {
    let pre_meta = std::fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() {
        return Err(LogError::InvalidArgument(format!(
            "refusing to follow symlink {}",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if pre_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(LogError::InvalidArgument(format!(
                "refusing to follow reparse point {}",
                path.display()
            )));
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nofollow_nonblock_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let post_meta = file.metadata()?;
    if !post_meta.is_file() {
        return Err(LogError::InvalidArgument(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if post_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(LogError::InvalidArgument(format!(
                "refusing to follow reparse point {}",
                path.display()
            )));
        }
    }
    Ok(file)
}

struct RawLine {
    text: String,
    /// Exact bytes consumed, including the line terminator.
    consumed: u64,
}

/// Read one `\n`-terminated line, keeping at most [`MAX_LINE_BYTES`] of it.
/// A trailing `\r` (CRLF) is dropped from the text but counted in `consumed`.
fn read_line_capped(reader: &mut impl BufRead) -> std::io::Result<Option<RawLine>> {
    let mut kept = Vec::new();
    let mut consumed = 0u64;
    let mut truncated = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let (chunk_len, ends_line) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        let room = MAX_LINE_BYTES.saturating_sub(kept.len());
        truncated |= chunk_len > room;
        kept.extend_from_slice(&buf[..chunk_len.min(room)]);
        reader.consume(chunk_len);
        consumed += chunk_len as u64;
        if ends_line {
            break;
        }
    }
    if consumed == 0 {
        return Ok(None);
    }
    if kept.last() == Some(&b'\n') {
        kept.pop();
        if kept.last() == Some(&b'\r') {
            kept.pop();
        }
    }
    let mut text = String::from_utf8_lossy(&kept).into_owned();
    if truncated {
        text.push_str(TRUNCATED_MARKER);
    }
    Ok(Some(RawLine { text, consumed }))
}

#[cfg(test)]
#[path = "file_tests.rs"]
mod tests;
