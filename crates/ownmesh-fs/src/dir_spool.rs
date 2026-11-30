//! Bounded external sort and indexed snapshots for large directory listings.

use crate::{DirEntryInfo, FsError, FsResult};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_SPOOLS: usize = 32;
const TTL: Duration = Duration::from_secs(15 * 60);
const MAX_RECORD: usize = 32 * 1024;
const MAGIC: &[u8] = b"OWNMESH-DIR-2\n";

fn order(left: &DirEntryInfo, right: &DirEntryInfo) -> Ordering {
    (&left.name, &left.path).cmp(&(&right.name, &right.path))
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid directory spool record")
}

fn write_record(writer: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    let len = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    if bytes.len() > MAX_RECORD {
        return Err(invalid());
    }
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&Sha256::digest(&bytes))?;
    writer.write_all(&bytes)
}

fn read_record<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<T> {
    let mut len = [0; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_RECORD {
        return Err(invalid());
    }
    let mut digest = [0; 32];
    reader.read_exact(&mut digest)?;
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    if Sha256::digest(&bytes).as_slice() != digest {
        return Err(invalid());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

struct Run(BufReader<File>);

impl Run {
    fn next(&mut self) -> io::Result<Option<DirEntryInfo>> {
        if self.0.fill_buf()?.is_empty() {
            Ok(None)
        } else {
            read_record(&mut self.0).map(Some)
        }
    }
}

fn finish_run(writer: BufWriter<File>) -> io::Result<Run> {
    let mut file = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    file.rewind()?;
    Ok(Run(BufReader::new(file)))
}

fn merge(mut left: Run, mut right: Run, dir: &Path) -> io::Result<Run> {
    let mut out = BufWriter::new(tempfile::tempfile_in(dir)?);
    let (mut a, mut b) = (left.next()?, right.next()?);
    while let (Some(first), Some(second)) = (&a, &b) {
        if order(first, second).is_le() {
            write_record(&mut out, first)?;
            a = left.next()?;
        } else {
            write_record(&mut out, second)?;
            b = right.next()?;
        }
    }
    for (mut entry, mut run) in [(a, left), (b, right)] {
        while let Some(value) = entry {
            write_record(&mut out, &value)?;
            entry = run.next()?;
        }
    }
    finish_run(out)
}

#[derive(Default)]
pub(super) struct Sorter {
    dir: Option<PathBuf>,
    // Merge equal-size runs eagerly so tiny memory limits do not exhaust fds.
    runs: Vec<Option<Run>>,
}

impl Sorter {
    pub(super) fn spilled(&self) -> bool {
        self.dir.is_some()
    }

    pub(super) fn spill(&mut self, entries: &mut Vec<DirEntryInfo>) -> FsResult<()> {
        let first = self.dir.is_none();
        let dir = &*self.dir.get_or_insert_with(spool_directory);
        let error = |source| FsError::Io {
            path: Some(dir.clone()),
            source,
        };
        if first {
            ensure_directory(dir).map_err(error)?;
        }
        entries.sort_by(order);
        let mut out = BufWriter::new(tempfile::tempfile_in(dir).map_err(error)?);
        for entry in entries.drain(..) {
            write_record(&mut out, &entry).map_err(error)?;
        }
        let mut run = finish_run(out).map_err(error)?;
        for slot in &mut self.runs {
            if let Some(prior) = slot.take() {
                run = merge(prior, run, dir).map_err(error)?;
            } else {
                *slot = Some(run);
                return Ok(());
            }
        }
        self.runs.push(Some(run));
        Ok(())
    }

    pub(super) fn persist(
        self,
        root: &Path,
        recursive: bool,
        restricted: bool,
        count: usize,
    ) -> FsResult<String> {
        let dir = self.dir.ok_or(FsError::EntryLimit)?;
        let error = |source| FsError::Io {
            path: Some(dir.clone()),
            source,
        };
        let mut runs = self.runs.into_iter().flatten();
        let mut run = runs.next().ok_or(FsError::EntryLimit)?;
        for next in runs {
            run = merge(next, run, &dir).map_err(error)?;
        }
        let header = Header {
            root: root_key(root),
            recursive,
            restricted,
            count,
            created: now(),
        };
        cleanup(&dir);
        let mut tmp = tempfile::Builder::new()
            .suffix(".tmp")
            .tempfile_in(&dir)
            .map_err(error)?;
        let id =
            hex::encode(Sha256::digest(tmp.path().as_os_str().as_encoded_bytes()))[..32].to_owned();
        let mut out = BufWriter::new(tmp.as_file_mut());
        out.write_all(MAGIC).map_err(error)?;
        write_record(&mut out, &header).map_err(error)?;
        // Index holds relative record offsets followed by the sorted run itself.
        // Read record lengths only; no extra parsing or entry-sized clone.
        for _ in 0..count {
            let offset = run.0.stream_position().map_err(error)?;
            out.write_all(&offset.to_le_bytes()).map_err(error)?;
            let mut len = [0; 4];
            run.0.read_exact(&mut len).map_err(error)?;
            run.0
                .seek_relative(i64::from(u32::from_le_bytes(len)) + 32)
                .map_err(error)?;
        }
        let records_len = run.0.stream_position().map_err(error)?;
        if out
            .stream_position()
            .map_err(error)?
            .saturating_add(records_len)
            > MAX_BYTES as u64
        {
            return Err(FsError::EntryLimit);
        }
        run.0.rewind().map_err(error)?;
        io::copy(&mut run.0, &mut out).map_err(error)?;
        out.flush().map_err(error)?;
        drop(out);
        tmp.persist_noclobber(spool_path(&dir, &id))
            .map_err(|err| error(err.error))?;
        Ok(id)
    }
}

#[derive(Serialize, Deserialize)]
struct Header {
    root: String,
    recursive: bool,
    restricted: bool,
    count: usize,
    created: u64,
}

fn root_key(root: &Path) -> String {
    hex::encode(Sha256::digest(root.as_os_str().as_encoded_bytes()))
}

fn now() -> u64 {
    UNIX_EPOCH.elapsed().unwrap_or_default().as_secs()
}

fn spool_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.idx"))
}

pub(super) struct Snapshot {
    file: BufReader<File>,
    index_start: u64,
    records_start: u64,
    file_size: u64,
    pub(super) len: usize,
}

impl Snapshot {
    pub(super) fn open(id: &str, root: &Path, recursive: bool, restricted: bool) -> FsResult<Self> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(FsError::InvalidPath(
                "invalid directory list spool id".into(),
            ));
        }
        let path = spool_path(&spool_directory(), id);
        let error = |source| FsError::Io {
            path: Some(path.clone()),
            source,
        };
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(
                windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
            );
        }
        let file = options.open(&path).map_err(error)?;
        let meta = file.metadata().map_err(error)?;
        if !meta.is_file()
            || crate::custody::is_reparse_or_symlink(&meta)
            || meta.len() > MAX_BYTES as u64
        {
            return Err(FsError::InvalidPath("invalid directory list spool".into()));
        }
        let mut file = BufReader::new(file);
        let mut magic = [0; MAGIC.len()];
        file.read_exact(&mut magic).map_err(error)?;
        if magic != MAGIC {
            return Err(error(invalid()));
        }
        let header: Header = read_record(&mut file).map_err(error)?;
        if now().saturating_sub(header.created) > TTL.as_secs() {
            return Err(FsError::NotFound(path));
        }
        if header.root != root_key(root)
            || header.recursive != recursive
            || header.restricted != restricted
        {
            return Err(FsError::InvalidPath(
                "directory list cursor does not match request identity".into(),
            ));
        }
        let index_start = file.stream_position().map_err(error)?;
        let records_start = index_start.saturating_add((header.count as u64).saturating_mul(8));
        if records_start >= meta.len() {
            return Err(error(invalid()));
        }
        Ok(Self {
            file,
            index_start,
            records_start,
            file_size: meta.len(),
            len: header.count,
        })
    }

    fn seek_record(&mut self, index: usize) -> io::Result<()> {
        self.file
            .seek(SeekFrom::Start(self.index_start + (index as u64) * 8))?;
        let mut relative = [0; 8];
        self.file.read_exact(&mut relative)?;
        let offset = self
            .records_start
            .saturating_add(u64::from_le_bytes(relative));
        if offset >= self.file_size {
            return Err(invalid());
        }
        self.file.seek(SeekFrom::Start(offset))?;
        Ok(())
    }

    pub(super) fn start_after(&mut self, after: Option<&(String, String)>) -> io::Result<usize> {
        let mut start = 0;
        let mut end = self.len;
        if let Some((name, path)) = after {
            while start < end {
                let mid = start + (end - start) / 2;
                self.seek_record(mid)?;
                let entry = self.next()?;
                if (&entry.name, &entry.path) <= (name, path) {
                    start = mid + 1;
                } else {
                    end = mid;
                }
            }
        }
        if start < self.len {
            self.seek_record(start)?;
        }
        Ok(start)
    }

    pub(super) fn next(&mut self) -> io::Result<DirEntryInfo> {
        read_record(&mut self.file)
    }
}

fn spool_directory() -> PathBuf {
    let base = std::env::var_os("OWNMESH_STATE_DIR")
        .map(PathBuf::from)
        .or_else(default_state_dir);
    base.unwrap_or_else(|| {
        let user = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| format!("pid-{}", std::process::id()));
        std::env::temp_dir()
            .join(format!("ownmesh-{user}"))
            .join("state")
    })
    .join("dir-list-spool")
}

#[cfg(windows)]
fn default_state_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| PathBuf::from(base).join("OwnMesh/state"))
}

#[cfg(not(windows))]
fn default_state_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|base| PathBuf::from(base).join(".local/state/OwnMesh"))
        })
        .map(|base| base.join("state"))
}

fn ensure_directory(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || crate::custody::is_reparse_or_symlink(&meta) {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory spool is not private",
            ));
        }
    }
    Ok(())
}

fn cleanup(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut live = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .extension()
            .is_none_or(|ext| ext != "idx" && ext != "json" && ext != "tmp")
        {
            continue;
        }
        let Ok(modified) = fs::symlink_metadata(&path).and_then(|meta| meta.modified()) else {
            continue;
        };
        if SystemTime::now()
            .duration_since(modified)
            .is_ok_and(|age| age > TTL)
        {
            let _ = fs::remove_file(path);
        } else if path.extension().is_some_and(|ext| ext == "idx") {
            live.push((modified, path));
        }
    }
    live.sort_unstable_by(|a, b| b.cmp(a));
    for (_, path) in live.into_iter().skip(MAX_SPOOLS - 1) {
        let _ = fs::remove_file(path);
    }
}
