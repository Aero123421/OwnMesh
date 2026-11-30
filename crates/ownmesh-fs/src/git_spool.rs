//! Bounded, process-local diff snapshots. A fresh request always runs Git.

use crate::{FsError, FsResult};
use std::collections::{hash_map::RandomState, VecDeque};
use std::hash::BuildHasher;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Fit the snapshot ID and line offset in a JSON-safe 53-bit integer.
const OFFSET_BITS: u32 = 22;
const OFFSET_MASK: u64 = (1 << OFFSET_BITS) - 1;
const ID_MASK: u64 = (1 << 31) - 1;
const MAX_SNAPSHOTS: usize = 4;
const TTL: Duration = Duration::from_secs(15 * 60);

#[derive(PartialEq, Eq)]
pub(super) struct Request {
    pub workspace: PathBuf,
    pub restricted: bool,
    pub repo: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub staged: bool,
    pub pathspec: Option<String>,
    pub max_bytes: usize,
}

pub(super) struct Snapshot {
    text: String,
    offsets: Vec<u32>,
    pub truncated: bool,
}

impl Snapshot {
    pub(super) fn new(raw: &[u8], truncated: bool) -> Self {
        let raw = if truncated && !raw.ends_with(b"\n") {
            raw.iter()
                .rposition(|&b| b == b'\n')
                .map_or(&[][..], |last| &raw[..=last])
        } else {
            raw
        };
        let text = String::from_utf8_lossy(raw).into_owned();
        let mut offsets = vec![0];
        let mut offset = 0;
        for line in text.split_inclusive('\n') {
            offset += line.len();
            // The input is capped at 2 MiB (at most 6 MiB after UTF-8 repair).
            offsets.push(u32::try_from(offset).unwrap_or(u32::MAX));
        }
        Self {
            text,
            offsets,
            truncated,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.offsets.len() - 1
    }

    pub(super) fn lines(&self, start: usize, end: usize) -> Vec<String> {
        self.offsets[start..=end]
            .windows(2)
            .map(|pair| {
                let raw = &self.text[pair[0] as usize..pair[1] as usize];
                let line = raw
                    .strip_suffix('\n')
                    .map_or(raw, |line| line.strip_suffix('\r').unwrap_or(line));
                line.to_owned()
            })
            .collect()
    }
}

struct Cached {
    id: u64,
    request: Request,
    snapshot: Arc<Snapshot>,
    created: Instant,
}

static CACHE: Mutex<VecDeque<Cached>> = Mutex::new(VecDeque::new());

fn invalid_cursor() -> FsError {
    FsError::InvalidPath("invalid or expired Git diff cursor; restart without a cursor".into())
}

pub(super) fn load(cursor: u64, request: &Request) -> FsResult<(u64, usize, Arc<Snapshot>)> {
    let id = cursor >> OFFSET_BITS;
    let start = usize::try_from(cursor & OFFSET_MASK).map_err(|_| invalid_cursor())?;
    let mut cache = CACHE.lock().map_err(|_| invalid_cursor())?;
    cache.retain(|entry| entry.created.elapsed() < TTL);
    let position = cache.iter().position(|entry| {
        entry.id == id && entry.request == *request && start <= entry.snapshot.len()
    });
    let entry = position
        .and_then(|i| cache.remove(i))
        .ok_or_else(invalid_cursor)?;
    let snapshot = Arc::clone(&entry.snapshot);
    cache.push_back(entry);
    Ok((id, start, snapshot))
}

pub(super) fn save(request: Request, snapshot: Arc<Snapshot>) -> FsResult<u64> {
    let mut cache = CACHE.lock().map_err(|_| invalid_cursor())?;
    cache.retain(|entry| entry.created.elapsed() < TTL);
    let id = loop {
        let id = RandomState::new().hash_one(0_u8) & ID_MASK;
        if id != 0 && !cache.iter().any(|entry| entry.id == id) {
            break id;
        }
    };
    while cache.len() >= MAX_SNAPSHOTS {
        cache.pop_front();
    }
    cache.push_back(Cached {
        id,
        request,
        snapshot,
        created: Instant::now(),
    });
    Ok(id)
}

pub(super) fn cursor(id: u64, offset: usize) -> u64 {
    (id << OFFSET_BITS)
        | u64::try_from(offset)
            .unwrap_or(OFFSET_MASK)
            .min(OFFSET_MASK)
}
