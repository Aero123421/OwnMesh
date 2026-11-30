use super::LIVE_OUTPUT_RING_BYTES;
use std::collections::VecDeque;

pub(super) struct ByteRing {
    buf: VecDeque<u8>,
    carry: Vec<u8>,
    /// Oldest bytes were dropped under backpressure.
    pub truncated: bool,
    pub exited: bool,
    /// A forced EOF seals the ring against late reads from orphaned writers.
    pub sealed: bool,
    pub exit_code: Option<u32>,
}

impl ByteRing {
    pub fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            carry: Vec::new(),
            truncated: false,
            exited: false,
            sealed: false,
            exit_code: None,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        if self.sealed {
            self.truncated |= !chunk.is_empty();
            return;
        }
        let skip = chunk.len().saturating_sub(LIVE_OUTPUT_RING_BYTES);
        let chunk = &chunk[skip..];
        let evict = (self.buf.len() + chunk.len()).saturating_sub(LIVE_OUTPUT_RING_BYTES);
        if skip != 0 || evict != 0 {
            self.buf.drain(..evict);
            self.carry.clear(); // Do not join bytes across a gap.
            self.truncated = true;
        }
        self.buf.extend(chunk);
    }

    fn take(&mut self, max_bytes: usize) -> (Vec<u8>, bool, usize) {
        let take = max_bytes.min(self.buf.len());
        let (first, second) = self.buf.as_slices();
        let split = take.min(first.len());
        let mut out = Vec::with_capacity(take);
        out.extend_from_slice(&first[..split]);
        out.extend_from_slice(&second[..take - split]);
        self.buf.drain(..take);
        let truncated = self.truncated;
        if self.buf.is_empty() {
            self.truncated = false;
        }
        (out, truncated, self.buf.len())
    }

    pub fn drain(&mut self, max_bytes: usize) -> (Vec<u8>, bool, usize) {
        self.carry.clear();
        self.take(max_bytes)
    }

    pub fn drain_text(&mut self, max_bytes: usize) -> (String, bool, usize) {
        let (mut bytes, truncated, remaining) = self.take(max_bytes);
        if !self.carry.is_empty() {
            self.carry.append(&mut bytes);
            bytes = std::mem::take(&mut self.carry);
        }
        let text = String::from_utf8(bytes).unwrap_or_else(|error| {
            let mut bytes = error.into_bytes();
            if !self.exited || remaining != 0 {
                // Preserve only an incomplete trailing code point (at most
                // three bytes). Malformed bytes still get lossy replacement.
                if let Some(last) = bytes.utf8_chunks().last() {
                    let suffix = last.invalid();
                    if std::str::from_utf8(suffix).is_err_and(|err| err.error_len().is_none()) {
                        self.carry.extend_from_slice(suffix);
                        bytes.truncate(bytes.len() - suffix.len());
                    }
                }
            }
            String::from_utf8_lossy(&bytes).into_owned()
        });
        (text, truncated, remaining)
    }

    pub fn remaining(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_carries_partial_code_points_until_next_drain_or_eof() {
        let mut ring = ByteRing::new();
        ring.push("a💡界".as_bytes());
        assert_eq!(ring.drain_text(3).0, "a");
        assert_eq!(ring.drain_text(3).0, "💡");
        assert_eq!(ring.drain_text(2).0, "界");
        ring.push(&[0xff, 0xe2, 0x82]);
        assert_eq!(ring.drain_text(8).0, "\u{fffd}");
        assert!(ring.drain_text(8).0.is_empty());
        ring.exited = true;
        assert_eq!(ring.drain_text(8).0, "\u{fffd}");
        assert!(ring.drain_text(8).0.is_empty());
    }

    #[test]
    fn bulk_drain_preserves_wrapped_ring_order() {
        let mut ring = ByteRing::new();
        ring.push(&vec![1; LIVE_OUTPUT_RING_BYTES]);
        assert_eq!(ring.drain(8).0, [1; 8]);
        ring.push(&[2; 8]);
        let (bytes, truncated, remaining) = ring.drain(LIVE_OUTPUT_RING_BYTES);
        assert_eq!(bytes.len(), LIVE_OUTPUT_RING_BYTES);
        assert!(bytes[..bytes.len() - 8].iter().all(|b| *b == 1));
        assert_eq!(&bytes[bytes.len() - 8..], &[2; 8]);
        assert!(!truncated);
        assert_eq!(remaining, 0);
    }
}
