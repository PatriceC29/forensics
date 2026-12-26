//! A forward-looking reader over a source for the validators: asks for bytes at
//! absolute offsets and keeps one window, so a validator walking a file reads
//! it in a few large reads, not one per field. Never reads past the source, never
//! allocates by what the source says: a request is bounded by its own length.

use crate::datasource::DataSource;

/// Bytes loaded at once.
const WINDOW: usize = 256 * 1024;

pub struct Reader<'a> {
    source: &'a dyn DataSource,
    len: u64,
    window: Vec<u8>,
    at: u64,
}

impl<'a> Reader<'a> {
    pub fn new(source: &'a dyn DataSource) -> Self {
        Self {
            len: source.len(),
            source,
            window: Vec::new(),
            at: 0,
        }
    }

    /// The source's length.
    pub fn len(&self) -> u64 {
        self.len
    }

    fn load(&mut self, off: u64, want: usize) -> bool {
        let n = want.max(WINDOW) as u64;
        let end = off.saturating_add(n).min(self.len);
        if off >= end {
            self.window.clear();
            self.at = off;
            return false;
        }
        match self.source.read_range(off..end) {
            Ok(b) => {
                self.window = b;
                self.at = off;
                !self.window.is_empty()
            }
            Err(_) => {
                self.window.clear();
                self.at = off;
                false
            }
        }
    }

    /// Exactly `n` bytes at `off`, or `None` past the end of the source (or if
    /// they cannot be read).
    pub fn at(&mut self, off: u64, n: usize) -> Option<&[u8]> {
        let end = off.checked_add(n as u64)?;
        if end > self.len {
            return None;
        }
        let inside = off >= self.at && end <= self.at + self.window.len() as u64;
        if !inside && (!self.load(off, n) || (self.window.len() as u64) < n as u64) {
            return None;
        }
        let from = (off - self.at) as usize;
        self.window.get(from..from + n)
    }

    /// Up to `max` bytes at `off` (fewer at the end of the source), at least one.
    pub fn upto(&mut self, off: u64, max: usize) -> Option<&[u8]> {
        if off >= self.len || max == 0 {
            return None;
        }
        let n = (self.len - off).min(max as u64) as usize;
        self.at(off, n)
    }

    pub fn u8(&mut self, off: u64) -> Option<u8> {
        self.at(off, 1).map(|b| b[0])
    }

    pub fn be16(&mut self, off: u64) -> Option<u16> {
        self.at(off, 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn be32(&mut self, off: u64) -> Option<u32> {
        self.at(off, 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// The first occurrence of `needle` in `[from, limit)`, read by windows.
    pub fn find(&mut self, from: u64, limit: u64, needle: &[u8]) -> Option<u64> {
        let limit = limit.min(self.len);
        let mut pos = from;
        while pos < limit {
            let chunk = self.upto(pos, WINDOW)?;
            let hit = memchr::memmem::find(chunk, needle);
            let len = chunk.len() as u64;
            if let Some(h) = hit {
                let found = pos + h as u64;
                return (found < limit).then_some(found);
            }
            if pos + len >= limit || pos + len >= self.len {
                return None;
            }
            // Keep the needle's length - 1 bytes: it may straddle two windows.
            pos += len.saturating_sub(needle.len() as u64 - 1).max(1);
        }
        None
    }
}
