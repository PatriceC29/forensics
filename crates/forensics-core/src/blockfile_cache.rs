//! Chromium's block-file cache (`Cache/index`, `data_0` .. `data_3`, `f_xxxxxx`):
//! what Electron applications of the 2018-2020 generation keep on Windows and
//! Linux (Skype for Desktop 8, Teams, Slack...). A response is an *entry* of
//! 256 bytes in `data_1`: the URL it was fetched from (its key) and, for each of
//! its four streams (0: the response headers, 1: the body), the address of the
//! bytes. A stream of more than 16 KiB or so is a file of its own beside the
//! blocks, `f_<number in hex, 6 digits>`; a smaller one is in the block files
//! (`data_2`: 1 KiB blocks, `data_3`: 4 KiB blocks): [`block_range`] says
//! where.
//!
//! ```text
//! data_1:  header (8192: magic c104cac3, version, entry size 256 at 12) |
//!          entries of 256 bytes
//! entry:   hash (4) | next (4) | rankings (4) | reuse (4) | refetch (4) |
//!          state (4) | creation time (8) | key length (4) | long key (4) |
//!          sizes (4 x 4) | addresses (4 x 4) | flags (4) | pad (16) |
//!          self hash (4) | key (160, then a zero; a longer one goes on in
//!          the blocks that follow, an entry taking up to four)
//! address: bit 31 set | file type (28..30: 0 external, 2 256-byte blocks,
//!          3 1 KiB, 4 4 KiB) | external: the number in the low 28 bits
//! ```
//!
//! Format: Chromium's `net/disk_cache/blockfile/disk_format.h` and
//! `addr.h` (described, not copied). An entry that was doomed or evicted is
//! still listed, `state` saying so: its file may be what is left of a deleted
//! response.
//!
//! The bytes are untrusted: the file is read a chunk at a time, an entry whose
//! key is not text is not an entry, and nothing is sized by a value on disk.

use crate::datasource::DataSource;

const MAGIC: u32 = 0xC104_CAC3;
const HEADER: u64 = 8192;
const ENTRY: usize = 256;
const KEY_AT: usize = 96;
/// An entry and the blocks its key may go on in.
const MAX_ENTRY_SPAN: usize = 4 * ENTRY;
const MAX_INLINE_KEY: usize = MAX_ENTRY_SPAN - KEY_AT - 1;
/// Entries listed at most.
const MAX_ENTRIES: usize = 2_000_000;
/// Bytes of `data_1` read at once.
const CHUNK: u64 = 4 << 20;

/// Where an entry's body is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// A file of its own: `f_<number>` (6 hex digits) in the cache's folder.
    External(u32),
    /// In the block files, at this address ([`block_range`]).
    Blocks(u32),
    /// None kept (a response with no body, or an address left empty).
    None,
}

/// A response of the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The URL (with the isolation prefix some versions put before it).
    pub key: String,
    /// 0 in use, 1 evicted, 2 doomed (deleted, its bytes still there).
    pub state: u32,
    pub body: Body,
    /// The body's size, as the entry says.
    pub body_size: u64,
    /// Where the response's headers are (stream 0), and their size.
    pub headers: Body,
    pub headers_size: u64,
    /// When the entry was made (Chromium's microseconds since 1601).
    pub created: i64,
}

impl Entry {
    /// The name of the file a [`Body::External`] body is in.
    pub fn file_name(&self) -> Option<String> {
        match self.body {
            Body::External(n) => Some(format!("f_{n:06x}")),
            _ => None,
        }
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// What a stream's address says: an external file, blocks, or nothing.
fn body_of(addr: u32) -> Body {
    if addr & 0x8000_0000 == 0 {
        return Body::None;
    }
    match (addr >> 28) & 7 {
        0 => Body::External(addr & 0x0FFF_FFFF),
        2..=4 => Body::Blocks(addr),
        _ => Body::None,
    }
}

/// The block file (`data_<n>`) and the bytes in it of a [`Body::Blocks`] body
/// of `size` bytes.
pub fn block_range(addr: u32, size: u64) -> Option<(u32, std::ops::Range<u64>)> {
    let block: u64 = match (addr >> 28) & 7 {
        2 => 256,
        3 => 1024,
        4 => 4096,
        _ => return None,
    };
    // A body takes at most four contiguous blocks (bits 24-25, plus one).
    let blocks = u64::from((addr >> 24) & 3) + 1;
    if addr >> 31 != 1 || size > blocks * block {
        return None;
    }
    let start = HEADER + u64::from(addr & 0xFFFF) * block;
    Some(((addr >> 16) & 0xFF, start..start + size))
}

/// The entries of the cache whose `data_1` is `blocks`; none when it is not a
/// block file of 256-byte entries. Entries whose key is stored apart (in
/// another block file, past what an entry's own blocks hold) are left out.
pub fn entries(blocks: &dyn DataSource) -> Vec<Entry> {
    let len = blocks.len();
    let Ok(head) = blocks.read_range(0..HEADER.min(len)) else {
        return Vec::new();
    };
    if u32_at(&head, 0) != Some(MAGIC) || u32_at(&head, 12) != Some(ENTRY as u32) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut at = HEADER;
    while at + ENTRY as u64 <= len && out.len() < MAX_ENTRIES {
        let end = (at + CHUNK).min(len);
        // Past the chunk too, for a key that goes on in the blocks after it.
        let Ok(chunk) = blocks.read_range(at..(end + MAX_ENTRY_SPAN as u64).min(len)) else {
            break;
        };
        let whole = ((end - at) as usize / ENTRY) * ENTRY;
        for start in (0..whole.min(chunk.len())).step_by(ENTRY) {
            let e = &chunk[start..(start + MAX_ENTRY_SPAN).min(chunk.len())];
            if let Some(entry) = entry_of(e) {
                out.push(entry);
                if out.len() >= MAX_ENTRIES {
                    break;
                }
            }
        }
        // `CHUNK` is a multiple of the entry size: the next chunk starts on one.
        at = end - (end - at) % ENTRY as u64;
        if whole == 0 {
            break;
        }
    }
    out
}

/// An entry (its 256 bytes and the blocks after it), when it is one: a key
/// that is printable text and ends where the entry says, in its blocks.
fn entry_of(e: &[u8]) -> Option<Entry> {
    let key_len = usize::try_from(u32_at(e, 32)?).ok()?;
    if key_len == 0 || key_len > MAX_INLINE_KEY || u32_at(e, 36)? != 0 {
        return None;
    }
    let key = e.get(KEY_AT..KEY_AT + key_len)?;
    if e.get(KEY_AT + key_len) != Some(&0) || !key.iter().all(|b| (0x20..0x7f).contains(b)) {
        return None;
    }
    // Reuse and refetch counts are not negative, and the state is one of three.
    let state = u32_at(e, 20)?;
    if state > 2 || u32_at(e, 12)? > 1 << 30 || u32_at(e, 16)? > 1 << 30 {
        return None;
    }
    let size = i32::from_le_bytes(e.get(44..48)?.try_into().ok()?);
    let headers_size = i32::from_le_bytes(e.get(40..44)?.try_into().ok()?);
    Some(Entry {
        key: String::from_utf8_lossy(key).into_owned(),
        state,
        body: body_of(u32_at(e, 60)?),
        body_size: u64::try_from(size).ok()?,
        headers: body_of(u32_at(e, 56)?),
        headers_size: u64::try_from(headers_size).unwrap_or(0),
        created: i64::from_le_bytes(e.get(24..32)?.try_into().ok()?),
    })
}

#[cfg(test)]
mod tests;
