//! Transaction logs (`SYSTEM.LOG1`, `SYSTEM.LOG2`, `NTUSER.DAT.LOG`...): what
//! a hive that was not cleanly written lacks. Windows 8.1 and later write
//! *log entries* (`HvLE`) of dirty pages, each checked by two Marvin32
//! hashes; earlier versions write a *dirty vector* (`DIRT`) and the pages
//! it names. Recovery follows the specification (`docs/artefacts-windows.md`):
//! the entries whose sequence numbers continue the primary file's, from both
//! logs in order, are applied to the in-memory hive.

use crate::datasource::DataSource;
use crate::filesystem::archive::le32;

const SECTOR: usize = 512;
/// Log entries start here in a new-format log, right after its 512-byte base
/// block (checked on real Windows 11 logs: the first `HvLE` is at 512).
const ENTRIES_AT: usize = 512;
/// A log entry or file read at most.
const MAX_LOG: u64 = 512 << 20;
/// Pages one entry can name at most (a sanity bound on the count it states).
const MAX_PAGES: usize = 1 << 20;

/// Marvin32 (Microsoft's keyed hash), 64-bit result, over `data` with the
/// registry's seed.
pub(super) fn marvin32(data: &[u8]) -> u64 {
    // The seed `82 EF 4D 88 7A 4E 55 C5` read big-endian (checked against
    // the entries of a real log: this is the only reading that matches).
    let mut p0: u32 = 0x7A4E_55C5;
    let mut p1: u32 = 0x82EF_4D88;
    fn block(p0: &mut u32, p1: &mut u32) {
        *p1 ^= *p0;
        *p0 = p0.rotate_left(20).wrapping_add(*p1);
        *p1 = p1.rotate_left(9) ^ *p0;
        *p0 = p0.rotate_left(27).wrapping_add(*p1);
        *p1 = p1.rotate_left(19);
    }
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        p0 = p0.wrapping_add(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        block(&mut p0, &mut p1);
    }
    // The tail (0-3 bytes) followed by 0x80, then zeros.
    let mut last = 0x80u32;
    for &b in chunks.remainder().iter().rev() {
        last = (last << 8) | u32::from(b);
    }
    p0 = p0.wrapping_add(last);
    block(&mut p0, &mut p1);
    block(&mut p0, &mut p1);
    (u64::from(p1) << 32) | u64::from(p0)
}

/// A valid log entry: its sequence number and the pages it carries.
struct Entry {
    sequence: u32,
    bins_size: u32,
    /// `(offset in the bins, bytes)`.
    pages: Vec<(usize, Vec<u8>)>,
}

fn new_format_entries(log: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut at = ENTRIES_AT;
    while let Some(head) = log.get(at..at + 40) {
        if &head[..4] != b"HvLE" {
            break;
        }
        let size = le32(head, 4).unwrap_or(0) as usize;
        if size < 40 || !size.is_multiple_of(SECTOR) || at + size > log.len() {
            break;
        }
        let entry = &log[at..at + size];
        let hash1 = u64::from_le_bytes(entry[24..32].try_into().unwrap());
        let hash2 = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        if marvin32(&entry[40..]) != hash1 || marvin32(&entry[..32]) != hash2 {
            break;
        }
        let count = le32(entry, 20).unwrap_or(0) as usize;
        if count > MAX_PAGES || 40 + count * 8 > size {
            break;
        }
        let mut pages = Vec::with_capacity(count);
        let mut data = 40 + count * 8;
        let mut ok = true;
        for i in 0..count {
            let off = le32(entry, 40 + i * 8).unwrap_or(0) as usize;
            let len = le32(entry, 44 + i * 8).unwrap_or(0) as usize;
            let Some(bytes) = entry.get(data..data + len) else {
                ok = false;
                break;
            };
            pages.push((off, bytes.to_vec()));
            data += len;
        }
        if !ok {
            break;
        }
        out.push(Entry {
            sequence: le32(entry, 12).unwrap_or(0),
            bins_size: le32(entry, 16).unwrap_or(0),
            pages,
        });
        at += size;
    }
    out
}

/// Applies the new-format entries of `logs` to `data` (the hive bins) whose
/// primary sequence number is `sequence`: those continuing it, from both
/// logs, in order. Returns how many were applied.
fn apply_new(data: &mut Vec<u8>, sequence: u32, logs: &[Vec<u8>]) -> Recovery {
    let mut entries: Vec<Entry> = logs.iter().flat_map(|l| new_format_entries(l)).collect();
    entries.sort_by_key(|e| e.sequence);
    entries.dedup_by_key(|e| e.sequence);
    let mut rec = Recovery {
        valid_entries: entries.len(),
        first_sequence: entries.first().map(|e| e.sequence),
        primary_sequence: sequence,
        applied: 0,
    };
    let mut expected = sequence;
    let mut applied = 0;
    for e in entries.into_iter().filter(|e| e.sequence >= sequence) {
        if e.sequence != expected {
            break;
        }
        let size = e.bins_size as usize;
        if size > data.len() && size <= MAX_LOG as usize {
            data.resize(size, 0);
        }
        for (off, bytes) in &e.pages {
            if let Some(dst) = data.get_mut(*off..off + bytes.len()) {
                dst.copy_from_slice(bytes);
            }
        }
        expected = e.sequence.wrapping_add(1);
        applied += 1;
    }
    rec.applied = applied;
    rec
}

/// An old-format log: the dirty vector at sector 1, the pages after it.
fn apply_old(data: &mut [u8], log: &[u8]) -> usize {
    if log.get(SECTOR..SECTOR + 4) != Some(b"DIRT") {
        return 0;
    }
    let bits = data.len() / SECTOR;
    let vector_len = 4 + bits.div_ceil(8);
    let mut at = SECTOR + vector_len.div_ceil(SECTOR) * SECTOR;
    let mut pages = 0;
    for i in 0..bits {
        let byte = log.get(SECTOR + 4 + i / 8).copied().unwrap_or(0);
        if byte & (1 << (i % 8)) == 0 {
            continue;
        }
        let Some(page) = log.get(at..at + SECTOR) else {
            break;
        };
        data[i * SECTOR..(i + 1) * SECTOR].copy_from_slice(page);
        at += SECTOR;
        pages += 1;
    }
    pages
}

/// How a recovery went.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Log entries (new format) or dirty pages (old format) applied.
    pub applied: usize,
    /// New format: entries whose hashes check out, across both logs.
    pub valid_entries: usize,
    /// The sequence number of the oldest of them, and the primary file's: a
    /// log that starts *after* the primary's sequence (the logs are
    /// circular, or the hive was flushed in a way that skipped revisions)
    /// can't be applied -- the revisions between are missing, and later
    /// pages written over a stale file would mix two states.
    pub first_sequence: Option<u32>,
    pub primary_sequence: u32,
}

/// Applies `logs` to the hive bins `data` of a dirty primary file with the
/// sequence number `sequence`.
pub(super) fn recover(data: &mut Vec<u8>, sequence: u32, logs: &[&dyn DataSource]) -> Recovery {
    let mut files: Vec<Vec<u8>> = Vec::new();
    for l in logs {
        if l.len() > MAX_LOG {
            continue;
        }
        if let Ok(b) = l.read_range(0..l.len()) {
            if b.get(..4) == Some(b"regf") {
                files.push(b);
            }
        }
    }
    // File type at 28: 6 = new-format log, 1 (or 2) = old format.
    let (new, old): (Vec<Vec<u8>>, Vec<Vec<u8>>) =
        files.into_iter().partition(|f| le32(f, 28) == Some(6));
    let mut rec = apply_new(data, sequence, &new);
    if rec.applied == 0 {
        for f in &old {
            rec.applied += apply_old(data, f);
            if rec.applied > 0 {
                break;
            }
        }
    }
    rec.primary_sequence = sequence;
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Marvin32 of the empty input and of a few lengths (the tail handling
    /// is where implementations differ): stable values, 64 bits wide, and
    /// sensitive to every byte.
    #[test]
    fn marvin_depends_on_every_byte_and_length() {
        let a = marvin32(b"");
        let b = marvin32(b"abcde");
        assert_ne!(a, b);
        assert_ne!(marvin32(b"abc"), marvin32(b"abc\0"));
        assert_ne!(marvin32(b"abcd"), marvin32(b"abce"));
        assert_ne!(marvin32(b"abcd"), marvin32(b"abcd\0\0\0\0"));
        // Not just 32 bits.
        assert!(marvin32(b"hello world") > u64::from(u32::MAX));
    }

    /// An entry built by hand with the right hashes applies; a corrupted
    /// one (and everything after it) does not.
    #[test]
    fn entries_are_applied_in_sequence_and_checked() {
        fn entry(seq: u32, page_off: u32, fill: u8, bins: u32) -> Vec<u8> {
            let mut e = vec![0u8; 40];
            e[..4].copy_from_slice(b"HvLE");
            e[12..16].copy_from_slice(&seq.to_le_bytes());
            e[16..20].copy_from_slice(&bins.to_le_bytes());
            e[20..24].copy_from_slice(&1u32.to_le_bytes());
            e.extend(page_off.to_le_bytes());
            e.extend(512u32.to_le_bytes());
            e.extend(vec![fill; 512]);
            e.resize(e.len().div_ceil(512) * 512, 0);
            let size = e.len() as u32;
            e[4..8].copy_from_slice(&size.to_le_bytes());
            let h1 = marvin32(&e[40..]);
            e[24..32].copy_from_slice(&h1.to_le_bytes());
            let h2 = marvin32(&e[..32]);
            e[32..40].copy_from_slice(&h2.to_le_bytes());
            e
        }
        let mut log = vec![0u8; ENTRIES_AT];
        log[..4].copy_from_slice(b"regf");
        log[28..32].copy_from_slice(&6u32.to_le_bytes());
        log.extend(entry(10, 0, 0xAA, 8192));
        log.extend(entry(11, 512, 0xBB, 8192));
        log.extend(entry(13, 1024, 0xCC, 8192)); // a gap: not applied

        let mut data = vec![0u8; 4096];
        let log_src = crate::datasource::memory::BytesSource::new(log.clone());
        let r = recover(&mut data, 10, &[&log_src]);
        assert_eq!(r.applied, 2);
        assert_eq!((r.valid_entries, r.first_sequence), (3, Some(10)));
        assert_eq!(data.len(), 8192, "grown to the entry's size");
        assert_eq!(data[0], 0xAA);
        assert_eq!(data[512], 0xBB);
        assert_eq!(data[1024], 0);

        // A flipped byte in the second entry's pages: only the first applies.
        let mut bad = log;
        let second = ENTRIES_AT + 1024 + 100;
        bad[second] ^= 1;
        let mut data = vec![0u8; 4096];
        let src = crate::datasource::memory::BytesSource::new(bad);
        assert_eq!(recover(&mut data, 10, &[&src]).applied, 1);
        // A log that starts after the primary's sequence (revisions
        // missing between): valid entries, none applied.
        let mut data = vec![0u8; 4096];
        let r = recover(&mut data, 5, &[&log_src]);
        assert_eq!(
            (r.applied, r.valid_entries, r.first_sequence),
            (0, 3, Some(10))
        );
        // Not a log at all: nothing to do.
        let mut data = vec![0u8; 4096];
        let src = crate::datasource::memory::BytesSource::new(vec![0u8; 8]);
        assert_eq!(recover(&mut data, 10, &[&src]).applied, 0);
    }
}
