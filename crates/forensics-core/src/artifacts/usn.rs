//! The NTFS change journal (`$Extend\$UsnJrnl`, its `$J` stream): one record
//! for every change made to a file or folder of the volume -- created,
//! renamed, overwritten, deleted -- with the time, the file's name and the
//! folder's identity, even for files long gone. The journal is a *sparse*
//! stream: Windows frees the oldest clusters, so its size can be tens of
//! gigabytes of which a few tens of megabytes are stored; only the stored
//! ranges are read.
//!
//! `USN_RECORD_V2` (Windows 2000 and later, what NTFS writes): length, version
//! 2.0, file and parent *file reference numbers* (a 48-bit MFT record number
//! and a 16-bit sequence number), the record's USN, the time (FILETIME), the
//! reason flags, the source, the security id, the attributes and the name
//! (UTF-16). V3 (ReFS, 128-bit references) is read as well; V4 (range
//! tracking, no name) is skipped. Records are 8-byte aligned, with zeros
//! between them where a block was padded: a reader that finds nothing valid
//! moves on by eight bytes.
//! The folder's *path* is added when the rows are stored (`ntfs:<record>-<seq>`
//! looked up in the case's file table).

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};
use crate::filesystem::RUN_HOLE;

/// Bytes read at a time, and what is read past it to finish a record.
const CHUNK: usize = 8 << 20;
const OVERLAP: usize = 64 << 10;
/// Rows handed on at a time, and rows at most (a journal of ten million
/// changes is a long-lived busy server's).
const BATCH: usize = 5_000;
const MAX_ROWS: usize = 20_000_000;
/// A record this long is not one: names are 255 characters at most.
const MAX_RECORD: usize = 4096;

/// A time a journal can hold: 1993 (NTFS 3) to 2100.
const MIN_FILETIME: u64 = 124_000_000_000_000_000;
const MAX_FILETIME: u64 = 157_000_000_000_000_000;

/// The names of the reason flags, in bit order.
const REASONS: &[(u32, &str)] = &[
    (0x1, "data overwrite"),
    (0x2, "data extend"),
    (0x4, "data truncation"),
    (0x10, "named data overwrite"),
    (0x20, "named data extend"),
    (0x40, "named data truncation"),
    (0x100, "file create"),
    (0x200, "file delete"),
    (0x400, "extended attributes change"),
    (0x800, "security change"),
    (0x1000, "rename: old name"),
    (0x2000, "rename: new name"),
    (0x4000, "indexable change"),
    (0x8000, "basic info change"),
    (0x10000, "hard link change"),
    (0x20000, "compression change"),
    (0x40000, "encryption change"),
    (0x80000, "object id change"),
    (0x100000, "reparse point change"),
    (0x200000, "stream change"),
    (0x400000, "transacted change"),
    (0x800000, "integrity change"),
    (0x8000_0000, "close"),
];

pub(super) fn names(flags: u32, table: &[(u32, &str)]) -> String {
    table
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) const ATTRIBUTES: &[(u32, &str)] = &[
    (0x1, "read-only"),
    (0x2, "hidden"),
    (0x4, "system"),
    (0x10, "directory"),
    (0x20, "archive"),
    (0x100, "temporary"),
    (0x200, "sparse"),
    (0x400, "reparse point"),
    (0x800, "compressed"),
    (0x4000, "encrypted"),
];

const SOURCES: &[(u32, &str)] = &[
    (0x1, "data management"),
    (0x2, "auxiliary data"),
    (0x4, "replication management"),
    (0x8, "client replication management"),
];

/// One record at `b[at..]`, and the length it takes.
fn record(b: &[u8], at: usize) -> Option<(NewArtifact, usize)> {
    let len = le32(b, at)? as usize;
    let (major, minor) = (le16(b, at + 4)?, le16(b, at + 6)?);
    if !(0x38..=MAX_RECORD).contains(&len) || !len.is_multiple_of(8) || minor != 0 {
        return None;
    }
    let r = b.get(at..at + len)?;
    // V2: references of 8 bytes; V3: of 16 -- an NTFS reference in the low 8
    // (the high ones zero), else another file system's id (ReFS): kept whole,
    // never cut into a record and a sequence it is not.
    let wide = |at: usize| -> Option<Option<String>> {
        let (low, high) = (le64(r, at)?, le64(r, at + 8)?);
        Some((high != 0).then(|| format!("{high:016x}{low:016x}")))
    };
    let (file_id, parent_id) = if major == 3 {
        (wide(8)?, wide(24)?)
    } else {
        (None, None)
    };
    let (file, parent, usn, time, reason, source, attrs, name_len, name_off) = match major {
        2 => (
            le64(r, 8)?,
            le64(r, 16)?,
            le64(r, 24)?,
            le64(r, 32)?,
            le32(r, 40)?,
            le32(r, 44)?,
            le32(r, 52)?,
            usize::from(le16(r, 56)?),
            usize::from(le16(r, 58)?),
        ),
        3 => (
            le64(r, 8)?,
            le64(r, 24)?,
            le64(r, 40)?,
            le64(r, 48)?,
            le32(r, 56)?,
            le32(r, 60)?,
            le32(r, 68)?,
            usize::from(le16(r, 72)?),
            usize::from(le16(r, 74)?),
        ),
        _ => return None,
    };
    if !(MIN_FILETIME..=MAX_FILETIME).contains(&time)
        || !name_len.is_multiple_of(2)
        || name_len == 0
        || name_off < 0x3C
        || name_off + name_len > len
    {
        return None;
    }
    let units: Vec<u16> = r[name_off..name_off + name_len]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let name = String::from_utf16_lossy(&units);
    let when = filetime_utc(time)?;
    let mut row = NewArtifact {
        kind: "usn_journal".into(),
        occurred: Some(when.clone()),
        title: Some(name.clone()),
        origin_locator: Some(format!("USN {usn}")),
        ..Default::default()
    };
    let d = &mut row.data;
    d.insert("name".into(), name.into());
    d.insert("timestamp".into(), when.into());
    d.insert("reasons".into(), names(reason, REASONS).into());
    d.insert("usn".into(), usn.into());
    match file_id {
        Some(id) => {
            d.insert("file_id".into(), id.into());
        }
        None => {
            d.insert("file_record".into(), (file & 0xFFFF_FFFF_FFFF).into());
            d.insert("file_sequence".into(), (file >> 48).into());
        }
    }
    match parent_id {
        Some(id) => {
            d.insert("parent_id".into(), id.into());
        }
        None => {
            d.insert("parent_record".into(), (parent & 0xFFFF_FFFF_FFFF).into());
            d.insert("parent_sequence".into(), (parent >> 48).into());
        }
    }
    d.insert("attributes".into(), names(attrs, ATTRIBUTES).into());
    if source != 0 {
        d.insert("source".into(), names(source, SOURCES).into());
    }
    Some((row, len))
}

/// The rows of `b` -- bytes of a stored range of the journal -- from `at`,
/// handed to `out`; where the parse stopped. `more`: the range goes on past
/// `b`, so a record cut by its end is left for the next chunk.
fn parse(b: &[u8], mut at: usize, more: bool, out: &mut dyn FnMut(NewArtifact) -> bool) -> usize {
    while at + 8 <= b.len() {
        match le32(b, at) {
            // The padding between records and blocks.
            Some(0) => {
                at += 8;
                continue;
            }
            Some(len) if more && at + len as usize > b.len() && len as usize <= MAX_RECORD => {
                return at;
            }
            _ => {}
        }
        match record(b, at) {
            Some((row, len)) => {
                if !out(row) {
                    return b.len();
                }
                at += len;
            }
            // Not a record (a cut start, damage): resynchronise.
            None => at += 8,
        }
    }
    at
}

/// The stored ranges of the stream, as `(offset, length)` in its own bytes: the
/// whole stream when its storage is unknown.
pub(super) fn stored(input: &Input) -> Vec<(u64, u64)> {
    let size = input.source.len();
    let Some(runs) = input.source.extents() else {
        return vec![(0, size)];
    };
    let mut out: Vec<(u64, u64)> = Vec::new();
    let mut at = 0u64;
    for (position, length) in runs {
        let end = at.saturating_add(length).min(size);
        if position != RUN_HOLE && end > at {
            match out.last_mut() {
                Some(last) if last.0 + last.1 == at => last.1 = end - last.0,
                _ => out.push((at, end - at)),
            }
        }
        at = end;
    }
    out
}

pub fn read(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let mut batch: Vec<NewArtifact> = Vec::new();
    let mut total = 0usize;
    let mut full = false;
    for (start, length) in stored(input) {
        let end = start + length;
        let mut cursor = start;
        while cursor < end && !full {
            let want = (end - cursor).min((CHUNK + OVERLAP) as u64);
            let b = input
                .source
                .read_range(cursor..cursor + want)
                .map_err(|e| e.to_string())?;
            let last = cursor + want >= end;
            let mut emit = |row: NewArtifact| {
                batch.push(row);
                total += 1;
                if batch.len() >= BATCH {
                    part(std::mem::take(&mut batch));
                }
                full = total >= MAX_ROWS;
                !full
            };
            // A record cut by the end of the chunk is left for the next one.
            let stopped = parse(&b, 0, !last, &mut emit);
            if full || last {
                break;
            }
            // Next chunk from where the records stopped (never back, never stuck).
            cursor += (stopped.max(8) / 8 * 8) as u64;
        }
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    /// A `USN_RECORD_V3` with 128-bit references `file` and `parent`.
    fn v3(file: u128, parent: u128, name: &str) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (76 + name.len()).next_multiple_of(8);
        let mut r = vec![0u8; len];
        r[..4].copy_from_slice(&(len as u32).to_le_bytes());
        r[4..6].copy_from_slice(&3u16.to_le_bytes());
        r[8..24].copy_from_slice(&file.to_le_bytes());
        r[24..40].copy_from_slice(&parent.to_le_bytes());
        let time = (1_700_000_000u64 + 11_644_473_600) * 10_000_000;
        r[48..56].copy_from_slice(&time.to_le_bytes());
        r[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
        r[74..76].copy_from_slice(&76u16.to_le_bytes());
        r[76..76 + name.len()].copy_from_slice(&name);
        r
    }

    /// A V3 reference whose high half is zero is an NTFS one (record and
    /// sequence); any other (ReFS) is kept whole, never cut into them.
    #[test]
    fn a_wide_reference_is_kept_whole() {
        let ntfs = (7u128 << 48) | 42;
        let (row, _) = super::record(&v3(ntfs, 5, "a.txt"), 0).unwrap();
        assert_eq!(row.data["file_record"], 42);
        assert_eq!(row.data["file_sequence"], 7);
        assert_eq!(row.data["parent_record"], 5);
        let refs = (1u128 << 64) | 5;
        let (row, _) = super::record(&v3(refs, refs + 1, "b.txt"), 0).unwrap();
        assert_eq!(row.data["file_id"], "00000000000000010000000000000005");
        assert_eq!(row.data["parent_id"], "00000000000000010000000000000006");
        assert!(!row.data.contains_key("parent_record"));
    }
}
