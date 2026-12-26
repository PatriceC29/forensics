//! `$MFT` records found in memory: NTFS keeps the table's pages in its cache, and
//! a disk's own copies are in the free pages. A `FILE` record of 1 024 bytes at
//! a 1 024 boundary whose update sequence agrees (each sector's last two bytes
//! equal the check value) is a record, damaged or not by what was around it: the
//! name, the times of `$STANDARD_INFORMATION` and `$FILE_NAME`, the folder it is
//! in (by record number), whether it was in use and a folder, its size.
//!
//! The same record is often in memory several times (the cache and the pages it
//! left): one row for each distinct (number, name, creation), with the count.

use crate::filesystem::archive::{le16, le32, le64};

/// The signature, the offset of the update sequence array (0x30) and its length
/// (3: a check value and one replacement for each of the two sectors): what
/// every record of a volume with 1 024-byte records starts with.
pub const SIGNATURE: &[u8] = b"FILE\x30\x00\x03\x00";
pub const RECORD: usize = 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// Where the copy was found.
    pub address: u64,
    pub number: u64,
    pub sequence: u16,
    pub parent: u64,
    /// The parent's sequence number: which use of its record is the parent.
    pub parent_sequence: u16,
    pub name: String,
    pub directory: bool,
    pub in_use: bool,
    pub size: u64,
    /// `$STANDARD_INFORMATION`: created, modified, MFT changed, accessed.
    pub si: Option<[u64; 4]>,
    /// The name's own times, same order.
    pub name_times: [u64; 4],
    pub count: u64,
}

/// A `$FILE_NAME`: the name, its times, the parent's reference, the size.
type Name = (String, [u64; 4], u64, u64);

/// Times NTFS can hold: 1993 to 2100.
const MIN: u64 = 124_000_000_000_000_000;
const MAX: u64 = 157_000_000_000_000_000;

fn times(b: &[u8], at: usize) -> Option<[u64; 4]> {
    let t = [
        le64(b, at)?,
        le64(b, at + 8)?,
        le64(b, at + 16)?,
        le64(b, at + 24)?,
    ];
    t.iter().all(|x| (MIN..=MAX).contains(x)).then_some(t)
}

/// The record in `raw` (1 024 bytes at `address`), or nothing: a record of
/// extension, a damaged one, one without a name.
pub fn parse(raw: &[u8], address: u64) -> Option<Record> {
    if raw.len() != RECORD || !raw.starts_with(SIGNATURE) {
        return None;
    }
    // Undo the update sequence: the check value ends each sector.
    let check = [raw[0x30], raw[0x31]];
    let mut rec = raw.to_vec();
    for i in 1..3usize {
        let end = i * 512;
        if rec[end - 2..end] != check {
            return None;
        }
        rec[end - 2..end].copy_from_slice(&raw[0x30 + i * 2..0x30 + i * 2 + 2]);
    }
    // A base record only.
    if le64(&rec, 0x20)? & 0xFFFF_FFFF_FFFF != 0 {
        return None;
    }
    let flags = le16(&rec, 0x16)?;
    let number = u64::from(le32(&rec, 0x2C)?);
    let mut si: Option<[u64; 4]> = None;
    let mut best: Option<Name> = None;
    let mut at = usize::from(le16(&rec, 0x14)?);
    for _ in 0..64 {
        let kind = le32(&rec, at)?;
        if kind == 0xFFFF_FFFF {
            break;
        }
        let len = le32(&rec, at + 4)? as usize;
        if len < 0x18 || !len.is_multiple_of(8) || at + len > rec.len() {
            return None;
        }
        // Only resident content.
        if rec[at + 8] == 0 {
            let content = at + usize::from(le16(&rec, at + 0x14)?);
            match kind {
                0x10 => si = times(&rec, content),
                0x30 => {
                    let n = usize::from(*rec.get(content + 64)?);
                    let namespace = *rec.get(content + 65)?;
                    // Not the DOS short name.
                    if namespace != 2 && n > 0 {
                        let units: Vec<u16> = rec
                            .get(content + 66..content + 66 + n * 2)?
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        if let Some(t) = times(&rec, content + 8) {
                            let name = String::from_utf16_lossy(&units);
                            let candidate =
                                (name, t, le64(&rec, content)?, le64(&rec, content + 48)?);
                            // The earliest creation says what the file was born as.
                            if best.as_ref().is_none_or(|b| candidate.1[0] < b.1[0]) {
                                best = Some(candidate);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        at += len;
    }
    let (name, name_times, parent, size) = best?;
    if name.chars().any(char::is_control) {
        return None;
    }
    Some(Record {
        address,
        number,
        sequence: le16(&rec, 0x10)?,
        parent: parent & 0xFFFF_FFFF_FFFF,
        parent_sequence: (parent >> 48) as u16,
        name,
        directory: flags & 2 != 0,
        in_use: flags & 1 != 0,
        size,
        si,
        name_times,
        count: 1,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A record of 1 024 bytes with one name and `$SI`.
    pub fn record(number: u32, name: &str, flags: u16) -> Vec<u8> {
        let mut r = vec![0u8; RECORD];
        r[..8].copy_from_slice(SIGNATURE);
        r[0x10..0x12].copy_from_slice(&7u16.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        r[0x2C..0x30].copy_from_slice(&number.to_le_bytes());
        let t = 132_000_000_000_000_000u64;
        // $SI at 0x38: header 0x18 + 0x30 of content.
        let mut at = 0x38;
        r[at..at + 4].copy_from_slice(&0x10u32.to_le_bytes());
        r[at + 4..at + 8].copy_from_slice(&0x48u32.to_le_bytes());
        r[at + 0x14..at + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
        for i in 0..4u64 {
            let o = at + 0x18 + 8 * i as usize;
            r[o..o + 8].copy_from_slice(&(t + i * 10_000_000).to_le_bytes());
        }
        at += 0x48;
        // $FN: header 0x18 + 66 + name.
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (0x18 + 66 + units.len()).next_multiple_of(8);
        r[at..at + 4].copy_from_slice(&0x30u32.to_le_bytes());
        r[at + 4..at + 8].copy_from_slice(&(len as u32).to_le_bytes());
        r[at + 0x14..at + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
        let c = at + 0x18;
        r[c..c + 8].copy_from_slice(&(5u64 | 3 << 48).to_le_bytes());
        for i in 0..4u64 {
            let o = c + 8 + 8 * i as usize;
            r[o..o + 8].copy_from_slice(&(t + 5 + i).to_le_bytes());
        }
        r[c + 48..c + 56].copy_from_slice(&1234u64.to_le_bytes());
        r[c + 64] = (units.len() / 2) as u8;
        r[c + 65] = 1;
        r[c + 66..c + 66 + units.len()].copy_from_slice(&units);
        at += len;
        r[at..at + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        // The update sequence: check value 0x1234, the replaced bytes of the sectors.
        r[0x30..0x32].copy_from_slice(&0x1234u16.to_le_bytes());
        for i in 1..3usize {
            let end = i * 512;
            let (a, b) = (r[end - 2], r[end - 1]);
            r[0x30 + i * 2] = a;
            r[0x30 + i * 2 + 1] = b;
            r[end - 2..end].copy_from_slice(&0x1234u16.to_le_bytes());
        }
        r
    }

    #[test]
    fn a_record_gives_its_name_times_and_state() {
        let r = parse(&record(77, "secret.docx", 1), 0x4000).expect("a record");
        assert_eq!((r.number, r.sequence, r.parent, r.size), (77, 7, 5, 1234));
        assert_eq!(r.parent_sequence, 3);
        assert_eq!(r.name, "secret.docx");
        assert!(r.in_use && !r.directory);
        assert_eq!(r.si.unwrap()[0], 132_000_000_000_000_000);
        let folder = parse(&record(80, "Docs", 3), 0).unwrap();
        assert!(folder.directory);
        assert!(!parse(&record(81, "gone.txt", 0), 0).unwrap().in_use);
    }

    #[test]
    fn a_damaged_record_is_refused_never_panicked_on() {
        let good = record(77, "a.txt", 1);
        // A sector whose end disagrees with the check value.
        let mut bad = good.clone();
        bad[510] ^= 1;
        assert!(parse(&bad, 0).is_none());
        for cut in (0..RECORD).step_by(3) {
            let mut r = good.clone();
            r[cut] = r[cut].wrapping_add(0x55);
            let _ = parse(&r, 0);
        }
        assert!(parse(&good[..1000], 0).is_none());
    }
}
