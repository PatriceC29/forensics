//! Windows Recycle Bin (`$Recycle.Bin\<SID>\`): deleting a file moves it to
//! `$R<id><ext>` and records where it came from in `$I<id><ext>`, a small
//! file read here -- the same pairing X-Ways shows next to the `$R` entry.
//!
//! `$I` layouts: version 1 (Vista-10 1607) is a fixed 544 bytes, the
//! original path a 260-character UTF-16 field; version 2 (10 1703+) gives the
//! path's length in characters first. Both start with the version, the
//! size of the deleted file and its deletion time (FILETIME).
//!
//! Before Vista (`RECYCLER\<SID>\`, `Recycled\` on 9x) one `INFO2` file
//! indexes the whole folder: a header of 20 bytes (version 4 or 5, the record
//! size at 12), then fixed records -- the original path in ANSI (260 bytes),
//! the record number, the drive (0 = A), the deletion FILETIME, the size and,
//! from record size 800, the path in UTF-16. The deleted file itself is
//! `D<drive letter><record number><ext>` (`Dc1.txt`).

use super::archive::{filetime_utc, le32, le64};

/// What a `$I` file records about the file that was deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleRecord {
    pub original_path: String,
    pub size: u64,
    /// Deletion time, naive UTC.
    pub deleted: Option<String>,
}

impl RecycleRecord {
    /// The original file's own name (the last component of its path).
    pub fn original_name(&self) -> &str {
        self.original_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&self.original_path)
    }
}

/// Room a `$I` needs: version 1 is 544 bytes, version 2 at most
/// 24 + 2 * 32 767 -- reading a few KiB more is never needed.
pub const MAX_I_LEN: usize = 24 + 2 * 32_768;

pub fn parse_i(b: &[u8]) -> Option<RecycleRecord> {
    let version = le64(b, 0)?;
    let size = le64(b, 8)?;
    let deleted = filetime_utc(le64(b, 16)?);
    let raw = match version {
        1 => b.get(24..)?,
        2 => {
            let chars = le32(b, 24)? as usize;
            b.get(28..)?
                .get(..chars.checked_mul(2)?.min(b.len() - 28))?
        }
        _ => return None,
    };
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    let original_path = String::from_utf16_lossy(&units);
    (!original_path.is_empty()).then_some(RecycleRecord {
        original_path,
        size,
        deleted,
    })
}

/// Bytes of an `INFO2` read at most (a record is 800 bytes).
pub const MAX_INFO2_LEN: usize = 8 << 20;

/// `(drive number, record number)` of a pre-Vista entry name `Dc12.txt`.
fn info2_key(name: &str) -> Option<(u32, u32)> {
    let b = name.as_bytes();
    if b.len() < 3 || !b[0].eq_ignore_ascii_case(&b'D') || !b[1].is_ascii_alphabetic() {
        return None;
    }
    let digits = b[2..].iter().take_while(|c| c.is_ascii_digit()).count();
    let n = name.get(2..2 + digits)?.parse().ok()?;
    (digits > 0).then_some((u32::from(b[1].to_ascii_lowercase() - b'a'), n))
}

/// One `INFO2` record (`r`, `size` bytes): where the file was, its size and
/// when it was deleted; its record number and drive come beside.
fn info2_parse(r: &[u8]) -> Option<(u32, u32, RecycleRecord)> {
    let ansi: String = r
        .get(..260)?
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as char)
        .collect();
    let units: Vec<u16> = r
        .get(280..800)
        .unwrap_or_default()
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    let wide = String::from_utf16_lossy(&units);
    let original_path = if wide.is_empty() { ansi } else { wide };
    (!original_path.is_empty()).then(|| {
        (
            le32(r, 260).unwrap_or(0),
            le32(r, 264).unwrap_or(0),
            RecycleRecord {
                original_path,
                size: u64::from(le32(r, 276).unwrap_or(0)),
                deleted: filetime_utc(le64(r, 268).unwrap_or(0)),
            },
        )
    })
}

/// The records of an `INFO2` (its record size at 12, then fixed records),
/// as `(record number, drive number, record)`, at most [`MAX_INFO2_RECORDS`].
pub fn info2_records(b: &[u8]) -> Vec<(u32, u32, RecycleRecord)> {
    let Some(size) = le32(b, 12).map(|s| s as usize) else {
        return Vec::new();
    };
    if !(280..=4096).contains(&size) {
        return Vec::new();
    }
    b.get(20..)
        .unwrap_or_default()
        .chunks_exact(size)
        .take(MAX_INFO2_RECORDS)
        .filter_map(info2_parse)
        .collect()
}

/// Records read of an `INFO2` at most (a damaged count must not run away).
pub const MAX_INFO2_RECORDS: usize = 100_000;

/// The record of `INFO2` bytes `b` for `drive` and record number `n`.
fn info2_record(b: &[u8], drive: u32, n: u32) -> Option<RecycleRecord> {
    info2_records(b)
        .into_iter()
        .find(|(number, d, _)| *number == n && *d == drive)
        .map(|(_, _, r)| r)
}

/// What the Recycle Bin recorded about the entry `name`: its `$I` (Vista and
/// later) or its line of the folder's `INFO2` (before). `read(sibling)` gives
/// the bytes of a file of the same folder (at most [`MAX_I_LEN`], for
/// `INFO2` [`MAX_INFO2_LEN`]).
pub fn record_for(
    name: &str,
    read: &mut dyn FnMut(&str) -> Option<Vec<u8>>,
) -> Option<RecycleRecord> {
    if let Some(index) = index_name_for(name) {
        return parse_i(&read(&index)?);
    }
    let (drive, n) = info2_key(name)?;
    info2_record(&read("INFO2")?, drive, n)
}

/// `$I`'s name for a `$R` entry (same id and extension), if `name` is one.
pub fn index_name_for(name: &str) -> Option<String> {
    let rest = name
        .strip_prefix("$R")
        .or_else(|| name.strip_prefix("$r"))?;
    (!rest.is_empty()).then(|| format!("$I{rest}"))
}

/// Whether `path` (a volume path, `/`-separated) is inside a
/// `$Recycle.Bin` (or, before Vista, `RECYCLER`/`Recycled`) folder -- any
/// depth, since a deleted folder's `$R` directory holds its own contents
/// under their real names.
pub fn is_recycle_path(path: &str) -> bool {
    path.split('/').any(|c| {
        ["$Recycle.Bin", "RECYCLER", "Recycled"]
            .iter()
            .any(|n| c.eq_ignore_ascii_case(n))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn header(version: u64, size: u64) -> Vec<u8> {
        let ft: u64 = (1_700_000_000 + 11_644_473_600) * 10_000_000;
        [version.to_le_bytes(), size.to_le_bytes(), ft.to_le_bytes()].concat()
    }

    #[test]
    fn reads_version_1() {
        let mut b = header(1, 1234);
        let mut path = utf16(r"C:\Users\a\Documents\rapport.docx");
        path.resize(520, 0);
        b.extend(path);
        let r = parse_i(&b).unwrap();
        assert_eq!(r.original_path, r"C:\Users\a\Documents\rapport.docx");
        assert_eq!(r.original_name(), "rapport.docx");
        assert_eq!(r.size, 1234);
        assert_eq!(r.deleted.as_deref(), Some("2023-11-14 22:13:20"));
    }

    #[test]
    fn reads_version_2() {
        let path = r"C:\Users\é\notes.txt";
        let mut b = header(2, 7);
        b.extend(((path.chars().count() + 1) as u32).to_le_bytes());
        b.extend(utf16(path));
        b.extend([0, 0]);
        let r = parse_i(&b).unwrap();
        assert_eq!(r.original_path, path);
        assert_eq!(r.original_name(), "notes.txt");
    }

    #[test]
    fn damaged_input_is_refused_not_panicked_on() {
        assert!(parse_i(&[]).is_none());
        assert!(parse_i(&header(3, 0)).is_none());
        let mut b = header(2, 0);
        b.extend(u32::MAX.to_le_bytes());
        b.extend(utf16("x"));
        assert_eq!(parse_i(&b).unwrap().original_path, "x");
        assert!(parse_i(&header(1, 0)).is_none());
    }

    /// An `INFO2` of two records: `Dc1.txt` (deleted) and `Dd2.doc`.
    #[test]
    fn info2_gives_the_original_path_of_a_pre_vista_entry() {
        let record = |n: u32, drive: u32, path: &str, size: u32| {
            let mut r = vec![0u8; 800];
            r[..path.len()].copy_from_slice(path.as_bytes());
            r[260..264].copy_from_slice(&n.to_le_bytes());
            r[264..268].copy_from_slice(&drive.to_le_bytes());
            r[268..276].copy_from_slice(
                &(((1_700_000_000u64 + 11_644_473_600) * 10_000_000).to_le_bytes()),
            );
            r[276..280].copy_from_slice(&size.to_le_bytes());
            let w = utf16(path);
            r[280..280 + w.len()].copy_from_slice(&w);
            r
        };
        let mut info = vec![0u8; 20];
        info[..4].copy_from_slice(&5u32.to_le_bytes());
        info[12..16].copy_from_slice(&800u32.to_le_bytes());
        info.extend(record(1, 2, r"C:\Docs\a.txt", 99));
        info.extend(record(2, 3, r"D:\b.doc", 7));
        let mut read = |n: &str| (n == "INFO2").then(|| info.clone());
        let r = record_for("Dc1.txt", &mut read).unwrap();
        assert_eq!(r.original_path, r"C:\Docs\a.txt");
        assert_eq!((r.original_name(), r.size), ("a.txt", 99));
        assert_eq!(r.deleted.as_deref(), Some("2023-11-14 22:13:20"));
        assert_eq!(
            record_for("DD2.doc", &mut read).unwrap().original_name(),
            "b.doc"
        );
        // Wrong drive, unknown record, not an entry name.
        assert!(record_for("Dd1.txt", &mut read).is_none());
        assert!(record_for("Dc9.txt", &mut read).is_none());
        assert!(record_for("desktop.ini", &mut read).is_none());
        assert!(is_recycle_path("/RECYCLER/S-1-5-21-1/Dc1.txt"));
        // Damaged: any cut of the file is refused or read, never a panic.
        for n in 0..info.len() {
            let cut = info[..n].to_vec();
            let mut r = |_: &str| Some(cut.clone());
            let _ = record_for("Dc1.txt", &mut r);
        }
    }

    #[test]
    fn index_name_pairs_with_the_r_entry() {
        assert_eq!(
            index_name_for("$RAB12CD.txt").as_deref(),
            Some("$IAB12CD.txt")
        );
        assert_eq!(index_name_for("$IAB12CD.txt"), None);
        assert!(is_recycle_path("/$Recycle.Bin/S-1-5-21-1/$RAB"));
        assert!(!is_recycle_path("/Users"));
    }
}
