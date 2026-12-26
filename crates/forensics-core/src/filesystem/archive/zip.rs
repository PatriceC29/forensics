//! ZIP archives (and the formats built on them: `.jar`, `.apk`, `.docx`,
//! `.odt`, `.epub`, ...) -- hand-written from the PKWARE APPNOTE (the
//! central directory is a flat, well-documented table); deflate goes
//! through `flate2`. Turned into [`super::Item`]s; tree, rows and lazy
//! decompression are [`super::ArchiveFs`]'s.
//!
//! - **Detected by signature** (the End Of Central Directory record).
//! - **Untrusted input**: every count and size from disk is capped
//!   ([`MAX_ENTRIES`], [`MAX_CENTRAL_DIR`]); a deflated entry claiming more
//!   than deflate can possibly produce from its compressed size is refused
//!   (a lying header, the zip-bomb shape).
//! - **Data before the archive** (a self-extracting `.exe`, a `.crx`) is
//!   accounted for: offsets are shifted by the gap between where the central
//!   directory is and where the EOCD says it is.
//! - **Addresses**: `zip:<central directory index>` (two entries may share
//!   a path), a folder `zip:d:<path>`.
//! - **Dates**: an entry with a UTC extra field (extended timestamp, NTFS)
//!   shows it; otherwise its DOS date, the writer's local time, flagged so
//!   (`TimeBasis::Local`). A Cellebrite extraction of a phone keeps the files' real
//!   dates elsewhere, with the rest of their `stat` ([`super::clbx`]).
//! - **GrayKey** (the ZIP of a phone's files, extra field `GK`): the creation
//!   and change times it adds to the extended timestamp, and, for the one
//!   entry that is asked about, what else its fields say (`graykey_details`).
//! - Methods: stored, deflate, bzip2, LZMA, Zstandard, xz, PPMd (the
//!   `.zipx` set). Encrypted entries (traditional or AES) and anything else
//!   (deflate64, implode, ...) are listed and refused on open.

use std::io::Read;
use std::sync::Arc;

use super::{
    filetime_utc, fs_err, le16, le32, le64, ArchiveFs, Content, Item, SourceReader, StreamSource,
};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;
const EOCD_LEN: u64 = 22;
/// The EOCD is followed by a comment of at most 65 535 bytes.
const EOCD_SEARCH: u64 = EOCD_LEN + 65_535;

/// Entries one archive may list.
// A full-file-system extraction of a phone, added as a source, easily
// passes a million entries.
const MAX_ENTRIES: usize = 10_000_000;
/// Bytes of central directory read into memory.
const MAX_CENTRAL_DIR: u64 = 2 * 1024 * 1024 * 1024;
/// Deflate's best possible ratio is ~1032:1; a header claiming more lies.
const DEFLATE_MAX_RATIO: u64 = 1032;

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_UTF8: u16 = 0x0800;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// One central directory record.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub(crate) name: String,
    flags: u16,
    pub(crate) method: u16,
    made_by: u16,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    pub(crate) compressed: u64,
    uncompressed: u64,
    /// Local header offset, already shifted by any prepended data.
    pub(crate) local_offset: u64,
    external_attributes: u32,
    /// It has an extra field with UTC times: the ones that follow, `None` for one
    /// the field says is not known.
    utc: bool,
    mtime_utc: Option<String>,
    atime_utc: Option<String>,
    ctime_utc: Option<String>,
    comment: String,
    /// WinZip's AES (extra field 0x9901): its version (1: the CRC is kept, 2:
    /// it is not), strength (1, 2, 3: AES-128, 192, 256), the real method.
    aes: Option<(u16, u8, u16)>,
    /// Where its extra fields are in the file, and their length.
    extra: (u64, u16),
    /// It has GrayKey's own extra field.
    graykey: bool,
}

impl Entry {
    fn is_dir(&self) -> bool {
        self.name.ends_with('/') || self.name.ends_with('\\')
    }
}

/// A ZIP's central directory and the comment of its end record.
pub(crate) struct Directory {
    pub(crate) entries: Vec<Entry>,
    pub(crate) comment: String,
}

/// The archive's entries, or `None` when there's no EOCD record (not a
/// ZIP). A ZIP whose directory is damaged is an error. Also what AFF4 reads
/// its container with (`datasource::vdisk::aff4`), with a directory cap of
/// its own: one ZIP reader, one set of bounds.
pub(crate) fn read_directory(
    source: &dyn DataSource,
    max_directory: u64,
) -> Result<Option<Directory>, ForensicsError> {
    let len = source.len();
    if len < EOCD_LEN {
        return Ok(None);
    }
    let tail_start = len.saturating_sub(EOCD_SEARCH);
    let tail = source
        .read_range(tail_start..len)
        .map_err(ForensicsError::Io)?;
    // The last EOCD whose comment length reaches exactly the end of the
    // file (a stray signature inside the comment doesn't) -- else, for an
    // archive with padding after it, the last one whose comment fits.
    let is_eocd = |i: usize, exact: bool| {
        le32(&tail, i) == Some(EOCD_SIG)
            && le16(&tail, i + 20).is_some_and(|c| {
                let end = i + EOCD_LEN as usize + c as usize;
                if exact {
                    end == tail.len()
                } else {
                    end <= tail.len()
                }
            })
    };
    let last = tail.len().saturating_sub(EOCD_LEN as usize);
    let Some(eocd_rel) = (0..=last)
        .rev()
        .find(|&i| is_eocd(i, true))
        .or_else(|| (0..=last).rev().find(|&i| is_eocd(i, false)))
    else {
        return Ok(None);
    };
    let eocd = &tail[eocd_rel..];
    let eocd_pos = tail_start + eocd_rel as u64;
    let comment_len = le16(eocd, 20).unwrap_or(0) as usize;
    let comment =
        String::from_utf8_lossy(eocd.get(22..22 + comment_len).unwrap_or_default()).into_owned();
    let mut count = le16(eocd, 10).unwrap_or(0) as u64;
    let mut cd_size = le32(eocd, 12).unwrap_or(0) as u64;
    let mut cd_offset = le32(eocd, 16).unwrap_or(0) as u64;
    // Where the central directory's end really is (before the EOCD, or
    // before the ZIP64 records).
    let mut cd_end = eocd_pos;
    if eocd_rel >= 20 && le32(&tail, eocd_rel - 20) == Some(ZIP64_LOCATOR_SIG) {
        let loc = &tail[eocd_rel - 20..eocd_rel];
        let z64_offset = le64(loc, 8).unwrap_or(0);
        // The ZIP64 EOCD sits right before the locator; read it from
        // where it really is, shifted like everything else.
        let z64_pos_guess = (eocd_pos - 20).saturating_sub(56);
        let z64 = source
            .read_range(z64_pos_guess..z64_pos_guess + 56)
            .map_err(ForensicsError::Io)?;
        let (z64, z64_pos) = if le32(&z64, 0) == Some(ZIP64_EOCD_SIG) {
            (z64, z64_pos_guess)
        } else {
            let z = source
                .read_range(z64_offset..z64_offset + 56)
                .map_err(ForensicsError::Io)?;
            (z, z64_offset)
        };
        if le32(&z64, 0) != Some(ZIP64_EOCD_SIG) {
            return Err(fs_err("ZIP64 end of central directory not found"));
        }
        count = le64(&z64, 32).unwrap_or(0);
        cd_size = le64(&z64, 40).unwrap_or(0);
        cd_offset = le64(&z64, 48).unwrap_or(0);
        cd_end = z64_pos;
    }
    if count as usize > MAX_ENTRIES || cd_size > max_directory {
        return Err(fs_err(format!(
            "ZIP central directory too large ({count} entries, {cd_size} bytes)"
        )));
    }
    // Data prepended to the archive (self-extractor, .crx): the directory
    // really starts `delta` bytes later than recorded.
    let Some(delta) = cd_end
        .checked_sub(cd_size)
        .and_then(|s| s.checked_sub(cd_offset))
    else {
        return Err(fs_err(
            "ZIP central directory doesn't fit before its end record",
        ));
    };
    let cd = source
        .read_range(cd_offset + delta..cd_offset + delta + cd_size)
        .map_err(ForensicsError::Io)?;
    let mut entries = Vec::new();
    let mut at = 0usize;
    while at + 46 <= cd.len() && entries.len() < count as usize {
        if le32(&cd, at) != Some(CENTRAL_SIG) {
            // Not even the first record: the directory is unreadable as a
            // whole -- PKWARE strong encryption of the directory itself
            // looks exactly like this (and needs the password), as does damage.
            if at == 0 {
                return Err(fs_err(
                    "ZIP central directory unreadable: encrypted (needs its password) or damaged",
                ));
            }
            return Err(fs_err(format!("bad ZIP central directory record at {at}")));
        }
        let r = &cd[at..];
        let name_len = le16(r, 28).unwrap_or(0) as usize;
        let extra_len = le16(r, 30).unwrap_or(0) as usize;
        let comment_len = le16(r, 32).unwrap_or(0) as usize;
        let total = 46 + name_len + extra_len + comment_len;
        let Some(rec) = r.get(..total) else {
            return Err(fs_err("truncated ZIP central directory record"));
        };
        let flags = le16(rec, 8).unwrap_or(0);
        let raw_name = &rec[46..46 + name_len];
        let extra = &rec[46 + name_len..46 + name_len + extra_len];
        let mut e = Entry {
            name: decode_name(raw_name, flags),
            flags,
            method: le16(rec, 10).unwrap_or(0),
            made_by: le16(rec, 4).unwrap_or(0),
            dos_time: le16(rec, 12).unwrap_or(0),
            dos_date: le16(rec, 14).unwrap_or(0),
            crc32: le32(rec, 16).unwrap_or(0),
            compressed: le32(rec, 20).unwrap_or(0) as u64,
            uncompressed: le32(rec, 24).unwrap_or(0) as u64,
            local_offset: le32(rec, 42).unwrap_or(0) as u64,
            external_attributes: le32(rec, 38).unwrap_or(0),
            utc: false,
            mtime_utc: None,
            atime_utc: None,
            ctime_utc: None,
            comment: decode_name(&rec[46 + name_len + extra_len..], flags),
            aes: None,
            extra: (
                cd_offset + delta + (at + 46 + name_len) as u64,
                extra_len as u16,
            ),
            graykey: false,
        };
        apply_extra(&mut e, extra);
        e.local_offset += delta;
        entries.push(e);
        at += total;
    }
    Ok(Some(Directory { entries, comment }))
}

/// GrayKey's own extra field, `GK`.
const GRAYKEY: u16 = 0x4b47;

/// A Unix time of an extra field, `None` at 0 (not known).
fn unix_u32(t: u32) -> Option<String> {
    (t != 0)
        .then(|| crate::dates::text(i64::from(t as i32)))
        .flatten()
}

/// The four times of an extended timestamp as GrayKey writes it (flags 0x0F: one bit more than the
/// format knows): modified, accessed, changed, created. On a real extraction of 1.3 million entries the
/// fourth is never after the first (20 exceptions), the third rarely before it (0.3 %).
fn graykey_times(data: &[u8]) -> Option<[Option<String>; 4]> {
    if data.len() != 17 || data[0] != 0x0F {
        return None;
    }
    Some([1, 5, 9, 13].map(|o| le32(data, o).and_then(unix_u32)))
}

/// An iPhone's data protection class by its number (`sys/content_protection.h`).
pub(super) fn protection_class(class: i64) -> String {
    let name = match class {
        1 => "A: complete",
        2 => "B: unless open",
        3 => "C: until first unlock",
        4 => "D: none",
        7 => "CX",
        _ => return class.to_string(),
    };
    format!("{class} ({name})")
}

/// What GrayKey's extra fields (`extra`) say of an entry beyond its row: when its inode changed, its
/// owner, its inode, the hashes the tool computed, its data protection class and its extended
/// attributes. `GK` is a version (1), a byte of flags, then the class (u32, flag 1) and the attributes
/// (flag 2: their count, then a length and `name NUL value` each).
fn graykey_details(mut extra: &[u8]) -> Vec<MetadataField> {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut out = Vec::new();
    let mut attributes = Vec::new();
    while extra.len() >= 4 {
        let id = le16(extra, 0).unwrap_or(0);
        let len = le16(extra, 2).unwrap_or(0) as usize;
        let Some(data) = extra.get(4..4 + len) else {
            break;
        };
        extra = &extra[4 + len..];
        match id {
            0x5455 => {
                if let Some([_, _, Some(changed), _]) = graykey_times(data) {
                    out.push(MetadataField::timestamp("Inode change time", changed));
                }
            }
            // Info-ZIP's owner: a version, then a length and that many bytes, twice.
            0x7875 if len == 11 && data[1] == 4 && data[6] == 4 => {
                for (label, at) in [("Owner UID", 2), ("Group GID", 7)] {
                    out.extend(le32(data, at).map(|n| MetadataField::new(label, n.to_string())));
                }
            }
            // `IN`: the inode, then its parent's in the last eight bytes.
            0x4e49 => out.extend(le64(data, 0).map(|n| MetadataField::new("Inode", n.to_string()))),
            // `MD`, `S1`, `S2`.
            0x444d => out.push(MetadataField::new("MD5 (GrayKey)", hex(data))),
            0x3153 => out.push(MetadataField::new("SHA-1 (GrayKey)", hex(data))),
            0x3253 => out.push(MetadataField::new("SHA-256 (GrayKey)", hex(data))),
            GRAYKEY if data.first() == Some(&1) && len >= 2 => {
                let mut at = 2;
                if data[1] & 1 != 0 {
                    if let Some(class) = le32(data, at) {
                        out.push(MetadataField::new(
                            "Data protection class",
                            protection_class(class.into()),
                        ));
                    }
                    at += 4;
                }
                if data[1] & 2 != 0 {
                    at += 4;
                    while let Some(n) = le32(data, at) {
                        let start = at + 4;
                        let Some(pair) = data.get(start..start.saturating_add(n as usize)) else {
                            break;
                        };
                        at = start + n as usize;
                        let mut parts = pair.splitn(2, |b| *b == 0);
                        let name = String::from_utf8_lossy(parts.next().unwrap_or_default());
                        let value = parts.next().unwrap_or_default();
                        attributes.push(MetadataField::new(
                            name,
                            crate::filesystem::format_xattr_value(value),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    out.append(&mut attributes);
    out
}

/// The extra fields this reader uses: ZIP64 sizes/offset, the UTC
/// modification time (extended timestamp, NTFS), the Info-ZIP UTF-8 path.
fn apply_extra(e: &mut Entry, mut extra: &[u8]) {
    while extra.len() >= 4 {
        let id = le16(extra, 0).unwrap_or(0);
        let len = le16(extra, 2).unwrap_or(0) as usize;
        let Some(data) = extra.get(4..4 + len) else {
            break;
        };
        match id {
            // ZIP64: only the fields whose 32-bit value is saturated are
            // present, in this order.
            0x0001 => {
                let mut o = 0;
                let mut take = |v: &mut u64| {
                    if let Some(x) = le64(data, o) {
                        *v = x;
                        o += 8;
                    }
                };
                if e.uncompressed == 0xFFFF_FFFF {
                    take(&mut e.uncompressed);
                }
                if e.compressed == 0xFFFF_FFFF {
                    take(&mut e.compressed);
                }
                if e.local_offset == 0xFFFF_FFFF {
                    take(&mut e.local_offset);
                }
            }
            // Extended timestamp: a byte of flags, then the times it announces, Unix, UTC (0: not known):
            // modified, accessed, created. A central record usually stops at the first; UFED's have all three.
            0x5455 if data.first().is_some_and(|f| f & 1 != 0) => {
                // The ones it has: another field's stay.
                let mut at = 1;
                for (flag, time) in [
                    (1, &mut e.mtime_utc),
                    (2, &mut e.atime_utc),
                    (4, &mut e.ctime_utc),
                ] {
                    if data[0] & flag != 0 {
                        if let Some(t) = le32(data, at) {
                            (*time, e.utc) = (unix_u32(t), true);
                        }
                        at += 4;
                    }
                }
                // GrayKey's third is the inode's change, the creation comes fourth.
                if let Some([.., created]) = graykey_times(data) {
                    e.ctime_utc = created;
                }
            }
            GRAYKEY => e.graykey = true,
            // NTFS: reserved u32, then tag 1 (24 bytes: mtime, atime, ctime).
            0x000a if le16(data, 4) == Some(1) => {
                e.utc = true;
                e.mtime_utc = le64(data, 8).and_then(filetime_utc);
                e.atime_utc = le64(data, 16).and_then(filetime_utc);
                e.ctime_utc = le64(data, 24).and_then(filetime_utc);
            }
            // WinZip AES: version, "AE", strength, the real compression method.
            0x9901 if data.len() >= 7 && &data[2..4] == b"AE" => {
                e.aes = Some((
                    le16(data, 0).unwrap_or(0),
                    data[4],
                    le16(data, 5).unwrap_or(0),
                ));
            }
            // Info-ZIP Unicode path: version, CRC of the header name, name.
            0x7075 if data.first() == Some(&1) && data.len() > 5 => {
                if let Ok(name) = std::str::from_utf8(&data[5..]) {
                    e.name = name.to_string();
                }
            }
            _ => {}
        }
        extra = &extra[4 + len..];
    }
}

/// A DOS date/time as written (the writer's local time, no zone).
fn dos_datetime(date: u16, time: u16) -> Option<String> {
    if date == 0 {
        return None;
    }
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        1980 + (date >> 9),
        (date >> 5) & 0xF,
        date & 0x1F,
        time >> 11,
        (time >> 5) & 0x3F,
        (time & 0x1F) * 2
    ))
}

/// UTF-8 when the entry says so -- or when the bytes simply are valid UTF-8
/// (macOS's own `zip` writes UTF-8 names without the flag; genuine CP437
/// accented bytes almost never form valid UTF-8) -- IBM code page 437
/// otherwise (the format's historical default).
fn decode_name(raw: &[u8], flags: u16) -> String {
    if flags & FLAG_UTF8 != 0 || raw.is_ascii() {
        return String::from_utf8_lossy(raw).into_owned();
    }
    if let Ok(utf8) = std::str::from_utf8(raw) {
        return utf8.to_string();
    }
    raw.iter()
        .map(|&b| {
            if b < 0x80 {
                b as char
            } else {
                CP437_HIGH[(b - 0x80) as usize]
            }
        })
        .collect()
}

const CP437_HIGH: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ', 'Æ',
    'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú', 'ñ', 'Ñ',
    'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕',
    '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦',
    '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐',
    '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩', '≡', '±',
    '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{a0}',
];

fn method_name(method: u16) -> String {
    match method {
        0 => "stored".into(),
        8 => "deflate".into(),
        9 => "deflate64".into(),
        12 => "bzip2".into(),
        14 => "LZMA".into(),
        93 => "Zstandard".into(),
        95 => "XZ".into(),
        98 => "PPMd".into(),
        99 => "AES (WinZip)".into(),
        m => format!("method {m}"),
    }
}

/// `(created, modified, accessed, basis)`: the UTC times of an extra field
/// when the entry has one, else its DOS date -- the writer's local time.
fn entry_dates(e: &Entry) -> (Option<String>, Option<String>, Option<String>, TimeBasis) {
    let known = e.mtime_utc.is_some() || e.atime_utc.is_some() || e.ctime_utc.is_some();
    // Times that are all 0 and the DOS format's own zero (1 January 1980, midnight): no date at all.
    if e.utc && (known || (e.dos_date, e.dos_time) == (0x21, 0)) {
        return (
            e.ctime_utc.clone(),
            e.mtime_utc.clone(),
            e.atime_utc.clone(),
            TimeBasis::Utc,
        );
    }
    let written = dos_datetime(e.dos_date, e.dos_time);
    (None, written, None, TimeBasis::Local)
}

/// The entry's DOS attribute bits (any host sets them -- Info-ZIP on Unix
/// too), a Unix symlink, plus what this reader knows of its content.
fn entry_attributes(e: &Entry) -> Vec<&'static str> {
    let mut out = Vec::new();
    let dos = e.external_attributes as u8;
    for (bit, name) in [
        (0x01, "read-only"),
        (0x02, "hidden"),
        (0x04, "system"),
        (0x20, "archive"),
    ] {
        if dos & bit != 0 {
            out.push(name);
        }
    }
    if e.made_by >> 8 == 3 && (e.external_attributes >> 16) & 0o170000 == 0o120000 {
        out.push("symlink");
    }
    if e.method != METHOD_STORED {
        out.push("compressed");
    }
    if e.flags & FLAG_ENCRYPTED != 0 || e.method == 99 {
        out.push("encrypted");
    }
    out
}

/// Labels of what the ZIP itself says of an entry: not the file's, where the phone's own are known.
pub(super) const ZIP_DATE: &str = "Modified (DOS, local time)";
pub(super) const ZIP_PERMISSIONS: &str = "Unix permissions";

fn entry_metadata(e: &Entry) -> Vec<MetadataField> {
    let mut out = vec![
        MetadataField::new("Compression", method_name(e.method)),
        MetadataField::new("CRC-32", format!("{:08x}", e.crc32)),
    ];
    // Already the row's own date when there's no UTC one.
    if let (Some(dos), Some(_)) = (dos_datetime(e.dos_date, e.dos_time), &e.mtime_utc) {
        out.push(MetadataField::new(ZIP_DATE, dos));
    }
    let host = match e.made_by >> 8 {
        0 => "MS-DOS/Windows (FAT)".to_string(),
        3 => "Unix".to_string(),
        10 => "Windows NTFS".to_string(),
        19 => "macOS".to_string(),
        h => format!("{h}"),
    };
    out.push(MetadataField::new("Created by", host));
    if e.made_by >> 8 == 3 && e.external_attributes >> 16 != 0 {
        out.push(MetadataField::new(
            ZIP_PERMISSIONS,
            format!("{:04o}", (e.external_attributes >> 16) & 0o7777),
        ));
    }
    if e.flags & FLAG_ENCRYPTED != 0 || e.method == 99 {
        out.push(MetadataField::new("Encrypted", "yes"));
    }
    if !e.comment.is_empty() {
        out.push(MetadataField::new("Comment", e.comment.clone()));
    }
    out
}

/// Whether this build decodes compression method `m` (beyond stored).
fn decodable(m: u16) -> bool {
    matches!(m, METHOD_DEFLATE | 12 | 14 | 93 | 95 | 98)
}

/// A decoder for method `m` over an entry's stored bytes: deflate, bzip2,
/// LZMA (a small version/properties header first), Zstandard, xz, PPMd
/// (variant I rev. 1, its order/memory/restore word first) -- all pure Rust.
fn decoder(
    m: u16,
    mut input: std::io::BufReader<Box<dyn Read + Send>>,
    size: u64,
    flags: u16,
) -> std::io::Result<Box<dyn Read + Send>> {
    use std::io::{Error, ErrorKind};
    let bad = |what: &str| Error::new(ErrorKind::InvalidData, what.to_string());
    Ok(match m {
        METHOD_DEFLATE => Box::new(flate2::read::DeflateDecoder::new(input)),
        12 => Box::new(bzip2_rs::DecoderReader::new(input)),
        14 => {
            let mut h = [0u8; 9];
            input.read_exact(&mut h)?;
            if u16::from_le_bytes([h[2], h[3]]) != 5 {
                return Err(bad("unexpected ZIP LZMA properties size"));
            }
            // The window allocated up front: never more than the entry's own
            // size (no match reaches further back than what was written) nor
            // than any real encoder uses -- 4 GiB announced by a small entry is
            // no reason to allocate them.
            const MAX_DICT: u32 = 1 << 30;
            let dict = u32::from_le_bytes([h[5], h[6], h[7], h[8]]);
            if dict > MAX_DICT {
                return Err(bad("ZIP LZMA dictionary out of range"));
            }
            let dict = dict.min(u32::try_from(size).unwrap_or(u32::MAX)).max(4096);
            // Bit 1: the stream ends with a marker rather than at `size`.
            let len = if flags & 0x02 != 0 { u64::MAX } else { size };
            Box::new(
                lzma_rust2::LzmaReader::new_with_props(input, len, h[4], dict, None)
                    .map_err(Error::other)?,
            )
        }
        93 => Box::new(ruzstd::decoding::StreamingDecoder::new(input).map_err(Error::other)?),
        95 => Box::new(lzma_rust2::XzReader::new_mem_limit(
            input,
            true,
            1024 * 1024,
        )),
        98 => {
            let mut h = [0u8; 2];
            input.read_exact(&mut h)?;
            let v = u16::from_le_bytes(h) as u32;
            let (order, mem) = ((v & 0x0f) + 1, (((v >> 4) & 0xff) + 1) << 20);
            let restore = if v >> 12 == 0 {
                ppmd_rust::RestoreMethod::Restart
            } else {
                ppmd_rust::RestoreMethod::CutOff
            };
            Box::new(
                ppmd_rust::Ppmd8Decoder::new(input, order, mem, restore).map_err(Error::other)?,
            )
        }
        _ => return Err(bad("unsupported ZIP compression method")),
    })
}

/// `source` as a ZIP archive, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let Some(Directory { entries, .. }) = read_directory(source.as_ref(), MAX_CENTRAL_DIR)? else {
        return Ok(None);
    };
    let overlapping = overlapping_entries(
        &entries
            .iter()
            .map(|e| (e.local_offset, e.compressed))
            .collect::<Vec<_>>(),
    );
    let extras: Option<Vec<(u64, u16)>> = entries
        .iter()
        .any(|e| e.graykey)
        .then(|| entries.iter().map(|e| e.extra).collect());
    let mut items: Vec<Item> = entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let mut it = item(&source, e);
            if overlapping.contains(&i) && !it.attributes.contains(&super::BOMB_ATTRIBUTE) {
                it.attributes.push(super::BOMB_ATTRIBUTE);
            }
            it
        })
        .collect();
    let phone = super::clbx::apply(&mut items)?;
    let details = extras.map(|extras| -> super::Details {
        Box::new(move |i| {
            let Some(&(at, len)) = extras.get(i) else {
                return Ok(Vec::new());
            };
            let extra = source.read_range(at..at + u64::from(len))?;
            Ok(graykey_details(&extra))
        })
    });
    let fs = ArchiveFs::new("zip", items);
    Ok(Some(Box::new(match phone.or(details) {
        Some(details) => fs.with_details(details),
        None => fs,
    })))
}

/// A local file header is 30 bytes before its name and data.
const LOCAL_HEADER_MIN: u64 = 30;

/// The entries (by index) whose data is shared with another's: an entry
/// starts inside the bytes of an earlier one. Honest archives lay entries
/// end to end; overlapping them is how a few kilobytes expand to gigabytes
/// without any single entry exceeding the deflate ratio (the 2019
/// "non-recursive" zip bomb). `(local offset, compressed size)` each.
fn overlapping_entries(spans: &[(u64, u64)]) -> std::collections::HashSet<usize> {
    let mut order: Vec<usize> = (0..spans.len()).collect();
    order.sort_by_key(|&i| spans[i].0);
    let mut out = std::collections::HashSet::new();
    // The furthest end seen so far, and who reached it.
    let mut reach: Option<(u64, usize)> = None;
    for &i in &order {
        let (start, len) = spans[i];
        if let Some((end, owner)) = reach {
            if start < end {
                out.insert(i);
                out.insert(owner);
            }
        }
        let end = start.saturating_add(LOCAL_HEADER_MIN).saturating_add(len);
        if reach.is_none_or(|(e, _)| end > e) {
            reach = Some((end, i));
        }
    }
    out
}

fn item(source: &Arc<dyn DataSource>, e: Entry) -> Item {
    let (created, modified, accessed, time_basis) = entry_dates(&e);
    let encrypted = e.flags & FLAG_ENCRYPTED != 0 || e.method == 99;
    let name = e
        .name
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    let stored = {
        let (source, at, len, name) = (
            Arc::clone(source),
            e.local_offset,
            e.compressed,
            name.clone(),
        );
        move || -> Result<Box<dyn DataSource>, ForensicsError> {
            let start = data_start(source.as_ref(), at)?;
            open_range(&source, start, len, &name)
        }
    };
    let content = if encrypted {
        encrypted_content(source, &e, name.clone())
    } else {
        match e.method {
            METHOD_STORED => {
                let (source, at, len, name) = (
                    Arc::clone(source),
                    e.local_offset,
                    e.compressed.min(e.uncompressed),
                    name.clone(),
                );
                Content::Lazy(Box::new(move || {
                    let start = data_start(source.as_ref(), at)?;
                    open_range(&source, start, len, &name)
                }))
            }
            METHOD_DEFLATE
                if e.uncompressed > e.compressed.saturating_mul(DEFLATE_MAX_RATIO) + 1024 =>
            {
                Content::Refused(format!(
                    "ZIP entry claims {} bytes from {} compressed: impossible for deflate",
                    e.uncompressed, e.compressed
                ))
            }
            m if decodable(m) => {
                let (source, at, csize, size, name, flags) = (
                    Arc::clone(source),
                    e.local_offset,
                    e.compressed,
                    e.uncompressed,
                    name.clone(),
                    e.flags,
                );
                Content::Lazy(Box::new(move || {
                    let start = data_start(source.as_ref(), at)?;
                    let source = Arc::clone(&source);
                    Ok(Box::new(StreamSource::new(
                        move || {
                            let input = std::io::BufReader::new(Box::new(SourceReader {
                                source: Arc::clone(&source),
                                pos: start,
                                end: start + csize,
                            })
                                as Box<dyn Read + Send>);
                            decoder(m, input, size, flags)
                        },
                        size,
                        name.clone(),
                    )))
                }))
            }
            m => Content::Refused(format!(
                "ZIP compression {} is not supported",
                method_name(m)
            )),
        }
    };
    let raw = (e.method != METHOD_STORED || encrypted).then(|| {
        (
            format!("Compressed data ({})", method_name(e.method)),
            Content::Lazy(Box::new(stored)),
        )
    });
    Item {
        is_dir: e.is_dir(),
        size: e.uncompressed,
        stored_size: e.compressed,
        created,
        modified,
        accessed,
        time_basis,
        attributes: entry_attributes(&e),
        metadata: entry_metadata(&e),
        content,
        raw,
        path: e.name,
    }
}

/// Entries this size or smaller are checked against their CRC with each
/// password that passes the entry's own check (a wrong one passes PKWARE's
/// one time in 256); a bigger one only when several passwords pass.
const MAX_CHECKED: u64 = if cfg!(test) { 1 << 10 } else { 64 << 20 };

/// An encrypted entry's content: opened, when it is read, with the case's
/// passwords ([`crypt`]).
fn encrypted_content(source: &Arc<dyn DataSource>, e: &Entry, name: String) -> Content {
    use crypt::Scheme;
    // "Strong encryption" (flag bit 6): certificates, PKWARE's own.
    if e.flags & 0x40 != 0 {
        return Content::Refused("ZIP strong encryption is not supported".into());
    }
    let (scheme, method, crc_kept) = if e.method == 99 {
        match e.aes {
            Some((version, strength, method)) => (Scheme::Aes { strength }, method, version == 1),
            None => return Content::Refused("ZIP AES entry without its AES field".into()),
        }
    } else {
        // The check byte: the CRC's high byte, the DOS time's when the sizes
        // follow the data (flag bit 3).
        let check = if e.flags & 0x08 != 0 {
            (e.dos_time >> 8) as u8
        } else {
            (e.crc32 >> 24) as u8
        };
        (Scheme::ZipCrypto { check }, e.method, true)
    };
    if method != METHOD_STORED && !decodable(method) {
        return Content::Refused(format!(
            "ZIP compression {} is not supported",
            method_name(method)
        ));
    }
    let (source, at, csize, size, flags, crc) = (
        Arc::clone(source),
        e.local_offset,
        e.compressed,
        e.uncompressed,
        e.flags,
        e.crc32,
    );
    // The plain stream with one password, or `None` when it fails the check.
    let plain = move |source: &Arc<dyn DataSource>,
                      start: u64,
                      password: &str|
          -> std::io::Result<Option<Box<dyn Read + Send>>> {
        let Some((stream, _)) = crypt::open_one(source, start, csize, scheme, password)? else {
            return Ok(None);
        };
        Ok(Some(if method == METHOD_STORED {
            stream
        } else {
            decoder(method, std::io::BufReader::new(stream), size, flags)?
        }))
    };
    Content::Lazy(Box::new(move || {
        let start = data_start(source.as_ref(), at)?;
        let passwords = crypt::candidates();
        if size <= MAX_CHECKED {
            for p in &passwords {
                let Ok(Some(mut stream)) = plain(&source, start, p) else {
                    continue;
                };
                let mut out = Vec::new();
                if stream.by_ref().take(size).read_to_end(&mut out).is_err() {
                    continue;
                }
                if out.len() as u64 == size && (!crc_kept || crypt::crc32(&out) == crc) {
                    return Ok(Box::new(crate::datasource::memory::BytesSource::new(out))
                        as Box<dyn DataSource>);
                }
            }
            return Err(fs_err(
                "encrypted ZIP entry: no password of the case opens it",
            ));
        }
        let mut passing: Vec<String> = passwords
            .into_iter()
            .filter(|p| matches!(plain(&source, start, p), Ok(Some(_))))
            .collect();
        // The last one left needs no reading; a wrong one's data seldom decompresses for long.
        while passing.len() > 1
            && !plain(&source, start, &passing[0])
                .is_ok_and(|s| s.is_some_and(|s| is_whole(s, size, crc_kept.then_some(crc))))
        {
            passing.remove(0);
        }
        let Some(password) = passing.into_iter().next() else {
            return Err(fs_err(
                "encrypted ZIP entry: no password of the case opens it",
            ));
        };
        let source = Arc::clone(&source);
        Ok(Box::new(StreamSource::new(
            move || {
                plain(&source, start, &password)?.ok_or_else(|| {
                    std::io::Error::other("encrypted ZIP entry: its password no longer opens it")
                })
            },
            size,
            name.clone(),
        )) as Box<dyn DataSource>)
    }))
}

/// Whether `stream` gives `size` bytes, of this CRC when the entry keeps it.
fn is_whole(stream: Box<dyn Read + Send>, size: u64, crc: Option<u32>) -> bool {
    let mut stream = stream.take(size);
    let (mut buf, mut hash, mut seen) = (vec![0; 1 << 16], crc32fast::Hasher::new(), 0);
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return seen == size && crc.is_none_or(|c| c == hash.finalize()),
            Ok(n) => {
                hash.update(&buf[..n]);
                seen += n as u64;
            }
            Err(_) => return false,
        }
    }
}

fn open_range(
    source: &Arc<dyn DataSource>,
    start: u64,
    len: u64,
    name: &str,
) -> Result<Box<dyn DataSource>, ForensicsError> {
    Ok(Box::new(crate::filesystem::RunFileSource::new(
        Arc::clone(source),
        vec![(start, len)],
        len,
        name.to_string(),
        None,
        None,
        None,
    )))
}

/// Where an entry's stored bytes start, past its local header at `at`.
pub(crate) fn data_start(source: &dyn DataSource, at: u64) -> Result<u64, ForensicsError> {
    let header = source.read_range(at..at + 30).map_err(ForensicsError::Io)?;
    if le32(&header, 0) != Some(LOCAL_SIG) {
        return Err(fs_err(
            "ZIP local header not found where the directory says",
        ));
    }
    let name_len = le16(&header, 26).unwrap_or(0) as u64;
    let extra_len = le16(&header, 28).unwrap_or(0) as u64;
    Ok(at + 30 + name_len + extra_len)
}

mod crypt;

#[cfg(test)]
pub(crate) mod tests;
