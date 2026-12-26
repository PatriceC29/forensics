//! The Windows Explorer thumbnail cache (`thumbcache_<size>.db`,
//! `iconcache_<size>.db`, Vista and later): a header, then entries one
//! after the other -- each a 56-byte header, an identifier, padding and the
//! picture (BMP, JPEG or PNG as Explorer stored it).
//!
//! Layout verified against the caches of a Windows 11 machine (format
//! version 32) and of a Windows 7 (version 21: 48-byte entry header, neither
//! extension nor dimensions); the Vista header differs by an 8-byte extension
//! field in place of the dimensions (taken from the published description, no
//! sample at hand):
//!
//! ```text
//! header: "CMMM", version, cache type, (reserved), first entry offset,
//!         first available offset
//! entry : "CMMM", entry size, entry hash (8), [extension (8)] identifier
//!         size, padding size, data size, [width, height], unknown, data
//!         checksum (8), header checksum (8), identifier (UTF-16), padding,
//!         data
//! ```
//!
//! The identifier is the entry hash written as 16 hexadecimal characters
//! (its bytes in file order): Windows' **thumbnail cache id** of the file --
//! the key the Windows Search index (`System.ThumbnailCacheId`) uses to
//! name the file, which is what links a thumbnail to its original. The
//! header checksum is CRC-64 (reflected, polynomial `92C64265D32139A4`,
//! initial value all ones) over the first 48 bytes of the entry and is
//! **checked**; what the data checksum covers could not be established on
//! real data, so it is shown as stored.
//!
//! Entries are also looked for **after the first available offset**, in the
//! rest of the file: space Explorer freed and didn't overwrite still holds
//! whole entries, found by their signature and a valid header checksum --
//! thumbnails of files that may be gone.

use std::sync::Arc;

use super::{element, field};
use crate::datasource::DataSource;
use crate::filesystem::archive::{Content, Item};
use crate::filesystem::MetadataField;

const HEADER: usize = 24;
const ENTRY_HEADER: usize = 56;
/// Windows 7's entries have no extension field and no dimensions.
const WIN7_ENTRY_HEADER: usize = 48;

/// The three entry layouts: Vista's (an 8-byte extension), Windows 7's (format
/// version 21: the identifier size straight after the hash, checked on a real
/// machine) and Windows 8 and later (dimensions).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Vista,
    Win7,
    Modern,
}

impl Layout {
    fn of(version: u32) -> Layout {
        match version {
            0..=20 => Layout::Vista,
            21..=25 => Layout::Win7,
            _ => Layout::Modern,
        }
    }

    fn header_len(self) -> usize {
        if self == Layout::Win7 {
            WIN7_ENTRY_HEADER
        } else {
            ENTRY_HEADER
        }
    }
}
/// An entry larger than this isn't one.
const MAX_ENTRY: usize = 32 << 20;
/// A cache file read at most.
const MAX_FILE: u64 = 512 << 20;
/// Entries listed at most.
const MAX_ENTRIES: usize = 200_000;

pub(super) fn sniff(head: &[u8]) -> bool {
    head.starts_with(b"CMMM")
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// CRC-64, reflected, polynomial `0x92C64265D32139A4`, initial value all
/// ones, no final inversion.
fn crc64(data: &[u8]) -> u64 {
    const POLY: u64 = 0x92C6_4265_D321_39A4;
    let mut crc = u64::MAX;
    for &b in data {
        crc ^= b as u64;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// For the tests: the header checksum of an entry's first 48 bytes.
#[cfg(test)]
pub(super) fn crc64_for_tests(data: &[u8]) -> u64 {
    crc64(data)
}

/// What a cache type value names: the thumbnail size (or kind).
/// The size class a cache file (or an index slot) of `cache_type` holds.
pub(super) fn size_name(version: u32, cache_type: u32) -> &'static str {
    const NEW: [&str; 14] = [
        "16",
        "32",
        "48",
        "96",
        "256",
        "768",
        "1280",
        "1920",
        "2560",
        "sr",
        "wide",
        "exif",
        "wide_alternate",
        "custom_stream",
    ];
    // Windows 8 / 8.1 (read on a real 8.1 profile: the cache files and
    // their index agree).
    const WIN8: [&str; 11] = [
        "16",
        "32",
        "48",
        "96",
        "256",
        "1024",
        "1600",
        "sr",
        "wide",
        "exif",
        "wide_alternate",
    ];
    const OLD: [&str; 5] = ["32", "96", "256", "1024", "sr"];
    let table: &[&str] = match version {
        32.. => &NEW,
        26..=31 => &WIN8,
        _ => &OLD,
    };
    table.get(cache_type as usize).copied().unwrap_or("")
}

fn cache_kind(version: u32, cache_type: u32) -> String {
    let named = size_name(version, cache_type);
    if named.is_empty() {
        format!("type {cache_type}")
    } else if named.chars().all(|c| c.is_ascii_digit()) {
        format!("{named} px")
    } else {
        named.to_string()
    }
}

pub(super) fn windows_version(version: u32) -> &'static str {
    match version {
        0..=20 => "Windows Vista",
        21 => "Windows 7",
        22..=29 => "Windows 8",
        30 | 31 => "Windows 8.1",
        _ => "Windows 10/11",
    }
}

struct Entry {
    at: usize,
    header_len: usize,
    size: usize,
    hash: u64,
    /// The file extension Windows 7 and earlier record.
    ext: Option<String>,
    id_len: usize,
    pad_len: usize,
    data_len: usize,
    width: u32,
    height: u32,
    unknown: u32,
    data_crc: u64,
    header_crc: u64,
    header_ok: bool,
}

/// The entry at `at`, if its fields fit.
fn parse(d: &[u8], at: usize, layout: Layout) -> Option<Entry> {
    let header_len = layout.header_len();
    if d.get(at..at + 4)? != b"CMMM" {
        return None;
    }
    let size = le32(d, at + 4)? as usize;
    if !(header_len..=MAX_ENTRY).contains(&size) || at + size > d.len() {
        return None;
    }
    let hash = le64(d, at + 8)?;
    let (ext, id_len, pad_len, data_len, width, height, unknown) = if layout == Layout::Win7 {
        (
            None,
            le32(d, at + 16)? as usize,
            le32(d, at + 20)? as usize,
            le32(d, at + 24)? as usize,
            0,
            0,
            le32(d, at + 28)?,
        )
    } else if layout == Layout::Modern {
        (
            None,
            le32(d, at + 16)? as usize,
            le32(d, at + 20)? as usize,
            le32(d, at + 24)? as usize,
            le32(d, at + 28)?,
            le32(d, at + 32)?,
            le32(d, at + 36)?,
        )
    } else {
        let units: Vec<u16> = (0..4)
            .filter_map(|i| {
                Some(u16::from_le_bytes(
                    d.get(at + 16 + i * 2..at + 18 + i * 2)?.try_into().ok()?,
                ))
            })
            .take_while(|&u| u != 0)
            .collect();
        (
            Some(String::from_utf16_lossy(&units)).filter(|e| !e.is_empty()),
            le32(d, at + 24)? as usize,
            le32(d, at + 28)? as usize,
            le32(d, at + 32)? as usize,
            0,
            0,
            le32(d, at + 36)?,
        )
    };
    if header_len
        .checked_add(id_len)?
        .checked_add(pad_len)?
        .checked_add(data_len)?
        > size
    {
        return None;
    }
    // The checksums close the header: data checksum, then header checksum over
    // everything before it.
    let crc_at = header_len - 8;
    let header_crc = le64(d, at + crc_at)?;
    Some(Entry {
        at,
        header_len,
        size,
        hash,
        ext,
        id_len,
        pad_len,
        data_len,
        width,
        height,
        unknown,
        data_crc: le64(d, at + crc_at - 8)?,
        header_crc,
        header_ok: crc64(&d[at..at + crc_at]) == header_crc,
    })
}

/// A picture's format and size from its first bytes.
fn image_info(b: &[u8]) -> (&'static str, &'static str, Option<(u32, u32)>) {
    if b.starts_with(b"BM") {
        let dims = (|| {
            let w = i32::from_le_bytes(b.get(18..22)?.try_into().ok()?);
            let h = i32::from_le_bytes(b.get(22..26)?.try_into().ok()?);
            Some((w.unsigned_abs(), h.unsigned_abs()))
        })();
        ("BMP", "bmp", dims)
    } else if b.starts_with(b"\x89PNG") {
        let dims = (|| Some((be32(b, 16)?, be32(b, 20)?)))();
        ("PNG", "png", dims)
    } else if b.starts_with(&[0xFF, 0xD8]) {
        ("JPEG", "jpg", jpeg_size(b))
    } else {
        ("unknown", "bin", None)
    }
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Width and height from the first start-of-frame marker.
fn jpeg_size(b: &[u8]) -> Option<(u32, u32)> {
    let mut at = 2;
    while at + 4 <= b.len() {
        if b[at] != 0xFF {
            return None;
        }
        let marker = b[at + 1];
        let len = u16::from_be_bytes([b[at + 2], b[at + 3]]) as usize;
        if matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            let h = u16::from_be_bytes([*b.get(at + 5)?, *b.get(at + 6)?]);
            let w = u16::from_be_bytes([*b.get(at + 7)?, *b.get(at + 8)?]);
            return Some((w as u32, h as u32));
        }
        if marker == 0xDA || len < 2 {
            return None;
        }
        at += 2 + len;
    }
    None
}

pub(super) fn items(source: Arc<dyn DataSource>, name: Option<&str>) -> Vec<Item> {
    let len = source.len().min(MAX_FILE);
    let Ok(d) = source.read_range(0..len) else {
        return Vec::new();
    };
    let (Some(version), Some(cache_type)) = (le32(&d, 4), le32(&d, 8)) else {
        return Vec::new();
    };
    if d.get(..4) != Some(b"CMMM") {
        return Vec::new();
    }
    let layout = Layout::of(version);
    let (first, avail) = if layout == Layout::Modern {
        (le32(&d, 16), le32(&d, 20))
    } else {
        (le32(&d, 12), le32(&d, 16))
    };
    let first = (first.unwrap_or(HEADER as u32) as usize).clamp(HEADER, d.len());
    let live_end = avail
        .map(|a| a as usize)
        .filter(|&a| a >= first && a <= d.len())
        .unwrap_or(d.len());
    let file_name = name.unwrap_or("thumbcache");
    let icons = file_name.to_ascii_lowercase().starts_with("iconcache");
    let kind = cache_kind(version, cache_type);

    // Live entries one after the other (resynchronising on damage), then
    // the stale area by signature and checksum.
    let mut found: Vec<(Entry, bool)> = Vec::new();
    let mut at = first;
    while at + layout.header_len() <= live_end && found.len() < MAX_ENTRIES {
        match parse(&d, at, layout) {
            Some(e) => {
                at += e.size;
                found.push((e, true));
            }
            None => at += 8,
        }
    }
    let mut at = live_end.next_multiple_of(8);
    while at + layout.header_len() <= d.len() && found.len() < MAX_ENTRIES {
        match parse(&d, at, layout).filter(|e| e.header_ok) {
            Some(e) => {
                at += e.size;
                found.push((e, false));
            }
            None => at += 8,
        }
    }

    let source: Arc<dyn DataSource> =
        Arc::new(crate::datasource::memory::BytesSource::new(d.clone()));
    let mut names = std::collections::HashMap::<String, u32>::new();
    let mut out = Vec::new();
    for (e, live) in found {
        let id_bytes = e.hash.to_le_bytes();
        let cache_id: String = id_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let ident_units: Vec<u16> = (0..e.id_len / 2)
            .filter_map(|i| {
                Some(u16::from_le_bytes(
                    d.get(e.at + e.header_len + i * 2..e.at + e.header_len + i * 2 + 2)?
                        .try_into()
                        .ok()?,
                ))
            })
            .collect();
        let identifier = String::from_utf16_lossy(&ident_units);
        let data_at = e.at + e.header_len + e.id_len + e.pad_len;
        let data = &d[data_at..data_at + e.data_len];
        let (format, ext, dims) = image_info(data);
        let ext = if e.data_len == 0 { "empty" } else { ext };
        let mut metadata: Vec<MetadataField> = vec![
            field(
                "Embedded in",
                format!("Windows {} cache", if icons { "icon" } else { "thumbnail" }),
            ),
            field("Kind", if icons { "icon" } else { "thumbnail" }),
            field("Cache file", file_name),
            field("Cache size class", kind.clone()),
            field(
                "Cache format version",
                format!("{version} ({})", windows_version(version)),
            ),
            field("Thumbnail cache id", cache_id.clone()),
        ];
        if !identifier.is_empty() && identifier != cache_id {
            metadata.push(field("Identifier string", identifier));
        }
        if let Some(x) = &e.ext {
            metadata.push(field("File extension (recorded)", x.clone()));
        }
        metadata.push(field(
            "Status",
            if live {
                "in the live area"
            } else {
                "after the live area (freed space: deleted or stale)"
            },
        ));
        metadata.push(field("Entry offset", format!("{} (0x{:X})", e.at, e.at)));
        metadata.push(field("Entry size", e.size.to_string()));
        metadata.push(field("Data size", e.data_len.to_string()));
        if e.pad_len > 0 {
            metadata.push(field("Padding size", e.pad_len.to_string()));
        }
        if e.width > 0 || e.height > 0 {
            metadata.push(field(
                "Size in pixels (entry)",
                format!("{} × {}", e.width, e.height),
            ));
        }
        if e.data_len > 0 {
            metadata.push(field("Image format", format));
            if let Some((w, h)) = dims {
                metadata.push(field("Size in pixels (image)", format!("{w} × {h}")));
            }
        }
        metadata.push(field(
            "Header checksum",
            format!(
                "{:016x} ({})",
                e.header_crc,
                if e.header_ok { "valid" } else { "INVALID" }
            ),
        ));
        metadata.push(field(
            "Data checksum (as stored, not verified)",
            format!("{:016x}", e.data_crc),
        ));
        if e.unknown != 0 {
            metadata.push(field("Unknown field", format!("0x{:08X}", e.unknown)));
        }
        let base = format!("{cache_id}.{ext}");
        let dir = if live { "" } else { "freed/" };
        let n = names.entry(format!("{dir}{base}")).or_insert(0);
        *n += 1;
        let path = if *n == 1 {
            format!("{dir}{base}")
        } else {
            format!("{dir}{cache_id}-{n}.{ext}")
        };
        out.push(element(
            path,
            e.data_len as u64,
            Content::Range(Arc::clone(&source), data_at as u64, e.data_len as u64),
            metadata,
        ));
    }
    out
}
