//! The index of the Windows thumbnail cache (`thumbcache_idx.db`,
//! `iconcache_idx.db`): a table of slots keyed by the thumbnail cache id,
//! each giving where that picture is in every size's cache file.
//!
//! Layouts read from real indexes (Windows 7: 4 files of one machine;
//! Windows 8.1: the 2 of one profile; Windows 10/11: 8 files of 4 machines,
//! each cross-checked against the cache files it points into):
//!
//! ```text
//! Windows 7  (version 21): "IMMM", version, type, used, slots | 24-byte header
//!                          slot (32 bytes): hash (8), flags (4), 5 offsets (4 each)
//! Windows 10 (version 32): 4 bytes, "IMMM", version, 0, ?, used, slots,
//!                          14 first-free offsets, ... | 144-byte header
//!                          slot (72 bytes): hash (8), width | height << 12 (4),
//!                          0 or 0x80000000 (4), 14 offsets (4 each)
//! Windows 8.1 (version 31): as Windows 10, with 11 sizes | 120-byte header
//!                          slot (64 bytes): ..., 11 offsets, 4 unused
//! ```
//!
//! An unused slot is zeros (a slot Windows emptied keeps all-ones offsets);
//! an offset of `0xFFFFFFFF` means "no picture of that size". The offsets are
//! the entries' positions in the cache files, in the order of
//! [`super::thumbcache::size_name`]. The Windows 10 flags word is the
//! thumbnail's width (bits 0-11) and height (bits 12-23) when the second word
//! is 0 (111 of 111 entries checked against the 32-pixel cache); the Windows
//! 7 flags are shown as stored. Windows 8.0's index (versions 22-30) was
//! not at hand: taken as 8.1's from version 26 on, unverified; older ones
//! (22-25) are not read.

use std::sync::Arc;

use super::thumbcache::size_name;
use super::{element, field};
use crate::datasource::DataSource;
use crate::filesystem::archive::{Content, Item};

/// An index read at most.
const MAX_FILE: u64 = 64 << 20;
const NONE: u32 = 0xFFFF_FFFF;

pub(super) fn sniff(head: &[u8]) -> bool {
    head.starts_with(b"IMMM") || head.get(4..8) == Some(b"IMMM")
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Where the slots start, the slot size, the number of offsets per slot, the
/// header's own count of used slots and of slots.
struct Layout {
    version: u32,
    start: usize,
    slot: usize,
    offsets: usize,
    used: u32,
    slots: u32,
}

fn layout(d: &[u8]) -> Option<Layout> {
    if d.starts_with(b"IMMM") {
        let version = le32(d, 4)?;
        (version <= 21).then_some(Layout {
            version,
            start: 24,
            slot: 32,
            offsets: 5,
            used: le32(d, 12)?,
            slots: le32(d, 16)?,
        })
    } else if d.get(4..8) == Some(b"IMMM") {
        let version = le32(d, 8)?;
        let (start, slot, offsets) = match version {
            32.. => (144, 72, 14),
            // Windows 8.1 (31; 8.0's own number unseen): 11 sizes, a slot
            // of 64 bytes (4 after the offsets, unused).
            26..=31 => (120, 64, 11),
            _ => return None,
        };
        Some(Layout {
            version,
            start,
            slot,
            offsets,
            used: le32(d, 20)?,
            slots: le32(d, 24)?,
        })
    } else {
        None
    }
}

pub(super) fn items(source: Arc<dyn DataSource>, name: Option<&str>) -> Vec<Item> {
    let Ok(d) = source.read_range(0..source.len().min(MAX_FILE)) else {
        return Vec::new();
    };
    let Some(l) = layout(&d) else {
        return Vec::new();
    };
    let file_name = name.unwrap_or("thumbcache_idx.db");
    let lower = file_name.to_ascii_lowercase();
    let (kind, prefix) = if lower.starts_with("iconcache") {
        ("icon", "iconcache")
    } else {
        ("thumbnail", "thumbcache")
    };
    let fitting = (d.len().saturating_sub(l.start) / l.slot) as u32;
    let slots = l.slots.min(fitting);
    let empty: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(vec![]));
    let mut names = std::collections::HashMap::<String, u32>::new();
    let mut out = Vec::new();
    for i in 0..slots {
        let at = l.start + i as usize * l.slot;
        let Some(slot) = d.get(at..at + l.slot) else {
            break;
        };
        let hash = &slot[..8];
        if hash.iter().all(|&b| b == 0) {
            continue;
        }
        let cache_id: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        let flags = le32(slot, 8).unwrap_or(0);
        let (second, offsets_at) = if l.version >= 26 {
            (le32(slot, 12).unwrap_or(0), 16)
        } else {
            (0, 12)
        };
        let present: Vec<(String, u32)> = (0..l.offsets)
            .filter_map(|k| {
                let o = le32(slot, offsets_at + 4 * k)?;
                (o != NONE).then(|| (size_name(l.version, k as u32).to_string(), o))
            })
            .collect();
        let mut metadata = vec![
            field("Embedded in", format!("Windows {kind} cache index")),
            field("Kind", format!("{kind} index entry")),
            field("Cache file", file_name),
            field(
                "Cache format version",
                format!(
                    "{} ({})",
                    l.version,
                    super::thumbcache::windows_version(l.version)
                ),
            ),
            field("Thumbnail cache id", cache_id.clone()),
            field("Index slot", format!("{i} of {slots} ({} used)", l.used)),
        ];
        if present.is_empty() {
            metadata.push(field("Sizes in the caches", "none (no picture left)"));
        } else {
            let sizes: Vec<String> = present.iter().map(|(s, _)| s.clone()).collect();
            metadata.push(field("Sizes in the caches", sizes.join(", ")));
            for (size, o) in &present {
                let cache = format!("{prefix}_{size}.db");
                metadata.push(field(
                    &format!("Offset in {cache}"),
                    format!("{o} (0x{o:X})"),
                ));
            }
        }
        if l.version >= 26 && second == 0 && flags != 0 {
            metadata.push(field(
                "Size in pixels (index)",
                format!("{} × {}", flags & 0xFFF, (flags >> 12) & 0xFFF),
            ));
        } else {
            metadata.push(field(
                "Flags (as stored)",
                format!("0x{flags:08X} / 0x{second:08X}"),
            ));
        }
        let n = names.entry(cache_id.clone()).or_insert(0);
        *n += 1;
        let path = if *n == 1 {
            cache_id
        } else {
            format!("{cache_id}-{n}")
        };
        out.push(element(
            path,
            0,
            Content::Range(Arc::clone(&empty), 0, 0),
            metadata,
        ));
    }
    out
}
