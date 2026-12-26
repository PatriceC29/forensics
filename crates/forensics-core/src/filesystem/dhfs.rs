//! DHFS4.1, the disk format of Dahua's video recorders (DVR, XVR, NVR), as `docs/dhfs.md` establishes it from a
//! real disk (no public description exists): a volume of **recordings**, one per root of the index, each the
//! concatenation of its 2 MiB blocks in the order of their start -- a continuous `.dav` stream of `DHAV` frames,
//! the frames running on from one block to the next.
//!
//! - Sector 0: `DHFS4.1`; at byte 0x3C20 the **areas** (0x40 bytes each: `+0x08` 0x22, `+0x24` its first sector,
//!   `+0x2C` its sectors, both u64); a 1 TB disk has four, written in turn.
//! - Each area, relative to its first sector: its header at +0x22 (`+0x10`/`+0x14` its first and last dates,
//!   `+0x18` the entries of its table, `+0x30` the sectors of a block, `+0x44` the table's sector, `+0x48` block 0's
//!   sector); the table, 32 bytes an entry: `+0` the kind (1 a root, 2 a fragment, 0xFE reserved), `+4` its start,
//!   `+8` its end, `+12` its block, `+16` (a root's, and its closing fragment's: no block of its own) a length,
//!   `+20` the previous block of its chain, `+24` its root.
//! - Dates are packed in a u32: seconds bits 0-5, minutes 6-11, hours 12-16, day 17-21, month 22-25, year from 2000
//!   26-31 -- the recorder's own clock, no zone recorded (`TimeBasis::Local`).
//!
//! A recording is listed under its channel (`CH01`...: the channel its first frame names), named by its start and
//! end and its root's number. Blocks no root lists (overwritten, never indexed) are not listed yet.

use std::collections::HashMap;
use std::sync::Arc;

use super::archive::{ArchiveFs, Content, Item};
use super::{
    FileSystem, FileSystemParser, FsInfo, FsProperty, MetadataField, RunFileSource, TimeBasis,
};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const SIGNATURE: &[u8] = b"DHFS4.1";
const SECTOR: u64 = 512;
/// The area table (byte offset in sector 0's track).
const AREAS_AT: u64 = 0x3C40;
const AREA_LEN: u64 = 0x40;
const MAX_AREAS: u64 = 64;
/// Entries of an area's table read at most (0x1C9C0 on a 250 GB area).
const MAX_ENTRIES: u64 = 8_000_000;
/// Blocks of one recording at most (468 for an hour of a channel's main stream).
const MAX_BLOCKS: usize = 1_000_000;
/// Bytes of a recording's first block read to find its channel.
const PROBE: u64 = 256 * 1024;

fn err(m: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(m.into())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

/// A packed date as `YYYY-MM-DD HH:MM:SS`, when it is one.
pub fn date(v: u32) -> Option<String> {
    let (s, mi, h) = (v & 63, (v >> 6) & 63, (v >> 12) & 31);
    let (d, mo, y) = ((v >> 17) & 31, (v >> 22) & 15, 2000 + (v >> 26));
    (v != 0 && s < 60 && mi < 60 && h < 24 && (1..=31).contains(&d) && (1..=12).contains(&mo))
        .then(|| format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}"))
}

pub fn detect(head: &[u8]) -> bool {
    head.starts_with(SIGNATURE)
}

/// One area of the disk: its first sector and its sectors.
struct Area {
    start: u64,
    sectors: u64,
}

fn areas(src: &dyn DataSource) -> Result<Vec<Area>, ForensicsError> {
    let raw = src
        .read_range(AREAS_AT..AREAS_AT + AREA_LEN * MAX_AREAS)
        .map_err(|e| err(e.to_string()))?;
    let mut out = Vec::new();
    for e in raw.chunks_exact(AREA_LEN as usize) {
        if u32_at(e, 0x08) != 0x22 {
            break;
        }
        let (start, sectors) = (u64_at(e, 0x24), u64_at(e, 0x2C));
        if sectors == 0 || start.saturating_add(sectors).saturating_mul(SECTOR) > src.len() {
            break;
        }
        out.push(Area { start, sectors });
    }
    Ok(out)
}

/// A recording: its root, its blocks' byte ranges in order, its first and last dates.
struct Recording {
    area: usize,
    root: u32,
    start: u32,
    end: u32,
    runs: Vec<(u64, u64)>,
}

/// An area's recordings, and its first and last dates.
/// An area's recordings, its first and last dates, and its reserved blocks (where the recorder keeps its log):
/// their byte offset and length.
type AreaRecordings = (
    Vec<Recording>,
    Option<String>,
    Option<String>,
    Option<(u64, u64)>,
);

/// The recordings of `area` (number `n`), and the area's first and last dates.
fn recordings(
    src: &dyn DataSource,
    area: &Area,
    n: usize,
) -> Result<AreaRecordings, ForensicsError> {
    let base = area.start * SECTOR;
    let head_at = base + 0x22 * SECTOR;
    let head = src
        .read_range(head_at..head_at + SECTOR)
        .map_err(|e| err(e.to_string()))?;
    let (count, block, table, data) = (
        u64::from(u32_at(&head, 0x18)),
        u64::from(u32_at(&head, 0x30)),
        u64::from(u32_at(&head, 0x44)),
        u64::from(u32_at(&head, 0x48)),
    );
    if count == 0
        || count > MAX_ENTRIES
        || block == 0
        || table >= data
        || data >= area.sectors
        || table * SECTOR + count * 32 > data * SECTOR
    {
        return Err(err(format!("DHFS area {n}: header out of bounds")));
    }
    let raw = src
        .read_range(base + table * SECTOR..base + table * SECTOR + count * 32)
        .map_err(|e| err(e.to_string()))?;
    let blocks = (area.sectors - data) / block;
    let mut roots: HashMap<u32, Vec<(u32, u32, u64)>> = HashMap::new();
    for e in raw.chunks_exact(32) {
        if !matches!(e[0], 1 | 2) {
            continue;
        }
        let (start, end, blk, root) = (
            u32_at(e, 4),
            u32_at(e, 8),
            u64::from(u32_at(e, 12)),
            u32_at(e, 24),
        );
        // A fragment with a `+16` closes its recording (its block is 0, its previous one the last): no data.
        if blk >= blocks || date(start).is_none() || (e[0] == 2 && u32_at(e, 16) != 0) {
            continue;
        }
        let list = roots.entry(root).or_default();
        if list.len() < MAX_BLOCKS {
            list.push((start, end, blk));
        }
    }
    let len = block * SECTOR;
    let mut out: Vec<Recording> = roots
        .into_iter()
        .map(|(root, mut list)| {
            // In the order of their start (the chains of a root alternate in time).
            list.sort_by_key(|&(s, _, b)| (s, b));
            Recording {
                area: n,
                root,
                start: list[0].0,
                end: list
                    .iter()
                    .map(|x| x.1)
                    .filter(|e| date(*e).is_some())
                    .max()
                    .unwrap_or(list[0].1),
                runs: list
                    .iter()
                    .map(|&(_, _, b)| (base + (data + b * block) * SECTOR, len))
                    .collect(),
            }
        })
        .collect();
    out.sort_by_key(|r| (r.start, r.root));
    // The table's first entries are reserved (0xFE): their blocks hold the recorder's own data, its log.
    let reserved = raw.chunks_exact(32).take_while(|e| e[0] == 0xFE).count() as u64;
    let reserved = (reserved > 0 && reserved <= blocks)
        .then(|| (base + data * SECTOR, reserved * block * SECTOR));
    Ok((
        out,
        date(u32_at(&head, 0x10)),
        date(u32_at(&head, 0x14)),
        reserved,
    ))
}

/// The channel the first `DHAV` frame of `runs` names (0-based), and where that frame starts in the first
/// block: a recording's first block begins with the end of the frame its predecessor cut.
fn first_frame(src: &dyn DataSource, runs: &[(u64, u64)]) -> Option<(u8, u64)> {
    let &(at, len) = runs.first()?;
    let b = src.read_range(at..at + len.min(PROBE)).ok()?;
    let i = b.windows(4).position(|w| w == b"DHAV")?;
    Some((*b.get(i + 6)?, i as u64))
}

/// Seconds of a packed date since 2000 (for comparing with some slack).
fn seconds(v: u32) -> i64 {
    let days = |y: i64, m: i64, d: i64| {
        // Days since 2000-01-01, by the civil calendar.
        let (y, m) = if m <= 2 { (y - 1, m + 12) } else { (y, m) };
        365 * y + y / 4 - y / 100 + y / 400 + (153 * (m - 3) + 2) / 5 + d
    };
    let d = days(
        2000 + i64::from(v >> 26),
        i64::from((v >> 22) & 15),
        i64::from((v >> 17) & 31),
    );
    d * 86_400
        + i64::from((v >> 12) & 31) * 3600
        + i64::from((v >> 6) & 63) * 60
        + i64::from(v & 63)
}

/// Where the recording ends in its last block `b`: after the last frame of the chain of `ch`'s frames dated within
/// `start` .. `end` (a minute's slack), each closed by its `dhav` and length. Before the first frame: the end of a
/// frame begun in the block before, kept. No frame at all: the whole block.
fn last_frame_end(b: &[u8], ch: u8, start: u32, end: u32) -> usize {
    let (lo, hi) = (seconds(start), seconds(end) + 60);
    let frame = |i: usize| -> Option<usize> {
        let h = b.get(i..i + 24)?;
        let len = u32::from_le_bytes(h[12..16].try_into().ok()?) as usize;
        let packed = u32::from_le_bytes(h[16..20].try_into().ok()?);
        let s = seconds(packed);
        let tail = b.get(i.checked_add(len)?.checked_sub(8)?..i + len)?;
        (&h[..4] == b"DHAV"
            && h[6] == ch
            && len >= 32
            && date(packed).is_some()
            && (lo..=hi).contains(&s)
            && &tail[..4] == b"dhav"
            && u32::from_le_bytes(tail[4..8].try_into().ok()?) as usize == len)
            .then_some(len)
    };
    let Some(first) = b.windows(4).position(|w| w == b"DHAV") else {
        return b.len();
    };
    let mut i = first;
    while let Some(len) = frame(i) {
        i += len;
    }
    i
}

/// The volume of a DHFS4.1 disk.
pub fn open(src: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
    let head = src.read_range(0..16).map_err(|e| err(e.to_string()))?;
    if !detect(&head) {
        return Err(err("not DHFS4.1"));
    }
    let areas = areas(src.as_ref())?;
    if areas.is_empty() {
        return Err(err("DHFS4.1 without an area"));
    }
    let mut items = Vec::new();
    let mut total = 0u64;
    let mut properties = vec![FsProperty::number("dhfsAreas", areas.len() as u64)];
    for (n, area) in areas.iter().enumerate() {
        let (recs, first, last, reserved) = match recordings(src.as_ref(), area, n) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("{e}");
                continue;
            }
        };
        if let (Some(f), Some(l)) = (first, last) {
            properties.push(FsProperty::text("dhfsArea", format!("{n}: {f} - {l}")));
        }
        // The reserved blocks as a file of their own: the recorder's log is read from it (`artifacts::dvr`).
        if let Some((at, len)) = reserved {
            let mut item = Item::new(
                format!("_DHFS/reserved area {n}.bin"),
                false,
                len,
                Content::Range(Arc::clone(&src), at, len),
            );
            item.stored_size = len;
            item.time_basis = TimeBasis::Local;
            item.metadata = vec![
                MetadataField::new("Area", n.to_string()),
                MetadataField::new(
                    "Holds",
                    "the recorder's reserved blocks: its log, among other data",
                ),
            ];
            items.push(item);
        }
        for r in recs {
            let first = first_frame(src.as_ref(), &r.runs);
            let ch = first.map(|f| f.0);
            // From its first whole frame (what a reader of `.dav` expects at the start).
            let mut runs_from = r.runs.clone();
            if let (Some((_, skip)), Some(run)) = (first, runs_from.first_mut()) {
                *run = (run.0 + skip, run.1 - skip);
            }
            let size: u64 = runs_from.iter().map(|x| x.1).sum();
            total += 1;
            let (start, end) = (
                date(r.start).unwrap_or_default(),
                date(r.end).unwrap_or_default(),
            );
            let folder = ch.map_or_else(
                || "CH??".to_string(),
                |c| format!("CH{:02}", u32::from(c) + 1),
            );
            let name = format!(
                "{} - {} ({}-{}).dav",
                start.replace(':', "."),
                end.get(11..).unwrap_or(&end).replace(':', "."),
                r.area,
                r.root
            );
            let blocks = r.runs.len();
            let src2 = Arc::clone(&src);
            let runs = runs_from;
            let file_name = name.clone();
            let (c, m) = (Some(start.clone()), Some(end.clone()));
            let (first, last) = (r.start, r.end);
            let mut item = Item::new(
                format!("{folder}/{name}"),
                false,
                size,
                Content::Lazy(Box::new(move || {
                    // The last block is used only in part: past the recording's last frame, what an earlier
                    // round of the disk left (older frames) is not the recording's.
                    let mut runs = runs.clone();
                    let mut size = size;
                    if let (Some(ch), Some(&(at, len))) = (ch, runs.last()) {
                        if let Ok(b) = src2.read_range(at..at + len) {
                            let cut = last_frame_end(&b, ch, first, last) as u64;
                            if cut < len {
                                size -= len - cut;
                                if let Some(run) = runs.last_mut() {
                                    run.1 = cut;
                                }
                            }
                        }
                    }
                    Ok(Box::new(RunFileSource::new(
                        Arc::clone(&src2),
                        runs,
                        size,
                        file_name.clone(),
                        c.clone(),
                        m.clone(),
                        None,
                    )) as Box<dyn DataSource>)
                })),
            );
            item.stored_size = size;
            item.created = Some(start.clone());
            item.modified = Some(end.clone());
            item.time_basis = TimeBasis::Local;
            item.metadata = vec![
                MetadataField::new(
                    "Channel",
                    ch.map_or("?".into(), |c| (u32::from(c) + 1).to_string()),
                ),
                MetadataField::timestamp("Start", start),
                MetadataField::timestamp("End", end),
                MetadataField::new("Area", r.area.to_string()),
                MetadataField::new("Index root", r.root.to_string()),
                MetadataField::new("Blocks (2 MiB)", blocks.to_string()),
            ];
            items.push(item);
        }
    }
    properties.insert(1, FsProperty::number("dhfsRecordings", total));
    let info = FsInfo {
        time_basis: TimeBasis::Local,
        fs_type: "DHFS4.1 (Dahua)".into(),
        label: None,
        total_bytes: src.len(),
        used_bytes: src.len(),
        free_bytes: 0,
        properties,
        created: None,
    };
    Ok(Box::new(
        ArchiveFs::new("dhfs", items).with_volume_info(info),
    ))
}

pub struct DhfsParser;

impl FileSystemParser for DhfsParser {
    fn name(&self) -> &'static str {
        "dhfs"
    }
    fn detect(&self, source: &dyn DataSource) -> bool {
        detect(&source.read_range(0..16).unwrap_or_default())
    }
    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        open(source)
    }
}

#[cfg(test)]
mod tests;
