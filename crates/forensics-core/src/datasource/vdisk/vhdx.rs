//! VHDX (Hyper-V, Microsoft's [MS-VHDX]): little-endian, everything found
//! through two 4 KiB headers (the valid one with the higher sequence
//! number wins), a region table (the block allocation table and the
//! metadata region, by GUID) and metadata items (block size, disk size,
//! logical sector size, parent locator). The BAT interleaves payload block
//! entries with one sector-bitmap entry per "chunk" (`chunk_ratio` blocks);
//! a differencing disk's partially present block reads, sector by sector,
//! from this file (bit set, bit 0 of byte 0 first) or from its parent.
//!
//! **The log is replayed, in memory**: a VHDX copied from a running or
//! crashed machine can hold metadata updates (allocation table, metadata)
//! only in its log; reading it as it lies on disk would give the state
//! before them. The active log sequence (MS-VHDX 2.3.3) is applied to a
//! page overlay of the file ([`Replayed`]) -- the evidence is never
//! written.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Arc;

use super::{
    bit_run, guid_text, invalid, le16, le32, le64, open_parent, parent_candidates, read_exact_at,
    read_table, read_up_to, Format, Layout, Lru, Run, VirtualDisk,
};
use crate::datasource::file_source::FileDataSource;
use crate::datasource::{DataSource, SourceMetadata};
use crate::error::ForensicsError;

const KIB64: u64 = 64 * 1024;
const BAT_REGION: &str = "2DC27766-F623-4200-9D64-115E9BFD4A08";
const METADATA_REGION: &str = "8B7CA206-4790-4B9A-B8FE-575F050F886E";
const FILE_PARAMETERS: &str = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B";
const VIRTUAL_DISK_SIZE: &str = "2FA54224-CD1B-4876-B211-5DBED83BF4B8";
const LOGICAL_SECTOR_SIZE: &str = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F";
const PARENT_LOCATOR: &str = "A8D35F2D-B30B-454D-ABF7-D3D84834AB0C";

const NOT_PRESENT: u64 = 0;
const FULLY_PRESENT: u64 = 6;
const PARTIALLY_PRESENT: u64 = 7;

/// Overlay pages at most from a replayed log (4 KiB each: 4 GiB).
const MAX_LOG_PAGES: usize = 1 << 20;

pub(super) fn open(path: &Path, depth: usize) -> Result<VirtualDisk, ForensicsError> {
    let raw = FileDataSource::open(path)?;
    let header = current_header(&raw)?;
    let log_guid = &header[48..64];
    let mut details = vec![("format", "VHDX".to_string())];
    let file: Box<dyn DataSource> = if log_guid.iter().any(|&b| b != 0) {
        let log_at = le64(&header, 72);
        let log_len = le32(&header, 68) as u64;
        match replay_log(&raw, log_at, log_len, log_guid)? {
            Some(overlay) => {
                details.push(("log", "rejoué en mémoire".into()));
                Box::new(Replayed {
                    file: raw,
                    pages: overlay,
                })
            }
            None => Box::new(raw),
        }
    } else {
        Box::new(raw)
    };
    let file_ref = file.as_ref();
    let regions = region_table(file_ref)?;
    let find = |guid: &str| {
        regions
            .iter()
            .find(|(g, _, _)| g == guid)
            .map(|&(_, at, len)| (at, len))
            .ok_or_else(|| invalid(format!("VHDX region {guid} missing")))
    };
    let (bat_at, bat_len) = find(BAT_REGION)?;
    let (meta_at, meta_len) = find(METADATA_REGION)?;
    let meta = read_table(file_ref, meta_at, meta_len)?;
    if meta.get(..8) != Some(&b"metadata"[..]) {
        return Err(invalid("VHDX metadata table not found").into());
    }
    let count = le16(&meta, 10) as usize;
    let mut items: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for i in 0..count.min(2047) {
        let e = 32 + i * 32;
        if e + 32 > meta.len() {
            break;
        }
        let id = guid_text(&meta[e..e + 16]);
        let at = le32(&meta, e + 16) as usize;
        let len = le32(&meta, e + 20) as usize;
        if at.checked_add(len).is_some_and(|end| end <= meta.len()) {
            items.insert(id, meta[at..at + len].to_vec());
        }
    }
    // An item shorter than what is read of it is damage, not a panic.
    let item = |guid: &str, at_least: usize| {
        items
            .get(guid)
            .filter(|v| v.len() >= at_least)
            .ok_or_else(|| invalid(format!("VHDX metadata item {guid} missing or short")))
    };
    let params = item(FILE_PARAMETERS, 8)?;
    let block_size = le32(params, 0) as u64;
    let has_parent = le32(params, 4) & 2 != 0;
    let size = le64(item(VIRTUAL_DISK_SIZE, 8)?, 0);
    let sector = le32(item(LOGICAL_SECTOR_SIZE, 4)?, 0) as u64;
    if !(1 << 20..=256 << 20).contains(&block_size)
        || !block_size.is_power_of_two()
        || !(sector == 512 || sector == 4096)
    {
        return Err(invalid(format!(
            "VHDX geometry (block {block_size}, sector {sector})"
        ))
        .into());
    }
    let chunk_ratio = (1u64 << 23) * sector / block_size;
    let blocks = size.div_ceil(block_size);
    let entries = if has_parent {
        blocks.div_ceil(chunk_ratio) * (chunk_ratio + 1)
    } else {
        blocks + blocks.saturating_sub(1) / chunk_ratio
    };
    let bat: Vec<u64> = read_table(file_ref, bat_at, entries.saturating_mul(8).min(bat_len))?
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8])))
        .collect();
    if (bat.len() as u64) < blocks + blocks.saturating_sub(1) / chunk_ratio {
        return Err(invalid("VHDX allocation table smaller than the disk").into());
    }
    let identity = header[32..48].to_vec(); // data write GUID
    let parent = if has_parent {
        details.push(("type", "différenciation".into()));
        let locator = parent_locator(item(PARENT_LOCATOR, 0)?);
        let expected = locator
            .get("parent_linkage")
            .and_then(|g| parse_guid(g.trim_matches(['{', '}'])));
        let recorded: Vec<String> = ["relative_path", "absolute_win32_path", "volume_path"]
            .iter()
            .filter_map(|k| locator.get(*k).cloned())
            .collect();
        Some(open_parent(
            &parent_candidates(path, &recorded),
            expected.as_deref(),
            |p| super::open_format(p, Format::Vhdx, depth + 1),
        )?)
    } else {
        details.push(("type", "dynamique ou fixe".into()));
        None
    };
    details.push(("block_size", block_size.to_string()));
    details.push(("sector_size", sector.to_string()));
    Ok(VirtualDisk::new(
        path,
        Format::Vhdx,
        size,
        Box::new(VhdxLayout {
            file,
            bat,
            block_size,
            sector,
            chunk_ratio,
            has_parent,
            bitmaps: Lru::new(64),
        }),
        parent,
        Some(identity),
        details,
    ))
}

/// The current header: the valid one (signature, CRC-32C) of the two with
/// the higher sequence number.
fn current_header(file: &FileDataSource) -> io::Result<Vec<u8>> {
    let mut sig = [0u8; 8];
    read_exact_at(file, 0, &mut sig)?;
    if &sig != b"vhdxfile" {
        return Err(invalid("not a VHDX file"));
    }
    let mut best: Option<(u64, Vec<u8>)> = None;
    for at in [KIB64, 2 * KIB64] {
        let Ok(h) = read_table(file, at, 4096) else {
            continue;
        };
        if &h[..4] != b"head" || !checksum_ok(&h, 4) {
            continue;
        }
        let seq = le64(&h, 8);
        if best.as_ref().is_none_or(|(s, _)| seq > *s) {
            best = Some((seq, h));
        }
    }
    best.map(|(_, h)| h)
        .ok_or_else(|| invalid("no valid VHDX header"))
}

/// `(GUID, file offset, length)` of every region, from the first valid of
/// the two region tables.
fn region_table(file: &dyn DataSource) -> io::Result<Vec<(String, u64, u64)>> {
    for at in [3 * KIB64, 4 * KIB64] {
        let Ok(t) = read_table(file, at, KIB64) else {
            continue;
        };
        if &t[..4] != b"regi" || !checksum_ok(&t, 4) {
            continue;
        }
        let count = (le32(&t, 8) as usize).min(2047);
        return Ok((0..count)
            .map(|i| {
                let e = 16 + i * 32;
                (
                    guid_text(&t[e..e + 16]),
                    le64(&t, e + 16),
                    le32(&t, e + 24) as u64,
                )
            })
            .collect());
    }
    Err(invalid("no valid VHDX region table"))
}

/// The parent locator's key/value pairs (UTF-16LE).
fn parent_locator(item: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if item.len() < 20 {
        return out;
    }
    let count = le16(item, 18) as usize;
    for i in 0..count.min(64) {
        let e = 20 + i * 12;
        if e + 12 > item.len() {
            break;
        }
        let text = |at: usize, len: usize| {
            item.get(at..at + len).map(|b| {
                let units: Vec<u16> = b
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            })
        };
        let key = text(le32(item, e) as usize, le16(item, e + 8) as usize);
        let value = text(le32(item, e + 4) as usize, le16(item, e + 10) as usize);
        if let (Some(k), Some(v)) = (key, value) {
            out.insert(k, v);
        }
    }
    out
}

/// A GUID's 16 bytes (mixed-endian) from its text.
fn parse_guid(s: &str) -> Option<Vec<u8>> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let b: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16))
        .collect::<Result<_, _>>()
        .ok()?;
    let mut out = Vec::with_capacity(16);
    out.extend(b[0..4].iter().rev());
    out.extend(b[4..6].iter().rev());
    out.extend(b[6..8].iter().rev());
    out.extend(&b[8..16]);
    Some(out)
}

struct VhdxLayout {
    file: Box<dyn DataSource>,
    bat: Vec<u64>,
    block_size: u64,
    sector: u64,
    chunk_ratio: u64,
    has_parent: bool,
    bitmaps: Lru<Vec<u8>>,
}

impl Layout for VhdxLayout {
    fn locate(&self, offset: u64) -> io::Result<(Run, u64)> {
        let block = offset / self.block_size;
        let within = offset % self.block_size;
        let rest = self.block_size - within;
        let entry = *self
            .bat
            .get((block + block / self.chunk_ratio) as usize)
            .ok_or_else(|| invalid("offset beyond the VHDX allocation table"))?;
        let state = entry & 7;
        let data = (entry >> 20) << 20;
        match state {
            FULLY_PRESENT => Ok((
                Run::File {
                    file: 0,
                    offset: data + within,
                },
                rest,
            )),
            PARTIALLY_PRESENT if self.has_parent => {
                let chunk = block / self.chunk_ratio;
                let bitmap_entry = *self
                    .bat
                    .get((chunk * (self.chunk_ratio + 1) + self.chunk_ratio) as usize)
                    .ok_or_else(|| invalid("VHDX sector bitmap entry missing"))?;
                if bitmap_entry & 7 != FULLY_PRESENT {
                    return Ok((Run::Parent, rest));
                }
                let sectors = self.block_size / self.sector;
                // This block's bits within the chunk's 1 MiB bitmap.
                let first_bit = (block % self.chunk_ratio) * sectors;
                let at = ((bitmap_entry >> 20) << 20) + first_bit / 8;
                let bitmap = self.bitmaps.get(block, || {
                    let mut b = vec![0u8; (sectors / 8) as usize];
                    read_exact_at(self.file.as_ref(), at, &mut b)?;
                    Ok(b)
                })?;
                let (present, count) = bit_run(&bitmap, within / self.sector, sectors, false);
                let run = count * self.sector - within % self.sector;
                if present {
                    Ok((
                        Run::File {
                            file: 0,
                            offset: data + within,
                        },
                        run,
                    ))
                } else {
                    Ok((Run::Parent, run))
                }
            }
            NOT_PRESENT if self.has_parent => Ok((Run::Parent, rest)),
            // Undefined, zero, unmapped, or not present without a parent.
            _ => Ok((Run::Zero, rest)),
        }
    }
    fn file(&self, index: usize) -> Option<&dyn DataSource> {
        (index == 0).then_some(self.file.as_ref())
    }
}

// --- Checksums ----------------------------------------------------------------

/// CRC-32C (Castagnoli), as VHDX checksums its structures.
fn crc32c(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0x82F6_3B78 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        t
    });
    !data.iter().fold(!0u32, |c, &b| {
        table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8)
    })
}

/// Whether `block`'s CRC-32C, its own field at `at` counted as zero,
/// matches that field.
fn checksum_ok(block: &[u8], at: usize) -> bool {
    let stored = le32(block, at);
    let mut copy = block.to_vec();
    copy[at..at + 4].fill(0);
    crc32c(&copy) == stored
}

// --- Log replay ---------------------------------------------------------------

/// One logged update: at a file offset, a 4 KiB page (or `None`: zeros)
/// repeated over a number of pages.
type Write = (u64, Option<Arc<[u8]>>, u64);

/// One log entry's updates of the file.
struct Entry {
    offset: u64,
    length: u64,
    sequence: u64,
    tail: u64,
    writes: Vec<Write>,
}

/// Logged pages by page number: their bytes, or `None` for zeros.
type Pages = BTreeMap<u64, Option<Arc<[u8]>>>;

/// The pages the active log sequence writes, or `None` when the log holds
/// none (a clean file whose log GUID was left set).
fn replay_log(
    file: &FileDataSource,
    log_at: u64,
    log_len: u64,
    log_guid: &[u8],
) -> io::Result<Option<Pages>> {
    if log_len == 0 || !log_len.is_multiple_of(4096) || log_len > (1 << 30) {
        return Err(invalid(format!("VHDX log of {log_len} bytes")));
    }
    let log = read_table(file, log_at, log_len)?;
    // The best valid sequence: entries with consecutive numbers, each
    // where the previous ended, whose last one's tail is one of them.
    let mut best: Option<(u64, Vec<Entry>)> = None;
    let mut start = 0;
    while start < log_len {
        let Some(first) = read_entry(&log, start, log_guid) else {
            start += 4096;
            continue;
        };
        let mut chain = vec![first];
        loop {
            let last = chain.last().expect("non-empty");
            if chain.len() as u64 > log_len / 4096 {
                break;
            }
            let next_at = (last.offset + last.length) % log_len;
            match read_entry(&log, next_at, log_guid) {
                Some(e) if e.sequence == last.sequence + 1 => chain.push(e),
                _ => break,
            }
        }
        let consumed: u64 = chain.iter().map(|e| e.length).sum();
        let head = chain.last().expect("non-empty");
        if let Some(k) = chain.iter().position(|e| e.offset == head.tail) {
            if best.as_ref().is_none_or(|(s, _)| head.sequence > *s) {
                let seq = head.sequence;
                chain.drain(..k);
                best = Some((seq, chain));
            }
        }
        start += consumed.max(4096);
    }
    let Some((_, entries)) = best else {
        return Ok(None);
    };
    let mut pages: Pages = BTreeMap::new();
    for entry in entries {
        for (at, page, count) in entry.writes {
            for i in 0..count {
                pages.insert(at / 4096 + i, page.clone());
                if pages.len() > MAX_LOG_PAGES {
                    return Err(invalid("VHDX log too large to replay"));
                }
            }
        }
    }
    Ok(Some(pages))
}

/// The valid entry at `at` in the log (circular), if any.
fn read_entry(log: &[u8], at: u64, log_guid: &[u8]) -> Option<Entry> {
    let len = log.len() as u64;
    let byte = |i: u64| log[((at + i) % len) as usize];
    let slice = |from: u64, n: u64| -> Vec<u8> { (from..from + n).map(byte).collect() };
    let head = slice(0, 64);
    if &head[..4] != b"loge" || head[32..48] != *log_guid {
        return None;
    }
    let length = le32(&head, 8) as u64;
    if length < 4096 || !length.is_multiple_of(4096) || length > len {
        return None;
    }
    let whole = slice(0, length);
    if !checksum_ok(&whole, 4) {
        return None;
    }
    let sequence = le64(&head, 16);
    let count = le32(&head, 24) as u64;
    let descriptor_bytes = (64 + 32 * count).div_ceil(4096) * 4096;
    if descriptor_bytes > length {
        return None;
    }
    let mut writes = Vec::new();
    let mut data_sector = descriptor_bytes;
    for i in 0..count {
        let d = (64 + i * 32) as usize;
        let desc = &whole[d..d + 32];
        if le64(desc, 24) != sequence {
            return None;
        }
        let file_offset = le64(desc, 16);
        match &desc[..4] {
            b"zero" => {
                let zero_len = le64(desc, 8);
                writes.push((file_offset, None, zero_len / 4096));
            }
            b"desc" => {
                if data_sector + 4096 > length {
                    return None;
                }
                let s = &whole[data_sector as usize..data_sector as usize + 4096];
                if &s[..4] != b"data"
                    || le32(s, 4) as u64 != sequence >> 32
                    || le32(s, 4092) as u64 != sequence & 0xFFFF_FFFF
                {
                    return None;
                }
                let mut page = Vec::with_capacity(4096);
                page.extend_from_slice(&desc[8..16]); // leading bytes
                page.extend_from_slice(&s[8..4092]);
                page.extend_from_slice(&desc[4..8]); // trailing bytes
                writes.push((file_offset, Some(Arc::from(page)), 1));
                data_sector += 4096;
            }
            _ => return None,
        }
    }
    Some(Entry {
        offset: at,
        length,
        sequence,
        tail: le32(&head, 12) as u64,
        writes,
    })
}

/// The VHDX file as its replayed log leaves it: logged pages over the
/// bytes on disk (zeros past the file's end, which the log may extend).
struct Replayed {
    file: FileDataSource,
    pages: Pages,
}

impl DataSource for Replayed {
    fn len(&self) -> u64 {
        let logged = self.pages.keys().next_back().map_or(0, |p| (p + 1) * 4096);
        self.file.len().max(logged)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done as u64;
            let page = pos / 4096;
            let within = (pos % 4096) as usize;
            let n = (4096 - within).min(buf.len() - done);
            let out = &mut buf[done..done + n];
            match self.pages.get(&page) {
                Some(Some(data)) => out.copy_from_slice(&data[within..within + n]),
                Some(None) => out.fill(0),
                None => {
                    let got = read_up_to(&self.file, pos, out)?;
                    out[got..].fill(0);
                }
            }
            done += n;
        }
        Ok(done)
    }

    fn metadata(&self) -> &SourceMetadata {
        self.file.metadata()
    }
}
