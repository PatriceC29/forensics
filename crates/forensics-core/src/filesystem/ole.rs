//! OLE2 compound files (MS-CFB), the container of the old binary Office
//! formats (`.doc`, `.xls`, `.ppt`) and of `Thumbs.db`, Outlook `.msg`...:
//! a small file system of storages and streams in sectors chained through
//! a FAT. Read here from the published specification, never by the
//! platform, from untrusted bytes: every sector chain carries a hop cap,
//! every size a bound, and a damaged table gives an error, never a panic.
//!
//! Also the **property sets** (`SummaryInformation`,
//! `DocumentSummaryInformation`) that hold a document's author, dates and
//! application, as the `(code, value)` pairs the viewers show.

use std::sync::Arc;

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};

pub(crate) const SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

const FREE: u32 = 0xFFFF_FFFF;
const END: u32 = 0xFFFF_FFFE;
/// Sector numbers from here up are the FAT's own markers.
const MAX_REGULAR: u32 = 0xFFFF_FFFA;
/// A stream read at most.
const MAX_STREAM: u64 = 256 << 20;
/// Directory entries at most.
const MAX_ENTRIES: usize = 1 << 20;

pub(crate) const STORAGE: u8 = 1;
pub(crate) const STREAM: u8 = 2;

#[derive(Debug, Clone)]
pub(crate) struct Entry {
    /// `/Storage/Stream`, names as stored (`\u{5}SummaryInformation`).
    pub path: String,
    pub kind: u8,
    start: u32,
    pub size: u64,
    /// The entry's last modification (storages only carry one reliably).
    pub modified: Option<String>,
}

pub(crate) struct Cfb {
    src: Arc<dyn DataSource>,
    sector: u64,
    mini_sector: u64,
    cutoff: u64,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    mini: Vec<u8>,
    pub entries: Vec<Entry>,
    /// Streams read as given rather than as stored (decrypted: `crypto::office_binary`).
    replaced: Vec<(String, Vec<u8>)>,
}

fn err(m: &str) -> ForensicsError {
    ForensicsError::Viewer(format!("OLE2 : {m}"))
}

impl Cfb {
    pub fn open(src: Arc<dyn DataSource>) -> Result<Cfb, ForensicsError> {
        let head = src.read_range(0..512).map_err(|e| err(&e.to_string()))?;
        if head.len() < 512 || head[..8] != SIGNATURE {
            return Err(err("signature absente"));
        }
        if le16(&head, 0x1C) != Some(0xFFFE) {
            return Err(err("ordre des octets inconnu"));
        }
        let shift = le16(&head, 0x1E).unwrap_or(0);
        let mini_shift = le16(&head, 0x20).unwrap_or(0);
        if !(shift == 9 || shift == 12) || mini_shift > shift || mini_shift < 4 {
            return Err(err("taille de secteur invalide"));
        }
        let sector = 1u64 << shift;
        let total_sectors = (src.len().saturating_sub(512)).div_ceil(sector);
        let mut cfb = Cfb {
            src,
            sector,
            mini_sector: 1u64 << mini_shift,
            cutoff: le32(&head, 0x38).unwrap_or(4096) as u64,
            fat: Vec::new(),
            minifat: Vec::new(),
            mini: Vec::new(),
            entries: Vec::new(),
            replaced: Vec::new(),
        };
        // The FAT's own sectors: 109 in the header, the rest through the
        // DIFAT chain.
        let mut fat_sectors: Vec<u32> = (0..109)
            .filter_map(|i| le32(&head, 0x4C + i * 4))
            .filter(|&s| s < MAX_REGULAR)
            .collect();
        let mut difat = le32(&head, 0x44).unwrap_or(END);
        let mut hops = 0u64;
        while difat < MAX_REGULAR && hops <= total_sectors {
            hops += 1;
            let data = cfb.sector_bytes(difat)?;
            let per = (sector as usize / 4) - 1;
            fat_sectors.extend(
                (0..per)
                    .filter_map(|i| le32(&data, i * 4))
                    .filter(|&s| s < MAX_REGULAR),
            );
            difat = le32(&data, per * 4).unwrap_or(END);
        }
        for s in fat_sectors.into_iter().take(total_sectors as usize + 1) {
            let data = cfb.sector_bytes(s)?;
            cfb.fat
                .extend((0..data.len() / 4).filter_map(|i| le32(&data, i * 4)));
        }
        // Directory, mini FAT, mini stream.
        let dir = cfb.chain_bytes(le32(&head, 0x30).unwrap_or(END), None)?;
        let raw: Vec<[u8; 128]> = dir
            .chunks_exact(128)
            .take(MAX_ENTRIES)
            .map(|c| c.try_into().unwrap_or([0; 128]))
            .collect();
        let minifat = cfb.chain_bytes(le32(&head, 0x3C).unwrap_or(END), None)?;
        cfb.minifat = (0..minifat.len() / 4)
            .filter_map(|i| le32(&minifat, i * 4))
            .collect();
        if let Some(root) = raw.first() {
            let size = le64(root, 120).unwrap_or(0).min(MAX_STREAM);
            cfb.mini = cfb.chain_bytes(le32(root, 116).unwrap_or(END), Some(size))?;
        }
        cfb.entries = tree(&raw, sector == 512);
        Ok(cfb)
    }

    fn sector_bytes(&self, id: u32) -> Result<Vec<u8>, ForensicsError> {
        let off = (id as u64 + 1) * self.sector;
        self.src
            .read_range(off..off + self.sector)
            .map_err(|e| err(&e.to_string()))
    }

    /// The sectors of the chain starting at `start`, contiguous ones read
    /// at once, cut at `limit` bytes.
    fn chain_bytes(&self, start: u32, limit: Option<u64>) -> Result<Vec<u8>, ForensicsError> {
        let limit = limit.unwrap_or(MAX_STREAM).min(MAX_STREAM);
        let mut out = Vec::new();
        let mut at = start;
        let mut hops = 0usize;
        // The run being collected: first sector, count.
        let mut run: Option<(u32, u64)> = None;
        let flush =
            |run: &mut Option<(u32, u64)>, out: &mut Vec<u8>| -> Result<(), ForensicsError> {
                if let Some((first, n)) = run.take() {
                    let off = (first as u64 + 1) * self.sector;
                    let want = (n * self.sector).min(limit.saturating_sub(out.len() as u64));
                    out.extend(
                        self.src
                            .read_range(off..off + want)
                            .map_err(|e| err(&e.to_string()))?,
                    );
                }
                Ok(())
            };
        while at < MAX_REGULAR && (out.len() as u64) < limit {
            hops += 1;
            if hops > self.fat.len() + 1 {
                return Err(err("chaîne de secteurs cyclique"));
            }
            run = match run {
                Some((first, n)) if first as u64 + n == at as u64 => Some((first, n + 1)),
                other => {
                    let mut other = other;
                    flush(&mut other, &mut out)?;
                    Some((at, 1))
                }
            };
            at = *self.fat.get(at as usize).unwrap_or(&END);
            if (out.len() as u64) + run.map_or(0, |(_, n)| n * self.sector) >= limit {
                break;
            }
        }
        flush(&mut run, &mut out)?;
        out.truncate(limit as usize);
        Ok(out)
    }

    fn mini_bytes(&self, start: u32, size: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = start;
        let mut hops = 0usize;
        while at < MAX_REGULAR && (out.len() as u64) < size && hops <= self.minifat.len() {
            hops += 1;
            let off = at as u64 * self.mini_sector;
            let Some(chunk) = self
                .mini
                .get(off as usize..(off + self.mini_sector).min(self.mini.len() as u64) as usize)
            else {
                break;
            };
            out.extend_from_slice(chunk);
            at = *self.minifat.get(at as usize).unwrap_or(&END);
        }
        out.truncate(size as usize);
        out
    }

    /// The first entry at `path` (names compared without case).
    pub fn find(&self, path: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case(path))
    }

    /// The stream at `path` read as `bytes` from now on (a decrypted copy).
    pub(crate) fn replace(&mut self, path: &str, bytes: Vec<u8>) {
        self.replaced.retain(|(p, _)| !p.eq_ignore_ascii_case(path));
        self.replaced.push((path.to_string(), bytes));
    }

    /// A stream's bytes (empty if damaged, `None` if absent).
    pub fn read(&self, path: &str) -> Option<Vec<u8>> {
        if let Some((_, bytes)) = self
            .replaced
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(path))
        {
            return Some(bytes.clone());
        }
        let e = self.find(path)?;
        if e.kind != STREAM {
            return None;
        }
        let size = e.size.min(MAX_STREAM);
        Some(if size < self.cutoff {
            self.mini_bytes(e.start, size)
        } else {
            self.chain_bytes(e.start, Some(size)).unwrap_or_default()
        })
    }

    /// The `(code, value)` properties of the summary streams.
    pub fn properties(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(data) = self.read("/\u{5}SummaryInformation") {
            for (id, v) in property_set(&data) {
                let code = match id {
                    2 => "title",
                    3 => "subject",
                    4 => "creator",
                    5 => "keywords",
                    6 => "description",
                    7 => "template",
                    8 => "lastModifiedBy",
                    9 => "revision",
                    10 => "totalTime",
                    11 => "lastPrinted",
                    12 => "created",
                    13 => "modified",
                    14 => "pages",
                    15 => "words",
                    18 => "application",
                    _ => continue,
                };
                let text = match (id, v) {
                    // Edit time: a duration in 100 ns units.
                    (10, Value::Time(t)) => format!("{} min", t / 600_000_000),
                    (_, Value::Time(t)) => match filetime_utc(t) {
                        Some(d) => d,
                        None => continue,
                    },
                    (_, Value::Text(s)) => s,
                    (_, Value::Int(i)) => i.to_string(),
                };
                if !text.trim().is_empty() {
                    out.push((code.to_string(), text.trim().to_string()));
                }
            }
        }
        if let Some(data) = self.read("/\u{5}DocumentSummaryInformation") {
            for (id, v) in property_set(&data) {
                let code = match id {
                    2 => "category",
                    14 => "manager",
                    15 => "company",
                    _ => continue,
                };
                if let Value::Text(s) = v {
                    if !s.trim().is_empty() {
                        out.push((code.to_string(), s.trim().to_string()));
                    }
                }
            }
        }
        out
    }
}

/// The directory's entries with their full paths: a red-black tree per
/// storage, walked with a visited set (a cyclic table ends, it doesn't
/// loop).
fn tree(raw: &[[u8; 128]], v3: bool) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut seen = vec![false; raw.len()];
    // (entry index, parent path)
    let mut stack: Vec<(u32, String)> = Vec::new();
    if let Some(root) = raw.first() {
        stack.push((le32(root, 76).unwrap_or(FREE), String::new()));
    }
    while let Some((i, parent)) = stack.pop() {
        let Some(e) = raw.get(i as usize) else {
            continue;
        };
        if std::mem::replace(&mut seen[i as usize], true) {
            continue;
        }
        let kind = e[66];
        let len = (le16(e, 64).unwrap_or(0) as usize).min(64);
        let units: Vec<u16> = (0..len / 2).filter_map(|k| le16(e, k * 2)).collect();
        let name = String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string();
        let path = format!("{parent}/{name}");
        stack.push((le32(e, 68).unwrap_or(FREE), parent.clone()));
        stack.push((le32(e, 72).unwrap_or(FREE), parent));
        if kind == STORAGE {
            stack.push((le32(e, 76).unwrap_or(FREE), path.clone()));
        }
        if kind == STORAGE || kind == STREAM {
            let mut size = le64(e, 120).unwrap_or(0);
            if v3 {
                size &= 0xFFFF_FFFF;
            }
            out.push(Entry {
                path,
                kind,
                start: le32(e, 116).unwrap_or(END),
                size,
                modified: le64(e, 108).and_then(filetime_utc),
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

pub(crate) enum Value {
    Text(String),
    /// A FILETIME.
    Time(u64),
    Int(i64),
}

/// The `(property id, value)` pairs of a property set's first section.
fn property_set(data: &[u8]) -> Vec<(u32, Value)> {
    let mut out = Vec::new();
    let Some(section) = le32(data, 44).map(|o| o as usize) else {
        return out;
    };
    let count = le32(data, section + 4).unwrap_or(0).min(4096) as usize;
    // The code page comes first: property 1.
    let mut props: Vec<(u32, usize)> = (0..count)
        .filter_map(|i| {
            let at = section + 8 + i * 8;
            Some((le32(data, at)?, section + le32(data, at + 4)? as usize))
        })
        .collect();
    let codepage = props
        .iter()
        .find(|(id, _)| *id == 1)
        .and_then(|&(_, at)| le16(data, at + 4))
        .unwrap_or(1252);
    props.retain(|(id, _)| *id != 1);
    for (id, at) in props {
        let Some(ty) = le16(data, at) else { continue };
        let v = match ty {
            0x1E => {
                let n = le32(data, at + 4).unwrap_or(0).min(1 << 20) as usize;
                let Some(raw) = data.get(at + 8..at + 8 + n) else {
                    continue;
                };
                let raw = raw.split(|&b| b == 0).next().unwrap_or(raw);
                Value::Text(decode_codepage(raw, codepage))
            }
            0x1F => {
                let n = le32(data, at + 4).unwrap_or(0).min(1 << 20) as usize;
                let Some(raw) = data.get(at + 8..at + 8 + n * 2) else {
                    continue;
                };
                let units: Vec<u16> = (0..n).filter_map(|k| le16(raw, k * 2)).collect();
                Value::Text(
                    String::from_utf16_lossy(&units)
                        .trim_end_matches('\0')
                        .to_string(),
                )
            }
            0x40 => match le64(data, at + 4) {
                Some(t) => Value::Time(t),
                None => continue,
            },
            0x02 => Value::Int(le16(data, at + 4).unwrap_or(0) as i16 as i64),
            0x03 => Value::Int(le32(data, at + 4).unwrap_or(0) as i32 as i64),
            0x13 => Value::Int(le32(data, at + 4).unwrap_or(0) as i64),
            _ => continue,
        };
        out.push((id, v));
    }
    out
}

fn decode_codepage(raw: &[u8], codepage: u16) -> String {
    let label = match codepage {
        65001 => "utf-8".to_string(),
        10000 => "macintosh".to_string(),
        cp => format!("windows-{cp}"),
    };
    let enc =
        encoding_rs::Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::WINDOWS_1252);
    enc.decode(raw).0.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A compound file made by hand: one FAT sector, a directory sector
    /// with a root and two streams (one in the mini stream, one regular).
    fn build() -> Vec<u8> {
        let mut f = vec![0u8; 512];
        f[..8].copy_from_slice(&SIGNATURE);
        f[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
        f[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
        f[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
        f[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes()); // one FAT sector
        f[0x30..0x34].copy_from_slice(&1u32.to_le_bytes()); // directory: sector 1
        f[0x38..0x3C].copy_from_slice(&4096u32.to_le_bytes());
        f[0x3C..0x40].copy_from_slice(&2u32.to_le_bytes()); // mini FAT: sector 2
        f[0x40..0x44].copy_from_slice(&1u32.to_le_bytes());
        f[0x44..0x48].copy_from_slice(&END.to_le_bytes());
        for i in 0..109 {
            f[0x4C + i * 4..0x50 + i * 4].copy_from_slice(&FREE.to_le_bytes());
        }
        f[0x4C..0x50].copy_from_slice(&0u32.to_le_bytes()); // FAT at sector 0
                                                            // Sector 0: the FAT. 0 FAT, 1 dir, 2 minifat, 3 mini stream, 4-12
                                                            // the big stream (4608 bytes = 9 sectors).
        let mut fat = vec![FREE; 128];
        fat[0] = 0xFFFF_FFFD;
        fat[1] = END;
        fat[2] = END;
        fat[3] = END;
        for (s, v) in fat.iter_mut().enumerate().take(12).skip(4) {
            *v = s as u32 + 1;
        }
        fat[12] = END;
        f.extend(fat.iter().flat_map(|v| v.to_le_bytes()));
        // Sector 1: directory.
        let entry =
            |name: &str, kind: u8, left: u32, right: u32, child: u32, start: u32, size: u64| {
                let mut e = vec![0u8; 128];
                let units: Vec<u16> = name.encode_utf16().chain([0]).collect();
                for (k, u) in units.iter().enumerate() {
                    e[k * 2..k * 2 + 2].copy_from_slice(&u.to_le_bytes());
                }
                e[64..66].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
                e[66] = kind;
                e[68..72].copy_from_slice(&left.to_le_bytes());
                e[72..76].copy_from_slice(&right.to_le_bytes());
                e[76..80].copy_from_slice(&child.to_le_bytes());
                e[116..120].copy_from_slice(&start.to_le_bytes());
                e[120..128].copy_from_slice(&size.to_le_bytes());
                e
            };
        let mut dir = Vec::new();
        dir.extend(entry("Root Entry", 5, FREE, FREE, 1, 3, 128));
        dir.extend(entry("Small", STREAM, FREE, 2, FREE, 0, 10));
        dir.extend(entry("Big", STREAM, FREE, FREE, FREE, 4, 4608));
        dir.resize(512, 0);
        f.extend(dir);
        // Sector 2: mini FAT (mini sector 0 -> end).
        let mut mf = vec![FREE; 128];
        mf[0] = END;
        f.extend(mf.iter().flat_map(|v| v.to_le_bytes()));
        // Sector 3: mini stream.
        let mut ms = vec![0u8; 512];
        ms[..10].copy_from_slice(b"mini bytes");
        f.extend(ms);
        // Sectors 4-12: the big stream.
        f.extend((0..4608).map(|i| (i % 251) as u8));
        f
    }

    #[test]
    fn streams_are_read_from_the_mini_stream_and_the_fat() {
        let src: Arc<dyn DataSource> = Arc::new(crate::viewer::testing::MemorySource::new(build()));
        let cfb = Cfb::open(src).unwrap();
        assert_eq!(cfb.read("/Small").unwrap(), b"mini bytes");
        let big = cfb.read("/big").unwrap();
        assert_eq!(big.len(), 4608);
        assert!(big.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
        assert!(cfb.read("/Missing").is_none());
    }

    #[test]
    fn a_cyclic_or_cut_file_is_an_error_not_a_hang() {
        let mut data = build();
        // The big stream's chain loops on itself.
        let at = 512 + 12 * 4;
        data[at..at + 4].copy_from_slice(&4u32.to_le_bytes());
        let src: Arc<dyn DataSource> = Arc::new(crate::viewer::testing::MemorySource::new(data));
        let cfb = Cfb::open(src).unwrap();
        assert!(cfb.read("/Big").unwrap().len() <= 4608);
        let cut: Arc<dyn DataSource> = Arc::new(crate::viewer::testing::MemorySource::new(
            build()[..700].to_vec(),
        ));
        let _ = Cfb::open(cut);
    }
}

/// A compound file made from a list of `(path, data)` -- `None` for a
/// storage -- for the tests of what reads them. Every stream sits in
/// regular sectors (the mini-stream cutoff is 0), one FAT sector, so at
/// most 127 sectors in all.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    pub(crate) fn build_cfb(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        // Directory: the root, then the entries in order.
        let n = entries.len() + 1;
        let parent_of = |path: &str| -> usize {
            let (dir, _) = path.rsplit_once('/').unwrap_or(("", path));
            if dir.is_empty() {
                0
            } else {
                1 + entries
                    .iter()
                    .position(|(p, d)| *p == dir && d.is_none())
                    .expect("parent storage listed first")
            }
        };
        let parents: Vec<usize> = entries.iter().map(|(p, _)| parent_of(p)).collect();
        let kids = |of: usize| -> Vec<usize> {
            (0..entries.len())
                .filter(|&i| parents[i] == of)
                .map(|i| i + 1)
                .collect()
        };
        let dir_sectors = (n * 128).div_ceil(512);
        let mut next = 1 + dir_sectors as u32;
        let mut fat = vec![FREE; 128];
        fat[0] = 0xFFFF_FFFD;
        for s in 0..dir_sectors {
            fat[1 + s] = if s + 1 < dir_sectors {
                2 + s as u32
            } else {
                END
            };
        }
        let mut dir = vec![0u8; dir_sectors * 512];
        let mut data = Vec::new();
        let mut put =
            |idx: usize, name: &str, kind: u8, right: u32, child: u32, start: u32, size: u64| {
                let e = &mut dir[idx * 128..(idx + 1) * 128];
                let units: Vec<u16> = name.encode_utf16().chain([0]).collect();
                assert!(units.len() <= 32);
                for (k, u) in units.iter().enumerate() {
                    e[k * 2..k * 2 + 2].copy_from_slice(&u.to_le_bytes());
                }
                e[64..66].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
                e[66] = kind;
                e[68..72].copy_from_slice(&FREE.to_le_bytes());
                e[72..76].copy_from_slice(&right.to_le_bytes());
                e[76..80].copy_from_slice(&child.to_le_bytes());
                e[116..120].copy_from_slice(&start.to_le_bytes());
                e[120..128].copy_from_slice(&size.to_le_bytes());
            };
        let link = |of: usize, i: usize| -> (u32, u32) {
            // (right sibling, first child) of entry `i` whose parent is `of`.
            let sibs = kids(of);
            let pos = sibs.iter().position(|&x| x == i).unwrap_or(0);
            let right = sibs.get(pos + 1).map_or(FREE, |&x| x as u32);
            let child = kids(i).first().map_or(FREE, |&x| x as u32);
            (right, child)
        };
        let root_child = kids(0).first().map_or(FREE, |&x| x as u32);
        put(0, "Root Entry", 5, FREE, root_child, END, 0);
        for (k, (path, content)) in entries.iter().enumerate() {
            let i = k + 1;
            let name = path.rsplit('/').next().unwrap_or(path);
            let (right, child) = link(parents[k], i);
            match content {
                None => put(i, name, STORAGE, right, child, 0, 0),
                Some(bytes) => {
                    let sectors = bytes.len().div_ceil(512).max(1);
                    let start = next;
                    for s in 0..sectors {
                        fat[(start as usize) + s] = if s + 1 < sectors {
                            start + s as u32 + 1
                        } else {
                            END
                        };
                    }
                    next += sectors as u32;
                    let mut padded = bytes.to_vec();
                    padded.resize(sectors * 512, 0);
                    data.extend(padded);
                    put(i, name, STREAM, right, child, start, bytes.len() as u64);
                }
            }
        }
        assert!(next <= 128, "test compound file too big");
        let mut f = vec![0u8; 512];
        f[..8].copy_from_slice(&SIGNATURE);
        f[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
        f[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
        f[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
        f[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        f[0x30..0x34].copy_from_slice(&1u32.to_le_bytes());
        f[0x38..0x3C].copy_from_slice(&0u32.to_le_bytes());
        f[0x3C..0x40].copy_from_slice(&END.to_le_bytes());
        f[0x44..0x48].copy_from_slice(&END.to_le_bytes());
        for i in 0..109 {
            f[0x4C + i * 4..0x50 + i * 4].copy_from_slice(&FREE.to_le_bytes());
        }
        f[0x4C..0x50].copy_from_slice(&0u32.to_le_bytes());
        f.extend(fat.iter().flat_map(|v| v.to_le_bytes()));
        f.extend(dir);
        f.extend(data);
        f
    }
}
