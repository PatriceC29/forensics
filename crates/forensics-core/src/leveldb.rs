//! LevelDB folders (Chromium's IndexedDB, Local Storage...), read without the
//! library: the sorted tables (`*.ldb`, `*.sst`) and the write-ahead logs
//! (`*.log`) of a folder, merged into the live records -- for each key, the
//! value with the highest sequence number, a deletion being the end of the key.
//! The `MANIFEST` that `CURRENT` names says which tables and logs are the
//! database's: a table it dropped (compacted away with the deletions that
//! ended its keys) but that is still on the disk -- a copy made while the
//! database ran, a deletion left undone -- would otherwise bring deleted
//! values back as live ones. Without a readable manifest every file is read
//! (the newest sequence still wins).
//!
//! Everything read is untrusted: every length is checked against the bytes
//! there are, a table's blocks and the number of records are bounded, and a
//! damaged block or file is skipped, never a panic.
//!
//! Format: https://github.com/google/leveldb/blob/main/doc/table_format.md and
//! `log_format.md` (described, not copied).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use crate::datasource::DataSource;

/// A file is not read beyond this.
const MAX_FILE: u64 = 512 << 20;
/// A block, once decompressed, is not bigger than this.
const MAX_BLOCK: usize = 32 << 20;
/// Records kept at most, and the bytes of their keys and values.
const MAX_RECORDS: usize = 4_000_000;
const MAX_BYTES: usize = 2 << 30;
const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const FOOTER: usize = 48;
/// A key longer than this is damage, and the bytes of the keys of one block are
/// bounded (a block's keys share their start: 100 000 entries of a long key
/// would be gigabytes).
const MAX_KEY: usize = 1 << 16;
const MAX_BLOCK_KEYS: usize = 64 << 20;
const LOG_BLOCK: usize = 32 * 1024;

fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *b.get(*at)?;
        *at += 1;
        result |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte < 0x80 {
            return Some(result);
        }
    }
    None
}

/// Snappy's raw format: `max` bounds what the stream may say it expands to.
fn snappy(b: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut at = 0;
    let expected = usize::try_from(varint(b, &mut at)?)
        .ok()
        .filter(|n| *n <= max)?;
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    while at < b.len() {
        let tag = b[at];
        at += 1;
        match tag & 3 {
            0 => {
                let mut len = usize::from(tag >> 2);
                if len >= 60 {
                    let extra = len - 59;
                    let bytes = b.get(at..at + extra)?;
                    at += extra;
                    len = bytes
                        .iter()
                        .rev()
                        .fold(0usize, |acc, x| (acc << 8) | usize::from(*x));
                }
                len = len.checked_add(1)?;
                if out.len().checked_add(len)? > expected {
                    return None;
                }
                out.extend_from_slice(b.get(at..at.checked_add(len)?)?);
                at += len;
            }
            kind => {
                let (len, offset) = match kind {
                    1 => {
                        let low = usize::from(*b.get(at)?);
                        at += 1;
                        (
                            usize::from((tag >> 2) & 7) + 4,
                            (usize::from(tag >> 5) << 8) | low,
                        )
                    }
                    2 => {
                        let o = b.get(at..at + 2)?;
                        at += 2;
                        (
                            usize::from(tag >> 2) + 1,
                            usize::from(u16::from_le_bytes([o[0], o[1]])),
                        )
                    }
                    _ => {
                        let o = b.get(at..at + 4)?;
                        at += 4;
                        (
                            usize::from(tag >> 2) + 1,
                            u32::from_le_bytes([o[0], o[1], o[2], o[3]]) as usize,
                        )
                    }
                };
                if offset == 0 || offset > out.len() || out.len() + len > expected {
                    return None;
                }
                let from = out.len() - offset;
                for i in 0..len {
                    out.push(out[from + i]);
                }
            }
        }
        if out.len() > expected {
            return None;
        }
    }
    (out.len() == expected).then_some(out)
}

/// A block's handle: offset and size.
fn handle(b: &[u8], at: &mut usize) -> Option<(usize, usize)> {
    let offset = usize::try_from(varint(b, at)?).ok()?;
    let size = usize::try_from(varint(b, at)?).ok()?;
    Some((offset, size))
}

/// The block at `(offset, size)` of a table, decompressed.
fn block(file: &[u8], offset: usize, size: usize) -> Option<Vec<u8>> {
    let end = offset.checked_add(size)?;
    let raw = file.get(offset..end)?;
    match *file.get(end)? {
        0 => (raw.len() <= MAX_BLOCK).then(|| raw.to_vec()),
        1 => snappy(raw, MAX_BLOCK),
        _ => None,
    }
}

/// The entries `(key, value)` of a block (data or index).
fn entries(blk: &[u8]) -> Vec<(Vec<u8>, &[u8])> {
    let mut out = Vec::new();
    let Some(restarts) = blk.len().checked_sub(4).and_then(|e| {
        blk.get(e..)
            .map(|t| u32::from_le_bytes([t[0], t[1], t[2], t[3]]))
    }) else {
        return out;
    };
    let Some(end) = (restarts as usize)
        .checked_mul(4)
        .and_then(|r| blk.len().checked_sub(4)?.checked_sub(r))
    else {
        return out;
    };
    let body = &blk[..end];
    let (mut at, mut key, mut kept) = (0usize, Vec::<u8>::new(), 0usize);
    while at < body.len() {
        let (Some(shared), Some(non_shared), Some(value_len)) = (
            varint(body, &mut at),
            varint(body, &mut at),
            varint(body, &mut at),
        ) else {
            break;
        };
        let (Ok(shared), Ok(non_shared), Ok(value_len)) = (
            usize::try_from(shared),
            usize::try_from(non_shared),
            usize::try_from(value_len),
        ) else {
            break;
        };
        let Some(delta) = at.checked_add(non_shared).and_then(|e| body.get(at..e)) else {
            break;
        };
        at += non_shared;
        let Some(value) = at.checked_add(value_len).and_then(|e| body.get(at..e)) else {
            break;
        };
        at += value_len;
        if shared > key.len() {
            break;
        }
        key.truncate(shared);
        key.extend_from_slice(delta);
        kept += key.len();
        if key.len() > MAX_KEY || kept > MAX_BLOCK_KEYS {
            break;
        }
        out.push((key.clone(), value));
    }
    out
}

/// The records, and the bytes they hold (a replaced value is not given back:
/// a bound, not an account).
struct Records {
    map: BTreeMap<Vec<u8>, (u64, Option<Vec<u8>>)>,
    bytes: usize,
}

impl Records {
    fn new() -> Records {
        Records {
            map: BTreeMap::new(),
            bytes: 0,
        }
    }
}

fn put(records: &mut Records, key: &[u8], seq: u64, value: Option<&[u8]>) {
    let size = key.len() + value.map_or(0, <[u8]>::len);
    if let Some(old) = records.map.get_mut(key) {
        if seq > old.0 && records.bytes.saturating_add(size) <= MAX_BYTES {
            records.bytes += value.map_or(0, <[u8]>::len);
            *old = (seq, value.map(<[u8]>::to_vec));
        }
    } else if records.map.len() < MAX_RECORDS && records.bytes.saturating_add(size) <= MAX_BYTES {
        records.bytes += size;
        records
            .map
            .insert(key.to_vec(), (seq, value.map(<[u8]>::to_vec)));
    }
}

/// The records of a sorted table.
fn table(file: &[u8], records: &mut Records) {
    let Some(footer) = file.len().checked_sub(FOOTER).map(|s| &file[s..]) else {
        return;
    };
    if u64::from_le_bytes(footer[40..48].try_into().unwrap_or([0; 8])) != TABLE_MAGIC {
        return;
    }
    let mut at = 0;
    if handle(footer, &mut at).is_none() {
        return;
    }
    let Some((index_offset, index_size)) = handle(footer, &mut at) else {
        return;
    };
    let Some(index) = block(file, index_offset, index_size) else {
        return;
    };
    // Each block once (an index that names one again is damage), and the bytes
    // decoded bounded by what the file could hold.
    let (mut seen, mut decoded) = (std::collections::HashSet::new(), 0usize);
    for (_, h) in entries(&index) {
        let mut at = 0;
        let Some((offset, size)) = handle(h, &mut at) else {
            continue;
        };
        if !seen.insert(offset) {
            continue;
        }
        let Some(data) = block(file, offset, size) else {
            continue;
        };
        decoded = decoded.saturating_add(data.len());
        if decoded > MAX_BYTES {
            break;
        }
        for (internal, value) in entries(&data) {
            let Some(split) = internal.len().checked_sub(8) else {
                continue;
            };
            let tag = u64::from_le_bytes(internal[split..].try_into().unwrap_or([0; 8]));
            let live = tag & 0xff == 1;
            put(records, &internal[..split], tag >> 8, live.then_some(value));
        }
    }
}

/// The records of a write-ahead log.
fn log(file: &[u8], records: &mut Records) {
    for batch in log_records(file) {
        write_batch(&batch, records);
    }
}

/// The logical records of a file in the log format (a write-ahead log, a
/// `MANIFEST`), their fragments put back together.
fn log_records(file: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let (mut pos, mut pending) = (0usize, Vec::<u8>::new());
    while pos + 7 <= file.len() {
        let room = LOG_BLOCK - pos % LOG_BLOCK;
        if room < 7 {
            pos += room;
            continue;
        }
        let len = usize::from(u16::from_le_bytes([file[pos + 4], file[pos + 5]]));
        let kind = file[pos + 6];
        let Some(data) = file.get(pos + 7..pos + 7 + len) else {
            break;
        };
        pos += 7 + len;
        let batch = match kind {
            1 => data.to_vec(),
            2 => {
                pending = data.to_vec();
                continue;
            }
            3 => {
                if pending.len() + data.len() <= MAX_BLOCK {
                    pending.extend_from_slice(data);
                }
                continue;
            }
            4 => {
                pending.extend_from_slice(data);
                std::mem::take(&mut pending)
            }
            _ => continue,
        };
        out.push(batch);
    }
    out
}

/// The files of the database as its `MANIFEST` (named by `CURRENT`) leaves
/// them: the tables (by number) still in its version, and the lowest log
/// number still live. `None` when there is no manifest, or one with a record
/// this does not read (then every file is read).
fn live_files(files: &[(String, Arc<dyn DataSource>)]) -> Option<(HashSet<u64>, u64)> {
    let open = |name: &str| {
        files
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| s.clone())
    };
    manifest(&open).map(|m| (m.tables, m.oldest_log))
}

/// What a `MANIFEST` says of the database.
struct Manifest {
    tables: HashSet<u64>,
    oldest_log: u64,
    /// The number the next file would take: no file of the database has one
    /// as high.
    next_file: u64,
}

fn whole(src: &Arc<dyn DataSource>) -> Option<Vec<u8>> {
    (src.len() <= MAX_FILE).then(|| src.read_range(0..src.len()).ok())?
}

fn manifest(open: &dyn Fn(&str) -> Option<Arc<dyn DataSource>>) -> Option<Manifest> {
    let read = |name: &str| whole(&open(name)?);
    let current = read("CURRENT")?;
    let manifest = String::from_utf8(current).ok()?.trim().to_string();
    if !manifest.starts_with("MANIFEST-") || manifest.contains('/') {
        return None;
    }
    let bytes = read(&manifest)?;
    let (mut tables, mut log_number, mut prev_log) = (HashSet::new(), 0u64, 0u64);
    let mut next_file = 0u64;
    let slice = |b: &[u8], at: &mut usize| -> Option<()> {
        let len = usize::try_from(varint(b, at)?).ok()?;
        *at = at.checked_add(len).filter(|&e| e <= b.len())?;
        Some(())
    };
    for edit in log_records(&bytes) {
        let mut at = 0;
        while at < edit.len() {
            match varint(&edit, &mut at)? {
                1 => slice(&edit, &mut at)?,
                2 => log_number = varint(&edit, &mut at)?,
                3 => next_file = varint(&edit, &mut at)?,
                4 => {
                    varint(&edit, &mut at)?;
                }
                5 => {
                    varint(&edit, &mut at)?;
                    slice(&edit, &mut at)?;
                }
                6 => {
                    varint(&edit, &mut at)?;
                    tables.remove(&varint(&edit, &mut at)?);
                }
                7 => {
                    varint(&edit, &mut at)?;
                    tables.insert(varint(&edit, &mut at)?);
                    varint(&edit, &mut at)?;
                    slice(&edit, &mut at)?;
                    slice(&edit, &mut at)?;
                }
                9 => prev_log = varint(&edit, &mut at)?,
                _ => return None,
            }
        }
    }
    let oldest_log = if prev_log != 0 {
        prev_log.min(log_number)
    } else {
        log_number
    };
    Some(Manifest {
        tables,
        oldest_log,
        next_file,
    })
}

/// Logs looked for past the oldest live one, at most.
const MAX_LOGS: u64 = 256;
/// Log numbers tried past the MANIFEST's next file number.
const LOGS_PAST_MANIFEST: u64 = 4;

/// The live records of a LevelDB folder whose files can only be opened by
/// name (`open`, `CURRENT` among them): the manifest names the tables, and
/// the logs are the numbers from its oldest live one up to its next file.
/// `None` without a readable manifest.
pub fn read_named(
    open: &dyn Fn(&str) -> Option<Arc<dyn DataSource>>,
) -> Option<BTreeMap<Vec<u8>, Vec<u8>>> {
    let m = manifest(open)?;
    let mut files: Vec<(String, Arc<dyn DataSource>)> = Vec::new();
    for name in ["CURRENT".to_string()].into_iter().chain(
        whole(&open("CURRENT")?)
            .and_then(|c| String::from_utf8(c).ok())
            .map(|c| c.trim().to_string()),
    ) {
        if let Some(src) = open(&name) {
            files.push((name, src));
        }
    }
    let mut tables: Vec<u64> = m.tables.iter().copied().collect();
    tables.sort_unstable();
    for n in tables {
        if let Some((name, src)) = [format!("{n:06}.ldb"), format!("{n:06}.sst")]
            .into_iter()
            .find_map(|name| open(&name).map(|s| (name, s)))
        {
            files.push((name, src));
        }
    }
    // The logs from the oldest live one: a few past the MANIFEST's next file
    // number too -- the database opened again takes a new log the MANIFEST
    // names only at its next compaction (`000003.log` beside a MANIFEST that
    // says 2).
    let last = m
        .next_file
        .saturating_add(LOGS_PAST_MANIFEST)
        .min(m.oldest_log.saturating_add(MAX_LOGS));
    for n in m.oldest_log..last.max(m.oldest_log + 1) {
        let name = format!("{n:06}.log");
        if let Some(src) = open(&name) {
            files.push((name, src));
        }
    }
    Some(read(&files))
}

/// The number of a database file (`000123.ldb` -> 123).
fn file_number(name: &str) -> Option<u64> {
    name.split('.').next()?.parse().ok()
}

fn write_batch(batch: &[u8], records: &mut Records) {
    let (Some(seq), Some(count)) = (
        batch
            .get(..8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))),
        batch
            .get(8..12)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap_or([0; 4]))),
    ) else {
        return;
    };
    let mut at = 12;
    for n in 0..u64::from(count) {
        let Some(&kind) = batch.get(at) else {
            return;
        };
        at += 1;
        // RocksDB's column-family records (`kTypeColumnFamily{Value,Deletion}`, 5 and 4) carry a
        // column-family id (a varint) before the key: **another family's keys are another key space**,
        // read past and not kept (merged, a key of one family would replace or delete the same key of
        // another). The default family is written as plain values/deletions (1, 0). A kind this does not
        // know stops the batch (misreading one desyncs the rest).
        let (is_value, has_cf) = match kind {
            0 => (false, false),
            1 => (true, false),
            4 => (false, true),
            5 => (true, true),
            _ => return,
        };
        let other_family = if has_cf {
            match varint(batch, &mut at) {
                Some(cf) => cf != 0,
                None => return,
            }
        } else {
            false
        };
        let Some(klen) = varint(batch, &mut at).and_then(|l| usize::try_from(l).ok()) else {
            return;
        };
        let Some(key) = at.checked_add(klen).and_then(|e| batch.get(at..e)) else {
            return;
        };
        at += klen;
        if is_value {
            let Some(vlen) = varint(batch, &mut at).and_then(|l| usize::try_from(l).ok()) else {
                return;
            };
            let Some(value) = at.checked_add(vlen).and_then(|e| batch.get(at..e)) else {
                return;
            };
            at += vlen;
            if !other_family {
                put(records, key, seq.saturating_add(n), Some(value));
            }
        } else if !other_family {
            put(records, key, seq.saturating_add(n), None);
        }
    }
}

/// The live records of a LevelDB folder, from its files (name, bytes).
pub fn read(files: &[(String, Arc<dyn DataSource>)]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut records = Records::new();
    let live = live_files(files);
    for (name, src) in files {
        let lower = name.to_lowercase();
        let is_table = lower.ends_with(".ldb") || lower.ends_with(".sst");
        if !is_table && !lower.ends_with(".log") {
            continue;
        }
        // A table its manifest dropped, a log older than its live ones: not
        // the database any more.
        if let (Some((tables, oldest_log)), Some(n)) = (&live, file_number(name)) {
            if (is_table && !tables.contains(&n)) || (!is_table && n < *oldest_log) {
                continue;
            }
        }
        if src.len() > MAX_FILE {
            continue;
        }
        let Ok(bytes) = src.read_range(0..src.len()) else {
            continue;
        };
        if is_table {
            table(&bytes, &mut records);
        } else {
            log(&bytes, &mut records);
        }
    }
    records
        .map
        .into_iter()
        .filter_map(|(k, (_, v))| Some((k, v?)))
        .collect()
}

#[cfg(test)]
mod tests;
