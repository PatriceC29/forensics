//! Windows event logs before Vista (`.evt`, Windows NT/2000/XP/2003): a
//! 48-byte header, then records one after the other in a ring -- read from
//! the file's own structures (never through the platform's event API).
//! Layout: libyal/libevt, "Windows Event Log (EVT) format".
//!
//! ```text
//! header (0x30): size, "LfLe", major, minor, first record offset, end of
//!                records offset (the EOF record), next record number, oldest
//!                record number, maximum size, flags (1 dirty, 2 wrapped,
//!                4 full, 8 primary), retention, size
//! record      : size, "LfLe", number, time generated, time written (time_t),
//!               event identifier, type (u16), strings (u16), category (u16),
//!               flags (u16), closing record number, strings offset, SID
//!               length, SID offset, data length, data offset,
//!               source (UTF-16), computer (UTF-16), SID, strings, data, size
//! EOF record  : 0x28, 0x11111111, 0x22222222, 0x33333333, 0x44444444, ...
//! ```
//!
//! A log that wrapped has its oldest record at `first record offset`, runs
//! to the end of the file (padding of `0x27` words if the next record does
//! not fit), goes on from `0x30` and ends at the EOF record. What lies
//! between that end and the oldest record is what the ring has not
//! overwritten yet: **whole records of events already dropped** are found
//! there by their signature and their two copies of the size, and reported
//! apart ([`EvtRecord::live`] false).
//!
//! The message text of an event lives in the `EventMessageFile` DLL of its
//! source (not read): a record gives the source, the identifier and the
//! replacement strings.

use std::sync::Arc;

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{le16, le32};

const HEADER: usize = 0x30;
const MIN_RECORD: usize = 56 + 4;
/// A record larger than this isn't one (Windows caps a record at 256 KiB).
const MAX_RECORD: usize = 1 << 20;
/// A log read at most.
const MAX_FILE: u64 = 512 << 20;
/// Records listed at most.
const MAX_RECORDS: usize = 5_000_000;
const MAX_STRINGS: usize = 1_000;
const EOF_MAGIC: [u32; 4] = [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444];

pub fn sniff(head: &[u8]) -> bool {
    head.get(4..8) == Some(b"LfLe") && le32(head, 0) == Some(HEADER as u32)
}

/// One record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvtRecord {
    pub number: u32,
    /// `TimeGenerated` and `TimeWritten`, naive UTC.
    pub generated: Option<String>,
    pub written: Option<String>,
    /// The identifier as stored (severity, customer bit, facility, code).
    pub identifier: u32,
    /// 1 error, 2 warning, 4 information, 8 audit success, 16 audit failure.
    pub kind: u16,
    pub category: u16,
    pub source: String,
    pub computer: String,
    pub user_sid: String,
    pub strings: Vec<String>,
    pub data: Vec<u8>,
    /// Offset of the record in the file.
    pub at: usize,
    /// In the chain the header describes (not found in space the ring left).
    pub live: bool,
}

impl EvtRecord {
    /// The event id Event Viewer shows (the identifier's low 16 bits).
    pub fn event_id(&self) -> u32 {
        self.identifier & 0xFFFF
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            1 => "Error",
            2 => "Warning",
            4 => "Information",
            8 => "Audit success",
            16 => "Audit failure",
            _ => "",
        }
    }
}

pub struct Evt {
    d: Vec<u8>,
    /// The header's flags.
    pub dirty: bool,
    pub wrapped: bool,
    pub full: bool,
    first: usize,
    end: usize,
}

fn err(m: &str) -> ForensicsError {
    ForensicsError::FileSystem(format!("EVT : {m}"))
}

/// A `time_t` as `YYYY-MM-DD HH:MM:SS`.
fn time_t(secs: u32) -> Option<String> {
    if secs == 0 {
        return None;
    }
    crate::dates::text(i64::from(secs))
}

/// A NUL-terminated UTF-16 string from `at`, within `d[..limit]`: it and the
/// offset after its terminator.
fn utf16z(d: &[u8], at: usize, limit: usize) -> Option<(String, usize)> {
    let d = d.get(..limit)?;
    let mut units = Vec::new();
    let mut p = at;
    loop {
        let u = u16::from_le_bytes(d.get(p..p + 2)?.try_into().ok()?);
        p += 2;
        if u == 0 {
            return Some((String::from_utf16_lossy(&units), p));
        }
        units.push(u);
        if units.len() > 4096 {
            return None;
        }
    }
}

fn sid(b: &[u8]) -> String {
    let (Some(&rev), Some(&n), Some(auth)) = (b.first(), b.get(1), b.get(2..8)) else {
        return String::new();
    };
    let authority = auth.iter().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let mut s = format!("S-{rev}-{authority}");
    for i in 0..usize::from(n).min(15) {
        match le32(b, 8 + i * 4) {
            Some(v) => s.push_str(&format!("-{v}")),
            None => break,
        }
    }
    s
}

/// The record at `at`, when what is there is one: its size twice, in bounds.
fn record_at(d: &[u8], at: usize) -> Option<(EvtRecord, usize)> {
    let size = le32(d, at)? as usize;
    if !(MIN_RECORD..=MAX_RECORD).contains(&size)
        || !size.is_multiple_of(4)
        || at.checked_add(size)? > d.len()
        || d.get(at + 4..at + 8)? != b"LfLe"
        || le32(d, at + size - 4)? as usize != size
    {
        return None;
    }
    let r = &d[at..at + size];
    let end = size - 4;
    let field = |o: usize| le32(r, o).map(|v| v as usize);
    let (strings_at, sid_len, sid_at, data_len, data_at) =
        (field(36)?, field(40)?, field(44)?, field(48)?, field(52)?);
    let in_bounds = |off: usize, len: usize| off.checked_add(len).is_some_and(|e| e <= end);
    if !in_bounds(sid_at, sid_len) || !in_bounds(data_at, data_len) || strings_at > end {
        return None;
    }
    let (source, next) = utf16z(r, 56, end)?;
    let (computer, _) = utf16z(r, next, end)?;
    let count = usize::from(le16(r, 26)?).min(MAX_STRINGS);
    let mut strings = Vec::new();
    let mut p = strings_at;
    for _ in 0..count {
        let Some((s, n)) = utf16z(r, p, end) else {
            break;
        };
        strings.push(s);
        p = n;
    }
    let rec = EvtRecord {
        number: le32(r, 8)?,
        generated: time_t(le32(r, 12)?),
        written: time_t(le32(r, 16)?),
        identifier: le32(r, 20)?,
        kind: le16(r, 24)?,
        category: le16(r, 28)?,
        source,
        computer,
        user_sid: if sid_len > 0 {
            sid(&r[sid_at..sid_at + sid_len])
        } else {
            String::new()
        },
        strings,
        data: r[data_at..data_at + data_len].to_vec(),
        at,
        live: true,
    };
    Some((rec, size))
}

impl Evt {
    pub fn open(src: Arc<dyn DataSource>) -> Result<Evt, ForensicsError> {
        let d = src
            .read_range(0..src.len().min(MAX_FILE))
            .map_err(|e| err(&e.to_string()))?;
        if !sniff(&d) {
            return Err(err("not an event log"));
        }
        let flags = le32(&d, 36).ok_or_else(|| err("header cut"))?;
        Ok(Evt {
            first: le32(&d, 16).ok_or_else(|| err("header cut"))? as usize,
            end: le32(&d, 20).ok_or_else(|| err("header cut"))? as usize,
            dirty: flags & 1 != 0,
            wrapped: flags & 2 != 0,
            full: flags & 4 != 0,
            d,
        })
    }

    /// Every record: the chain the header describes first (oldest to
    /// newest), then the whole records found elsewhere in the file. `visit`
    /// returns false to stop. The number of places a record was expected but
    /// not found (a broken chain) comes back.
    pub fn records(&self, visit: &mut dyn FnMut(EvtRecord) -> bool) -> usize {
        let d = &self.d;
        let mut covered: Vec<(usize, usize)> = Vec::new();
        let mut broken = 0;
        let mut at = self.first.max(HEADER);
        let mut wrapped = false;
        let mut count = 0;
        // The chain stops at the end-of-records offset (after the wrap, if
        // the ring wrapped), at damage, or after as many steps as the file
        // could hold records.
        for _ in 0..d.len() / MIN_RECORD + 2 {
            if at >= self.end && (wrapped || !self.wrapped) {
                break;
            }
            if let Some((r, size)) = record_at(d, at) {
                covered.push((at, at + size));
                at += size;
                count += 1;
                if count > MAX_RECORDS || !visit(r) {
                    return broken;
                }
                continue;
            }
            let eof = EOF_MAGIC
                .iter()
                .enumerate()
                .all(|(i, &m)| le32(d, at + 4 + 4 * i) == Some(m));
            if self.wrapped && !wrapped && (eof || at + MIN_RECORD > d.len() || self.padding(at)) {
                wrapped = true;
                at = HEADER;
                continue;
            }
            if !eof {
                broken += 1;
            }
            break;
        }
        covered.sort_unstable();
        // What the ring has not overwritten: whole records by signature.
        // `p` only grows: a cursor over the sorted live records, never a
        // search from the start at each step (quadratic on a large log).
        let mut p = HEADER;
        let mut next = 0usize;
        while p + MIN_RECORD <= d.len() {
            while covered.get(next).is_some_and(|&(_, e)| e <= p) {
                next += 1;
            }
            if let Some(&(_, e)) = covered.get(next).filter(|&&(s, _)| s <= p) {
                p = e;
                continue;
            }
            match record_at(d, p) {
                Some((mut r, size)) => {
                    r.live = false;
                    p += size;
                    count += 1;
                    if count > MAX_RECORDS || !visit(r) {
                        return broken;
                    }
                }
                None => p += 4,
            }
        }
        broken
    }

    /// Filler (`0x27` words) where the ring ran out of room before the end.
    fn padding(&self, at: usize) -> bool {
        le32(&self.d, at) == Some(0x27)
    }
}

#[cfg(test)]
mod tests;
