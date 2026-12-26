//! ESE transaction logs (`edb.log`, `edb00001.log`, `.jtx`), read only.
//!
//! The format is the engine's own, described by the source Microsoft
//! publishes (MIT licence: `logapi.hxx`, `logread.cxx`); this is written from
//! that description and checked against real logs. A file is a header sector
//! (generation, sector size, page size, the log's signature) then *segments*
//! of one sector, each opening with a 40-byte header (checksum, its own
//! position, time, flags) and holding whole records -- a record never crosses
//! a segment, except by the `FragmentBegin`/`Fragment` pair that the engine
//! itself splits big ones with. What fills the rest of a segment is `NOP`.
//!
//! A segment whose own position is not the one expected (the file is reused
//! round and round, so stale sectors follow the last one written) ends the
//! log. Checksums are not verified: a damaged record shows as a size that does
//! not fit, and the replay checks every value it uses.

use crate::datasource::DataSource;

/// Segment header (`LGSEGHDR`): 8 checksum, 8 position, 8 time, 12, 4 flags.
const SEGMENT_HEADER: usize = 40;
/// A record of a log, whole (reassembled from fragments), at most.
const MAX_RECORD: usize = 4 << 20;
/// Records read from one log, at most.
const MAX_RECORDS: usize = 20_000_000;
/// Log files are 64 KiB to a few MiB; one is never read beyond this.
const MAX_LOG: u64 = 256 << 20;

/// A position in the log (`LGPOS`): generation, sector, offset in the
/// sector -- compared in that order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Lgpos {
    pub generation: i32,
    pub sector: u16,
    pub offset: u16,
}

pub(crate) struct Record {
    pub at: Lgpos,
    pub bytes: Vec<u8>,
}

pub(crate) struct Log {
    pub generation: i32,
    /// The log's signature (28 bytes), the one the database header records.
    pub signature: Vec<u8>,
    pub records: Vec<Record>,
    /// Every segment up to the first unwritten one read to the end (a record
    /// of a type whose size is not known ends its segment, and this).
    pub complete: bool,
    /// Where a record of unknown type or size ended its segment, with its type.
    pub unknown: Option<(Lgpos, u8)>,
}

fn le16(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}
fn le32(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// The size of the record at the start of `b` (`CbLGSizeOfRec`), `None` for
/// a type this reader does not know the size of.
pub(crate) fn record_size(b: &[u8]) -> Option<usize> {
    const NODE: usize = 44;
    let u16_at = |at| le16(b, at);
    Some(match *b.first()? {
        0 | 4 | 17 | 23 => 1,
        51 => 9,
        21 => 4,
        // LRCHECKSUM, in the logs of Windows 7 and before.
        42 => 22,
        26 => 60,
        // Backup marks: a fixed part, then the path.
        19 | 20 => 3 + u16_at(1)?,
        46 => 5 + u16_at(3)?,
        60 => 32 + u16_at(30)?,
        1 => 568,
        49 => 576,
        2 | 18 => 18,
        50 | 52 | 80 => 26,
        3 => 9,
        5..=7 => 4,
        8 | 9 => 8,
        10 => 7,
        11..=13 => 11,
        14 => 43 + if b.get(42)? & 4 != 0 { 4 } else { 0 } + u16_at(40)?,
        15 => 75 + u16_at(72)?,
        16 => 7 + u16_at(4)?,
        // Trace (and the log roll-over mark, which is one): procid, length.
        22 | 61 => 5 + u16_at(3)?,
        24 => 56,
        25 => 48,
        29 => NODE + 6 + u16_at(NODE)? + u16_at(NODE + 2)? + u16_at(NODE + 4)?,
        30 => NODE + 4 + u16_at(NODE)? + u16_at(NODE + 2)?,
        31 => NODE + 8 + u16_at(NODE)? + u16_at(NODE + 2)?,
        32 | 35 => NODE,
        33 | 34 => NODE + 6 + (u16_at(NODE)? & 0x7fff),
        36 => NODE + 12 + u16_at(NODE + 10)? + u16_at(NODE)? + u16_at(NODE + 2)?,
        37 => 54 + u16_at(NODE)? + u16_at(NODE + 2)?,
        93 => 58 + u16_at(NODE)? + u16_at(NODE + 2)?,
        38 => NODE + 2 + u16_at(NODE)?,
        39 => NODE + 7 + u16_at(NODE)? + u16_at(NODE + 2)?,
        48 => NODE + 2 + u16_at(NODE)?,
        57 => 3,
        58 => 68,
        // Split (new form): the fixed part, the keys, the page before-image.
        62 => {
            const FIXED: usize = 32
                + 4
                + 4
                + 8
                + 4
                + 8
                + 4
                + 4
                + 1
                + 1
                + 2
                + 2
                + 2
                + 4
                + 4
                + 2
                + 2
                + 4
                + 4
                + 2
                + 2
                + 2;
            let key_parent = u16_at(FIXED - 2)?;
            let old = u16_at(FIXED - 6)?;
            let new = u16_at(FIXED - 4)?;
            FIXED + 8 + key_parent + old + new + le32(b, FIXED + 4)?
        }
        // Split and merge of the logs before Windows 8: the same without the
        // page before-image.
        27 => {
            const FIXED: usize = 102;
            FIXED + u16_at(FIXED - 2)? + u16_at(FIXED - 6)? + u16_at(FIXED - 4)?
        }
        28 => 88 + u16_at(86)?,
        // Merge (new form).
        63 => {
            const FIXED: usize = 32 + 4 + 8 + 4 + 8 + 4 + 8 + 4 + 4 + 2 + 2 + 2 + 2 + 1 + 1 + 2;
            FIXED + 8 + u16_at(FIXED - 2)? + le32(b, FIXED + 4)?
        }
        // Ignored-by-old-engines records: a length, then that many bytes.
        67..=75 | 82..=91 => 5 + le32(b, 1)?,
        76 => 7 + u16_at(5)?,
        77 => 3 + u16_at(1)?,
        79 => 4,
        81 => 10,
        78 | 94 => 10,
        92 => 14,
        95 => 20,
        100 => 11,
        // The same with the `dbtime` of the change; and the page scan marks.
        101 => 19,
        99 => 18,
        98 => 27,
        _ => return None,
    })
}

/// Reads `src` as a log: `None` when it is not one in the format of Windows 7
/// and later (older logs have another segment layout).
pub(crate) fn parse(src: &dyn DataSource) -> Option<Log> {
    if src.len() > MAX_LOG {
        return None;
    }
    let data = src.read_range(0..src.len()).ok()?;
    let sector = le16(&data, 8)?;
    let header_sectors = le16(&data, 10)?;
    if !matches!(sector, 512 | 1024 | 2048 | 4096) || header_sectors == 0 {
        return None;
    }
    let generation = le32(&data, 4)? as i32;
    let signature = data.get(44..72)?.to_vec();
    // Windows 7 and before (major 7 at the most): another layout.
    if le32(&data, 32)? <= 7 {
        return Some(parse_legacy(
            &data,
            sector,
            header_sectors,
            generation,
            signature,
        ));
    }
    let mut records = Vec::new();
    let mut complete = true;
    let mut unknown = None;
    let mut fragment: Option<(Lgpos, usize, Vec<u8>)> = None;
    for s in header_sectors..data.len() / sector {
        let seg = &data[s * sector..(s + 1) * sector];
        // The segment must say it is this one of this log.
        if seg.len() < SEGMENT_HEADER
            || le16(seg, 10) != Some(s)
            || le32(seg, 12).map(|g| g as i32) != Some(generation)
        {
            break;
        }
        let mut i = SEGMENT_HEADER;
        while i < seg.len() && records.len() < MAX_RECORDS {
            let at = Lgpos {
                generation,
                sector: s as u16,
                offset: i as u16,
            };
            let rest = &seg[i..];
            match rest[0] {
                0 => break, // NOP up to the end of the segment
                76 => {
                    // FragmentBegin: total size (4), this part's size (2).
                    let (Some(total), Some(n)) = (le32(rest, 1), le16(rest, 5)) else {
                        complete = false;
                        break;
                    };
                    let Some(part) = rest.get(7..7 + n) else {
                        complete = false;
                        break;
                    };
                    fragment = (total <= MAX_RECORD).then(|| (at, total, part.to_vec()));
                    i += 7 + n;
                }
                77 => {
                    let Some(n) = le16(rest, 1) else {
                        complete = false;
                        break;
                    };
                    let Some(part) = rest.get(3..3 + n) else {
                        complete = false;
                        break;
                    };
                    // A fragment with no beginning (the log before this one
                    // was not given) is skipped.
                    if let Some((begin, total, mut whole)) = fragment.take() {
                        whole.extend_from_slice(part);
                        if whole.len() == total {
                            if record_size(&whole) == Some(total) {
                                records.push(Record {
                                    at: begin,
                                    bytes: whole,
                                });
                            }
                        } else if whole.len() < total {
                            fragment = Some((begin, total, whole));
                        }
                    }
                    i += 3 + n;
                }
                _ => {
                    let Some(n) = record_size(rest).filter(|&n| n <= rest.len()) else {
                        complete = false;
                        unknown.get_or_insert((at, rest[0]));
                        break;
                    };
                    records.push(Record {
                        at,
                        bytes: rest[..n].to_vec(),
                    });
                    i += n;
                }
            }
        }
    }
    Some(Log {
        generation,
        signature,
        records,
        complete,
        unknown,
    })
}

/// A `LRCHECKSUM` record (`bUseShortChecksum` says whether the flush was one
/// sector or several).
const SHORT_CHECKSUM_ON: u8 = 0x9A;
const SHORT_CHECKSUM_OFF: u8 = 0xD1;
const CHECKSUM_SIZE: usize = 22;
const LRCK_SEED: u32 = 0xFEED_BEAF;

/// One `LRCHECKSUM` of a legacy log, checked: its place in the sector, the
/// bounds it gives, and the checksum of what it covers (a flush a crash cut
/// short does not add up).
struct Checksum {
    /// Where the records after it end if it is the last flush: the end of
    /// what it covers.
    covered_end: usize,
    /// Where the next flush's checksum is, 0 if there is none.
    next: usize,
}

fn read_checksum(data: &[u8], c: usize, sector: usize, generation: i32) -> Option<Checksum> {
    let ck = data.get(c..c + CHECKSUM_SIZE)?;
    let (back, forward, next) = (le32(ck, 1)?, le32(ck, 5)?, le32(ck, 9)?);
    let short = ck[21];
    // A flush that starts a sector has nothing behind it; one that completes a
    // sector has what the sector already held.
    if ck[0] != 42
        || !matches!(short, SHORT_CHECKSUM_ON | SHORT_CHECKSUM_OFF)
        || back > sector - CHECKSUM_SIZE
        || (back != 0 && back != c % sector)
        || next > data.len()
        || forward > data.len()
    {
        return None;
    }
    let covered_end = c.checked_add(CHECKSUM_SIZE)?.checked_add(forward)?;
    if covered_end > data.len() {
        return None;
    }
    let sum = |part: &[u8], seed: u32| {
        let mut x = seed;
        let words = part.chunks_exact(4);
        for w in words.clone() {
            x ^= u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        for (i, b) in words.remainder().iter().enumerate() {
            x ^= u32::from(*b) << (8 * i);
        }
        x
    };
    let mut expected = sum(&data[c - back..c], LRCK_SEED);
    expected = sum(&data[c + CHECKSUM_SIZE..covered_end], expected);
    expected ^=
        (back as u32) ^ (forward as u32) ^ (next as u32) ^ u32::from(short) ^ (generation as u32);
    (le32(ck, 13)? == expected as usize).then_some(Checksum { covered_end, next })
}

/// The log of Windows 7 and before (`ulMajor` 7 or less): no segment headers;
/// the records follow one another through the 512-byte sectors, a flush
/// opening with an `LRCHECKSUM` that says what it covers (`cbBackwards` before
/// it, `cbForwards` after) and where the next one is (`cbNext`, from its own
/// end; 0 for the last). A record may cross a sector, and may hang over the
/// end of what a checksum covers: it then belongs to the next flush, readable
/// only if that one was written whole. The checksums and the `NOP` padding
/// are not records.
fn parse_legacy(
    data: &[u8],
    sector: usize,
    header_sectors: usize,
    generation: i32,
    signature: Vec<u8>,
) -> Log {
    let mut records = Vec::new();
    let mut complete = true;
    let mut unknown = None;
    let mut c = header_sectors * sector;
    loop {
        let Some(ck) = read_checksum(data, c, sector, generation) else {
            // A checksum that is there but does not add up is a flush the crash
            // cut short; anything else is the end of the log.
            if data.get(c) == Some(&42) {
                complete = false;
            }
            break;
        };
        if records.len() >= MAX_RECORDS {
            break;
        }
        // The records go to the next checksum if that one is good, else to the
        // end of what this one covers, which is then the end of the log.
        let following = (ck.next != 0)
            .then(|| c + CHECKSUM_SIZE + ck.next)
            .filter(|&n| n > c && read_checksum(data, n, sector, generation).is_some());
        let end = following.unwrap_or(ck.covered_end);
        let mut p = c + CHECKSUM_SIZE;
        while p < end {
            let rest = &data[p..];
            match rest[0] {
                0 => p += 1,
                42 => p += CHECKSUM_SIZE,
                t => {
                    let size = record_size(rest);
                    let Some(n) = size.filter(|&n| p + n <= end) else {
                        // A record this does not know, or one that hangs over
                        // the end of the log (a crash cut it): the range is
                        // given up.
                        if size.is_none() {
                            unknown.get_or_insert((position(p, sector, generation), t));
                            complete = false;
                        }
                        break;
                    };
                    records.push(Record {
                        at: position(p, sector, generation),
                        bytes: rest[..n].to_vec(),
                    });
                    p += n;
                }
            }
        }
        match following {
            Some(n) => c = n,
            None => break,
        }
    }
    Log {
        generation,
        signature,
        records,
        complete,
        unknown,
    }
}

fn position(p: usize, sector: usize, generation: i32) -> Lgpos {
    Lgpos {
        generation,
        sector: (p / sector) as u16,
        offset: (p % sector) as u16,
    }
}
