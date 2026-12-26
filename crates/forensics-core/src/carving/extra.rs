//! More formats: pictures (TIFF and the RAW built on it, Photoshop, icons),
//! audio and video (MP3, Ogg, MPEG-4, Matroska), programs (PE), databases
//! (SQLite) and archives (7-Zip, RAR, bzip2, xz). Same rules as `formats`: a
//! validator walks the file's own structure, never trusts a length it reads
//! (every walk has a cap), and gives the exact size or refuses.

use super::formats::{found, Found};
use super::reader::Reader;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

fn le16(r: &mut Reader, at: u64) -> Option<u64> {
    r.at(at, 2)
        .map(|b| u64::from(u16::from_le_bytes([b[0], b[1]])))
}

fn le32(r: &mut Reader, at: u64) -> Option<u64> {
    r.at(at, 4)
        .map(|b| u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
}

fn be64(r: &mut Reader, at: u64) -> Option<u64> {
    r.at(at, 8)
        .map(|b| u64::from_be_bytes(b.try_into().expect("eight bytes")))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(bytes);
    h.finalize()
}

// ---------------------------------------------------------------- TIFF

const TIFF_MAX: u64 = GIB;
const TIFF_IFDS: usize = 256;
const TIFF_ENTRIES: u64 = 2048;
const TIFF_ARRAY: u64 = 1 << 16;

#[derive(Clone, Copy)]
struct Order(bool);

impl Order {
    fn u16(self, b: &[u8]) -> u64 {
        u64::from(if self.0 {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    }

    fn u32(self, b: &[u8]) -> u64 {
        u64::from(if self.0 {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    }
}

/// The bytes a value of this TIFF type takes (None: not a type).
fn tiff_type_size(t: u64) -> Option<u64> {
    match t {
        1 | 2 | 6 | 7 => Some(1),
        3 | 8 => Some(2),
        4 | 9 | 11 | 13 => Some(4),
        5 | 10 | 12 => Some(8),
        _ => None,
    }
}

/// The integers of a SHORT or LONG entry: inline in the entry or at `off`.
fn tiff_array(
    r: &mut Reader,
    s: u64,
    o: Order,
    typ: u64,
    count: u64,
    value: &[u8],
    off: u64,
) -> Option<Vec<u64>> {
    if count > TIFF_ARRAY || !matches!(typ, 3 | 4) {
        return None;
    }
    let width = if typ == 3 { 2 } else { 4 };
    let bytes = if count * width <= 4 {
        value[..(count * width) as usize].to_vec()
    } else {
        r.at(s.checked_add(off)?, (count * width) as usize)?
            .to_vec()
    };
    Some(
        bytes
            .chunks_exact(width as usize)
            .map(|c| if typ == 3 { o.u16(c) } else { o.u32(c) })
            .collect(),
    )
}

pub(crate) fn tiff_precheck(b: &[u8]) -> bool {
    b.len() >= 8 && (8..=1 << 28).contains(&Order(b[0] == b'I').u32(&b[4..8]))
}

pub(crate) fn tiff(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 16)?;
    let o = Order(match &h[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    });
    let canon = o.0 && &h[8..10] == b"CR";
    let mut queue = vec![(o.u32(&h[4..8]), 0u8)];
    let mut seen = std::collections::HashSet::new();
    let mut end = 8u64;
    let (mut width, mut length) = (false, false);
    let mut first = true;
    while let Some((off, depth)) = queue.pop() {
        if seen.len() >= TIFF_IFDS || !seen.insert(off) {
            continue;
        }
        if !(8..=TIFF_MAX).contains(&off) {
            if first {
                return None;
            }
            continue;
        }
        let n = r.at(s + off, 2).map(|b| o.u16(b))?;
        if n == 0 || n > TIFF_ENTRIES {
            if first {
                return None;
            }
            continue;
        }
        let entries = r.at(s + off + 2, (n * 12) as usize)?.to_vec();
        let next = r.at(s + off + 2 + n * 12, 4).map(|b| o.u32(b))?;
        end = end.max(off + 2 + n * 12 + 4);
        let (mut offsets, mut counts) = (None, None);
        let (mut jpeg_at, mut jpeg_len) = (None, None);
        let mut last_tag = 0;
        for e in entries.chunks_exact(12) {
            let (tag, typ, count) = (o.u16(&e[0..2]), o.u16(&e[2..4]), o.u32(&e[4..8]));
            let value = &e[8..12];
            let size = tiff_type_size(typ)?;
            // The tags of an IFD are in order (the standard says so).
            if first && tag < last_tag {
                return None;
            }
            last_tag = tag;
            let total = count.checked_mul(size)?;
            let at = o.u32(value);
            if total > 4 {
                end = end.max(at.checked_add(total)?);
            }
            match tag {
                256 => width = true,
                257 => length = true,
                273 | 324 => offsets = tiff_array(r, s, o, typ, count, value, at),
                279 | 325 => counts = tiff_array(r, s, o, typ, count, value, at),
                513 => jpeg_at = Some(at),
                514 => jpeg_len = Some(at),
                330 | 34665 | 34853 | 40965 if depth < 3 && matches!(typ, 4 | 13) => {
                    if count == 1 {
                        queue.push((at, depth + 1));
                    } else if let Some(list) = tiff_array(r, s, o, 4, count, value, at) {
                        queue.extend(list.into_iter().map(|a| (a, depth + 1)));
                    }
                }
                _ => {}
            }
        }
        if let (Some(a), Some(l)) = (jpeg_at, jpeg_len) {
            end = end.max(a.checked_add(l)?);
        }
        if let (Some(offsets), Some(counts)) = (offsets, counts) {
            if offsets.len() != counts.len() {
                return None;
            }
            for (a, l) in offsets.into_iter().zip(counts) {
                end = end.max(a.checked_add(l)?);
            }
        }
        if next != 0 {
            queue.push((next, depth));
        }
        if first && !(width && length) {
            return None;
        }
        first = false;
        if end > TIFF_MAX {
            return None;
        }
    }
    if s + end > r.len() {
        return None;
    }
    if canon {
        found(end, "cr2", "cr2")
    } else {
        found(end, "tiff", "tif")
    }
}

// ---------------------------------------------------------------- MP3

const MP3_FRAMES: u64 = 20_000_000;

/// The length of the MPEG audio layer III frame whose header is `h`.
fn mp3_frame(h: &[u8]) -> Option<u64> {
    if h.len() < 4 || h[0] != 0xFF || h[1] & 0xE0 != 0xE0 {
        return None;
    }
    let version = (h[1] >> 3) & 3;
    if version == 1 || (h[1] >> 1) & 3 != 1 {
        return None;
    }
    let bitrate = usize::from(h[2] >> 4);
    let rate = usize::from((h[2] >> 2) & 3);
    if bitrate == 0 || bitrate == 15 || rate == 3 {
        return None;
    }
    const V1: [u64; 15] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const V2: [u64; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let (kbps, factor, hz) = if version == 3 {
        (V1[bitrate], 144, [44100, 48000, 32000][rate])
    } else {
        let hz = [22050, 24000, 16000][rate];
        (V2[bitrate], 72, if version == 0 { hz / 2 } else { hz })
    };
    Some(factor * kbps * 1000 / hz + u64::from((h[2] >> 1) & 1))
}

pub(crate) fn mp3_precheck(b: &[u8]) -> bool {
    if b.starts_with(b"ID3") {
        return b.len() >= 10 && b[3] < 5 && b[6..10].iter().all(|&x| x < 0x80);
    }
    match mp3_frame(b) {
        // A second frame follows, when the bytes tell.
        Some(len) => b
            .get(len as usize..len as usize + 4)
            .is_none_or(|n| mp3_frame(n).is_some()),
        None => false,
    }
}

pub(crate) fn mp3(r: &mut Reader, s: u64) -> Option<Found> {
    let mut p = s;
    let mut tagged = false;
    if r.at(s, 3)? == b"ID3" {
        let h = r.at(s, 10)?;
        let size = h[6..10]
            .iter()
            .fold(0u64, |a, &x| (a << 7) | u64::from(x & 0x7F));
        p = s + 10 + size + if h[5] & 0x10 != 0 { 10 } else { 0 };
        tagged = true;
    }
    let mut frames = 0u64;
    // What a whole stream keeps from frame to frame: version, layer, sample rate.
    let mut same = None;
    while frames < MP3_FRAMES {
        let Some(head) = r.at(p, 4) else {
            break;
        };
        let Some(len) = mp3_frame(head) else {
            break;
        };
        if *same.get_or_insert((head[1] & 0xFE, head[2] & 0x0C)) != (head[1] & 0xFE, head[2] & 0x0C)
        {
            break;
        }
        if p + len > r.len() {
            break;
        }
        p += len;
        frames += 1;
    }
    // Noise gives a frame header now and then, not a run of them.
    if frames < if tagged { 3 } else { 8 } {
        return None;
    }
    if r.at(p, 3) == Some(b"TAG") && r.at(p, 128).is_some() {
        p += 128;
    }
    found(p - s, "mp3", "mp3")
}

// ---------------------------------------------------------------- MPEG-4

const MP4_BOXES: u32 = 1_000_000;

pub(crate) fn mp4_precheck(b: &[u8]) -> bool {
    b.len() >= 8 && b[4..8].iter().all(|&c| c.is_ascii_graphic() || c == b' ')
}

pub(crate) fn mp4(r: &mut Reader, s: u64) -> Option<Found> {
    let mut p = s;
    let (mut moov, mut mdat) = (false, false);
    let mut brand = [0u8; 4];
    for i in 0..MP4_BOXES {
        let Some(h) = r.at(p, 8) else {
            break;
        };
        let size = u64::from(u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
        let kind = [h[4], h[5], h[6], h[7]];
        let known = matches!(
            &kind,
            b"ftyp"
                | b"moov"
                | b"mdat"
                | b"free"
                | b"skip"
                | b"wide"
                | b"uuid"
                | b"meta"
                | b"moof"
                | b"mfra"
                | b"sidx"
                | b"styp"
                | b"pdin"
                | b"junk"
                | b"pnot"
        );
        // The file begins with its `ftyp`; nothing else may open it.
        if (i == 0) != (&kind == b"ftyp") || !known {
            break;
        }
        let total = match size {
            0 => return None,
            1 => be64(r, p + 8)?,
            n => n,
        };
        if total < if size == 1 { 16 } else { 8 } || p.checked_add(total)? > r.len() {
            break;
        }
        match &kind {
            b"ftyp" => brand.copy_from_slice(r.at(p + 8, 4)?),
            b"moov" | b"meta" | b"moof" => moov = true,
            b"mdat" => mdat = true,
            _ => {}
        }
        p += total;
    }
    if !(moov && mdat) || p - s < 32 {
        return None;
    }
    let (kind, ext) = match &brand {
        b"qt  " => ("mov", "mov"),
        b"M4A " | b"M4B " | b"M4P " => ("m4a", "m4a"),
        b"heic" | b"heix" | b"mif1" | b"msf1" | b"hevc" | b"heim" | b"heis" => ("heic", "heic"),
        [b'3', b'g', ..] => ("3gp", "3gp"),
        _ => ("mp4", "mp4"),
    };
    found(p - s, kind, ext)
}

// ---------------------------------------------------------------- Matroska

/// An EBML variable-length integer at `at`: its value (`None` if "unknown
/// size": every value bit set) and its length.
fn vint(r: &mut Reader, at: u64) -> Option<(Option<u64>, u64)> {
    let first = r.u8(at)?;
    let len = u64::from(first.leading_zeros()) + 1;
    if len > 8 {
        return None;
    }
    let mask = (1u64 << (8 - len)) - 1;
    let mut v = u64::from(first) & mask;
    let mut all = v == mask;
    for i in 1..len {
        let b = r.u8(at + i)?;
        all &= b == 0xFF;
        v = (v << 8) | u64::from(b);
    }
    Some(((!all).then_some(v), len))
}

pub(crate) fn matroska(r: &mut Reader, s: u64) -> Option<Found> {
    let (Some(head), hl) = vint(r, s + 4)? else {
        return None;
    };
    if head == 0 || head > 1024 {
        return None;
    }
    let body = s + 4 + hl;
    let webm = r.at(body, head as usize)?.windows(4).any(|w| w == b"webm");
    let seg = body + head;
    if r.at(seg, 4)? != [0x18, 0x53, 0x80, 0x67] {
        return None;
    }
    let (Some(size), sl) = vint(r, seg + 4)? else {
        return None;
    };
    let end = seg + 4 + sl + size;
    if size == 0 || end > r.len() || end - s > 64 * GIB {
        return None;
    }
    if webm {
        found(end - s, "webm", "webm")
    } else {
        found(end - s, "mkv", "mkv")
    }
}

// ---------------------------------------------------------------- Ogg

const OGG_PAGES: u64 = 8_000_000;

/// The CRC of an Ogg page (polynomial 0x04C11DB7, not reflected), its checksum
/// field read as zero.
pub(crate) fn ogg_crc(page: &[u8]) -> u32 {
    let mut crc = 0u32;
    for (i, &b) in page.iter().enumerate() {
        let b = if (22..26).contains(&i) { 0 } else { b };
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc
}

pub(crate) fn ogg(r: &mut Reader, s: u64) -> Option<Found> {
    let mut p = s;
    let mut open = 0i64;
    for i in 0..OGG_PAGES {
        let h = r.at(p, 27)?;
        if &h[..4] != b"OggS" || h[4] != 0 {
            return None;
        }
        let (kind, segs) = (h[5], usize::from(h[26]));
        // The stream starts with the first page of a logical stream.
        if i == 0 && kind & 2 == 0 {
            return None;
        }
        let table = r.at(p + 27, segs)?;
        let len = 27 + segs as u64 + table.iter().map(|&x| u64::from(x)).sum::<u64>();
        if p + len > r.len() {
            return None;
        }
        if i == 0 {
            let page = r.at(p, len as usize)?;
            let stored = u32::from_le_bytes([page[22], page[23], page[24], page[25]]);
            if ogg_crc(page) != stored {
                return None;
            }
        }
        open += i64::from(kind & 2 != 0) - i64::from(kind & 4 != 0);
        p += len;
        if open <= 0 {
            return found(p - s, "ogg", "ogg");
        }
    }
    None
}

// ---------------------------------------------------------------- PE

const PE_MAX: u64 = 512 * MIB;

pub(crate) fn pe_precheck(b: &[u8]) -> bool {
    b.len() >= 0x40 && {
        let lfanew = u32::from_le_bytes([b[0x3C], b[0x3D], b[0x3E], b[0x3F]]);
        (0x40..=0x400).contains(&lfanew)
    }
}

pub(crate) fn pe(r: &mut Reader, s: u64) -> Option<Found> {
    let lfanew = le32(r, s + 0x3C)?;
    if !(0x40..=0x400).contains(&lfanew) {
        return None;
    }
    let h = s + lfanew;
    if r.at(h, 4)? != b"PE\0\0" {
        return None;
    }
    let sections = le16(r, h + 6)?;
    let opt_size = le16(r, h + 20)?;
    let characteristics = le16(r, h + 22)?;
    let opt = h + 24;
    let (dirs, ndirs_at) = match le16(r, opt)? {
        0x10B => (opt + 96, opt + 92),
        0x20B => (opt + 112, opt + 108),
        _ => return None,
    };
    if !(1..=96).contains(&sections) || !(96..=1024).contains(&opt_size) {
        return None;
    }
    let mut end = le32(r, opt + 60)?;
    let table = opt + opt_size;
    for i in 0..sections {
        let at = table + i * 40;
        let (raw_size, raw_ptr) = (le32(r, at + 16)?, le32(r, at + 20)?);
        if raw_size > 0 {
            end = end.max(raw_ptr.checked_add(raw_size)?);
        }
    }
    // The signature (the certificate table) is a file offset, not an address.
    if le32(r, ndirs_at)? > 4 {
        let (cert_at, cert_len) = (le32(r, dirs + 4 * 8)?, le32(r, dirs + 4 * 8 + 4)?);
        if cert_at > 0 && cert_len > 0 {
            end = end.max(cert_at.checked_add(cert_len)?);
        }
    }
    if !(0x200..=PE_MAX).contains(&end) || s + end > r.len() {
        return None;
    }
    if characteristics & 0x2000 != 0 {
        found(end, "dll", "dll")
    } else {
        found(end, "exe", "exe")
    }
}

// ---------------------------------------------------------------- SQLite

pub(crate) fn sqlite(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 100)?;
    let page = match u64::from(u16::from_be_bytes([h[16], h[17]])) {
        1 => 65536,
        n if n.is_power_of_two() && n >= 512 => n,
        _ => return None,
    };
    if !matches!(h[18], 1 | 2)
        || !matches!(h[19], 1 | 2)
        || h[21] != 64
        || h[22] != 32
        || h[23] != 32
    {
        return None;
    }
    let counter = u32::from_be_bytes([h[24], h[25], h[26], h[27]]);
    let pages = u64::from(u32::from_be_bytes([h[28], h[29], h[30], h[31]]));
    let valid_for = u32::from_be_bytes([h[92], h[93], h[94], h[95]]);
    // The size in pages counts only when the header was written whole.
    if pages == 0 || counter != valid_for {
        return None;
    }
    found(pages * page, "sqlite", "sqlite")
}

// ---------------------------------------------------------------- 7-Zip

pub(crate) fn sevenzip(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 32)?;
    let stored = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
    if h[6] != 0 || crc32(&h[12..32]) != stored {
        return None;
    }
    let off = u64::from_le_bytes(h[12..20].try_into().ok()?);
    let len = u64::from_le_bytes(h[20..28].try_into().ok()?);
    let size = 32u64.checked_add(off)?.checked_add(len)?;
    (len > 0 && size <= r.len() - s).then_some(())?;
    found(size, "7z", "7z")
}

// ---------------------------------------------------------------- RAR

const RAR_BLOCKS: u32 = 4_000_000;

/// A RAR 5 variable-length integer: its value and length.
fn rar_vint(r: &mut Reader, at: u64) -> Option<(u64, u64)> {
    let mut v = 0u64;
    for i in 0..10 {
        let b = r.u8(at + i)?;
        v |= u64::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

pub(crate) fn rar(r: &mut Reader, s: u64) -> Option<Found> {
    let v5 = r.at(s + 6, 2)? == [1, 0];
    let mut p = s + if v5 { 8 } else { 7 };
    for _ in 0..RAR_BLOCKS {
        let last;
        if v5 {
            // CRC32 of what follows it, up to the end of the header.
            let stored = le32(r, p)?;
            let (hsize, hl) = rar_vint(r, p + 4)?;
            if hsize == 0 || hsize > 1 << 20 {
                return None;
            }
            if u64::from(crc32(r.at(p + 4, (hl + hsize) as usize)?)) != stored {
                return None;
            }
            let body = p + 4 + hl;
            let (kind, tl) = rar_vint(r, body)?;
            let (flags, fl) = rar_vint(r, body + tl)?;
            let mut at = body + tl + fl;
            if flags & 1 != 0 {
                at += rar_vint(r, at)?.1;
            }
            let data = if flags & 2 != 0 {
                rar_vint(r, at)?.0
            } else {
                0
            };
            p = body + hsize + data;
            last = kind == 5;
        } else {
            let h = r.at(p, 7)?;
            let (kind, flags, size) = (
                h[2],
                u64::from(u16::from_le_bytes([h[3], h[4]])),
                u64::from(u16::from_le_bytes([h[5], h[6]])),
            );
            if size < 7 || !(0x72..=0x7B).contains(&kind) {
                return None;
            }
            let add = if flags & 0x8000 != 0 {
                le32(r, p + 7)?
            } else {
                0
            };
            p += size + add;
            last = kind == 0x7B;
        }
        if p > r.len() {
            return None;
        }
        if last {
            return found(p - s, "rar", "rar");
        }
    }
    None
}

// ---------------------------------------------------------------- bzip2

const BZ_MAX: u64 = 256 * MIB;

pub(crate) fn bzip2_precheck(b: &[u8]) -> bool {
    b.len() >= 10
        && (b'1'..=b'9').contains(&b[3])
        && b[4..10] == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]
}

/// The end of the stream is its end-of-stream mark (`0x177245385090`), which
/// the blocks' bit packing puts at any bit: found bit by bit, then 32 bits of
/// CRC and the padding to the byte.
pub(crate) fn bzip2(r: &mut Reader, s: u64) -> Option<Found> {
    const MAGIC: u64 = 0x1772_4538_5090;
    let (mut acc, mut bits, mut p) = (0u64, 0u64, s + 4);
    while p - s < BZ_MAX {
        let chunk = r.upto(p, 256 * 1024)?;
        for &byte in chunk {
            for i in (0..8).rev() {
                acc = (acc << 1) | u64::from((byte >> i) & 1);
                bits += 1;
                // The first 48 bits are the first block's own mark.
                if bits > 48 && acc & 0xFFFF_FFFF_FFFF == MAGIC {
                    let total = 32 + bits + 32;
                    return found(total.div_ceil(8), "bz2", "bz2");
                }
            }
        }
        p += chunk.len() as u64;
    }
    None
}

// ---------------------------------------------------------------- xz

const XZ_MAX: u64 = GIB;

pub(crate) fn xz(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 12)?;
    let flags = [h[6], h[7]];
    if flags[0] != 0
        || flags[1] & 0xF0 != 0
        || crc32(&flags) != u32::from_le_bytes([h[8], h[9], h[10], h[11]])
    {
        return None;
    }
    let mut from = s + 12;
    for _ in 0..(1 << 16) {
        let q = r.find(from, (s + XZ_MAX).min(r.len()), b"YZ")?;
        from = q + 1;
        let Some(f) = q.checked_sub(10).filter(|&f| f >= s + 12) else {
            continue;
        };
        let foot = r.at(f, 10)?;
        let stored = u32::from_le_bytes([foot[0], foot[1], foot[2], foot[3]]);
        if foot[8..10] != flags || crc32(&foot[4..10]) != stored {
            continue;
        }
        let index = (u64::from(u32::from_le_bytes([foot[4], foot[5], foot[6], foot[7]])) + 1) * 4;
        if f >= s + 12 + index && r.u8(f - index)? == 0 {
            return found(q + 2 - s, "xz", "xz");
        }
    }
    None
}

// ---------------------------------------------------------------- Photoshop

const PSD_MAX: u64 = GIB;

pub(crate) fn psd_precheck(b: &[u8]) -> bool {
    b.len() >= 26
        && matches!(b[4..6], [0, 1] | [0, 2])
        && b[6..12] == [0; 6]
        && (1..=56).contains(&u16::from_be_bytes([b[12], b[13]]))
        && matches!(u16::from_be_bytes([b[22], b[23]]), 1 | 8 | 16 | 32)
        && u16::from_be_bytes([b[24], b[25]]) <= 9
}

pub(crate) fn psd(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 26)?;
    let big = h[5] == 2;
    let channels = u64::from(u16::from_be_bytes([h[12], h[13]]));
    let height = u64::from(u32::from_be_bytes([h[14], h[15], h[16], h[17]]));
    let width = u64::from(u32::from_be_bytes([h[18], h[19], h[20], h[21]]));
    let depth = u64::from(u16::from_be_bytes([h[22], h[23]]));
    let max = if big { 300_000 } else { 30_000 };
    if !(1..=max).contains(&width) || !(1..=max).contains(&height) {
        return None;
    }
    let mut p = s + 26;
    for _ in 0..2 {
        // Colour mode data, then image resources.
        p += 4 + u64::from(r.be32(p)?);
    }
    // Layer and mask information (8 bytes long in a large document).
    p += if big {
        8u64.checked_add(be64(r, p)?)?
    } else {
        4 + u64::from(r.be32(p)?)
    };
    let compression = r.be16(p)?;
    p += 2;
    let data = match compression {
        0 => width
            .checked_mul(depth)?
            .div_ceil(8)
            .checked_mul(height)?
            .checked_mul(channels)?,
        1 => {
            // One byte count per row of every channel, then the rows.
            let rows = height.checked_mul(channels)?;
            let each = if big { 4 } else { 2 };
            if rows > 1 << 22 {
                return None;
            }
            let table = r.at(p, (rows * each) as usize)?;
            let sum: u64 = table
                .chunks_exact(each as usize)
                .map(|c| {
                    if big {
                        u64::from(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                    } else {
                        u64::from(u16::from_be_bytes([c[0], c[1]]))
                    }
                })
                .sum();
            rows * each + sum
        }
        _ => return None,
    };
    let end = p.checked_add(data)?;
    (end - s <= PSD_MAX && end <= r.len()).then_some(())?;
    if big {
        found(end - s, "psd", "psb")
    } else {
        found(end - s, "psd", "psd")
    }
}

// ---------------------------------------------------------------- ICO / CUR

pub(crate) fn ico_precheck(b: &[u8]) -> bool {
    if b.len() < 22 || b[5] != 0 || !(1..=64).contains(&b[4]) {
        return false;
    }
    let n = usize::from(b[4]);
    let entries = &b[6..(6 + 16 * n).min(b.len())];
    // Every entry the bytes hold: reserved byte zero, an image after the table.
    entries.chunks_exact(16).all(|e| {
        e[3] == 0
            && u32::from_le_bytes([e[8], e[9], e[10], e[11]]) > 0
            && u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize >= 6 + 16 * n
    })
}

pub(crate) fn ico(r: &mut Reader, s: u64) -> Option<Found> {
    let n = u64::from(r.u8(s + 4)?);
    let mut end = 6 + 16 * n;
    for i in 0..n {
        let e = r.at(s + 6 + 16 * i, 16)?;
        let size = u64::from(u32::from_le_bytes([e[8], e[9], e[10], e[11]]));
        let off = u64::from(u32::from_le_bytes([e[12], e[13], e[14], e[15]]));
        if size == 0 || off < 6 + 16 * n || size > 16 * MIB {
            return None;
        }
        // The image: a PNG, or a bitmap whose header is the 40 bytes of a DIB.
        let img = r.at(s + off, 8)?;
        if img != b"\x89PNG\r\n\x1A\n" && u32::from_le_bytes([img[0], img[1], img[2], img[3]]) != 40
        {
            return None;
        }
        end = end.max(off + size);
    }
    (s + end <= r.len()).then_some(())?;
    if r.u8(s + 2)? == 2 {
        found(end, "ico", "cur")
    } else {
        found(end, "ico", "ico")
    }
}

// ---------------------------------------------------------------- Windows event log

const EVTX_HEADER: u64 = 4096;
const EVTX_CHUNK: u64 = 65536;

pub(crate) fn evtx_precheck(b: &[u8]) -> bool {
    // The header's own size (128), then the major version (3) and the block size (4096).
    b.len() >= 48 && b[32..36] == [128, 0, 0, 0] && b[38..40] == [3, 0] && b[40..42] == [0, 16]
}

/// A Windows event log: a 4096-byte header (`ElfFile\0`, a CRC-32 of its first
/// 120 bytes in the last dword but one, the number of 64 KiB chunks) then that many
/// chunks, each beginning `ElfChnk\0`: the size is the header's and nothing else.
pub(crate) fn evtx(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, EVTX_HEADER as usize)?;
    let chunks = u64::from(u16::from_le_bytes([h[42], h[43]]));
    let stored = u32::from_le_bytes([h[124], h[125], h[126], h[127]]);
    if chunks == 0 || crc32(&h[..120]) != stored {
        return None;
    }
    let size = EVTX_HEADER + chunks * EVTX_CHUNK;
    (s.checked_add(size)? <= r.len()).then_some(())?;
    // The first and the last chunk are where the header says.
    for i in [0, chunks - 1] {
        (r.at(s + EVTX_HEADER + i * EVTX_CHUNK, 8)? == b"ElfChnk\0").then_some(())?;
    }
    found(size, "evtx", "evtx")
}

// ---------------------------------------------------------------- Windows shortcut

/// The header of a shell link: its size (0x4C) and the class id
/// `00021401-0000-0000-C000-000000000046`.
pub(crate) const LNK_MAGIC: &[u8] = b"\x4C\0\0\0\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0\x46";

pub(crate) fn lnk_precheck(b: &[u8]) -> bool {
    // The reserved fields are zero, and the window it opens in is one of three.
    b.len() >= 76
        && b[68..76].iter().all(|&x| x == 0)
        && matches!(b[60], 1 | 3 | 7)
        && b[61..64] == [0, 0, 0]
}

/// A Windows shortcut (MS-SHLLINK): the 76-byte header, the optional target
/// list and link info (each begins with its own size), up to five strings (a
/// character count then the characters, 16 bits each when the `IsUnicode` flag
/// is set), then the extra-data blocks (each begins with its own size) to a
/// terminal block (a size under four). The size is where that walk ends.
pub(crate) fn lnk(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 76)?;
    let flags = u32::from_le_bytes([h[20], h[21], h[22], h[23]]);
    let mut pos = 76u64;
    if flags & 0x01 != 0 {
        pos += 2 + u64::from(u16::from_le_bytes(r.at(s + pos, 2)?.try_into().ok()?));
    }
    if flags & 0x02 != 0 {
        let size = u64::from(u32::from_le_bytes(r.at(s + pos, 4)?.try_into().ok()?));
        // A link-info structure is at least its own header.
        if !(28..=64 * 1024).contains(&size) {
            return None;
        }
        pos += size;
    }
    let width = if flags & 0x80 != 0 { 2 } else { 1 };
    for bit in [0x04, 0x08, 0x10, 0x20, 0x40] {
        if flags & bit != 0 {
            let n = u64::from(u16::from_le_bytes(r.at(s + pos, 2)?.try_into().ok()?));
            pos += 2 + n * width;
        }
    }
    // The extra data: blocks, to the terminal one.
    for _ in 0..64 {
        let size = u64::from(u32::from_le_bytes(r.at(s + pos, 4)?.try_into().ok()?));
        if size < 4 {
            pos += 4;
            (s.checked_add(pos)? <= r.len()).then_some(())?;
            return found(pos, "lnk", "lnk");
        }
        // A block is at least its size and its signature.
        if !(8..=64 * 1024).contains(&size) {
            return None;
        }
        pos += size;
    }
    None
}

// ---------------------------------------------------------------- Registry hive

pub(crate) fn regf_precheck(b: &[u8]) -> bool {
    // The major version (1), the minor (3 to 6) and the type (0: a primary file).
    b.len() >= 48 && b[20..24] == [1, 0, 0, 0] && matches!(b[24], 3..=6) && b[25..28] == [0, 0, 0]
}

/// A registry hive: a 4096-byte base block (`regf`, the size of the hive bins that
/// follow at 40, a checksum of its first 127 dwords -- their XOR -- at 508), then
/// bins of a multiple of 4096 bytes, each beginning `hbin`.
pub(crate) fn regf(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 512)?;
    let bins = u64::from(u32::from_le_bytes([h[40], h[41], h[42], h[43]]));
    let sum = h[..508].chunks_exact(4).fold(0u32, |a, w| {
        a ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]])
    });
    let stored = u32::from_le_bytes([h[508], h[509], h[510], h[511]]);
    // An all-ones and an all-zeros sum are written as these, never as themselves.
    let expect = match sum {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0 => 1,
        n => n,
    };
    if bins == 0 || bins % 4096 != 0 || stored != expect {
        return None;
    }
    let size = 4096 + bins;
    (s.checked_add(size)? <= r.len()).then_some(())?;
    (r.at(s + 4096, 4)? == b"hbin").then_some(())?;
    found(size, "hive", "hiv")
}
