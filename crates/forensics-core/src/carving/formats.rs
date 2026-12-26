//! The formats carved: for each, the **headers** the search looks for, a cheap
//! **pre-check** on the bytes that follow one (most noise stops there), and the
//! **validator** that walks the file's own structure to its end and gives its
//! exact size -- or refuses. A validator never trusts a length it reads: every
//! walk has a cap, every read is bounded by [`Reader`], an offset that does not
//! add up ends it.

use super::extra;
use super::reader::Reader;

/// What a validator vouches for.
pub(crate) struct Found {
    pub size: u64,
    /// The end is a guess no structure backs (a text format's closing line): the
    /// candidates inside it are still looked at, a wrong end must not hide them.
    pub weak: bool,
    /// The folder, and the extension, the file is listed with.
    pub kind: &'static str,
    pub extension: &'static str,
}

fn weak(size: u64, kind: &'static str, extension: &'static str) -> Option<Found> {
    found(size, kind, extension).map(|f| Found { weak: true, ..f })
}

pub(crate) fn found(size: u64, kind: &'static str, extension: &'static str) -> Option<Found> {
    Some(Found {
        size,
        weak: false,
        kind,
        extension,
    })
}

pub(crate) struct Format {
    pub name: &'static str,
    pub patterns: &'static [&'static [u8]],
    /// Bytes the file starts before its header's match (tar's `ustar` is at 257).
    pub before: u64,
    pub precheck: fn(&[u8]) -> bool,
    pub validate: fn(&mut Reader, u64) -> Option<Found>,
}

const MIB: u64 = 1 << 20;

pub(crate) static FORMATS: &[Format] = &[
    Format {
        name: "JPEG",
        patterns: &[b"\xFF\xD8\xFF"],
        before: 0,
        precheck: |b| {
            b.len() >= 4 && matches!(b[3], 0xC0 | 0xC4 | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE)
        },
        validate: jpeg,
    },
    Format {
        name: "PNG",
        patterns: &[b"\x89PNG\r\n\x1A\n"],
        before: 0,
        precheck: |b| b.len() >= 16 && &b[12..16] == b"IHDR",
        validate: png,
    },
    Format {
        name: "GIF",
        patterns: &[b"GIF87a", b"GIF89a"],
        before: 0,
        precheck: |b| b.len() >= 13 && (b[6] | b[7]) != 0 && (b[8] | b[9]) != 0,
        validate: gif,
    },
    Format {
        name: "PDF",
        patterns: &[b"%PDF-1.", b"%PDF-2."],
        before: 0,
        precheck: |b| b.len() >= 8 && b[7].is_ascii_digit(),
        validate: pdf,
    },
    Format {
        name: "ZIP",
        patterns: &[b"PK\x03\x04"],
        before: 0,
        precheck: |b| {
            b.len() >= 30
                && b[4] <= 63
                && b[5] == 0
                && (b[26] | b[27]) != 0
                && matches!(b[8], 0 | 8 | 9 | 12 | 14 | 93 | 95 | 98)
                && b[9] == 0
        },
        validate: zip,
    },
    Format {
        name: "OLE",
        patterns: &[b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"],
        before: 0,
        precheck: |b| b.len() >= 34 && b[28] == 0xFE && b[29] == 0xFF && matches!(b[30], 9 | 12),
        validate: ole,
    },
    Format {
        name: "gzip",
        patterns: &[b"\x1F\x8B\x08"],
        before: 0,
        precheck: |b| {
            b.len() >= 10
                && b[3] & 0xE0 == 0
                && matches!(b[8], 0 | 2 | 4)
                && (b[9] <= 13 || b[9] == 255)
        },
        validate: gzip,
    },
    Format {
        name: "tar",
        patterns: &[b"ustar"],
        before: 257,
        precheck: |b| {
            b.len() >= 8
                && ((b[5] == 0 && &b[6..8] == b"00") || (b[5] == b' ' && b[6] == b' ' && b[7] == 0))
        },
        validate: tar,
    },
    Format {
        name: "PostScript",
        patterns: &[b"%!PS-Adobe-"],
        before: 0,
        precheck: |b| b.len() >= 16,
        validate: postscript,
    },
    Format {
        name: "HTML",
        patterns: &[
            b"<html",
            b"<HTML",
            b"<!DOCTYPE HTML",
            b"<!DOCTYPE html",
            b"<!doctype html",
        ],
        before: 0,
        precheck: |b| {
            b.len() >= 8 && (b[1] == b'!' || matches!(b[5], b'>' | b' ' | b'\t' | b'\n' | b'\r'))
        },
        validate: html,
    },
    Format {
        name: "ELF",
        patterns: &[b"\x7FELF"],
        before: 0,
        precheck: |b| b.len() >= 20 && matches!(b[4], 1 | 2) && matches!(b[5], 1 | 2) && b[6] == 1,
        validate: elf,
    },
    Format {
        name: "BMP",
        patterns: &[b"BM"],
        before: 0,
        precheck: |b| {
            b.len() >= 30
                && b[6..10] == [0, 0, 0, 0]
                && matches!(b[14], 40 | 52 | 56 | 64 | 108 | 124)
                && b[15..18] == [0, 0, 0]
                && b[26] == 1
                && b[27] == 0
        },
        validate: bmp,
    },
    Format {
        name: "Sun raster",
        patterns: &[b"\x59\xA6\x6A\x95"],
        before: 0,
        precheck: |b| sun_raster_head(b).is_some(),
        validate: sun_raster,
    },
    Format {
        name: "RIFF",
        patterns: &[b"RIFF"],
        before: 0,
        precheck: |b| b.len() >= 12 && (&b[8..12] == b"WAVE" || &b[8..12] == b"AVI "),
        validate: riff,
    },
    Format {
        name: "RTF",
        patterns: &[b"{\\rtf1"],
        before: 0,
        precheck: |_| true,
        validate: rtf,
    },
    Format {
        name: "Sun audio",
        patterns: &[b".snd"],
        before: 0,
        precheck: |b| {
            b.len() >= 24
                && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) >= 24
                && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) <= 4096
        },
        validate: sun_audio,
    },
    Format {
        name: "TIFF",
        patterns: &[b"II*\0", b"MM\0*"],
        before: 0,
        precheck: extra::tiff_precheck,
        validate: extra::tiff,
    },
    Format {
        name: "MP3",
        patterns: &[
            b"ID3",
            b"\xFF\xFB",
            b"\xFF\xFA",
            b"\xFF\xF3",
            b"\xFF\xF2",
            b"\xFF\xE3",
            b"\xFF\xE2",
        ],
        before: 0,
        precheck: extra::mp3_precheck,
        validate: extra::mp3,
    },
    Format {
        name: "MP4",
        patterns: &[b"ftyp"],
        before: 4,
        precheck: extra::mp4_precheck,
        validate: extra::mp4,
    },
    Format {
        name: "Matroska",
        patterns: &[b"\x1A\x45\xDF\xA3"],
        before: 0,
        precheck: |b| b.len() >= 8,
        validate: extra::matroska,
    },
    Format {
        name: "Ogg",
        patterns: &[b"OggS"],
        before: 0,
        precheck: |b| b.len() >= 27 && b[4] == 0 && b[5] & 2 != 0,
        validate: extra::ogg,
    },
    Format {
        name: "PE",
        patterns: &[b"MZ"],
        before: 0,
        precheck: extra::pe_precheck,
        validate: extra::pe,
    },
    Format {
        name: "SQLite",
        patterns: &[b"SQLite format 3\0"],
        before: 0,
        precheck: |b| b.len() >= 100,
        validate: extra::sqlite,
    },
    Format {
        name: "7z",
        patterns: &[b"7z\xBC\xAF\x27\x1C"],
        before: 0,
        precheck: |b| b.len() >= 32,
        validate: extra::sevenzip,
    },
    Format {
        name: "RAR",
        patterns: &[b"Rar!\x1A\x07\x00", b"Rar!\x1A\x07\x01\x00"],
        before: 0,
        precheck: |b| b.len() >= 16,
        validate: extra::rar,
    },
    Format {
        name: "bzip2",
        patterns: &[b"BZh"],
        before: 0,
        precheck: extra::bzip2_precheck,
        validate: extra::bzip2,
    },
    Format {
        name: "xz",
        patterns: &[b"\xFD7zXZ\0"],
        before: 0,
        precheck: |b| b.len() >= 12,
        validate: extra::xz,
    },
    Format {
        name: "PSD",
        patterns: &[b"8BPS"],
        before: 0,
        precheck: extra::psd_precheck,
        validate: extra::psd,
    },
    Format {
        name: "ICO",
        patterns: &[b"\0\0\x01\0", b"\0\0\x02\0"],
        before: 0,
        precheck: extra::ico_precheck,
        validate: extra::ico,
    },
    Format {
        name: "EVTX",
        patterns: &[b"ElfFile\0"],
        before: 0,
        precheck: extra::evtx_precheck,
        validate: extra::evtx,
    },
    Format {
        name: "LNK",
        patterns: &[extra::LNK_MAGIC],
        before: 0,
        precheck: extra::lnk_precheck,
        validate: extra::lnk,
    },
    Format {
        name: "regf",
        patterns: &[b"regf"],
        before: 0,
        precheck: extra::regf_precheck,
        validate: extra::regf,
    },
];

// ---------------------------------------------------------------- JPEG

const JPEG_MAX: u64 = 256 * MIB;

fn jpeg(r: &mut Reader, s: u64) -> Option<Found> {
    let head = r.at(s, 4)?;
    if !matches!(head[3], 0xC0 | 0xC4 | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE) {
        return None;
    }
    let mut p = s + 2;
    let mut frame = false;
    let mut scans = 0u32;
    loop {
        if p - s > JPEG_MAX {
            return None;
        }
        let m = r.at(p, 2)?;
        if m[0] != 0xFF {
            return None;
        }
        let marker = m[1];
        match marker {
            // Fill bytes before a marker.
            0xFF => {
                p += 1;
                continue;
            }
            0x00 | 0xD8 => return None,
            0xD9 => {
                return (frame && scans > 0)
                    .then(|| p + 2 - s)
                    .and_then(|n| found(n, "jpeg", "jpg"))
            }
            0x01 | 0xD0..=0xD7 => {
                p += 2;
                continue;
            }
            _ => {}
        }
        let len = u64::from(r.be16(p + 2)?);
        if len < 2 {
            return None;
        }
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            frame = true;
        }
        p += 2 + len;
        if marker == 0xDA {
            scans += 1;
            p = skip_entropy(r, p)?;
        }
    }
}

/// The position of the next marker after entropy-coded data (an `FF` followed
/// by neither `00` nor a restart).
fn skip_entropy(r: &mut Reader, mut p: u64) -> Option<u64> {
    loop {
        let end = r.len();
        let chunk = r.upto(p, 64 * 1024)?;
        let mut i = 0;
        while let Some(k) = memchr::memchr(0xFF, &chunk[i..]) {
            i += k;
            match chunk.get(i + 1) {
                None => break,
                Some(0x00 | 0xD0..=0xD7) => i += 2,
                Some(_) => return Some(p + i as u64),
            }
        }
        // No marker in this window: go on from a possible lone FF at its end.
        let step = if chunk.last() == Some(&0xFF) {
            chunk.len() - 1
        } else {
            chunk.len()
        };
        if p + chunk.len() as u64 >= end {
            return None;
        }
        p += step.max(1) as u64;
    }
}

// ---------------------------------------------------------------- PNG

fn png(r: &mut Reader, s: u64) -> Option<Found> {
    let mut p = s + 8;
    let mut first = true;
    for _ in 0..1_000_000 {
        if p - s > 512 * MIB {
            return None;
        }
        let len = u64::from(r.be32(p)?);
        let t = r.at(p + 4, 4)?;
        let t = [t[0], t[1], t[2], t[3]];
        if !t.iter().all(u8::is_ascii_alphabetic) {
            return None;
        }
        if first {
            if &t != b"IHDR" || len != 13 {
                return None;
            }
            first = false;
        }
        if len > 0x7FFF_FFFF {
            return None;
        }
        p += 12 + len;
        if &t == b"IEND" {
            return found(p - s, "png", "png");
        }
    }
    None
}

// ---------------------------------------------------------------- GIF

fn skip_sub_blocks(r: &mut Reader, mut p: u64, limit: u64) -> Option<u64> {
    loop {
        let n = u64::from(r.u8(p)?);
        p += 1;
        if n == 0 {
            return Some(p);
        }
        p += n;
        if p > limit {
            return None;
        }
    }
}

fn gif(r: &mut Reader, s: u64) -> Option<Found> {
    let limit = s + 256 * MIB;
    let flags = r.u8(s + 10)?;
    let mut p = s + 13;
    if flags & 0x80 != 0 {
        p += 3 << ((flags & 7) + 1);
    }
    let mut images = 0u32;
    for _ in 0..10_000_000 {
        match r.u8(p)? {
            0x3B => {
                return (images > 0)
                    .then(|| p + 1 - s)
                    .and_then(|n| found(n, "gif", "gif"))
            }
            0x21 => p = skip_sub_blocks(r, p + 2, limit)?,
            0x2C => {
                let f = r.u8(p + 9)?;
                p += 10;
                if f & 0x80 != 0 {
                    p += 3 << ((f & 7) + 1);
                }
                // LZW minimum code size, then the data.
                let min = r.u8(p)?;
                if !(1..=11).contains(&min) {
                    return None;
                }
                p = skip_sub_blocks(r, p + 1, limit)?;
                images += 1;
            }
            _ => return None,
        }
        if p > limit {
            return None;
        }
    }
    None
}

/// Whether another file of the same kind starts, at a sector boundary, inside
/// `[from, end)`: then an end found by a closing line (no structure behind it)
/// is the other file's, and this one was not whole.
fn another_starts(r: &mut Reader, from: u64, end: u64, header: &[u8]) -> bool {
    let mut at = from;
    while let Some(found) = r.find(at, end, header) {
        if found % 512 == 0 {
            return true;
        }
        at = found + 1;
    }
    false
}

// ---------------------------------------------------------------- PDF

const PDF_MAX: u64 = 1024 * MIB;
/// How far a closing line no structure backs is believed (a PDF with a valid
/// cross-reference, or a linearised one, has no such limit).
const WEAK_MAX: u64 = 16 * MIB;

fn pdf(r: &mut Reader, s: u64) -> Option<Found> {
    let first = r.upto(s, 1024)?.to_vec();
    // A linearised file says how long it is: `/L 12345`.
    if let Some(i) = memchr::memmem::find(&first, b"/Linearized") {
        if let Some(j) = memchr::memmem::find(&first[i + 11..], b"/L ") {
            let digits: String = first[i + 11 + j + 3..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .take(12)
                .map(|&b| char::from(b))
                .collect();
            if let Ok(len) = digits.parse::<u64>() {
                if (64..=PDF_MAX).contains(&len) {
                    let tail = len.min(1024);
                    let t = r.at(s + len - tail, tail as usize)?;
                    if memchr::memmem::find(t, b"%%EOF").is_some() {
                        return found(len, "pdf", "pdf");
                    }
                }
            }
        }
    }
    // Otherwise up to the first `startxref ... %%EOF`.
    let limit = s.saturating_add(PDF_MAX);
    let mut from = s + 8;
    loop {
        let e = r.find(from, limit, b"%%EOF")?;
        let back = (e - s).min(80);
        let before = r.at(e - back, back as usize)?.to_vec();
        if let Some(i) = memchr::memmem::find(&before, b"startxref") {
            let number: String = before[i + 9..]
                .iter()
                .skip_while(|b| b.is_ascii_whitespace())
                .take_while(|b| b.is_ascii_digit())
                .map(|&b| char::from(b))
                .collect();
            let mut end = e + 5;
            if let Some(t) = r.upto(end, 2) {
                end += match t {
                    [b'\r', b'\n', ..] => 2,
                    [b'\r' | b'\n', ..] => 1,
                    _ => 0,
                };
            }
            // `startxref` points at the cross-reference table (or stream): when
            // it does, this is the file's own end; when it does not, a guess.
            let backed = number.parse::<u64>().ok().is_some_and(|n| {
                r.upto(s + n, 24).is_some_and(|x| {
                    x.starts_with(b"xref")
                        || x.split(|&c| c == b' ')
                            .nth(2)
                            .is_some_and(|w| w.starts_with(b"obj"))
                })
            });
            if backed {
                return found(end - s, "pdf", "pdf");
            }
            // An end nothing backs is believed only while it is near.
            if e - s > WEAK_MAX {
                return None;
            }
            return (!another_starts(r, s + 8, e, b"%PDF-1.")
                && !another_starts(r, s + 8, e, b"%PDF-2."))
            .then(|| weak(end - s, "pdf", "pdf"))
            .flatten();
        }
        from = e + 5;
    }
}

// ---------------------------------------------------------------- ZIP

const ZIP_MAX: u64 = 2048 * MIB;
/// How far an archive with data descriptors is searched for its end.
const ZIP_SCAN: u64 = 256 * MIB;

struct ZipNames {
    word: bool,
    xl: bool,
    ppt: bool,
    manifest: bool,
    android: bool,
    first_is_mimetype: bool,
}

fn zip(r: &mut Reader, s: u64) -> Option<Found> {
    // Local headers, by their own sizes, up to the central directory.
    let mut p = s;
    let mut mimetype: Option<(u64, u64)> = None;
    let mut first = true;
    let mut entries = 0u32;
    let mut descriptor = false;
    loop {
        if p - s > ZIP_MAX {
            return None;
        }
        let sig = r.at(p, 4)?;
        if sig != b"PK\x03\x04" {
            break;
        }
        let h = r.at(p, 30)?.to_vec();
        let flags = u16::from_le_bytes([h[6], h[7]]);
        let method = u16::from_le_bytes([h[8], h[9]]);
        let csize = u64::from(u32::from_le_bytes([h[18], h[19], h[20], h[21]]));
        let nlen = u64::from(u16::from_le_bytes([h[26], h[27]]));
        let elen = u64::from(u16::from_le_bytes([h[28], h[29]]));
        if nlen == 0 || h[4] > 63 {
            return None;
        }
        // Zip64: the sizes that did not fit are 0xFFFFFFFF here and 64 bits in the
        // extra field (id 1: the uncompressed size, then the compressed one).
        let csize = if csize == 0xFFFF_FFFF && flags & 0x08 == 0 {
            zip64_csize(r, p, nlen, elen, &h)?
        } else {
            csize
        };
        if flags & 0x08 != 0 {
            // Sizes only in a descriptor after the data: not walked.
            descriptor = true;
            break;
        }
        let data = p + 30 + nlen + elen;
        if first && r.at(p + 30, nlen as usize)? == b"mimetype" && method == 0 && csize < 128 {
            mimetype = Some((data, csize));
        }
        first = false;
        p = data.checked_add(csize)?;
        entries += 1;
        if entries > 5_000_000 {
            return None;
        }
    }
    let end = if descriptor {
        zip_end_by_scan(r, s)?
    } else {
        // Straight on to the central directory, which must say the same.
        zip_end_after_walk(r, s, p)?
    };
    let names = zip_names(r, s, end.cd_off, end.cd_size, mimetype.is_some());
    let kind = classify_zip(r, &names, mimetype);
    found(end.size, kind, kind)
}

struct ZipEnd {
    size: u64,
    cd_off: u64,
    cd_size: u64,
}

/// The central directory from `p`, and the end record that closes it.
fn zip_end_after_walk(r: &mut Reader, s: u64, p: u64) -> Option<ZipEnd> {
    let cd_start = p;
    let mut q = p;
    for _ in 0..5_000_000 {
        let sig = r.at(q, 4)?;
        if sig == b"PK\x01\x02" {
            let h = r.at(q, 46)?;
            let n = u64::from(u16::from_le_bytes([h[28], h[29]]));
            let e = u64::from(u16::from_le_bytes([h[30], h[31]]));
            let c = u64::from(u16::from_le_bytes([h[32], h[33]]));
            q += 46 + n + e + c;
            continue;
        }
        if sig == b"PK\x05\x06" {
            return zip_eocd(r, s, q, cd_start - s);
        }
        if sig == b"PK\x06\x06" {
            return zip64_end(r, s, q, cd_start);
        }
        return None;
    }
    None
}

/// The compressed size of the Zip64 entry whose local header is at `p` (`h` its 30
/// bytes): the second 64-bit value of the extra field of id 1, after the uncompressed
/// size, which is there when the 32-bit field of it is `0xFFFFFFFF` too.
fn zip64_csize(r: &mut Reader, p: u64, nlen: u64, elen: u64, h: &[u8]) -> Option<u64> {
    let usize32 = u32::from_le_bytes([h[22], h[23], h[24], h[25]]);
    let extra = r.at(p + 30 + nlen, usize::try_from(elen).ok()?)?.to_vec();
    let mut at = 0usize;
    while at + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[at], extra[at + 1]]);
        let len = usize::from(u16::from_le_bytes([extra[at + 2], extra[at + 3]]));
        let body = extra.get(at + 4..at + 4 + len)?;
        if id == 1 {
            let skip = if usize32 == 0xFFFF_FFFF { 8 } else { 0 };
            let b = body.get(skip..skip + 8)?;
            return Some(u64::from_le_bytes(b.try_into().ok()?));
        }
        at += 4 + len;
    }
    None
}

/// A Zip64 end: the record at `q` (`PK\6\6`, the central directory's entries, size and
/// offset on 64 bits), then its locator (`PK\6\7`, which says where the record is),
/// then the ordinary end record, its fields set to their maxima. Each says what the others
/// do, or it is not an end.
fn zip64_end(r: &mut Reader, s: u64, q: u64, cd_start: u64) -> Option<ZipEnd> {
    let rec = r.at(q, 56)?;
    let le64 = |b: &[u8], i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap_or([0; 8]));
    let size_of_record = le64(rec, 4);
    let (entries_here, entries, cd_size, cd_off) =
        (le64(rec, 24), le64(rec, 32), le64(rec, 40), le64(rec, 48));
    if !(44..=1 << 20).contains(&size_of_record) || entries_here != entries {
        return None;
    }
    if cd_off != cd_start - s || cd_start.checked_add(cd_size)? != q {
        return None;
    }
    let loc_at = q.checked_add(12)?.checked_add(size_of_record)?;
    let loc = r.at(loc_at, 20)?;
    if &loc[..4] != b"PK\x06\x07" || le64(loc, 8) != q - s {
        return None;
    }
    let end_at = loc_at + 20;
    let end = r.at(end_at, 22)?;
    if &end[..4] != b"PK\x05\x06" {
        return None;
    }
    let comment = u64::from(u16::from_le_bytes([end[20], end[21]]));
    let size = end_at - s + 22 + comment;
    (s + size <= r.len()).then_some(ZipEnd {
        size,
        cd_off,
        cd_size,
    })
}

/// The end record at `e`, when it agrees with the central directory that starts
/// at `cd_off` from the file's start.
fn zip_eocd(r: &mut Reader, s: u64, e: u64, cd_off: u64) -> Option<ZipEnd> {
    let b = r.at(e, 22)?;
    let le16 = |i: usize| u64::from(u16::from_le_bytes([b[i], b[i + 1]]));
    let le32 = |i: usize| u64::from(u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]));
    let (disk, cd_disk, here, total) = (le16(4), le16(6), le16(8), le16(10));
    let (cd_size, off, comment) = (le32(12), le32(16), le16(20));
    if disk != 0 || cd_disk != 0 || here != total || off != cd_off || off + cd_size != e - s {
        return None;
    }
    let size = e - s + 22 + comment;
    (s + size <= r.len()).then_some(ZipEnd {
        size,
        cd_off: off,
        cd_size,
    })
}

/// An archive with data descriptors: its end record is searched for, from its
/// start, within [`ZIP_SCAN`].
fn zip_end_by_scan(r: &mut Reader, s: u64) -> Option<ZipEnd> {
    let limit = s.saturating_add(ZIP_SCAN);
    let mut from = s + 4;
    loop {
        let e = r.find(from, limit, b"PK\x05\x06")?;
        if let Some(b) = r.at(e, 22) {
            let cd_size = u64::from(u32::from_le_bytes([b[12], b[13], b[14], b[15]]));
            let off = u64::from(u32::from_le_bytes([b[16], b[17], b[18], b[19]]));
            if off + cd_size == e - s {
                if let Some(end) = zip_eocd(r, s, e, off) {
                    if cd_size == 0 || r.at(s + off, 4) == Some(b"PK\x01\x02") {
                        return Some(end);
                    }
                }
            }
        }
        from = e + 4;
    }
}

fn zip_names(r: &mut Reader, s: u64, cd_off: u64, cd_size: u64, mimetype: bool) -> ZipNames {
    let mut names = ZipNames {
        word: false,
        xl: false,
        ppt: false,
        manifest: false,
        android: false,
        first_is_mimetype: mimetype,
    };
    if cd_size > 8 * MIB {
        return names;
    }
    let Some(cd) = r.at(s + cd_off, cd_size as usize).map(<[u8]>::to_vec) else {
        return names;
    };
    let mut q = 0usize;
    while q + 46 <= cd.len() && &cd[q..q + 4] == b"PK\x01\x02" {
        let n = usize::from(u16::from_le_bytes([cd[q + 28], cd[q + 29]]));
        let e = usize::from(u16::from_le_bytes([cd[q + 30], cd[q + 31]]));
        let c = usize::from(u16::from_le_bytes([cd[q + 32], cd[q + 33]]));
        let Some(name) = cd.get(q + 46..q + 46 + n) else {
            break;
        };
        names.word |= name.starts_with(b"word/");
        names.xl |= name.starts_with(b"xl/");
        names.ppt |= name.starts_with(b"ppt/");
        names.manifest |= name == b"META-INF/MANIFEST.MF";
        names.android |= name == b"AndroidManifest.xml";
        q += 46 + n + e + c;
    }
    names
}

fn classify_zip(r: &mut Reader, n: &ZipNames, mimetype: Option<(u64, u64)>) -> &'static str {
    if n.word {
        return "docx";
    }
    if n.xl {
        return "xlsx";
    }
    if n.ppt {
        return "pptx";
    }
    if n.first_is_mimetype {
        if let Some((at, len)) = mimetype {
            if let Some(m) = r.at(at, len as usize) {
                let m = String::from_utf8_lossy(m).to_string();
                return match m.as_str() {
                    "application/vnd.oasis.opendocument.text" => "odt",
                    "application/vnd.oasis.opendocument.spreadsheet" => "ods",
                    "application/vnd.oasis.opendocument.presentation" => "odp",
                    "application/vnd.oasis.opendocument.graphics" => "odg",
                    "application/epub+zip" => "epub",
                    _ => "zip",
                };
            }
        }
    }
    if n.android {
        return "apk";
    }
    if n.manifest {
        return "jar";
    }
    "zip"
}

// ---------------------------------------------------------------- OLE

const OLE_MAX: u64 = 1024 * MIB;
const FREESECT: u32 = 0xFFFF_FFFF;

fn ole(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 512)?.to_vec();
    let le16 = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]);
    let le32 = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let (major, shift) = (le16(26), le16(30));
    if !((major == 3 && shift == 9) || (major == 4 && shift == 12)) || le16(32) != 6 {
        return None;
    }
    let ss = 1u64 << shift;
    let nfat = le32(44) as usize;
    let dir0 = le32(48);
    let mut difat = le32(68);
    if nfat == 0 || nfat > 4096 {
        return None;
    }
    let mut fat_ids: Vec<u32> = (0..nfat.min(109)).map(|i| le32(76 + 4 * i)).collect();
    let mut guard = 0;
    while fat_ids.len() < nfat && difat < 0xFFFF_FFFA {
        guard += 1;
        if guard > 64 {
            return None;
        }
        let sec = r.at(s + ss * (1 + u64::from(difat)), ss as usize)?;
        for c in sec[..ss as usize - 4].chunks_exact(4) {
            if fat_ids.len() < nfat {
                fat_ids.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            }
        }
        let l = ss as usize;
        difat = u32::from_le_bytes([sec[l - 4], sec[l - 3], sec[l - 2], sec[l - 1]]);
    }
    if fat_ids.len() < nfat {
        return None;
    }
    let per = (ss / 4) as usize;
    let mut fat: Vec<u32> = Vec::with_capacity(nfat * per);
    let mut last_used: Option<usize> = None;
    for id in &fat_ids {
        let sec = r.at(s + ss * (1 + u64::from(*id)), ss as usize)?;
        for c in sec.chunks_exact(4) {
            let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            if v != FREESECT {
                last_used = Some(fat.len());
            }
            fat.push(v);
        }
    }
    let size = (last_used? as u64 + 2) * ss;
    if size > OLE_MAX || s + size > r.len() || u64::from(dir0) >= (size / ss) {
        return None;
    }
    // What it is: the names in its directory.
    let mut names: Vec<String> = Vec::new();
    let mut sec = dir0;
    for _ in 0..64 {
        if sec >= 0xFFFF_FFFA || sec as usize >= fat.len() {
            break;
        }
        let Some(d) = r.at(s + ss * (1 + u64::from(sec)), ss as usize) else {
            break;
        };
        for e in d.chunks_exact(128) {
            let n = usize::from(u16::from_le_bytes([e[64], e[65]]));
            if (2..=64).contains(&n) && matches!(e[66], 1 | 2 | 5) {
                let units: Vec<u16> = e[..n - 2]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                names.push(String::from_utf16_lossy(&units));
            }
        }
        sec = fat[sec as usize];
    }
    let has = |n: &str| names.iter().any(|x| x == n);
    let kind = if has("WordDocument") {
        "doc"
    } else if has("Workbook") || has("Book") {
        "xls"
    } else if has("PowerPoint Document") {
        "ppt"
    } else if names.iter().any(|x| x.starts_with("__substg1.0_")) {
        "msg"
    } else if has("VisioDocument") {
        "vsd"
    } else {
        "ole"
    };
    found(size, kind, kind)
}

// ---------------------------------------------------------------- gzip

const GZIP_OUT_MAX: u64 = 1024 * MIB;

/// A source read through `BufRead`, from an offset, so the decoder tells how
/// much of it a gzip member used.
struct Feed<'a, 'b> {
    r: &'a mut Reader<'b>,
    at: u64,
}

impl std::io::Read for Feed<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = {
            let chunk = std::io::BufRead::fill_buf(self)?;
            let n = chunk.len().min(buf.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            n
        };
        std::io::BufRead::consume(self, n);
        Ok(n)
    }
}

impl std::io::BufRead for Feed<'_, '_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        let at = self.at;
        Ok(self.r.upto(at, 64 * 1024).unwrap_or(&[]))
    }

    fn consume(&mut self, amt: usize) {
        self.at += amt as u64;
    }
}

fn gzip(r: &mut Reader, s: u64) -> Option<Found> {
    use std::io::Read;
    let feed = Feed { r, at: s };
    let mut dec = flate2::bufread::GzDecoder::new(feed);
    let mut buf = vec![0u8; 64 * 1024];
    let mut out = 0u64;
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out += n as u64;
                if out > GZIP_OUT_MAX {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let used = dec.into_inner().at - s;
    // A member that holds nothing, or that is only its header: noise.
    (used > 18 && out > 0).then_some(())?;
    found(used, "gz", "gz")
}

// ---------------------------------------------------------------- tar

const TAR_MAX: u64 = 2048 * MIB;

fn tar_octal(field: &[u8]) -> Option<u64> {
    let t: Vec<u8> = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .filter(|b| *b != b' ')
        .collect();
    if t.is_empty() {
        return Some(0);
    }
    t.iter().try_fold(0u64, |acc, &b| {
        (b'0'..=b'7')
            .contains(&b)
            .then(|| acc.checked_mul(8)?.checked_add(u64::from(b - b'0')))
            .flatten()
    })
}

fn tar_header_ok(h: &[u8]) -> Option<u64> {
    let sum: u32 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u32::from(b)
            }
        })
        .sum();
    let stored = tar_octal(&h[148..156])?;
    if u64::from(sum) != stored || h[0] == 0 {
        return None;
    }
    tar_octal(&h[124..136])
}

fn tar(r: &mut Reader, s: u64) -> Option<Found> {
    let mut p = s;
    let mut entries = 0u32;
    loop {
        if p - s > TAR_MAX || entries > 5_000_000 {
            return None;
        }
        let Some(h) = r.at(p, 512) else {
            break;
        };
        if h.iter().all(|&b| b == 0) {
            // The end of an archive: two empty blocks.
            if r.at(p + 512, 512)
                .is_some_and(|n| n.iter().all(|&b| b == 0))
            {
                p += 1024;
            } else {
                p += 512;
            }
            break;
        }
        let Some(size) = tar_header_ok(h) else {
            break;
        };
        p = p
            .checked_add(512)?
            .checked_add(size.checked_add(511)? / 512 * 512)?;
        entries += 1;
    }
    (entries > 0 && p <= r.len()).then_some(())?;
    found(p - s, "tar", "tar")
}

// ---------------------------------------------------------------- PostScript

const PS_MAX: u64 = 64 * MIB;

fn postscript(r: &mut Reader, s: u64) -> Option<Found> {
    let head = r.upto(s, 512)?;
    let printable = head
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7F).contains(&b))
        .count();
    if printable * 10 < head.len() * 9 {
        return None;
    }
    let eps = head
        .split(|&b| b == b'\n' || b == b'\r')
        .next()
        .is_some_and(|l| memchr::memmem::find(l, b"EPSF").is_some());
    let limit = s.saturating_add(PS_MAX);
    let mut from = s + 11;
    loop {
        let e = r.find(from, limit, b"%%EOF")?;
        // A line of its own, the end of the document, not one a nested file ends.
        let line_start = e == 0 || matches!(r.u8(e - 1), Some(b'\n' | b'\r'));
        let after = r.upto(e + 5, 3).map(<[u8]>::to_vec).unwrap_or_default();
        let ends = after.is_empty() || matches!(after[0], b'\n' | b'\r' | 0x04 | b' ');
        if line_start && ends {
            if e - s > WEAK_MAX || another_starts(r, s + 11, e, b"%!PS-Adobe-") {
                return None;
            }
            let mut end = e + 5;
            match &after[..] {
                [b'\r', b'\n', ..] => end += 2,
                [b'\r' | b'\n' | 0x04, ..] => end += 1,
                _ => {}
            }
            return if eps {
                weak(end - s, "eps", "eps")
            } else {
                weak(end - s, "ps", "ps")
            };
        }
        from = e + 5;
    }
}

// ---------------------------------------------------------------- HTML

const HTML_MAX: u64 = 8 * MIB;

fn html(r: &mut Reader, s: u64) -> Option<Found> {
    let page = r.upto(s, HTML_MAX as usize)?;
    let lower: Vec<u8> = page.iter().map(u8::to_ascii_lowercase).collect();
    let i = memchr::memmem::find(&lower, b"</html>")?;
    // Text, not a binary that happens to hold the tags.
    if page[..i].contains(&0) {
        return None;
    }
    let mut end = i + 7;
    while matches!(page.get(end), Some(b'\n' | b'\r')) && end < i + 9 {
        end += 1;
    }
    weak(end as u64, "html", "html")
}

// ---------------------------------------------------------------- ELF

/// A program is small; a header that claims more is chance (PhotoRec's cap is 10 MiB).
const ELF_MAX: u64 = 32 * MIB;

fn elf(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 64)?.to_vec();
    let (wide, big) = (h[4] == 2, h[5] == 2);
    let u16f = |i: usize| {
        let b = [h[i], h[i + 1]];
        u64::from(if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    };
    let u32f = |b: &[u8]| {
        let a = [b[0], b[1], b[2], b[3]];
        u64::from(if big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    };
    let u64f = |b: &[u8]| {
        let a = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
        if big {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        }
    };
    let ty = u16f(16);
    if !(1..=4).contains(&ty) {
        return None;
    }
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, ehsize) = if wide {
        (
            u64f(&h[32..40]),
            u64f(&h[40..48]),
            u16f(54),
            u16f(56),
            u16f(58),
            u16f(60),
            64,
        )
    } else {
        (
            u32f(&h[28..32]),
            u32f(&h[32..36]),
            u16f(42),
            u16f(44),
            u16f(46),
            u16f(48),
            52,
        )
    };
    let (want_ph, want_sh) = if wide { (56, 64) } else { (32, 40) };
    let mut end = ehsize;
    if phnum > 0 {
        if phentsize != want_ph || phnum > 4096 {
            return None;
        }
        end = end.max(phoff.checked_add(phentsize * phnum)?);
        let table = r.at(s + phoff, (phentsize * phnum) as usize)?.to_vec();
        for e in table.chunks_exact(phentsize as usize) {
            // A known segment type (the standard ones, and the OS and processor ranges).
            let ptype = u32f(&e[0..4]);
            if !(ptype <= 8 || (0x6000_0000..=0x7FFF_FFFF).contains(&ptype)) {
                return None;
            }
            let (off, filesz) = if wide {
                (u64f(&e[8..16]), u64f(&e[32..40]))
            } else {
                (u32f(&e[4..8]), u32f(&e[16..20]))
            };
            end = end.max(off.checked_add(filesz)?);
        }
    }
    if shnum > 0 {
        if shentsize != want_sh || shnum > 65535 {
            return None;
        }
        end = end.max(shoff.checked_add(shentsize * shnum)?);
        let table = r.at(s + shoff, (shentsize * shnum) as usize)?.to_vec();
        // Entry 0 is the null section: all zeros, whatever the file.
        if table[..shentsize as usize].iter().any(|&b| b != 0) {
            return None;
        }
        for e in table.chunks_exact(shentsize as usize) {
            let kind = u32f(&e[4..8]);
            if !(kind <= 19 || (0x6000_0000..=0x7FFF_FFFF).contains(&kind) || kind >= 0x8000_0000) {
                return None;
            }
            // NOBITS (8) takes no room in the file.
            if kind == 8 {
                continue;
            }
            let (off, size) = if wide {
                (u64f(&e[24..32]), u64f(&e[32..40]))
            } else {
                (u32f(&e[16..20]), u32f(&e[20..24]))
            };
            let stop = off.checked_add(size)?;
            // A section that ends past the file the headers describe.
            if stop > ELF_MAX || s + stop > r.len() {
                return None;
            }
            end = end.max(stop);
        }
    }
    if end > ELF_MAX || s + end > r.len() || end < 64 {
        return None;
    }
    let ext = match ty {
        1 => "o",
        3 => "so",
        4 => "core",
        _ => "elf",
    };
    found(end, "elf", ext)
}

// ---------------------------------------------------------------- BMP

fn bmp(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 30)?;
    let size = u64::from(u32::from_le_bytes([h[2], h[3], h[4], h[5]]));
    let offset = u64::from(u32::from_le_bytes([h[10], h[11], h[12], h[13]]));
    let dib = u32::from_le_bytes([h[14], h[15], h[16], h[17]]);
    let (w, hgt) = (
        i64::from(i32::from_le_bytes([h[18], h[19], h[20], h[21]])),
        i64::from(i32::from_le_bytes([h[22], h[23], h[24], h[25]])),
    );
    let bpp = u64::from(u16::from_le_bytes([h[28], h[29]]));
    if !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32)
        || !(1..=30_000).contains(&w)
        || !(1..=30_000).contains(&hgt.abs())
        || !(26..=256 * MIB).contains(&size)
        || offset >= size
        || offset < 14 + u64::from(dib)
    {
        return None;
    }
    // Uncompressed pixels must fit in what the header says the file holds.
    let row = ((w as u64 * bpp).div_ceil(32)) * 4;
    let compression = r
        .at(s + 30, 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if dib >= 40 && matches!(compression, 0 | 3) && offset + row * hgt.unsigned_abs() > size {
        return None;
    }
    found(size, "bmp", "bmp")
}

// ---------------------------------------------------------------- Sun raster

/// Width, height, depth, data length, map length of a Sun raster header.
fn sun_raster_head(b: &[u8]) -> Option<(u64, u64, u64, u64, u64)> {
    if b.len() < 32 {
        return None;
    }
    let f = |i: usize| u64::from(u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]));
    let (w, h, depth, len, ty, maptype, maplen) = (f(4), f(8), f(12), f(16), f(20), f(24), f(28));
    (matches!(depth, 1 | 8 | 24 | 32)
        && (1..=20_000).contains(&w)
        && (1..=20_000).contains(&h)
        && ty <= 3
        && maptype <= 2
        && maplen <= 3 * 256 * 4
        && len < 1 << 30)
        .then_some((w, h, depth, len, maplen))
}

fn sun_raster(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 32)?.to_vec();
    let (w, hgt, depth, mut len, maplen) = sun_raster_head(&h)?;
    if len == 0 {
        len = (w * depth).div_ceil(16) * 2 * hgt;
    }
    found(32 + maplen + len, "ras", "ras")
}

// ---------------------------------------------------------------- RIFF

fn riff(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 16)?;
    let size = u64::from(u32::from_le_bytes([h[4], h[5], h[6], h[7]])) + 8;
    let (ext, kind) = match &h[8..12] {
        b"WAVE" => ("wav", "wav"),
        b"AVI " => ("avi", "avi"),
        _ => return None,
    };
    // The first chunk of a WAVE is `fmt `, of an AVI a `LIST`.
    if !matches!(&h[12..16], b"fmt " | b"LIST") || !(44..=2048 * MIB).contains(&size) {
        return None;
    }
    found(size, kind, ext)
}

// ---------------------------------------------------------------- RTF

const RTF_MAX: u64 = 64 * MIB;

fn rtf(r: &mut Reader, s: u64) -> Option<Found> {
    let mut depth = 0i64;
    let mut p = s;
    let end = s.saturating_add(RTF_MAX).min(r.len());
    let mut escaped = false;
    while p < end {
        let chunk = r.upto(p, 64 * 1024)?.to_vec();
        for (i, &b) in chunk.iter().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' => escaped = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        let size = p + i as u64 + 1 - s;
                        return (size > 20)
                            .then_some(())
                            .and_then(|()| found(size, "rtf", "rtf"));
                    }
                }
                0 => return None,
                _ => {}
            }
        }
        p += chunk.len() as u64;
    }
    None
}

// ---------------------------------------------------------------- Sun audio

fn sun_audio(r: &mut Reader, s: u64) -> Option<Found> {
    let h = r.at(s, 24)?;
    let f = |i: usize| u64::from(u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]));
    let (offset, data, encoding, rate, channels) = (f(4), f(8), f(12), f(16), f(20));
    if !(24..=4096).contains(&offset)
        || data == 0xFFFF_FFFF
        || data == 0
        || !(1..=27).contains(&encoding)
        || !(1000..=192_000).contains(&rate)
        || !(1..=8).contains(&channels)
    {
        return None;
    }
    found(offset + data, "au", "au")
}
