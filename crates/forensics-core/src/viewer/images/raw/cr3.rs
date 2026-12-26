//! Canon CR3: an ISO base media file (like MP4) whose `moov` holds Canon's
//! metadata (a `uuid` box with CMT1 = IFD0, CMT3 = the maker note, both
//! TIFFs) and one track per picture; the RAW track's sample entry (`CRAW`)
//! carries the CRX codec's parameters (`CMP1`), its sample is in `mdat`.
//!
//! CRX codes the sensor as four planes (R, G1, G2, B), each in tiles; a
//! tile's plane is either coded line by line directly (lossless RAW) or as
//! up to three levels of a 5/3 integer wavelet whose sub-bands are coded
//! the same way and dequantized (C-RAW). Lines are adaptive Golomb-Rice
//! codes of the difference from a median prediction, with run lengths for
//! flat areas. Written from the format's documented reverse engineering
//! (LibRaw's `crx.cpp` description of it) and verified sample-exact
//! against LibRaw.

use super::super::heif::Cursor;
use super::bits::BitPump;
use super::cr2::{canon_note, margin_black, visible_max};
use super::tiff::Tiff;
use super::{bad, unsupported, Cfa, Result, Sensor};

const CANON_UUID: [u8; 16] = [
    0x85, 0xc0, 0xb6, 0x87, 0x82, 0x0f, 0x11, 0xe0, 0x81, 0x11, 0xf4, 0xce, 0x46, 0x2b, 0x6a, 0x48,
];

/// Decoded values are kept within this (valid data never comes close; a
/// damaged stream can't overflow the arithmetic then).
const LIMIT: i32 = 1 << 26;

const RUN_STEP: [i32; 32] = [
    1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 8, 8, 8, 8, 0x10, 0x10, 0x20, 0x20, 0x40, 0x40, 0x80, 0x80,
    0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000,
];
const RUN_BITS: [u32; 32] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 9, 10, 11, 12, 13,
    14, 15,
];
const Q_STEP: [i32; 8] = [0x28, 0x2D, 0x33, 0x39, 0x40, 0x48, 0, 0];

/// Extra coefficients a tile's bands carry past a neighboring tile's edge,
/// by levels, tile size modulo 8, level.
#[rustfmt::skip]
const EX_COEF: [i32; 144] = [
    1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0,
    0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0,
    0, 0, 1, 2, 2, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 2, 2,
    1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, 1, 2, 2, 2, 2, 1, 1, 1,
    1, 2, 2, 1, 1, 1, 1, 2, 2, 1, 1, 0, 1, 1, 1, 1, 1, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1,
];

const RIGHT: u8 = 1;
const LEFT: u8 = 2;
const BOTTOM: u8 = 4;
const TOP: u8 = 8;

/// The `CMP1` parameters of a RAW track.
#[derive(Debug, Clone)]
struct Header {
    version: u16,
    width: usize,
    height: usize,
    tile_width: usize,
    tile_height: usize,
    bits: u32,
    planes: usize,
    cfa_layout: usize,
    enc_type: u8,
    levels: usize,
    mdat_header: usize,
    median_bits: u32,
}

fn be(b: &[u8], at: usize, n: usize) -> u64 {
    b.get(at..at + n)
        .map_or(0, |s| s.iter().fold(0, |v, &x| (v << 8) | u64::from(x)))
}

impl Header {
    fn parse(c: &[u8]) -> Option<Header> {
        if c.len() < 32 {
            return None;
        }
        let planes = usize::from(c[25] >> 4);
        let mut h = Header {
            version: be(c, 4, 2) as u16,
            width: be(c, 8, 4) as usize,
            height: be(c, 12, 4) as usize,
            tile_width: be(c, 16, 4) as usize,
            tile_height: be(c, 20, 4) as usize,
            bits: u32::from(c[24]),
            planes,
            cfa_layout: usize::from(c[25] & 0xF),
            enc_type: c[26] >> 4,
            levels: usize::from(c[26] & 0xF),
            mdat_header: be(c, 28, 4) as usize,
            median_bits: u32::from(c[24]),
        };
        let ext = c.get(32).is_some_and(|b| b >> 7 != 0);
        if ext && planes == 4 && c.get(56).is_some_and(|b| (b >> 6) & 1 != 0) {
            if let Some(&m) = c.get(84) {
                h.median_bits = u32::from(m);
            }
        }
        let ok = matches!(h.version, 0x100 | 0x200)
            && h.mdat_header > 0
            && matches!(h.enc_type, 0 | 1 | 3)
            && h.bits <= if h.enc_type == 1 { 15 } else { 14 }
            && h.planes == 4
            && h.bits > 8
            && h.cfa_layout <= 3
            && [h.width, h.height, h.tile_width, h.tile_height]
                .iter()
                .all(|v| v % 2 == 0)
            && h.tile_width <= h.width
            && h.tile_height <= h.height
            && h.levels <= 3
            && (2..=16).contains(&h.median_bits);
        ok.then_some(h)
    }
}

/// Offset of `inner` inside `outer` (both slices of the same file).
fn offset_in(outer: &[u8], inner: &[u8]) -> usize {
    inner.as_ptr() as usize - outer.as_ptr() as usize
}

fn children(body: &[u8]) -> impl Iterator<Item = ([u8; 4], &[u8])> {
    let mut c = Cursor::new(body);
    std::iter::from_fn(move || c.next_box())
}

fn child<'a>(body: &'a [u8], kind: &[u8; 4]) -> Option<&'a [u8]> {
    children(body).find(|(k, _)| k == kind).map(|(_, b)| b)
}

/// A RAW track: its codec parameters and its first sample.
struct Track {
    header: Header,
    offset: usize,
    size: usize,
}

/// A track's sample table and its sample entry of type `kind`.
fn entry<'a>(trak: &'a [u8], kind: &[u8; 4]) -> Option<(&'a [u8], &'a [u8])> {
    let stbl = child(child(child(trak, b"mdia")?, b"minf")?, b"stbl")?;
    let stsd = child(stbl, b"stsd")?;
    Some((stbl, child(stsd.get(8..)?, kind)?))
}

/// Where a track's first sample is: offset and size.
fn first_sample(stbl: &[u8]) -> Option<(usize, usize)> {
    let stsz = child(stbl, b"stsz")?;
    let size = match be(stsz, 4, 4) {
        0 => be(stsz, 12, 4),
        s => s,
    } as usize;
    let offset = if let Some(co64) = child(stbl, b"co64") {
        be(co64, 8, 8)
    } else {
        be(child(stbl, b"stco")?, 8, 4)
    } as usize;
    Some((offset, size))
}

fn track(trak: &[u8]) -> Option<Track> {
    let (stbl, craw) = entry(trak, b"CRAW")?;
    let header = Header::parse(child(craw.get(82..)?, b"CMP1")?)?;
    let (offset, size) = first_sample(stbl)?;
    Some(Track {
        header,
        offset,
        size,
    })
}

/// The maker notes in the timed metadata track (`CTMD`): records of
/// (size, type), types 7 and 8 holding tagged TIFFs, 0x927C the maker
/// note -- where the white balance as shot is.
fn ctmd_notes(bytes: &[u8], trak: &[u8]) -> Vec<usize> {
    let le = |at: usize, n: usize| {
        bytes.get(at..at + n).map_or(0, |b| {
            b.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x)) as usize
        })
    };
    let Some((offset, size)) = entry(trak, b"CTMD").and_then(|(stbl, _)| first_sample(stbl)) else {
        return Vec::new();
    };
    let end = offset.saturating_add(size).min(bytes.len());
    let mut notes = Vec::new();
    let mut at = offset;
    while at + 6 < end {
        let (len, kind) = (le(at, 4), le(at + 4, 2));
        if len < 1 || at + len > end {
            break;
        }
        if kind == 7 || kind == 8 {
            let mut inner = at + 12;
            while inner + 8 < at + len {
                let (tlen, tag) = (le(inner, 4), le(inner + 4, 4));
                if tlen < 8 || inner + tlen > at + len {
                    break;
                }
                if tag == 0x927C {
                    notes.push(inner + 8);
                }
                inner += tlen;
            }
        }
        at += len;
    }
    notes
}

pub(super) fn decode(bytes: &[u8]) -> Result<Sensor> {
    let size = |t: &Track| t.header.width * t.header.height * t.header.bits as usize;
    let moov = child(bytes, b"moov").ok_or_else(|| bad("CR3 sans « moov »"))?;
    // The largest RAW track (several when a burst or a dual-pixel file).
    let track = children(moov)
        .filter(|(k, _)| k == b"trak")
        .filter_map(|(_, b)| track(b))
        // The first of the largest (a dual-pixel file's second is the same
        // picture's other half-pixels).
        .reduce(|best, t| if size(&t) > size(&best) { t } else { best })
        .ok_or_else(|| unsupported("CR3 sans piste RAW lisible"))?;
    let canon = children(moov)
        .find(|(k, b)| k == b"uuid" && b.get(..16) == Some(&CANON_UUID[..]))
        .and_then(|(_, b)| b.get(16..));
    let h = &track.header;
    let cfa: [u8; 4] = std::array::from_fn(|q| [0, 1, 1, 2][q ^ h.cfa_layout]);
    let mut s = Sensor::new(h.width, h.height, Cfa::Bayer(cfa))?;
    let end = track.offset.saturating_add(track.size).min(bytes.len());
    let sample = bytes
        .get(track.offset..end)
        .ok_or_else(|| bad("CR3 : données hors du fichier"))?;
    if end < track.offset.saturating_add(track.size) {
        s.partial = true;
    }
    crx(h, sample, &mut s)?;
    if let Some(canon) = canon {
        let tiff_of = |kind: &[u8; 4]| {
            child(canon, kind).and_then(|b| Tiff::parse(bytes, offset_in(bytes, b)).ok())
        };
        if let Some(note) = tiff_of(b"CMT3") {
            if let Some(ifd) = note.ifds.first() {
                canon_note(&note, ifd, &mut s);
            }
        }
        if let Some(ifd0) = tiff_of(b"CMT1") {
            s.orientation = ifd0
                .ifds
                .first()
                .and_then(|ifd| ifd0.value(ifd, 274))
                .unwrap_or(1) as u16;
        }
    }
    for (_, trak) in children(moov).filter(|(k, _)| k == b"trak") {
        for at in ctmd_notes(bytes, trak) {
            if let Ok(note) = Tiff::parse(bytes, at) {
                if let Some(ifd) = note.ifds.first() {
                    canon_note(&note, ifd, &mut s);
                }
            }
        }
    }
    if s.black == [0.0; 3] {
        margin_black(&mut s);
    }
    s.white = visible_max(&s);
    Ok(s)
}

#[derive(Debug, Clone, Default)]
struct Band {
    width: usize,
    height: usize,
    /// Offset of its data in the plane's, and its length.
    offset: usize,
    size: usize,
    supports_partial: bool,
    q_param: i32,
    q_step_base: i32,
    q_step_mult: u32,
    row_start: usize,
    row_end: usize,
    col_start: usize,
    col_end: usize,
    level_shift: u32,
}

#[derive(Debug, Clone, Default)]
struct Comp {
    offset: usize,
    supports_partial: bool,
    rounded_mask: i32,
    bands: Vec<Band>,
}

/// Dequantization steps per position of one wavelet level.
#[derive(Debug, Clone, Default)]
struct QStep {
    table: Vec<u32>,
    width: usize,
}

#[derive(Debug, Clone, Default)]
struct Tile {
    flags: u8,
    width: usize,
    height: usize,
    offset: usize,
    qp_size: usize,
    extra: usize,
    comps: Vec<Comp>,
    q_steps: Vec<QStep>,
}

fn crx(h: &Header, sample: &[u8], s: &mut Sensor) -> Result<()> {
    let header = sample
        .get(..h.mdat_header)
        .ok_or_else(|| bad("CR3 : en-tête CRX tronqué"))?;
    let data = &sample[h.mdat_header..];
    let (pw, ph) = (h.width / 2, h.height / 2);
    let (tw, th) = (h.tile_width / 2, h.tile_height / 2);
    if tw < 0x16 || th < 0x16 || pw > 0x7FFF || ph > 0x7FFF {
        return Err(bad("CR3 : tuiles invalides"));
    }
    let cols = pw.div_ceil(tw);
    let rows = ph.div_ceil(th);
    if cols > 0xFF || rows > 0xFF || pw - tw * (cols - 1) < 0x16 || ph - th * (rows - 1) < 0x16 {
        return Err(bad("CR3 : tuiles invalides"));
    }
    let mut tiles = read_tiles(h, header, cols, rows, pw, ph, tw, th)
        .ok_or_else(|| bad("CR3 : en-tête CRX endommagé"))?;
    if h.version == 0x200 {
        for tile in tiles.iter_mut().filter(|t| t.qp_size > 0) {
            let qp = data.get(tile.offset..).unwrap_or(&[]);
            tile.q_steps = q_steps(h.levels, tile, &qp[..tile.qp_size.min(qp.len())])
                .ok_or_else(|| bad("CR3 : table de quantification invalide"))?;
        }
    }
    // The four planes are independent: one thread each.
    let planes: Vec<(Vec<i32>, bool)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|p| {
                let tiles = &tiles;
                scope.spawn(move || plane(h, tiles, data, p, cols, pw, ph))
            })
            .collect();
        handles
            .into_iter()
            .map(|j| j.join().unwrap_or_else(|_| (Vec::new(), true)))
            .collect()
    });
    let width = s.width;
    let put = |s: &mut Sensor, p: usize, x: usize, y: usize, v: u16| {
        let q = p ^ h.cfa_layout;
        if let Some(d) = s.data.get_mut((2 * y + q / 2) * width + 2 * x + q % 2) {
            *d = v;
        }
    };
    let max = (1i32 << h.bits) - 1;
    match h.enc_type {
        3 => {
            // Planes are a luma/chroma transform of R, G1, G2, B.
            let median = (1i32 << (h.median_bits - 1)) << 10;
            let max = (1i32 << h.median_bits) - 1;
            // Kept as 16-bit values in between, like the format's own decoder.
            let at =
                |p: usize, i: usize| i32::from(planes[p].0.get(i).copied().unwrap_or(0) as i16);
            for y in 0..ph {
                for x in 0..pw {
                    let i = y * pw + x;
                    let (p0, p1, p2, p3) = (at(0, i), at(1, i), at(2, i), at(3, i));
                    let gr = median + (p0 << 10) - 168 * p1 - 585 * p3;
                    let gr = if gr < 0 {
                        -(((gr.abs() + 512) >> 9) & !1)
                    } else {
                        ((gr.abs() + 512) >> 9) & !1
                    };
                    let r = (median + (p0 << 10) + 1510 * p3 + 512) >> 10;
                    let g1 = (p2 + gr + 1) >> 1;
                    let g2 = (gr - p2 + 1) >> 1;
                    let b = (median + (p0 << 10) + 1927 * p1 + 512) >> 10;
                    for (p, v) in [r, g1, g2, b].into_iter().enumerate() {
                        put(s, p, x, y, v.clamp(0, max) as u16);
                    }
                }
            }
        }
        1 => {
            let lim = 1i32 << (h.bits - 1);
            for (p, (plane, _)) in planes.iter().enumerate() {
                for (i, &v) in plane.iter().enumerate() {
                    put(s, p, i % pw, i / pw, v.clamp(-lim, lim - 1) as u16);
                }
            }
        }
        _ => {
            let median = 1i32 << (h.bits - 1);
            for (p, (plane, _)) in planes.iter().enumerate() {
                for (i, &v) in plane.iter().enumerate() {
                    put(s, p, i % pw, i / pw, (median + v).clamp(0, max) as u16);
                }
            }
        }
    }
    if planes.iter().any(|(_, partial)| *partial) {
        s.partial = true;
    }
    Ok(())
}

/// The tile, plane and sub-band headers at the start of the sample.
#[allow(clippy::too_many_arguments)]
fn read_tiles(
    h: &Header,
    hdr: &[u8],
    cols: usize,
    rows: usize,
    pw: usize,
    ph: usize,
    tw: usize,
    th: usize,
) -> Option<Vec<Tile>> {
    let n = cols * rows;
    let band_count = 3 * h.levels + 1;
    let mut at = 0usize;
    let mut tile_offset = 0usize;
    let mut tiles = Vec::with_capacity(n);
    for t in 0..n {
        let mut tile = Tile::default();
        if (t + 1) % cols != 0 {
            tile.width = tw;
            if cols > 1 {
                tile.flags = RIGHT;
                if t % cols != 0 {
                    tile.flags |= LEFT;
                }
            }
        } else {
            tile.width = pw - tw * (cols - 1);
            if cols > 1 {
                tile.flags = LEFT;
            }
        }
        if t < n - cols {
            tile.height = th;
            if rows > 1 {
                tile.flags |= BOTTOM;
                if t >= cols {
                    tile.flags |= TOP;
                }
            }
        } else {
            tile.height = ph - th * (rows - 1);
            if rows > 1 {
                tile.flags |= TOP;
            }
        }
        let (sign, size) = (be(hdr, at, 2), be(hdr, at + 2, 2) as usize);
        if !((sign == 0xFF01 && size == 8) || (sign == 0xFF11 && (size == 8 || size == 16)))
            || hdr.len() < at + 4 + size
        {
            return None;
        }
        let tail = be(hdr, at + 10, 2);
        if (size == 8 && tail != 0)
            || (size == 16 && tail != 0x4000)
            || be(hdr, at + 8, 2) != t as u64
        {
            return None;
        }
        let tile_size = be(hdr, at + 4, 4) as usize;
        tile.offset = tile_offset;
        if size == 16 {
            if be(hdr, at + 18, 2) != 0 {
                return None;
            }
            tile.qp_size = be(hdr, at + 12, 4) as usize;
            tile.extra = be(hdr, at + 16, 2) as usize;
        }
        at += size + 4;
        tile_offset = tile_offset.checked_add(tile_size)?;
        let mut comp_offset = 0usize;
        for p in 0..h.planes {
            let (sign, size) = (be(hdr, at, 2), be(hdr, at + 2, 2));
            if !matches!(sign, 0xFF02 | 0xFF12) || size != 8 || hdr.len() < at + 12 {
                return None;
            }
            let flags = hdr[at + 8];
            if usize::from(flags >> 4) != p || be(hdr, at + 9, 3) != 0 {
                return None;
            }
            let mut comp = Comp {
                offset: comp_offset,
                supports_partial: flags & 8 != 0,
                ..Comp::default()
            };
            comp_offset = comp_offset.checked_add(be(hdr, at + 4, 4) as usize)?;
            let rounded = i32::from((flags >> 1) & 3);
            if rounded != 0 {
                if h.levels > 0 || !comp.supports_partial {
                    return None;
                }
                comp.rounded_mask = 1 << (rounded - 1);
            }
            at += 12;
            // Sub-band headers.
            let mut band_offset = 0usize;
            for b in 0..band_count {
                let (sign, size) = (be(hdr, at, 2), be(hdr, at + 2, 2) as usize);
                if !((sign == 0xFF03 && size == 8) || (sign == 0xFF13 && size == 16))
                    || hdr.len() < at + 4 + size
                {
                    return None;
                }
                let band_size = be(hdr, at + 4, 4) as usize;
                if usize::from(hdr[at + 8] >> 4) != b {
                    return None;
                }
                let mut band = Band {
                    offset: band_offset,
                    ..Band::default()
                };
                if sign == 0xFF03 {
                    let bits = be(hdr, at + 8, 4) as usize;
                    band.size = band_size.saturating_sub(bits & 0x7FFFF);
                    band.supports_partial = bits & 0x800_0000 != 0;
                    band.q_param = ((bits >> 19) & 0xFF) as i32;
                } else {
                    if be(hdr, at + 8, 2) & 0xFFF != 0 || be(hdr, at + 18, 2) != 0 {
                        return None;
                    }
                    band.size = band_size.saturating_sub(be(hdr, at + 16, 2) as usize);
                    band.q_step_base = be(hdr, at + 12, 4) as u32 as i32;
                    band.q_step_mult = be(hdr, at + 10, 2) as u32;
                }
                band_offset = band_offset.checked_add(band_size)?;
                comp.bands.push(band);
                at += size + 4;
            }
            band_sizes(h, &tile, &mut comp.bands);
            tile.comps.push(comp);
        }
        tiles.push(tile);
    }
    Some(tiles)
}

/// Each sub-band's dimensions, extra coefficients included (finest level
/// last).
fn band_sizes(h: &Header, tile: &Tile, bands: &mut [Band]) {
    let (mut bw, mut bh) = (tile.width, tile.height);
    let v2 = h.version == 0x200;
    let mut idx = bands.len() - 1;
    let set = |b: &mut Band,
               level: usize,
               col_start: usize,
               col_end: i32,
               row_start: usize,
               row_end: i32| {
        if v2 {
            b.row_start = row_start;
            b.row_end = row_end.max(0) as usize;
            b.col_start = col_start;
            b.col_end = col_end.max(0) as usize;
            b.level_shift = 3u32.saturating_sub(level as u32);
        }
    };
    let (mut wex, mut hex) = (0i32, 0i32);
    if h.levels > 0 {
        let base = 0x30 * (h.levels - 1);
        let row_ex = |i: usize| EX_COEF[base + 6 * (tile.width & 7) + i];
        let col_ex = |i: usize| EX_COEF[base + 6 * (tile.height & 7) + i];
        for level in 0..h.levels {
            let (wodd, hodd) = (bw & 1, bh & 1);
            bw = (bw + wodd) >> 1;
            bh = (bh + hodd) >> 1;
            let (mut w0, mut w1, mut h0, mut h1) = (0i32, 0i32, 0i32, 0i32);
            let (mut col_start, mut row_start) = (0usize, 0usize);
            if tile.flags & RIGHT != 0 {
                w0 = row_ex(2 * level);
                w1 = row_ex(2 * level + 1);
            }
            if tile.flags & LEFT != 0 {
                w0 += 1;
                col_start = 1;
            }
            if tile.flags & BOTTOM != 0 {
                h0 = col_ex(2 * level);
                h1 = col_ex(2 * level + 1);
            }
            if tile.flags & TOP != 0 {
                h0 += 1;
                row_start = 1;
            }
            let size =
                |base: usize, ex: i32, odd: usize| (base as i32 + ex - odd as i32).max(0) as usize;
            let b = &mut bands[idx];
            b.width = size(bw, w0, wodd);
            b.height = size(bh, h0, hodd);
            set(
                b,
                level + 1,
                col_start,
                w0 - col_start as i32,
                row_start,
                h0 - row_start as i32,
            );
            let b = &mut bands[idx - 1];
            b.width = size(bw, w1, 0);
            b.height = size(bh, h0, hodd);
            set(b, level + 1, 0, w1, row_start, h0 - row_start as i32);
            let b = &mut bands[idx - 2];
            b.width = size(bw, w0, wodd);
            b.height = size(bh, h1, 0);
            set(b, level + 1, col_start, w0 - col_start as i32, 0, h1);
            idx -= 3;
        }
        if tile.flags & RIGHT != 0 {
            wex = row_ex(2 * h.levels - 1);
        }
        if tile.flags & BOTTOM != 0 {
            hex = col_ex(2 * h.levels - 1);
        }
    }
    let b = &mut bands[idx];
    b.width = bw + wex as usize;
    b.height = bh + hex as usize;
    if h.levels > 0 {
        set(b, h.levels, 0, wex, 0, hex);
    }
}

fn predict_k(k: i32, code: i32, max: i32) -> i32 {
    let k2 = k - i32::from(code < ((1 << k) >> 1))
        + i32::from((code >> k) > 2)
        + i32::from((code >> k) > 5);
    if max == 0 || k2 < max {
        k2
    } else {
        max
    }
}

fn signed(code: u32) -> i32 {
    -((code & 1) as i32) ^ (code >> 1) as i32
}

/// One sub-band's line decoder: Golomb-Rice coded prediction errors.
struct Lines<'a> {
    bits: BitPump<'a>,
    width: usize,
    height: usize,
    line: usize,
    k: i32,
    s: usize,
    /// Lines predicted from the one above (the low band of a progressive
    /// plane); otherwise each line's codes are predicted from the
    /// previous line's adaptation (`kline`).
    progressive: bool,
    mask: i32,
    rbits: u32,
    buf: Vec<i32>,
    kline: Vec<i32>,
    l0: usize,
    l1: usize,
}

impl<'a> Lines<'a> {
    fn new(data: &'a [u8], width: usize, height: usize, progressive: bool, mask: i32) -> Self {
        Lines {
            bits: BitPump::new(data),
            width,
            height,
            line: 0,
            k: 0,
            s: 0,
            progressive,
            mask,
            rbits: 0,
            buf: vec![0; 2 * width + 4],
            kline: vec![0; width + 1],
            l0: 0,
            l1: 0,
        }
    }

    fn b(&self, i: usize) -> i32 {
        self.buf.get(i).copied().unwrap_or(0)
    }

    fn set(&mut self, i: usize, v: i32) {
        if let Some(x) = self.buf.get_mut(i) {
            *x = v.clamp(-LIMIT, LIMIT);
        }
    }

    fn code(&mut self, k: i32, escape: u32, escape_bits: u32) -> u32 {
        let z = self.bits.zeros();
        if z >= escape {
            self.bits.get(escape_bits)
        } else if k > 0 {
            self.bits.get(k as u32) | (z << k)
        } else {
            z
        }
    }

    fn symbol(&mut self) -> u32 {
        let k = self.k;
        self.code(k, 41, 21)
    }

    /// A run of repeated values, up to `length`; `None` if it overruns.
    fn run(&mut self, length: i32) -> Option<i32> {
        let mut n = 0;
        if self.bits.get(1) != 0 {
            n = 1;
            while self.bits.get(1) != 0 {
                n += RUN_STEP[self.s];
                if n > length {
                    n = length;
                    break;
                }
                if self.s < 31 {
                    self.s += 1;
                }
                if n == length {
                    break;
                }
            }
            if n < length {
                if RUN_BITS[self.s] != 0 {
                    n += self.bits.get(RUN_BITS[self.s]) as i32;
                }
                self.s = self.s.saturating_sub(1);
                if n > length {
                    return None;
                }
            }
        }
        Some(n)
    }

    /// The next line into `out`; `None` once the data makes no sense.
    fn next(&mut self, out: &mut [i32]) -> Option<()> {
        if self.line >= self.height {
            return None;
        }
        let w2 = self.width + 2;
        if self.line == 0 {
            self.s = 0;
            self.k = 0;
            self.l0 = 0;
            self.l1 = w2;
            if self.progressive && self.mask > 0 {
                self.rbits = 1;
                if self.mask & !1 != 0 {
                    while self.mask >> self.rbits != 0 {
                        self.rbits += 1;
                    }
                }
            }
        } else if self.line & 1 == 1 {
            self.l1 = 0;
            self.l0 = w2;
        } else {
            self.l0 = 0;
            self.l1 = w2;
        }
        let start = self.l1 + 1;
        match (self.line == 0, self.progressive, self.mask > 0) {
            (true, true, false) => self.top()?,
            (true, true, true) => self.top_rounded()?,
            (true, false, _) => self.top_kline()?,
            (false, true, false) => self.median()?,
            (false, true, true) => self.median_rounded()?,
            (false, false, _) => self.kline_line()?,
        }
        for (i, o) in out.iter_mut().take(self.width).enumerate() {
            *o = self.b(start + i);
        }
        self.line += 1;
        Some(())
    }

    /// Median prediction from the left, above and above-left values.
    fn median_of(&self, delta: i32) -> i32 {
        let (a0, a1, left) = (self.b(self.l0), self.b(self.l0 + 1), self.b(self.l1));
        let idx = ((usize::from((a0 < left) ^ (delta < 0))) << 1)
            | usize::from((left < a1) ^ (delta < 0));
        [delta + left, delta + left, left, a1][idx]
    }

    fn symbol_l1(&mut self, median: bool, not_eol: bool) {
        let pred = if median {
            self.median_of(self.b(self.l0 + 1) - self.b(self.l0))
        } else {
            self.b(self.l0 + 1)
        };
        let code = self.symbol();
        self.set(self.l1 + 1, pred + signed(code));
        let mut c = code;
        if not_eol {
            let next = (self.b(self.l0 + 2) - self.b(self.l0 + 1)) << 1;
            c = c.wrapping_add(next.unsigned_abs()) >> 1;
            self.l0 += 1;
        }
        self.k = predict_k(self.k, c as i32, 15);
        self.l1 += 1;
    }

    fn median(&mut self) -> Option<()> {
        self.set(self.l1, self.b(self.l0 + 1));
        let mut length = self.width as i32;
        while length > 1 {
            if self.b(self.l1) != self.b(self.l0 + 1) || self.b(self.l1) != self.b(self.l0 + 2) {
                self.symbol_l1(true, true);
            } else {
                let n = self.run(length)?;
                length -= n;
                self.l0 += n as usize;
                for _ in 0..n {
                    self.set(self.l1 + 1, self.b(self.l1));
                    self.l1 += 1;
                }
                if length > 0 {
                    self.symbol_l1(false, length > 1);
                }
            }
            length -= 1;
        }
        if length == 1 {
            self.symbol_l1(true, false);
        }
        self.set(self.l1 + 1, self.b(self.l1) + 1);
        Some(())
    }

    fn symbol_rounded(&mut self, do_sym: bool, do_code: bool) {
        let sym = if do_sym {
            self.median_of(self.b(self.l0 + 1) - self.b(self.l0))
        } else {
            self.b(self.l0 + 1)
        };
        let code = self.symbol();
        let c = signed(code);
        self.set(self.l1 + 1, self.mask * 2 * c + (c >> 31) + sym);
        self.k = if do_code {
            let (a1, a2) = (self.b(self.l0 + 1), self.b(self.l0 + 2));
            let d = if a2 > a1 {
                (a2 - a1 + self.mask - 1) >> self.rbits
            } else {
                -((a1 - a2 + self.mask) >> self.rbits)
            };
            predict_k(
                self.k,
                (code.wrapping_add(2 * d.unsigned_abs()) >> 1) as i32,
                15,
            )
        } else {
            predict_k(self.k, code as i32, 15)
        };
        self.l1 += 1;
    }

    fn median_rounded(&mut self) -> Option<()> {
        let mut reached = false;
        self.set(self.l0, self.b(self.l0 + 1));
        self.set(self.l1, self.b(self.l0 + 1));
        let mut length = self.width as i32;
        while length > 1 {
            if (self.b(self.l0 + 2) - self.b(self.l0 + 1)).abs() > self.mask {
                self.symbol_rounded(true, true);
                self.l0 += 1;
                reached = true;
            } else if reached || (self.b(self.l0) - self.b(self.l1)).abs() > self.mask {
                self.symbol_rounded(true, true);
                self.l0 += 1;
                reached = false;
            } else {
                let n = self.run(length)?;
                length -= n;
                self.l0 += n as usize;
                for _ in 0..n {
                    self.set(self.l1 + 1, self.b(self.l1));
                    self.l1 += 1;
                }
                if length > 1 {
                    self.symbol_rounded(false, true);
                    self.l0 += 1;
                    reached = (self.b(self.l0 + 1) - self.b(self.l0)).abs() > self.mask;
                } else if length == 1 {
                    self.symbol_rounded(false, false);
                }
            }
            length -= 1;
        }
        if length == 1 {
            self.symbol_rounded(true, false);
        }
        self.set(self.l1 + 1, self.b(self.l1) + 1);
        Some(())
    }

    fn top(&mut self) -> Option<()> {
        self.set(self.l1, 0);
        let mut length = self.width as i32;
        while length > 1 {
            if self.b(self.l1) != 0 {
                self.set(self.l1 + 1, self.b(self.l1));
            } else {
                let n = self.run(length)?;
                length -= n;
                for _ in 0..n {
                    self.set(self.l1 + 1, self.b(self.l1));
                    self.l1 += 1;
                }
                if n > 0 && length <= 0 {
                    break;
                }
                self.set(self.l1 + 1, 0);
            }
            let code = self.symbol();
            self.set(self.l1 + 1, self.b(self.l1 + 1) + signed(code));
            self.k = predict_k(self.k, code as i32, 15);
            self.l1 += 1;
            length -= 1;
        }
        if length == 1 {
            self.set(self.l1 + 1, self.b(self.l1));
            let code = self.symbol();
            self.set(self.l1 + 1, self.b(self.l1 + 1) + signed(code));
            self.k = predict_k(self.k, code as i32, 15);
            self.l1 += 1;
        }
        self.set(self.l1 + 1, self.b(self.l1) + 1);
        Some(())
    }

    fn rounded_add(&mut self, code: u32) {
        let v = signed(code);
        self.set(
            self.l1 + 1,
            self.b(self.l1 + 1) + self.mask * 2 * v + (v >> 31),
        );
        self.k = predict_k(self.k, code as i32, 15);
        self.l1 += 1;
    }

    fn top_rounded(&mut self) -> Option<()> {
        self.set(self.l1, 0);
        let mut length = self.width as i32;
        while length > 1 {
            if self.b(self.l1).abs() > self.mask {
                self.set(self.l1 + 1, self.b(self.l1));
            } else {
                let n = self.run(length)?;
                length -= n;
                for _ in 0..n {
                    self.set(self.l1 + 1, self.b(self.l1));
                    self.l1 += 1;
                }
                if length <= 0 {
                    break;
                }
                self.set(self.l1 + 1, 0);
            }
            let code = self.symbol();
            self.rounded_add(code);
            length -= 1;
        }
        if length == 1 {
            let code = self.symbol();
            self.rounded_add(code);
        }
        self.set(self.l1 + 1, self.b(self.l1) + 1);
        Some(())
    }

    fn set_k(&mut self, i: usize, v: i32) {
        if let Some(x) = self.kline.get_mut(i) {
            *x = v;
        }
    }

    fn top_kline(&mut self) -> Option<()> {
        self.set(self.l0, 0);
        self.set(self.l1, 0);
        let mut l2 = 0usize;
        let mut length = self.width as i32;
        while length > 1 {
            if self.b(self.l1) != 0 {
                let code = self.symbol();
                self.set(self.l1 + 1, signed(code));
                self.k = predict_k(self.k, code as i32, 15);
            } else {
                let n = self.run(length)?;
                length -= n;
                for _ in 0..n {
                    self.set_k(l2, 0);
                    self.set(self.l1 + 1, 0);
                    self.l1 += 1;
                    l2 += 1;
                }
                if length <= 0 {
                    break;
                }
                let code = self.symbol();
                self.set(self.l1 + 1, signed(code.wrapping_add(1)));
                self.k = predict_k(self.k, code as i32, 15);
            }
            self.set_k(l2, self.k);
            l2 += 1;
            self.l1 += 1;
            length -= 1;
        }
        if length == 1 {
            let code = self.symbol();
            self.set(self.l1 + 1, signed(code));
            self.k = predict_k(self.k, code as i32, 15);
            self.set_k(l2, self.k);
            self.l1 += 1;
        }
        self.set(self.l1 + 1, 0);
        Some(())
    }

    /// Adapts `k` to the previous line's, after a symbol.
    fn kline_adapt(&mut self, i: usize) {
        if self.kline.get(i + 1).copied().unwrap_or(0) - self.k <= 1 {
            if self.k >= 15 {
                self.k = 15;
            }
        } else {
            self.k += 1;
        }
    }

    fn kline_line(&mut self) -> Option<()> {
        let w = self.width;
        let (l0, l1) = (self.l0, self.l1);
        let mut i = 0usize;
        while i + 1 < w {
            if self.b(l0 + i + 2) | self.b(l0 + i + 1) | self.b(l1 + i) != 0 {
                let code = self.symbol();
                self.set(l1 + i + 1, signed(code));
                self.k = predict_k(self.k, code as i32, 0);
                self.kline_adapt(i);
            } else {
                let n = self.run((w - i) as i32)? as usize;
                if n > 0 {
                    for j in 0..n {
                        self.set(l1 + i + 1 + j, 0);
                        self.set_k(i + j, 0);
                    }
                    i += n;
                }
                if i + 1 >= w {
                    if i + 1 == w {
                        let code = self.symbol();
                        self.set(l1 + i + 1, signed(code.wrapping_add(1)));
                        self.k = predict_k(self.k, code as i32, 15);
                        self.set_k(i, self.k);
                    }
                    i += 1;
                    continue;
                }
                let code = self.symbol();
                self.set(l1 + i + 1, signed(code.wrapping_add(1)));
                self.k = predict_k(self.k, code as i32, 0);
                self.kline_adapt(i);
            }
            self.set_k(i, self.k);
            i += 1;
        }
        if i + 1 == w {
            let code = self.symbol();
            self.set(l1 + i + 1, signed(code));
            self.k = predict_k(self.k, code as i32, 15);
            self.set_k(i, self.k);
        }
        Some(())
    }
}

/// A sub-band decoded whole and dequantized, row-major.
/// `q`: the wavelet level's dequantization (`Some(None)`: from the band's
/// own parameter); `None` for a plane coded without wavelet.
fn decode_band(
    band: &Band,
    data: &[u8],
    progressive: bool,
    mask: i32,
    q: Option<Option<&QStep>>,
    partial: &mut bool,
) -> Vec<i32> {
    let (w, h) = (band.width, band.height);
    let mut out = vec![0i32; w * h];
    if band.size == 0 || w == 0 {
        return out;
    }
    let src = data.get(band.offset..).unwrap_or(&[]);
    let src = &src[..band.size.min(src.len())];
    if src.len() < band.size {
        *partial = true;
    }
    let mut lines = Lines::new(src, w, h, progressive, mask);
    let mut q_param = band.q_param;
    let mut kq = 0i32;
    for row in 0..h {
        let line = &mut out[row * w..(row + 1) * w];
        if band.supports_partial && matches!(q, Some(None)) {
            let code = lines.code(kq, 23, 8);
            q_param += signed(code);
            kq = predict_k(kq, code as i32, 0);
            if kq > 7 {
                *partial = true;
                break;
            }
        }
        if lines.next(line).is_none() {
            *partial = true;
            break;
        }
        match q {
            None => {}
            Some(Some(q)) => {
                let r = if row < band.row_start {
                    0
                } else if row + band.row_end < h {
                    row - band.row_end
                } else {
                    h.saturating_sub(band.row_end + band.row_start + 1)
                };
                let table = q.table.get(q.width * r..).unwrap_or(&[]);
                let step = |i: usize| {
                    let t = table.get(i).copied().unwrap_or(0);
                    (band
                        .q_step_base
                        .wrapping_add((t.wrapping_mul(band.q_step_mult) >> 3) as i32))
                    .clamp(1, 0x16_8000)
                };
                let last = w.saturating_sub(band.col_end + band.col_start + 1) >> band.level_shift;
                for (i, v) in line.iter_mut().enumerate() {
                    let s = if i < band.col_start {
                        step(0)
                    } else if i + band.col_end < w {
                        step((i - band.col_start) >> band.level_shift)
                    } else {
                        step(last)
                    };
                    *v = v.saturating_mul(s).clamp(-LIMIT * 4, LIMIT * 4);
                }
            }
            Some(None) => {
                let q6 = q_param / 6;
                let scale = if q6 >= 6 {
                    Q_STEP[(q_param % 6) as usize].wrapping_mul(1i32.wrapping_shl((q6 + 26) as u32))
                } else {
                    Q_STEP[(q_param % 6).max(0) as usize]
                        .checked_shr((6 - q6) as u32)
                        .unwrap_or(0)
                };
                if scale != 1 {
                    for v in line.iter_mut() {
                        *v = v.saturating_mul(scale).clamp(-LIMIT * 4, LIMIT * 4);
                    }
                }
            }
        }
    }
    if lines.bits.exhausted {
        *partial = true;
    }
    out
}

/// One level of the inverse 5/3 lifting along a line: `n` samples from
/// low and high coefficients (each with one extra before when a tile
/// precedes, and past the end when one follows).
fn idwt_1d(
    lo: impl Fn(usize) -> i32,
    hi: impl Fn(usize) -> i32,
    n: usize,
    before: bool,
    after: bool,
    out: &mut [i32],
) {
    fn put(out: &mut [i32], i: usize, v: i32) {
        if let Some(o) = out.get_mut(i) {
            *o = v.clamp(-LIMIT * 4, LIMIT * 4);
        }
    }
    if n <= 1 {
        put(out, 0, lo(0));
        return;
    }
    let mut b = 0;
    if before {
        put(out, 0, lo(0) - ((hi(0) + hi(1) + 2) >> 2));
        b = 1;
    } else {
        put(out, 0, lo(0) - ((hi(0) + 1) >> 1));
    }
    let (mut a, mut o) = (1, 0);
    let mut i = 0;
    while i + 3 < n {
        let delta = lo(a) - ((hi(b) + hi(b + 1) + 2) >> 2);
        put(out, o + 1, hi(b) + ((delta + out[o]) >> 1));
        put(out, o + 2, delta);
        a += 1;
        b += 1;
        o += 2;
        i += 2;
    }
    if after {
        let delta = lo(a) - ((hi(b) + hi(b + 1) + 2) >> 2);
        put(out, o + 1, hi(b) + ((delta + out[o]) >> 1));
        if n & 1 == 1 {
            put(out, o + 2, delta);
        }
    } else if n & 1 == 1 {
        let delta = lo(a) - ((hi(b) + 1) >> 1);
        put(out, o + 1, hi(b) + ((out[o] + delta) >> 1));
        put(out, o + 2, delta);
    } else {
        put(out, o + 1, out[o] + hi(b));
    }
}

/// A matrix of samples.
struct Grid {
    w: usize,
    h: usize,
    v: Vec<i32>,
}

impl Grid {
    fn at(&self, x: usize, y: usize) -> i32 {
        if x < self.w && y < self.h {
            self.v[y * self.w + x]
        } else {
            0
        }
    }
}

/// One inverse wavelet level: `ll`, `hl`, `lh`, `hh` into `w` x `h`.
fn idwt_2d(ll: &Grid, hl: &Grid, lh: &Grid, hh: &Grid, w: usize, h: usize, flags: u8) -> Grid {
    let horizontal = |lo: &Grid, hi: &Grid| -> Grid {
        let mut v = vec![0; lo.h * w];
        for y in 0..lo.h {
            idwt_1d(
                |i| lo.at(i, y),
                |i| hi.at(i, y),
                w,
                flags & LEFT != 0,
                flags & RIGHT != 0,
                &mut v[y * w..(y + 1) * w],
            );
        }
        Grid { w, h: lo.h, v }
    };
    let l = horizontal(ll, hl);
    let hrows = horizontal(lh, hh);
    let mut out = vec![0; w * h];
    let mut col = vec![0; h];
    for x in 0..w {
        idwt_1d(
            |i| l.at(x, i),
            |i| hrows.at(x, i),
            h,
            flags & TOP != 0,
            flags & BOTTOM != 0,
            &mut col,
        );
        for (y, &v) in col.iter().enumerate() {
            out[y * w + x] = v;
        }
    }
    Grid { w, h, v: out }
}

/// Plane `p` of the whole picture (plane width x height), and whether
/// part of it couldn't be decoded.
fn plane(
    h: &Header,
    tiles: &[Tile],
    data: &[u8],
    p: usize,
    cols: usize,
    pw: usize,
    ph: usize,
) -> (Vec<i32>, bool) {
    let mut out = vec![0i32; pw * ph];
    let mut partial = false;
    let (mut row0, mut col0) = (0usize, 0usize);
    for (t, tile) in tiles.iter().enumerate() {
        let Some(comp) = tile.comps.get(p) else {
            continue;
        };
        let at = tile.offset + tile.qp_size + tile.extra + comp.offset;
        let cdata = data.get(at..).unwrap_or(&[]);
        if cdata.is_empty() {
            partial = true;
        }
        let grid = if h.levels == 0 {
            let band = &comp.bands[0];
            let b = Band {
                width: tile.width,
                height: tile.height,
                ..band.clone()
            };
            let v = decode_band(
                &b,
                cdata,
                comp.supports_partial,
                comp.rounded_mask,
                None,
                &mut partial,
            );
            Grid {
                w: tile.width,
                h: tile.height,
                v,
            }
        } else {
            let qs = |level: usize| tile.q_steps.get(level);
            let band = |i: usize, level: usize, partial: &mut bool| {
                let b = &comp.bands[i];
                let progressive = comp.supports_partial && i == 0;
                let mask = if progressive { comp.rounded_mask } else { 0 };
                let q = Some(if tile.q_steps.is_empty() {
                    None
                } else {
                    qs(level)
                });
                Grid {
                    w: b.width,
                    h: b.height,
                    v: decode_band(b, cdata, progressive, mask, q, partial),
                }
            };
            let mut ll = band(0, 0, &mut partial);
            for level in 0..h.levels {
                let hl = band(3 * level + 1, level, &mut partial);
                let lh = band(3 * level + 2, level, &mut partial);
                let hh = band(3 * level + 3, level, &mut partial);
                let (w, hgt) = if level + 1 == h.levels {
                    (tile.width, tile.height)
                } else {
                    (
                        comp.bands[3 * level + 5].width,
                        comp.bands[3 * level + 4].height,
                    )
                };
                ll = idwt_2d(&ll, &hl, &lh, &hh, w, hgt, tile.flags);
            }
            ll
        };
        for y in 0..tile.height.min(ph.saturating_sub(row0)) {
            for x in 0..tile.width.min(pw.saturating_sub(col0)) {
                out[(row0 + y) * pw + col0 + x] = grid.at(x, y);
            }
        }
        col0 += tile.width;
        if (t + 1) % cols == 0 {
            col0 = 0;
            row0 += tile.height;
        }
    }
    (out, partial)
}

/// The tile's dequantization steps per level (coarsest first), from its
/// quantization parameters (Golomb coded, one per 8x2 sites).
fn q_steps(levels: usize, tile: &Tile, data: &[u8]) -> Option<Vec<QStep>> {
    if !(1..=3).contains(&levels) {
        return None;
    }
    let qw = tile.width.div_ceil(8);
    let qh = tile.height.div_ceil(2);
    let qh4 = tile.height.div_ceil(4);
    let qh8 = tile.height.div_ceil(8);
    let mut bits = BitPump::new(data);
    let read_qp = |bits: &mut BitPump, k: i32| -> u32 {
        let z = bits.zeros();
        if z >= 23 {
            bits.get(8)
        } else if k > 0 {
            bits.get(k as u32) | (z << k)
        } else {
            z
        }
    };
    let mut table = Vec::with_capacity(qw * qh);
    let mut buf = vec![0i32; 2 * (qw + 2)];
    let mut k = 0i32;
    for row in 0..qh {
        let (l0, l1) = if row & 1 == 1 {
            (qw + 2, 0)
        } else {
            (0, qw + 2)
        };
        if row == 0 {
            let mut l = l1;
            buf[l] = 0;
            for _ in 0..qw {
                buf[l + 1] = buf[l];
                let qp = read_qp(&mut bits, k);
                buf[l + 1] = (buf[l + 1] + signed(qp)).clamp(-LIMIT, LIMIT);
                k = predict_k(k, qp as i32, 7);
                l += 1;
            }
            buf[l + 1] = buf[l] + 1;
        } else {
            let (mut a, mut l) = (l0, l1);
            buf[l] = buf[a + 1];
            let mut dh = buf[a + 1] - buf[a];
            for left in (0..qw).rev() {
                let (left_v, top, dv) = (buf[l], buf[a + 1], buf[a] - buf[l]);
                let idx = (usize::from((dv < 0) ^ (dh < 0)) << 1)
                    | usize::from((left_v < top) ^ (dh < 0));
                buf[l + 1] = [left_v + dh, left_v + dh, left_v, top][idx];
                let qp = read_qp(&mut bits, k);
                buf[l + 1] = (buf[l + 1] + signed(qp)).clamp(-LIMIT, LIMIT);
                if left > 0 {
                    dh = buf[a + 2] - buf[a + 1];
                    k = predict_k(k, (qp.wrapping_add(2 * dh.unsigned_abs()) >> 1) as i32, 7);
                    a += 1;
                } else {
                    k = predict_k(k, qp as i32, 7);
                }
                l += 1;
            }
            buf[l + 1] = buf[l] + 1;
        }
        table.extend((0..qw).map(|c| buf[l1 + c + 1] + 4));
    }
    let step = |q: i32| -> u32 {
        let v = if q / 6 >= 6 {
            Q_STEP[(q % 6) as usize].wrapping_shl(((q / 6 - 6) & 0x1F) as u32)
        } else {
            Q_STEP[(q % 6).max(0) as usize]
                .checked_shr((6 - q / 6) as u32)
                .unwrap_or(0)
        };
        v as u32
    };
    let row = |r: usize| &table[qw * r.min(qh - 1)..][..qw];
    let mut steps = Vec::new();
    if levels >= 3 {
        let t = (0..qh8)
            .flat_map(|r| {
                let rows = [row(4 * r), row(4 * r + 1), row(4 * r + 2), row(4 * r + 3)];
                (0..qw).map(move |c| {
                    let sum: i32 = rows.iter().map(|x| x[c]).sum();
                    step((i32::from(sum < 0) * 3 + sum) >> 2)
                })
            })
            .collect();
        steps.push(QStep {
            table: t,
            width: qw,
        });
    }
    if levels >= 2 {
        let t = (0..qh4)
            .flat_map(|r| {
                let (a, b) = (row(2 * r), row(2 * r + 1));
                (0..qw).map(move |c| step((a[c] + b[c]) / 2))
            })
            .collect();
        steps.push(QStep {
            table: t,
            width: qw,
        });
    }
    steps.push(QStep {
        table: table.iter().map(|&q| step(q)).collect(),
        width: qw,
    });
    Some(steps)
}
