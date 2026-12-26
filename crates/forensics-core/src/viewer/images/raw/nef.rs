//! Nikon NEF: a TIFF whose raw SubIFD is Huffman-coded differences
//! (compression 34713: lossless, or "lossy" with a linearization curve),
//! the tables and curve described by the maker note's
//! NEFLinearizationTable (0x96); or uncompressed. White balance (0x0C) and
//! black level (0x3D) are in the maker note too -- itself a TIFF behind
//! "Nikon\0".

use super::bits::{BitPump, Lookup};
use super::tiff::{Order, Tiff};
use super::{bad, cr2::visible_max, unsupported, Cfa, Result, Sensor};

/// The six Huffman tables (counts per length, then symbols: low nibble the
/// difference's length, high nibble its left shift).
#[rustfmt::skip]
const TREES: [[u8; 32]; 6] = [
    [0,1,5,1,1,1,1,1,1,2,0,0,0,0,0,0, 5,4,3,6,2,7,1,0,8,9,11,10,12,0,0,0],              // 12-bit lossy
    [0,1,5,1,1,1,1,1,1,2,0,0,0,0,0,0, 0x39,0x5a,0x38,0x27,0x16,5,4,3,2,1,0,11,12,12,0,0], // 12-bit lossy after split
    [0,1,4,2,3,1,2,0,0,0,0,0,0,0,0,0, 5,4,6,3,7,2,8,1,9,0,10,11,12,0,0,0],              // 12-bit lossless
    [0,1,4,3,1,1,1,1,1,2,0,0,0,0,0,0, 5,6,4,7,8,3,9,2,1,0,10,11,12,13,14,0],            // 14-bit lossy
    [0,1,5,1,1,1,1,1,1,1,2,0,0,0,0,0, 8,0x5c,0x4b,0x3a,0x29,7,6,5,4,3,2,1,0,13,14,0],   // 14-bit lossy after split
    [0,1,4,2,2,3,1,2,0,0,0,0,0,0,0,0, 7,6,8,5,9,4,10,3,11,12,2,0,1,13,14,0],            // 14-bit lossless
];

fn tree(i: usize) -> Lookup {
    let counts: [u8; 16] = TREES[i][..16].try_into().unwrap_or([0; 16]);
    Lookup::canonical(&counts, &TREES[i][16..])
}

pub(super) fn decode(t: &Tiff) -> Result<Sensor> {
    let raw = t
        .ifds
        .iter()
        .filter(|ifd| t.value(ifd, 254).unwrap_or(1) & 1 == 0 || t.value(ifd, 259) == Some(34713))
        .filter(|ifd| matches!(t.value(ifd, 259), Some(1) | Some(34713)))
        .max_by_key(|ifd| t.value(ifd, 256).unwrap_or(0) * t.value(ifd, 257).unwrap_or(0))
        .ok_or_else(|| bad("NEF sans image brute"))?;
    let width = t.value(raw, 256).unwrap_or(0) as usize;
    let height = t.value(raw, 257).unwrap_or(0) as usize;
    let bps = t.value(raw, 258).unwrap_or(12) as u32;
    let compression = t.value(raw, 259).unwrap_or(1);
    let offset = t.value(raw, 273).ok_or_else(|| bad("NEF sans données"))? as usize;
    let count = t.value(raw, 279).unwrap_or(0) as usize;
    let data = t
        .data
        .get(offset..offset.saturating_add(count).min(t.data.len()))
        .ok_or_else(|| bad("NEF : données hors du fichier"))?;
    let cfa = cfa_pattern(t, raw).unwrap_or(Cfa::Bayer([0, 1, 1, 2]));
    let mut s = Sensor::new(width, height, cfa)?;
    let note = maker_note(t);
    match compression {
        34713 => {
            let note = note
                .as_ref()
                .ok_or_else(|| bad("NEF sans note du fabricant"))?;
            let (_, meta) = note
                .find(0x96)
                .ok_or_else(|| bad("NEF sans table de linéarisation"))?;
            compressed(note, meta.offset, bps, data, &mut s)?;
        }
        _ => uncompressed(t.order, data, bps, &mut s)?,
    }
    if let Some(note) = &note {
        // WB_RBLevels: red and blue multipliers (rationals).
        if let Some((_, e)) = note.find(0x0C) {
            let v = note.reals(e);
            if v.len() >= 2 && v[0] > 0.0 && v[1] > 0.0 {
                s.wb = [v[0] as f32, 1.0, v[1] as f32];
            }
        }
        // BlackLevel (newer bodies): one per CFA position.
        if let Some((_, e)) = note.find(0x3D) {
            let v = note.values(e);
            if v.len() >= 4 {
                let mut sum = [0f32; 3];
                let mut n = [0f32; 3];
                for (i, &b) in v.iter().take(4).enumerate() {
                    let c = s.cfa.color(i % 2, i / 2) as usize;
                    sum[c] += b as f32;
                    n[c] += 1.0;
                }
                s.black = std::array::from_fn(|c| sum[c] / n[c].max(1.0));
                // The levels are in 14-bit units; a 12-bit file's samples
                // are on its own scale.
                if bps == 12 {
                    s.black = s.black.map(|b| b / 4.0);
                }
            }
        }
    }
    s.white = visible_max(&s);
    s.orientation = t
        .ifds
        .first()
        .and_then(|ifd| t.value(ifd, 274))
        .unwrap_or(1) as u16;
    Ok(s)
}

/// The maker note's own TIFF ("Nikon\0", version, then a TIFF header).
fn maker_note<'a>(t: &Tiff<'a>) -> Option<Tiff<'a>> {
    let (_, e) = t.find(37500)?;
    (t.data.get(e.offset..e.offset + 6)? == b"Nikon\0")
        .then(|| Tiff::parse(t.data, e.offset + 10).ok())
        .flatten()
}

/// CFAPattern (TIFF/EP 0x828E) of the raw IFD, or of the EXIF IFD.
fn cfa_pattern(t: &Tiff, raw: &super::tiff::Ifd) -> Option<Cfa> {
    let e = raw
        .entries
        .get(&0x828E)
        .or_else(|| t.find(0x828E).map(|(_, e)| e))?;
    let v = t.values(e);
    (v.len() >= 4).then(|| {
        Cfa::Bayer([
            v[0].min(2) as u8,
            v[1].min(2) as u8,
            v[2].min(2) as u8,
            v[3].min(2) as u8,
        ])
    })
}

fn compressed(note: &Tiff, meta: usize, bps: u32, data: &[u8], s: &mut Sensor) -> Result<()> {
    let at = |o: usize| meta + o;
    let byte = |o: usize| note.data.get(at(o)).copied().unwrap_or(0);
    let (ver0, ver1) = (byte(0), byte(1));
    let mut p = 2;
    if ver0 == 0x49 || ver1 == 0x58 {
        p += 2110;
    }
    let mut tree_index = if ver0 == 0x46 { 2 } else { 0 };
    if bps == 14 {
        tree_index += 3;
    }
    let short = |o: usize| note.u16_at(at(o)).unwrap_or(0);
    let mut vpred = [[short(p), short(p + 2)], [short(p + 4), short(p + 6)]];
    p += 8;
    let mut max = ((1u32 << bps) & 0x7FFF) as usize;
    let csize = usize::from(short(p));
    p += 2;
    let mut curve: Vec<u16> = (0..=0xFFFF).collect();
    let mut split = 0usize;
    let step = if csize > 1 { max / (csize - 1) } else { 0 };
    if ver0 == 0x44 && ver1 == 0x20 && step > 0 {
        for i in 0..csize {
            if let Some(c) = curve.get_mut(i * step) {
                *c = short(p + i * 2);
            }
        }
        for i in 0..max {
            let base = i - i % step;
            let (a, b) = (
                u32::from(curve[base]),
                u32::from(curve[(base + step).min(0xFFFF)]),
            );
            curve[i] =
                ((a * (step - i % step) as u32 + b * (i % step) as u32) / step as u32) as u16;
        }
        split = usize::from(note.u16_at(meta + 562).unwrap_or(0));
    } else if ver0 != 0x46 && csize <= 0x4001 {
        for (i, c) in curve.iter_mut().take(csize).enumerate() {
            *c = short(p + i * 2);
        }
        max = csize;
    }
    while max > 2 && curve[max - 2] == curve[max - 1] {
        max -= 1;
    }
    let _ = max;
    let mut table = tree(tree_index);
    let mut pump = BitPump::new(data);
    let mut hpred = [0u16; 2];
    let _ = Order::Little;
    for row in 0..s.height {
        if split > 0 && row == split {
            table = tree(tree_index + 1);
        }
        for col in 0..s.width {
            let i = pump.huff(&table);
            let (len, shl) = (i & 15, i >> 4);
            if len > 16 || shl > len {
                return Err(bad("NEF : données endommagées"));
            }
            let bits = pump.get(len - shl) as i32;
            let mut diff = (((bits << 1) + 1) << shl) >> 1;
            if len > 0 && diff & (1 << (len - 1)) == 0 {
                diff -= (1 << len) - i32::from(shl == 0);
            }
            if len == 0 {
                diff = 0;
            }
            if col < 2 {
                vpred[row & 1][col] = vpred[row & 1][col].wrapping_add(diff as u16);
                hpred[col] = vpred[row & 1][col];
            } else {
                hpred[col & 1] = hpred[col & 1].wrapping_add(diff as u16);
            }
            let v = (hpred[col & 1] as i16).clamp(0, 0x3FFF) as usize;
            s.data[row * s.width + col] = curve[v];
        }
        if pump.exhausted {
            s.partial = true;
            break;
        }
    }
    Ok(())
}

fn uncompressed(order: Order, data: &[u8], bps: u32, s: &mut Sensor) -> Result<()> {
    let n = s.width * s.height;
    if data.len() >= n * 2 {
        super::fill_u16(data, order, s);
        Ok(())
    } else if bps == 12 && data.len() >= n * 3 / 2 {
        let mut pump = BitPump::new(data);
        for v in s.data.iter_mut() {
            *v = pump.get(12) as u16;
        }
        Ok(())
    } else {
        Err(unsupported("NEF non compressé de cette taille"))
    }
}
