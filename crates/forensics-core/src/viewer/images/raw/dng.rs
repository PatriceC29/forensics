//! DNG (Adobe Digital Negative, DNG specification 1.7): a TIFF whose raw
//! IFD holds CFA or linear data, uncompressed (packed to any bit depth) or
//! lossless JPEG, in strips or tiles; and the tags to develop it --
//! linearization, black/white levels, CFA pattern, active area, white
//! balance as shot, color matrices.

use super::develop::camera_to_srgb;
use super::tiff::{Ifd, Order, Tiff};
use super::{bad, ljpeg, unsupported, Cfa, Result, Sensor};

pub(super) fn decode(t: &Tiff) -> Result<Sensor> {
    // The raw IFD: a full-resolution (NewSubfileType 0) CFA or linear one.
    let raw = t
        .ifds
        .iter()
        .filter(|ifd| {
            let photometric = t.value(ifd, 262);
            t.value(ifd, 254).unwrap_or(0) & 1 == 0
                && matches!(photometric, Some(32803) | Some(34892))
        })
        .max_by_key(|ifd| t.value(ifd, 256).unwrap_or(0) * t.value(ifd, 257).unwrap_or(0))
        .ok_or_else(|| bad("DNG sans image brute"))?;
    let width = t.value(raw, 256).unwrap_or(0) as usize;
    let height = t.value(raw, 257).unwrap_or(0) as usize;
    let bps = t.value(raw, 258).unwrap_or(16) as u32;
    let compression = t.value(raw, 259).unwrap_or(1);
    let spp = t.value(raw, 277).unwrap_or(1) as usize;
    let cfa = if t.value(raw, 262) == Some(34892) {
        if spp != 3 {
            return Err(unsupported("DNG linéaire à plus ou moins de 3 composantes"));
        }
        Cfa::Rgb
    } else {
        if spp != 1 {
            return Err(unsupported("DNG CFA à plusieurs composantes"));
        }
        cfa_pattern(t, raw)?
    };
    let mut s = Sensor::new(width, height, cfa)?;
    if !(1..=16).contains(&bps) {
        return Err(unsupported("profondeur DNG"));
    }

    // Strips or tiles: (offset, length, x, y, w, h) each.
    let (tile_w, tile_h, offsets, counts) =
        if let (Some(tw), Some(th)) = (t.value(raw, 322), t.value(raw, 323)) {
            (
                tw as usize,
                th as usize,
                raw.entries
                    .get(&324)
                    .map(|e| t.values(e))
                    .unwrap_or_default(),
                raw.entries
                    .get(&325)
                    .map(|e| t.values(e))
                    .unwrap_or_default(),
            )
        } else {
            let rows = t.value(raw, 278).unwrap_or(height as u64).max(1) as usize;
            (
                width,
                rows,
                raw.entries
                    .get(&273)
                    .map(|e| t.values(e))
                    .unwrap_or_default(),
                raw.entries
                    .get(&279)
                    .map(|e| t.values(e))
                    .unwrap_or_default(),
            )
        };
    if tile_w == 0 || tile_h == 0 {
        return Err(bad("tuiles DNG invalides"));
    }
    let across = width.div_ceil(tile_w);
    for (i, &offset) in offsets.iter().enumerate() {
        let (tx, ty) = ((i % across) * tile_w, (i / across) * tile_h);
        if ty >= height {
            break;
        }
        let start = offset as usize;
        let len = counts
            .get(i)
            .map_or(t.data.len().saturating_sub(start), |&c| c as usize);
        let Some(chunk) = t
            .data
            .get(start..start.saturating_add(len).min(t.data.len()))
        else {
            s.partial = true;
            continue;
        };
        let ok = match compression {
            1 => unpack(t.order, chunk, bps, &mut s, tx, ty, tile_w, tile_h, spp),
            7 => lossless(chunk, &mut s, tx, ty, tile_w, tile_h, spp),
            8 => return Err(unsupported("DNG compressé en Deflate")),
            34892 => return Err(unsupported("DNG avec perte")),
            52546 => return Err(unsupported("DNG JPEG XL")),
            _ => return Err(unsupported(&format!("compression DNG {compression}"))),
        };
        if !ok {
            s.partial = true;
        }
    }

    // Linearization table.
    if let Some(e) = raw.entries.get(&50712) {
        let table = t.values(e);
        if !table.is_empty() {
            for v in s.data.iter_mut() {
                *v = table[(*v as usize).min(table.len() - 1)].min(65535) as u16;
            }
        }
    }
    levels(t, raw, &mut s);
    // Visible area: ActiveArea (top, left, bottom, right), then the
    // default crop inside it.
    let mut crop = [0, 0, width, height];
    if let Some(e) = raw.entries.get(&50829) {
        let a = t.values(e);
        if a.len() == 4 && a[2] > a[0] && a[3] > a[1] {
            crop = [
                a[1] as usize,
                a[0] as usize,
                (a[3] - a[1]) as usize,
                (a[2] - a[0]) as usize,
            ];
        }
    }
    if let (Some(o), Some(z)) = (raw.entries.get(&50719), raw.entries.get(&50720)) {
        let (o, z) = (t.reals(o), t.reals(z));
        if o.len() == 2 && z.len() == 2 && z[0] >= 2.0 && z[1] >= 2.0 {
            let (ox, oy) = (o[0] as usize, o[1] as usize);
            if ox + (z[0] as usize) <= crop[2] && oy + (z[1] as usize) <= crop[3] {
                crop = [crop[0] + ox, crop[1] + oy, z[0] as usize, z[1] as usize];
            }
        }
    }
    s.crop = crop;
    // White balance: the neutral as shot, inverted.
    if let Some((_, e)) = t.find(50728) {
        let n = t.reals(e);
        if n.len() >= 3 && n.iter().take(3).all(|&v| v > 0.0) {
            s.wb = [
                (1.0 / n[0]) as f32,
                (1.0 / n[1]) as f32,
                (1.0 / n[2]) as f32,
            ];
        }
    }
    // Color matrix: the D65 one when there's a choice.
    let illuminant = |tag| t.find_value(tag);
    let matrix_tag = if illuminant(50779) == Some(21)
        || illuminant(50778) != Some(21) && t.find(50722).is_some()
    {
        50722
    } else {
        50721
    };
    if let Some((_, e)) = t.find(matrix_tag).or_else(|| t.find(50721)) {
        let m = t.reals(e);
        if m.len() >= 9 {
            let cam_xyz = [[m[0], m[1], m[2]], [m[3], m[4], m[5]], [m[6], m[7], m[8]]];
            s.matrix = camera_to_srgb(cam_xyz);
        }
    }
    s.orientation = t
        .ifds
        .first()
        .and_then(|ifd| t.value(ifd, 274))
        .unwrap_or(1) as u16;
    Ok(s)
}

/// The CFA pattern (CFARepeatPatternDim 2x2 or 6x6, CFAPattern), mapped
/// through CFAPlaneColor to R/G/B.
fn cfa_pattern(t: &Tiff, raw: &Ifd) -> Result<Cfa> {
    let dims = raw
        .entries
        .get(&33421)
        .map(|e| t.values(e))
        .unwrap_or_else(|| vec![2, 2]);
    let pattern = raw
        .entries
        .get(&33422)
        .map(|e| t.values(e))
        .ok_or_else(|| bad("motif CFA absent"))?;
    let planes = raw
        .entries
        .get(&50710)
        .map(|e| t.values(e))
        .unwrap_or_else(|| vec![0, 1, 2]);
    let color = |v: u64| -> u8 { planes.get(v as usize).copied().unwrap_or(v).min(2) as u8 };
    match (dims.first(), dims.get(1)) {
        (Some(2), Some(2)) if pattern.len() >= 4 => Ok(Cfa::Bayer([
            color(pattern[0]),
            color(pattern[1]),
            color(pattern[2]),
            color(pattern[3]),
        ])),
        (Some(6), Some(6)) if pattern.len() >= 36 => {
            Ok(Cfa::XTrans(std::array::from_fn(|i| color(pattern[i]))))
        }
        _ => Err(unsupported("motif CFA DNG")),
    }
}

/// Black (BlackLevel, by pattern position, averaged per color) and white
/// levels.
fn levels(t: &Tiff, raw: &Ifd, s: &mut Sensor) {
    if let Some(e) = raw.entries.get(&50717) {
        if let Some(&w) = t.values(e).first() {
            s.white = w as f32;
        }
    }
    if let Some(e) = raw.entries.get(&50714) {
        let b = t.reals(e);
        if b.is_empty() {
            return;
        }
        let dims = raw
            .entries
            .get(&50713)
            .map(|e| t.values(e))
            .unwrap_or_else(|| vec![1, 1]);
        let (rows, cols) = (
            dims.first().copied().unwrap_or(1).max(1) as usize,
            dims.get(1).copied().unwrap_or(1).max(1) as usize,
        );
        let mut sum = [0f64; 3];
        let mut n = [0f64; 3];
        if s.cfa == Cfa::Rgb {
            for c in 0..3 {
                s.black[c] = b.get(c).or(b.first()).copied().unwrap_or(0.0) as f32;
            }
            return;
        }
        for y in 0..rows {
            for x in 0..cols {
                let v = b.get(y * cols + x).or(b.first()).copied().unwrap_or(0.0);
                // A 1x1 level applies to every site; a pattern-sized one to
                // its own positions.
                let reps = if rows * cols == 1 {
                    vec![(0, 0), (1, 0), (0, 1), (1, 1)]
                } else {
                    vec![(x, y)]
                };
                for (px, py) in reps {
                    let c = s.cfa.color(px, py) as usize;
                    sum[c] += v;
                    n[c] += 1.0;
                }
            }
        }
        for c in 0..3 {
            if n[c] > 0.0 {
                s.black[c] = (sum[c] / n[c]) as f32;
            }
        }
    }
}

/// Uncompressed samples of one strip or tile: 8/16 bits as bytes/shorts,
/// any other depth packed most significant bit first, each row starting on
/// a byte. `false` when the data ran out.
#[allow(clippy::too_many_arguments)]
fn unpack(
    order: Order,
    chunk: &[u8],
    bps: u32,
    s: &mut Sensor,
    tx: usize,
    ty: usize,
    tw: usize,
    th: usize,
    spp: usize,
) -> bool {
    let row_samples = tw * spp;
    let row_bytes = (row_samples * bps as usize).div_ceil(8);
    let mut complete = true;
    for y in 0..th {
        let sy = ty + y;
        if sy >= s.height {
            break;
        }
        let Some(row) = chunk.get(y * row_bytes..(y + 1) * row_bytes) else {
            complete = false;
            break;
        };
        let mut bit = 0usize;
        for i in 0..row_samples {
            let v = match bps {
                16 => {
                    let b = [row[i * 2], row[i * 2 + 1]];
                    match order {
                        Order::Little => u16::from_le_bytes(b),
                        Order::Big => u16::from_be_bytes(b),
                    }
                }
                8 => u16::from(row[i]),
                _ => {
                    let mut v = 0u32;
                    for _ in 0..bps {
                        v = (v << 1) | u32::from((row[bit >> 3] >> (7 - (bit & 7))) & 1);
                        bit += 1;
                    }
                    v as u16
                }
            };
            let (x, c) = (i / spp, i % spp);
            if tx + x < s.width {
                s.data[(sy * s.width + tx + x) * spp + c] = v;
            }
        }
    }
    complete
}

/// One lossless JPEG strip or tile, its samples laid out row by row in the
/// tile (whatever the JPEG's own width/component split).
fn lossless(
    chunk: &[u8],
    s: &mut Sensor,
    tx: usize,
    ty: usize,
    tw: usize,
    th: usize,
    spp: usize,
) -> bool {
    let Ok((_, samples, complete)) = ljpeg::decode(chunk) else {
        return false;
    };
    let row = tw * spp;
    for (i, &v) in samples.iter().enumerate() {
        let (y, k) = (i / row, i % row);
        if y >= th {
            break;
        }
        let (x, c) = (k / spp, k % spp);
        let (sx, sy) = (tx + x, ty + y);
        if sx < s.width && sy < s.height {
            s.data[(sy * s.width + sx) * spp + c] = v;
        }
    }
    complete
}
