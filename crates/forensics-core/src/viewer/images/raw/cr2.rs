//! Canon CR2: a TIFF whose fourth IFD points at a lossless JPEG of the
//! whole sensor, cut into vertical slices (tag 0xC640: count, width, last
//! width) that the JPEG's rows fill one after the other. The visible area
//! (SensorInfo) and white balance as shot (ColorData) are in Canon's maker
//! note, an IFD at an absolute offset.

use super::tiff::{Ifd, Tiff};
use super::{bad, ljpeg, unsupported, Cfa, Result, Sensor};

pub(super) fn decode(t: &Tiff) -> Result<Sensor> {
    let raw_ifd = t.ifds.get(3).ok_or_else(|| bad("CR2 sans image brute"))?;
    let offset = t
        .value(raw_ifd, 273)
        .ok_or_else(|| bad("CR2 sans données"))? as usize;
    let len = t.value(raw_ifd, 279).unwrap_or(0) as usize;
    let data = t
        .data
        .get(offset..offset.saturating_add(len).min(t.data.len()))
        .ok_or_else(|| bad("CR2 : données hors du fichier"))?;
    let (frame, samples, complete) = ljpeg::decode(data)?;
    if frame.components == 3 {
        return Err(unsupported("CR2 sRAW / mRAW"));
    }
    let jwide = frame.width * frame.components;
    let slices: Vec<usize> = raw_ifd
        .entries
        .get(&0xC640)
        .map(|e| t.values(e).into_iter().map(|v| v as usize).collect())
        .unwrap_or_default();
    let (width, height) = if slices.len() == 3 && slices[1] > 0 {
        let w = slices[0] * slices[1] + slices[2];
        (w, jwide * frame.height / w.max(1))
    } else {
        (jwide, frame.height)
    };
    let mut s = Sensor::new(width, height, Cfa::Bayer([0, 1, 1, 2]))?;
    s.partial = !complete;
    // The JPEG's samples in order, distributed slice by slice.
    let (mut row, mut col) = (0usize, 0usize);
    for (jidx, &v) in samples.iter().enumerate() {
        if slices.len() == 3 && slices[1] > 0 {
            let band = slices[1] * height;
            let mut i = jidx / band;
            let last = i >= slices[0];
            if last {
                i = slices[0];
            }
            let rest = jidx - i * band;
            let w = if last { slices[2] } else { slices[1] };
            if w == 0 {
                continue;
            }
            row = rest / w;
            col = rest % w + i * slices[1];
        }
        if row < height && col < width {
            s.data[row * width + col] = v;
        }
        if slices.len() != 3 {
            col += 1;
            if col >= width {
                col = 0;
                row += 1;
            }
        }
    }
    if let Some((_, e)) = t.find(37500) {
        if let Some(note) = t.ifd_at(e.offset) {
            canon_note(t, &note, &mut s);
        }
    }
    margin_black(&mut s);
    s.white = visible_max(&s);
    s.orientation = t
        .ifds
        .first()
        .and_then(|ifd| t.value(ifd, 274))
        .unwrap_or(1) as u16;
    Ok(s)
}

/// Black from the masked margin left of the visible area, per color.
pub(super) fn margin_black(s: &mut Sensor) {
    let width = s.width;
    let left = s.crop[0];
    if left >= 4 {
        let mut sum = [0f64; 3];
        let mut n = [0f64; 3];
        for y in (s.crop[1]..s.crop[1] + s.crop[3]).step_by(7) {
            for x in 2..left - 2 {
                let c = s.cfa.color(x, y) as usize;
                sum[c] += f64::from(s.data[y * width + x]);
                n[c] += 1.0;
            }
        }
        for c in 0..3 {
            if n[c] > 0.0 {
                s.black[c] = (sum[c] / n[c]) as f32;
            }
        }
    }
}

/// The brightest visible sample: the white point when the format doesn't
/// state one (a saturated area reaches it; an image with none never
/// clips anyway).
pub(super) fn visible_max(s: &Sensor) -> f32 {
    let [l, t, w, h] = s.crop;
    let mut max = 0u16;
    for y in t..(t + h).min(s.height) {
        for x in l..(l + w).min(s.width) {
            max = max.max(s.data[y * s.width + x]);
        }
    }
    f32::from(max.max(1))
}

/// Canon's maker note: SensorInfo (0x00E0), the visible area; ColorData
/// (0x4001), white balance as shot (R, G, G, B levels at an offset that
/// depends on the record's size, i.e. its version).
pub(super) fn canon_note(t: &Tiff, note: &Ifd, s: &mut Sensor) {
    if let Some(e) = note.entries.get(&0x00E0) {
        let v = t.values(e);
        if v.len() >= 9 {
            let (left, top, right, bottom) =
                (v[5] as usize, v[6] as usize, v[7] as usize, v[8] as usize);
            if right > left && bottom > top && right < s.width && bottom < s.height {
                s.crop = [left, top, right - left + 1, bottom - top + 1];
            }
        }
    }
    if let Some(e) = note.entries.get(&0x4001) {
        let v = t.values(e);
        let at = match v.len() {
            582 => 25,
            653 => 34,
            5120 | 1816 | 1820 | 1824 => 0x47,
            1770 | 2024 | 3656 => 0x55,
            3778 | 3973 | 4528 => 0x69,
            _ => 0x3F,
        };
        // ChannelBlackLevel (R, G, G, B), at a version's own offset.
        let black_at = match v.len() {
            1816 | 1820 | 1824 => Some(0x47 + 0x2D1),
            1770 | 2024 | 3656 => Some(0x55 + 0x2D1),
            3778 | 3973 => Some(0x69 + 0x213),
            4528 => Some(0x69 + 0x227),
            _ => None,
        };
        if let Some(b) = black_at.and_then(|a| v.get(a..a + 4)) {
            if b.iter().all(|&x| x > 0 && x < 16384) {
                s.black = [b[0] as f32, (b[1] + b[2]) as f32 / 2.0, b[3] as f32];
            }
        }
        if let Some(levels) = v.get(at..at + 4) {
            let (r, g1, g2, b) = (
                levels[0] as f32,
                levels[1] as f32,
                levels[2] as f32,
                levels[3] as f32,
            );
            if r > 0.0 && g1 > 0.0 && b > 0.0 {
                let g = (g1 + g2.max(1.0)) / 2.0;
                s.wb = [r / g, 1.0, b / g];
            }
        }
    }
}
