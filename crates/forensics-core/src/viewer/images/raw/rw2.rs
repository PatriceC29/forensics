//! Panasonic RW2 (and Leica's RWL): a TIFF-like file (magic `IIU\0`) with
//! Panasonic's own tags in IFD0 -- sensor size and borders (0x02-0x07),
//! CFA (0x09), bit depth (0x0A), black levels (0x1C-0x1E), white balance
//! (0x24-0x26), raw format (0x2D), data offset (0x118). The data is read in
//! 16 KiB pages whose two parts are swapped (the first 0x2008 bytes of the
//! page's buffer are its last ones). Raw format 5 packs 10 (12-bit) or 9
//! (14-bit) samples per 16 bytes; the others code each 14-sample group
//! as predictions plus shifted 8-bit corrections.

use super::tiff::Tiff;
use super::{bad, cr2::visible_max, unsupported, Cfa, Result, Sensor};

const PAGE: usize = 0x4000;
const SPLIT: usize = 0x2008;

/// The data as the decoder sees it: page by page, each page's second part
/// first.
struct Pages<'a> {
    data: &'a [u8],
}

impl Pages<'_> {
    fn byte(&self, i: usize) -> u8 {
        let (page, k) = (i / PAGE * PAGE, i % PAGE);
        let src = if k < SPLIT {
            page + PAGE - SPLIT + k
        } else {
            page + k - SPLIT
        };
        self.data.get(src).copied().unwrap_or(0)
    }
}

pub(super) fn decode(t: &Tiff) -> Result<Sensor> {
    let ifd = t.ifds.first().ok_or_else(|| bad("RW2 sans répertoire"))?;
    let v = |tag| t.value(ifd, tag);
    let width = v(0x02).unwrap_or(0) as usize;
    let height = v(0x03).unwrap_or(0) as usize;
    let bpp = v(0x0A).unwrap_or(12);
    let format = v(0x2D).unwrap_or(4);
    let offset = v(0x118)
        .or_else(|| v(0x111))
        .ok_or_else(|| bad("RW2 sans données"))? as usize;
    let data = t
        .data
        .get(offset..)
        .ok_or_else(|| bad("RW2 : données hors du fichier"))?;
    let cfa = match v(0x09).unwrap_or(1) {
        2 => Cfa::Bayer([1, 0, 2, 1]),
        3 => Cfa::Bayer([1, 2, 0, 1]),
        4 => Cfa::Bayer([2, 1, 1, 0]),
        _ => Cfa::Bayer([0, 1, 1, 2]),
    };
    let mut s = Sensor::new(width, height, cfa)?;
    let pages = Pages { data };
    match format {
        5 => packed(&pages, bpp, &mut s)?,
        1..=4 => predicted(&pages, &mut s),
        _ => return Err(unsupported(&format!("format RW2 {format}"))),
    }
    if (data.len() as u64) < (width * height) as u64 * bpp / 8 {
        s.partial = true;
    }
    // Visible area: sensor borders (top, left, bottom, right).
    if let (Some(top), Some(left), Some(bottom), Some(right)) = (v(0x04), v(0x05), v(0x06), v(0x07))
    {
        let (top, left, bottom, right) =
            (top as usize, left as usize, bottom as usize, right as usize);
        if bottom > top && right > left && bottom <= height && right <= width {
            s.crop = [left, top, right - left, bottom - top];
        }
    }
    if let (Some(r), Some(g), Some(b)) = (v(0x24), v(0x25), v(0x26)) {
        if r > 0 && g > 0 && b > 0 {
            s.wb = [r as f32 / g as f32, 1.0, b as f32 / g as f32];
        }
    }
    if let (Some(r), Some(g), Some(b)) = (v(0x1C), v(0x1D), v(0x1E)) {
        s.black = [r as f32, g as f32, b as f32];
    }
    s.white = visible_max(&s);
    s.orientation = v(0x112).unwrap_or(1) as u16;
    Ok(s)
}

/// Raw format 5: little-endian bit packing, 128 bits per block.
fn packed(pages: &Pages, bpp: u64, s: &mut Sensor) -> Result<()> {
    let (per_block, bits) = match bpp {
        12 => (10, 12),
        14 => (9, 14),
        _ => return Err(unsupported("profondeur RW2")),
    };
    let mut at = 0usize;
    for row in 0..s.height {
        let mut col = 0;
        while col < s.width {
            let block: u128 = (0..16).fold(0, |acc, i| {
                acc | (u128::from(pages.byte(at + i)) << (8 * i))
            });
            at += 16;
            for k in 0..per_block {
                if col + k < s.width {
                    s.data[row * s.width + col + k] =
                        ((block >> (k * bits)) & ((1 << bits) - 1)) as u16;
                }
            }
            col += per_block;
        }
    }
    Ok(())
}

/// Raw formats 1-4: groups of 14 samples, two interleaved predictions.
fn predicted(pages: &Pages, s: &mut Sensor) {
    // Bits are taken from the end of each 16-byte group backwards, in a
    // 128 Kibit window (the format's own addressing).
    let mut vbits = 0u32;
    let mut page_start = 0usize;
    let mut get = |n: u32| -> u32 {
        vbits = vbits.wrapping_sub(n) & 0x1FFFF;
        let byte = ((vbits >> 3) ^ 0x3FF0) as usize;
        let lo = u32::from(pages.byte(page_start + byte));
        let hi = u32::from(pages.byte(page_start + byte + 1));
        let v = ((lo | (hi << 8)) >> (vbits & 7)) & ((1u32 << n) - 1);
        if vbits == 0 {
            page_start += PAGE;
        }
        v
    };
    let (mut pred, mut nonz) = ([0i32; 2], [0i32; 2]);
    let mut sh = 0i32;
    for row in 0..s.height {
        for col in 0..s.width {
            let i = col % 14;
            if i == 0 {
                pred = [0; 2];
                nonz = [0; 2];
            }
            if i % 3 == 2 {
                sh = 4 >> (3 - get(2));
            }
            let k = i & 1;
            if nonz[k] != 0 {
                let j = get(8) as i32;
                if j != 0 {
                    pred[k] -= 0x80 << sh;
                    if pred[k] < 0 || sh == 4 {
                        pred[k] &= !(-1i32 << sh);
                    }
                    pred[k] += j << sh;
                }
            } else {
                nonz[k] = get(8) as i32;
                if nonz[k] != 0 || i > 11 {
                    pred[k] = (nonz[k] << 4) | get(4) as i32;
                }
            }
            s.data[row * s.width + col] = pred[col & 1] as u16;
        }
    }
}
