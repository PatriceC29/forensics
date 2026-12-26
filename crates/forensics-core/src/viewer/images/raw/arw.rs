//! Sony ARW: a TIFF whose raw IFD (compression 32767) holds one of three
//! layouts, told apart by its size: ARW2 (one byte per site: blocks of 16
//! same-color samples, a 7-bit delta each between a stored minimum and
//! maximum, through a tone curve), uncompressed 14-bit, or the first
//! ARW's column-wise Huffman differences. White balance and black level
//! are in the "SR2" private IFD, encrypted with a key stored beside it.

use super::bits::{diff, BitPump, Lookup};
use super::tiff::{Order, Tiff};
use super::{bad, cr2::visible_max, unsupported, Cfa, Result, Sensor};

pub(super) fn decode(t: &Tiff) -> Result<Sensor> {
    let raw = t
        .ifds
        .iter()
        .filter(|ifd| {
            matches!(
                t.value(ifd, 259),
                Some(1) | Some(32767) | Some(32769) | Some(32770)
            )
        })
        .filter(|ifd| t.value(ifd, 273).is_some())
        .max_by_key(|ifd| t.value(ifd, 256).unwrap_or(0) * t.value(ifd, 257).unwrap_or(0))
        .ok_or_else(|| bad("ARW sans image brute"))?;
    let width = t.value(raw, 256).unwrap_or(0) as usize;
    let height = t.value(raw, 257).unwrap_or(0) as usize;
    let bps = t.value(raw, 258).unwrap_or(12) as usize;
    let offset = t.value(raw, 273).unwrap_or(0) as usize;
    let count = t.value(raw, 279).unwrap_or(0) as usize;
    let data = t
        .data
        .get(offset..offset.saturating_add(count).min(t.data.len()))
        .ok_or_else(|| bad("ARW : données hors du fichier"))?;
    let cfa = Cfa::Bayer([0, 1, 1, 2]);
    let mut s;
    if count == width * height {
        s = Sensor::new(width, height, cfa)?;
        arw2(t, data, &mut s);
    } else if count == width * height * 2 {
        s = Sensor::new(width, height, cfa)?;
        super::fill_u16(data, t.order, &mut s);
    } else if count * 8 != width * height * bps {
        // The first ARW: 8 more rows declared than stored.
        s = Sensor::new(width, height + 8, cfa)?;
        s.crop = [0, 0, width, height + 4];
        arw1(data, &mut s, height + 4);
    } else {
        return Err(unsupported("ARW non compressé tassé"));
    }
    sr2(t, &mut s);
    s.white = visible_max(&s);
    s.orientation = t
        .ifds
        .first()
        .and_then(|ifd| t.value(ifd, 274))
        .unwrap_or(1) as u16;
    Ok(s)
}

/// ARW2: per row, blocks of 16 bytes for 16 same-color sites two columns
/// apart (32 columns, even then odd).
fn arw2(t: &Tiff, data: &[u8], s: &mut Sensor) {
    // The tone curve (0x7010): four knees, slopes doubling between them.
    let mut knees = [0usize, 0, 0, 0, 0, 4095];
    if let Some((_, e)) = t.find(0x7010) {
        for (k, v) in t.values(e).into_iter().take(4).enumerate() {
            knees[k + 1] = ((v >> 2) & 0xFFF) as usize;
        }
    }
    let mut curve: Vec<u32> = (0..0x10000).collect();
    for i in 0..5 {
        for j in knees[i] + 1..=knees[i + 1].min(0xFFFF) {
            curve[j] = curve[j - 1] + (1 << i);
        }
    }
    let w = s.width;
    for row in 0..s.height {
        let Some(line) = data.get(row * w..(row + 1) * w) else {
            s.partial = true;
            break;
        };
        let mut col = 0usize;
        let mut dp = 0usize;
        while col + 30 < w && dp + 16 <= line.len() {
            let block = &line[dp..dp + 16];
            let val = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
            let max = (val & 0x7FF) as i32;
            let min = ((val >> 11) & 0x7FF) as i32;
            let imax = ((val >> 22) & 0x0F) as usize;
            let imin = ((val >> 26) & 0x0F) as usize;
            let mut sh = 0;
            while sh < 4 && (0x80 << sh) <= max - min {
                sh += 1;
            }
            let mut pix = [0i32; 16];
            let mut bit = 30usize;
            for (i, p) in pix.iter_mut().enumerate() {
                *p = if i == imax {
                    max
                } else if i == imin {
                    min
                } else {
                    let at = bit >> 3;
                    let word = u16::from_le_bytes([
                        block.get(at).copied().unwrap_or(0),
                        block.get(at + 1).copied().unwrap_or(0),
                    ]);
                    let shift = bit & 7;
                    bit += 7;
                    ((((i32::from(word) >> shift) & 0x7F) << sh) + min).min(0x7FF)
                };
            }
            for p in pix {
                if col < w {
                    s.data[row * w + col] = curve[(p as usize) << 1].min(0xFFFF) as u16;
                }
                col += 2;
            }
            col -= if col & 1 == 1 { 1 } else { 31 };
            dp += 16;
        }
    }
}

/// The first ARW: Huffman differences down each column, even rows then
/// odd ones, accumulated over the whole image.
fn arw1(data: &[u8], s: &mut Sensor, height: usize) {
    const TAB: [u16; 18] = [
        0xf11, 0xf10, 0xe0f, 0xd0e, 0xc0d, 0xb0c, 0xa0b, 0x90a, 0x809, 0x708, 0x607, 0x506, 0x405,
        0x304, 0x303, 0x300, 0x202, 0x201,
    ];
    let mut table = Vec::with_capacity(1 << 15);
    for t in TAB {
        let repeat = 32768usize >> (t >> 8);
        table.extend(std::iter::repeat_n(t, repeat));
    }
    table.truncate(1 << 15);
    table.resize(1 << 15, 0x0F00);
    let lookup = Lookup { bits: 15, table };
    let mut pump = BitPump::new(data);
    let raw_height = s.height;
    let mut sum = 0i32;
    for col in (0..s.width).rev() {
        let mut row = 0;
        while row < raw_height + 1 {
            if row == raw_height {
                row = 1;
            }
            let len = pump.huff(&lookup);
            sum += diff(&mut pump, len);
            if row < height {
                s.data[row * s.width + col] = (sum & 0xFFFF) as u16;
            }
            row += 2;
        }
        if pump.exhausted {
            s.partial = true;
            break;
        }
    }
}

/// White balance and black level from the encrypted SR2 private IFD.
fn sr2(t: &Tiff, s: &mut Sensor) {
    // DNGPrivateData (0xC634) points at the SR2Private IFD.
    // Both it and the key are 4 bytes (BYTE/UNDEFINED), a 32-bit value
    // in the file's order.
    let Some((_, private)) = t.find(0xC634) else {
        return;
    };
    let Ok(at) = t.u32_at(private.offset) else {
        return;
    };
    let Some(ifd) = t.ifd_at(at as usize) else {
        return;
    };
    let get = |tag| {
        ifd.entries
            .get(&tag)
            .and_then(|e| t.u32_at(e.offset).ok())
            .map(u64::from)
    };
    let (Some(offset), Some(len), Some(key)) = (get(0x7200), get(0x7201), get(0x7221)) else {
        return;
    };
    let (offset, len) = (offset as usize, len as usize);
    let Some(src) = t.data.get(offset..offset.saturating_add(len)) else {
        return;
    };
    let mut buf = src.to_vec();
    decrypt(&mut buf, key as u32);
    // The decrypted bytes are an IFD whose value offsets are file offsets.
    let le = t.order == Order::Little;
    let u16_at = |b: &[u8], i: usize| -> Option<u16> {
        let p = b.get(i..i + 2)?;
        Some(if le {
            u16::from_le_bytes([p[0], p[1]])
        } else {
            u16::from_be_bytes([p[0], p[1]])
        })
    };
    let u32_at = |b: &[u8], i: usize| -> Option<u32> {
        let p = b.get(i..i + 4)?;
        Some(if le {
            u32::from_le_bytes([p[0], p[1], p[2], p[3]])
        } else {
            u32::from_be_bytes([p[0], p[1], p[2], p[3]])
        })
    };
    let Some(count) = u16_at(&buf, 0) else { return };
    let four = |value_offset: u32| -> Option<[f32; 4]> {
        let at = (value_offset as usize).checked_sub(offset)?;
        Some(std::array::from_fn(|i| {
            f32::from(u16_at(&buf, at + i * 2).unwrap_or(0))
        }))
    };
    for i in 0..usize::from(count).min(512) {
        let e = 2 + i * 12;
        let (Some(tag), Some(value)) = (u16_at(&buf, e), u32_at(&buf, e + 8)) else {
            break;
        };
        match tag {
            // WB_GRBGLevels / WB_RGGBLevels.
            0x7303 | 0x7313 => {
                if let Some(v) = four(value) {
                    let (r, g, b) = if tag == 0x7303 {
                        (v[1], v[0], v[3])
                    } else {
                        (v[0], v[1], v[3])
                    };
                    if r > 0.0 && g > 0.0 && b > 0.0 {
                        s.wb = [r / g, 1.0, b / g];
                    }
                }
            }
            // BlackLevel (RGGB).
            0x7300 | 0x7310 => {
                if let Some(v) = four(value) {
                    s.black = [v[0], (v[1] + v[2]) / 2.0, v[3]];
                }
            }
            _ => {}
        }
    }
}

/// Sony's SR2 cipher: a 127-word feedback pad seeded from the key, XORed
/// in big-endian words.
fn decrypt(buf: &mut [u8], key: u32) {
    let mut pad = [0u32; 128];
    let mut k = key;
    for p in pad.iter_mut().take(4) {
        k = k.wrapping_mul(48_828_125).wrapping_add(1);
        *p = k;
    }
    pad[3] = (pad[3] << 1) | ((pad[0] ^ pad[2]) >> 31);
    for p in 4..127 {
        pad[p] = ((pad[p - 4] ^ pad[p - 2]) << 1) | ((pad[p - 3] ^ pad[p - 1]) >> 31);
    }
    for (p, word) in (127usize..).zip(buf.chunks_exact_mut(4)) {
        pad[p & 127] = pad[(p + 1) & 127] ^ pad[(p + 65) & 127];
        for (b, k) in word.iter_mut().zip(pad[p & 127].to_be_bytes()) {
            *b ^= k;
        }
    }
}
