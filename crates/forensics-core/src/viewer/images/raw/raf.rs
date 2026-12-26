//! Fujifilm RAF: a header ("FUJIFILMCCD-RAW ") pointing, big-endian, at an
//! embedded JPEG, a metadata directory (tag, length, data: raw size 0x100,
//! visible origin 0x110 and size 0x111, X-Trans pattern 0x131 stored
//! reversed) and a TIFF whose 0xF000 IFD holds the sensor data (0xF001-
//! 0xF008), black levels (0xF00A) and white balance (0xF00E, G R B).

use super::raf_compressed;
use super::tiff::Tiff;
use super::{bad, cr2::visible_max, unsupported, Cfa, Result, Sensor};

pub(super) fn decode(bytes: &[u8]) -> Result<Sensor> {
    let be = |at: usize| -> Option<u32> {
        bytes
            .get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let meta = be(0x5C).ok_or_else(|| bad("en-tête RAF tronqué"))? as usize;
    let cfa_at = be(0x64).ok_or_else(|| bad("en-tête RAF tronqué"))? as usize;
    // The metadata directory.
    let mut raw_size = None;
    let mut origin = None;
    let mut visible = None;
    let mut pattern = None;
    if let Some(count) = be(meta) {
        let mut at = meta + 4;
        for _ in 0..count.min(256) {
            let Some(h) = bytes.get(at..at + 4) else {
                break;
            };
            let (tag, len) = (
                u16::from_be_bytes([h[0], h[1]]),
                usize::from(u16::from_be_bytes([h[2], h[3]])),
            );
            let Some(d) = bytes.get(at + 4..at + 4 + len) else {
                break;
            };
            let pair = || {
                (d.len() >= 4).then(|| {
                    (
                        usize::from(u16::from_be_bytes([d[0], d[1]])),
                        usize::from(u16::from_be_bytes([d[2], d[3]])),
                    )
                })
            };
            match tag {
                0x100 => raw_size = pair(),
                0x110 => origin = pair(),
                0x111 => visible = pair(),
                0x131 if d.len() >= 36 => {
                    pattern = Some(std::array::from_fn::<u8, 36, _>(|i| (d[35 - i] & 3).min(2)));
                }
                _ => {}
            }
            at += 4 + len;
        }
    }
    // The embedded TIFF and its 0xF000 IFD.
    let t = Tiff::parse(bytes, cfa_at)?;
    let ifd = t
        .ifds
        .iter()
        .find(|ifd| ifd.entries.contains_key(&0xF001))
        .ok_or_else(|| bad("RAF sans image brute"))?;
    let v = |tag| t.value(ifd, tag);
    let width = v(0xF001)
        .map(|w| w as usize)
        .or(raw_size.map(|(_, w)| w))
        .unwrap_or(0);
    let height = v(0xF002)
        .map(|h| h as usize)
        .or(raw_size.map(|(h, _)| h))
        .unwrap_or(0);
    let bps = v(0xF003).unwrap_or(16);
    let offset = cfa_at + v(0xF007).ok_or_else(|| bad("RAF sans données"))? as usize;
    let count = v(0xF008).unwrap_or(0) as usize;
    let data = bytes
        .get(offset..offset.saturating_add(count).min(bytes.len()))
        .ok_or_else(|| bad("RAF : données hors du fichier"))?;
    let cfa = pattern.map(Cfa::XTrans).unwrap_or(Cfa::Bayer([0, 1, 1, 2]));
    let (width, height, mut s) = if let Some(h) = raf_compressed::Header::parse(data) {
        let mut s = Sensor::new(h.width, h.height, cfa)?;
        raf_compressed::decode(&h, data, &mut s)?;
        (h.width, h.height, s)
    } else if count >= width * height * 2 {
        let mut s = Sensor::new(width, height, cfa)?;
        super::fill_u16(data, t.order, &mut s);
        (width, height, s)
    } else if bps == 14 && count >= width * height * 7 / 4 {
        // Packed 14-bit, each 32-bit word byte-swapped, rows of 7/4 bytes
        // per sample.
        let mut s = Sensor::new(width, height, cfa)?;
        let line = width * 7 / 4;
        for (row, src) in data.chunks(line).take(height).enumerate() {
            let swapped: Vec<u8> = src
                .chunks(4)
                .flat_map(|w| w.iter().rev().copied())
                .collect();
            let mut bits = super::bits::BitPump::new(&swapped);
            for v in &mut s.data[row * width..(row + 1) * width] {
                *v = bits.get(14) as u16;
            }
        }
        (width, height, s)
    } else {
        return Err(unsupported(&format!("RAF tassé ({bps} bits)")));
    };
    if let (Some((top, left)), Some((h, w))) = (origin, visible) {
        if left + w <= width && top + h <= height {
            s.crop = [left, top, w, h];
        }
    }
    if let Some(e) = ifd.entries.get(&0xF00E) {
        let g = t.values(e);
        if g.len() >= 3 && g.iter().take(3).all(|&x| x > 0) {
            s.wb = [g[1] as f32 / g[0] as f32, 1.0, g[2] as f32 / g[0] as f32];
        }
    }
    if let Some(e) = ifd.entries.get(&0xF00A) {
        let b = t.values(e);
        if !b.is_empty() {
            let avg = b.iter().sum::<u64>() as f32 / b.len() as f32;
            s.black = [avg; 3];
        }
    }
    s.white = visible_max(&s);
    Ok(s)
}
