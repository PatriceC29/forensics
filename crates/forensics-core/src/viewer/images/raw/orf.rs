//! Olympus ORF: a TIFF (magic `IIRO`/`IIRS`) whose raw strip is either
//! plain or Olympus's own coding -- each sample a prediction from its
//! same-color neighbors plus a difference whose bit length adapts to the
//! previous ones ("carries"), its high part unary-coded. White balance and
//! black level are in the maker note's ImageProcessing IFD (0x2040).

use super::bits::{BitPump, Lookup};
use super::tiff::{Order, Tiff};
use super::{bad, cr2::visible_max, Cfa, Result, Sensor};

pub(super) fn decode(t: &Tiff) -> Result<Sensor> {
    let raw = t
        .ifds
        .iter()
        .filter(|ifd| t.value(ifd, 273).is_some())
        .max_by_key(|ifd| t.value(ifd, 256).unwrap_or(0) * t.value(ifd, 257).unwrap_or(0))
        .ok_or_else(|| bad("ORF sans image brute"))?;
    let width = t.value(raw, 256).unwrap_or(0) as usize;
    let height = t.value(raw, 257).unwrap_or(0) as usize;
    let offset = t.value(raw, 273).unwrap_or(0) as usize;
    let count = t.value(raw, 279).unwrap_or(0) as usize;
    let data = t
        .data
        .get(offset..offset.saturating_add(count).min(t.data.len()))
        .ok_or_else(|| bad("ORF : données hors du fichier"))?;
    let mut s = Sensor::new(width, height, Cfa::Bayer([0, 1, 1, 2]))?;
    if count >= width * height * 2 {
        super::fill_u16(data, t.order, &mut s);
    } else if count * 2 == width * height * 3 {
        // 12-bit packed, most significant first.
        let mut pump = BitPump::new(data);
        for v in s.data.iter_mut() {
            *v = pump.get(12) as u16;
        }
    } else {
        compressed(data.get(7..).unwrap_or(&[]), &mut s);
    }
    maker_note(t, &mut s);
    s.white = visible_max(&s);
    s.orientation = t
        .ifds
        .first()
        .and_then(|ifd| t.value(ifd, 274))
        .unwrap_or(1) as u16;
    Ok(s)
}

fn compressed(data: &[u8], s: &mut Sensor) {
    // The "high" part: the count of leading zeros of the next 12 bits, the
    // code being those zeros and the one ending them; twelve zeros is 12,
    // an escape to a longer value.
    let table: Vec<u16> = (0..4096u32)
        .map(|c| {
            if c == 0 {
                (12 << 8) | 12
            } else {
                let lz = c.leading_zeros() - 20;
                (((lz + 1).min(12) << 8) | lz) as u16
            }
        })
        .collect();
    let lookup = Lookup { bits: 12, table };
    let mut pump = BitPump::new(data);
    let w = s.width;
    for row in 0..s.height {
        let mut carries = [[0i32; 3]; 2];
        for col in 0..w {
            let carry = &mut carries[col & 1];
            let i = 2 * i32::from(carry[2] < 3);
            let mut nbits = 2 + i;
            while (carry[0] as u16 as i32) >> (nbits + i) != 0 {
                nbits += 1;
            }
            let bits3 = pump.get(3) as i32;
            let low = bits3 & 3;
            let sign = if bits3 & 4 != 0 { -1 } else { 0 };
            let mut high = pump.huff(&lookup) as i32;
            if high == 12 {
                high = (pump.get((16 - nbits).max(0) as u32) >> 1) as i32;
            }
            carry[0] = (high << nbits) | pump.get(nbits as u32) as i32;
            let diff = (carry[0] ^ sign) + carry[1];
            carry[1] = (diff * 3 + carry[1]) >> 5;
            carry[2] = if carry[0] > 16 { 0 } else { carry[2] + 1 };
            let at = |r: usize, c: usize| i32::from(s.data[r * w + c]);
            let pred = if row < 2 && col < 2 {
                0
            } else if row < 2 {
                at(row, col - 2)
            } else if col < 2 {
                at(row - 2, col)
            } else {
                let (wv, n, nw) = (at(row, col - 2), at(row - 2, col), at(row - 2, col - 2));
                if (wv < nw && nw < n) || (n < nw && nw < wv) {
                    if (wv - nw).abs() > 32 || (n - nw).abs() > 32 {
                        wv + n - nw
                    } else {
                        (wv + n) >> 1
                    }
                } else if (wv - nw).abs() > (n - nw).abs() {
                    wv
                } else {
                    n
                }
            };
            s.data[row * w + col] = (pred + ((diff << 2) | low)) as u16;
        }
        if pump.exhausted {
            s.partial = true;
            break;
        }
    }
}

/// "OLYMPUS\0II" + version, then an IFD at 12 whose offsets are relative
/// to the maker note; ImageProcessing (0x2040): WB_RBLevels (0x0100),
/// BlackLevel2 (0x0600).
fn maker_note(t: &Tiff, s: &mut Sensor) {
    let Some((_, e)) = t.find(37500) else { return };
    let mn = e.offset;
    if t.data.get(mn..mn + 8) != Some(b"OLYMPUS\0") {
        return;
    }
    let order = match t.data.get(mn + 8..mn + 10) {
        Some(b"MM") => Order::Big,
        _ => Order::Little,
    };
    let note = Tiff::headerless(t.data, mn, order);
    let Some(main) = note.ifd_at(12) else { return };
    let Some(sub) = main.entries.get(&0x2040) else {
        return;
    };
    let Some(&at) = note.values(sub).first() else {
        return;
    };
    let Some(ip) = note.ifd_at(at as usize) else {
        return;
    };
    if let Some(e) = ip.entries.get(&0x0100) {
        let v = note.values(e);
        if v.len() >= 2 && v[0] > 0 && v[1] > 0 {
            s.wb = [v[0] as f32 / 256.0, 1.0, v[1] as f32 / 256.0];
        }
    }
    if let Some(e) = ip.entries.get(&0x0600) {
        let v = note.values(e);
        if v.len() >= 4 {
            s.black = [v[0] as f32, (v[1] + v[2]) as f32 / 2.0, v[3] as f32];
        }
    }
}
