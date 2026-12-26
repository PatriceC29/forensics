//! Pentax PEF: a TIFF whose raw IFD (compression 65535) is Huffman-coded
//! differences against the previous same-color sample, the Huffman table
//! itself stored in the maker note (HuffmanTable, 0x220: count, then each
//! code left-aligned on 12 bits and its length). The maker note ("AOC\0",
//! byte order, IFD) also has white balance (0x201) and black (0x200).

use super::bits::{diff, BitPump, Lookup};
use super::tiff::{Order, Tiff};
use super::{bad, cr2::visible_max, unsupported, Cfa, Result, Sensor};

pub(super) fn decode(t: &Tiff) -> Result<Sensor> {
    let raw = t
        .ifds
        .iter()
        .filter(|ifd| {
            t.value(ifd, 273).is_some()
                && matches!(t.value(ifd, 259), Some(65535) | Some(1) | Some(32773))
        })
        .max_by_key(|ifd| t.value(ifd, 256).unwrap_or(0) * t.value(ifd, 257).unwrap_or(0))
        .ok_or_else(|| bad("PEF sans image brute"))?;
    let width = t.value(raw, 256).unwrap_or(0) as usize;
    let height = t.value(raw, 257).unwrap_or(0) as usize;
    let compression = t.value(raw, 259).unwrap_or(1);
    let offset = t.value(raw, 273).unwrap_or(0) as usize;
    let count = t.value(raw, 279).unwrap_or(0) as usize;
    let data = t
        .data
        .get(offset..offset.saturating_add(count).min(t.data.len()))
        .ok_or_else(|| bad("PEF : données hors du fichier"))?;
    let mut s = Sensor::new(width, height, Cfa::Bayer([0, 1, 1, 2]))?;
    let note = maker_note(t);
    if compression == 65535 {
        let note = note
            .as_ref()
            .ok_or_else(|| bad("PEF sans note du fabricant"))?;
        let ifd = note
            .ifds
            .first()
            .ok_or_else(|| bad("PEF sans note du fabricant"))?;
        let e = ifd
            .entries
            .get(&0x220)
            .ok_or_else(|| bad("PEF sans table de Huffman"))?;
        let table = huffman(note, e.offset)?;
        let mut pump = BitPump::new(data);
        let (mut vpred, mut hpred) = ([[0u16; 2]; 2], [0u16; 2]);
        for row in 0..height {
            for col in 0..width {
                let len = pump.huff(&table);
                let d = diff(&mut pump, len) as u16;
                if col < 2 {
                    vpred[row & 1][col] = vpred[row & 1][col].wrapping_add(d);
                    hpred[col] = vpred[row & 1][col];
                } else {
                    hpred[col & 1] = hpred[col & 1].wrapping_add(d);
                }
                s.data[row * width + col] = hpred[col & 1];
            }
            if pump.exhausted {
                s.partial = true;
                break;
            }
        }
    } else if count >= width * height * 2 {
        super::fill_u16(data, t.order, &mut s);
    } else {
        return Err(unsupported("PEF non compressé tassé"));
    }
    if let Some(note) = &note {
        if let Some(ifd) = note.ifds.first() {
            let four = |tag| {
                ifd.entries
                    .get(&tag)
                    .map(|e| note.values(e))
                    .filter(|v| v.len() >= 4)
            };
            if let Some(v) = four(0x201) {
                let g = (v[1] + v[2]) as f32 / 2.0;
                if v[0] > 0 && v[3] > 0 && g > 0.0 {
                    s.wb = [v[0] as f32 / g, 1.0, v[3] as f32 / g];
                }
            }
            if let Some(v) = four(0x200) {
                s.black = [v[0] as f32, (v[1] + v[2]) as f32 / 2.0, v[3] as f32];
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

/// The maker note: "AOC\0" + byte order + IFD, offsets relative to the
/// file (older bodies), or "PENTAX \0" + byte order + IFD at 10, offsets
/// relative to the note.
fn maker_note<'a>(t: &Tiff<'a>) -> Option<Tiff<'a>> {
    let (_, e) = t.find(37500)?;
    let mn = e.offset;
    let (order_at, ifd_at, base) = match t.data.get(mn..mn + 8)? {
        b"PENTAX \0" => (mn + 8, 10, mn),
        h if &h[..4] == b"AOC\0" => (mn + 4, mn + 6, 0),
        _ => return None,
    };
    let order = match t.data.get(order_at..order_at + 2)? {
        b"II" => Order::Little,
        b"MM" => Order::Big,
        _ => t.order,
    };
    let mut note = Tiff::headerless(t.data, base, order);
    let ifd = note.ifd_at(ifd_at)?;
    note.ifds.push(ifd);
    Some(note)
}

/// HuffmanTable (0x220): depth, 12 bytes, then per symbol its code
/// (left-aligned, 12 bits) and its length.
fn huffman(note: &Tiff, at: usize) -> Result<Lookup> {
    let depth = ((usize::from(note.u16_at(at)?) + 12) & 15).min(15);
    let codes: Vec<u16> = (0..depth)
        .map(|c| note.u16_at(at + 14 + c * 2))
        .collect::<Result<_>>()?;
    let lengths: Vec<u8> = (0..depth)
        .map(|c| note.data.get(at + 14 + depth * 2 + c).copied().unwrap_or(0))
        .collect();
    let mut table = vec![0u16; 4096];
    for c in 0..depth {
        let len = u32::from(lengths[c]).min(12);
        let start = usize::from(codes[c]) & 4095;
        let end = (start + (4096 >> len) - 1) & 4095;
        let mut i = start;
        loop {
            table[i] = ((len as u16) << 8) | c as u16;
            if i == end {
                break;
            }
            i = (i + 1) & 4095;
        }
    }
    Ok(Lookup { bits: 12, table })
}
