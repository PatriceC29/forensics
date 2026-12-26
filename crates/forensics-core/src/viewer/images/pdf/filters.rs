//! Stream filters (ISO 32000-1 §7.4): Flate (with PNG/TIFF predictors),
//! LZW, ASCII85, ASCIIHex, RunLength. Image codecs (DCT, JPX, CCITT,
//! JBIG2) are left to the image code: decoding stops before them. A
//! damaged stream yields what was decoded before the damage (`partial`).

use std::io::Read;

use super::document::Doc;
use super::object::{Dict, Obj, Stream};
use crate::error::ForensicsError;

/// A stream decoded to more than this is cut (and said partial).
const MAX_OUTPUT: usize = 512 * 1024 * 1024;

/// Decoded data, the image codec still to apply (if any) with its
/// parameters, and whether the data had to be cut short.
pub(super) struct Decoded {
    pub data: Vec<u8>,
    pub codec: Option<(Vec<u8>, Dict)>,
    pub partial: bool,
}

pub(super) fn decode(doc: &Doc, s: &Stream) -> Result<(Vec<u8>, bool), ForensicsError> {
    let d = decode_stream(doc, s);
    if let Some((name, _)) = d.codec {
        return Err(ForensicsError::Viewer(format!(
            "PDF : filtre {} inattendu",
            String::from_utf8_lossy(&name)
        )));
    }
    Ok((d.data, d.partial))
}

pub(super) fn decode_stream(doc: &Doc, s: &Stream) -> Decoded {
    let filters: Vec<Vec<u8>> = match doc.get_in(&s.dict, b"Filter") {
        Obj::Name(n) => vec![n.to_vec()],
        Obj::Array(a) => a
            .iter()
            .filter_map(|o| doc.resolve(o).as_name().map(<[u8]>::to_vec))
            .collect(),
        _ => Vec::new(),
    };
    let params: Vec<Dict> = match doc.get_in(&s.dict, b"DecodeParms") {
        Obj::Dict(d) => vec![(*d).clone()],
        Obj::Array(a) => a
            .iter()
            .map(|o| doc.resolve(o).as_dict().cloned().unwrap_or_default())
            .collect(),
        _ => Vec::new(),
    };
    let mut data = s.raw.clone();
    let mut partial = false;
    for (i, f) in filters.iter().enumerate() {
        let p = params.get(i).cloned().unwrap_or_default();
        let (out, cut) = match &f[..] {
            b"FlateDecode" | b"Fl" => flate(&data),
            b"LZWDecode" | b"LZW" => {
                let early = p.get(b"EarlyChange").and_then(Obj::as_int).unwrap_or(1) != 0;
                lzw(&data, early)
            }
            b"ASCII85Decode" | b"A85" => ascii85(&data),
            b"ASCIIHexDecode" | b"AHx" => (ascii_hex(&data), false),
            b"RunLengthDecode" | b"RL" => run_length(&data),
            b"CCITTFaxDecode" | b"CCF" => ccitt(&data, &p),
            b"Crypt" => (data, false),
            _ => {
                return Decoded {
                    data,
                    codec: Some((f.clone(), p)),
                    partial,
                }
            }
        };
        partial |= cut;
        data = if matches!(&f[..], b"FlateDecode" | b"Fl" | b"LZWDecode" | b"LZW") {
            predict(out, &p)
        } else {
            out
        };
    }
    Decoded {
        data,
        codec: None,
        partial,
    }
}

fn read_capped(r: impl Read, out: &mut Vec<u8>) -> bool {
    let mut r = r.take(MAX_OUTPUT as u64 + 1);
    let mut buf = [0u8; 64 * 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return out.len() > MAX_OUTPUT,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => return true,
        }
    }
}

/// Zlib data; raw deflate when the header is missing (seen in real files).
fn flate(data: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let broken = read_capped(flate2::read::ZlibDecoder::new(data), &mut out);
    if out.is_empty() && broken {
        let mut raw = Vec::new();
        let broken = read_capped(flate2::read::DeflateDecoder::new(data), &mut raw);
        return (raw, broken);
    }
    out.truncate(MAX_OUTPUT);
    (out, broken)
}

fn lzw(data: &[u8], early: bool) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut table: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
    table.push(Vec::new());
    table.push(Vec::new());
    let (mut acc, mut nbits, mut width) = (0u32, 0u32, 9u32);
    let mut prev: Option<usize> = None;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        nbits += 8;
        while nbits >= width {
            let code = ((acc >> (nbits - width)) & ((1 << width) - 1)) as usize;
            nbits -= width;
            match code {
                256 => {
                    table.truncate(258);
                    width = 9;
                    prev = None;
                    continue;
                }
                257 => return (out, false),
                _ => {}
            }
            let entry = if code < table.len() {
                table[code].clone()
            } else if let Some(p) = prev.filter(|_| code == table.len()) {
                let mut e = table[p].clone();
                e.push(table[p][0]);
                e
            } else {
                return (out, true);
            };
            out.extend_from_slice(&entry);
            if out.len() > MAX_OUTPUT {
                return (out, true);
            }
            if let Some(p) = prev {
                if table.len() < 4096 {
                    let mut e = table[p].clone();
                    e.push(entry[0]);
                    table.push(e);
                }
            }
            prev = Some(code);
            let next = table.len() + usize::from(early);
            width = if next >= 2048 {
                12
            } else if next >= 1024 {
                11
            } else if next >= 512 {
                10
            } else {
                9
            };
        }
    }
    (out, false)
}

fn ascii85(data: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut group = [0u8; 5];
    let mut n = 0;
    let mut i = 0;
    // An optional `<~` start.
    if data.starts_with(b"<~") {
        i = 2;
    }
    while i < data.len() {
        let c = data[i];
        i += 1;
        match c {
            b'~' => break,
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group[n] = c - b'!';
                n += 1;
                if n == 5 {
                    let v = group.iter().fold(0u64, |v, &d| v * 85 + u64::from(d));
                    out.extend_from_slice(&(v as u32).to_be_bytes());
                    n = 0;
                }
            }
            _ => {}
        }
    }
    if n > 1 {
        for g in group.iter_mut().skip(n) {
            *g = 84;
        }
        let v = group.iter().fold(0u64, |v, &d| v * 85 + u64::from(d));
        out.extend_from_slice(&(v as u32).to_be_bytes()[..n - 1]);
    }
    (out, false)
}

fn ascii_hex(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut hi = None;
    for &c in data {
        if c == b'>' {
            break;
        }
        let Some(v) = (c as char).to_digit(16) else {
            continue;
        };
        match hi.take() {
            Some(h) => out.push((h << 4 | v) as u8),
            None => hi = Some(v),
        }
    }
    if let Some(h) = hi {
        out.push((h << 4) as u8);
    }
    out
}

fn run_length(data: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let n = data[i] as usize;
        i += 1;
        if n == 128 {
            return (out, false);
        }
        if n < 128 {
            let end = (i + n + 1).min(data.len());
            out.extend_from_slice(&data[i..end]);
            i = end;
        } else if let Some(&b) = data.get(i) {
            out.extend(std::iter::repeat_n(b, 257 - n));
            i += 1;
        }
        if out.len() > MAX_OUTPUT {
            return (out, true);
        }
    }
    (out, false)
}

/// CCITT Group 3 (1-D) and Group 4 data into 1-bit rows (0 is black,
/// unless `/BlackIs1`), as the filter defines its output.
fn ccitt(data: &[u8], p: &Dict) -> (Vec<u8>, bool) {
    let int = |k: &[u8], d: i64| p.get(k).and_then(Obj::as_int).unwrap_or(d);
    let k = int(b"K", 0);
    let columns = int(b"Columns", 1728).clamp(1, 32767) as u16;
    let rows = int(b"Rows", 0).clamp(0, 65535) as u16;
    let black_is_1 = p.get(b"BlackIs1").and_then(Obj::as_bool).unwrap_or(false);
    let row_bytes = usize::from(columns).div_ceil(8);
    let mut out = Vec::new();
    let mut line = |transitions: &[u16]| {
        if out.len() > MAX_OUTPUT {
            return;
        }
        let mut row = vec![0u8; row_bytes];
        for (i, c) in fax::decoder::pels(transitions, columns).enumerate() {
            let black = c == fax::Color::Black;
            if black == black_is_1 {
                row[i / 8] |= 0x80 >> (i % 8);
            }
        }
        out.extend_from_slice(&row);
    };
    let ok = if k < 0 {
        fax::decoder::decode_g4(
            data.iter().copied(),
            columns,
            (rows > 0).then_some(rows),
            &mut line,
        )
    } else {
        fax::decoder::decode_g3(data.iter().copied(), &mut line)
    };
    let partial = ok.is_none() || (rows > 0 && out.len() < row_bytes * usize::from(rows));
    (out, partial)
}

/// PNG (10-15) and TIFF (2) predictors.
fn predict(data: Vec<u8>, p: &Dict) -> Vec<u8> {
    let predictor = p.get(b"Predictor").and_then(Obj::as_int).unwrap_or(1);
    if predictor < 2 {
        return data;
    }
    let colors = p
        .get(b"Colors")
        .and_then(Obj::as_int)
        .unwrap_or(1)
        .clamp(1, 32) as usize;
    let bpc = p
        .get(b"BitsPerComponent")
        .and_then(Obj::as_int)
        .unwrap_or(8)
        .clamp(1, 16) as usize;
    let columns = p
        .get(b"Columns")
        .and_then(Obj::as_int)
        .unwrap_or(1)
        .clamp(1, 1 << 20) as usize;
    let bpp = (colors * bpc).div_ceil(8);
    let row = (colors * bpc * columns).div_ceil(8);
    if predictor == 2 {
        let mut out = data;
        if bpc == 8 {
            for line in out.chunks_mut(row) {
                for i in bpp..line.len() {
                    line[i] = line[i].wrapping_add(line[i - bpp]);
                }
            }
        }
        return out;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = vec![0u8; row];
    for chunk in data.chunks(row + 1) {
        let kind = chunk[0];
        let mut line = chunk[1..].to_vec();
        line.resize(row, 0);
        for i in 0..row {
            let a = if i >= bpp { line[i - bpp] } else { 0 };
            let b = prev[i];
            let c = if i >= bpp { prev[i - bpp] } else { 0 };
            line[i] = line[i].wrapping_add(match kind {
                1 => a,
                2 => b,
                3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
                4 => {
                    let p = i16::from(a) + i16::from(b) - i16::from(c);
                    let (pa, pb, pc) = (
                        (p - i16::from(a)).abs(),
                        (p - i16::from(b)).abs(),
                        (p - i16::from(c)).abs(),
                    );
                    if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    }
                }
                _ => 0,
            });
        }
        out.extend_from_slice(&line);
        prev = line;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_filters() {
        assert_eq!(ascii_hex(b"41 42 4>"), b"AB@");
        assert_eq!(ascii85(b"87cURD]i,\"Ebo80~>").0, b"Hello World!");
        assert_eq!(
            run_length(&[2, b'a', b'b', b'c', 254, b'x', 128]).0,
            b"abcxxx"
        );
        // "-----A---B" in LZW, from the specification's example.
        assert_eq!(
            lzw(
                &[0x80, 0x0B, 0x60, 0x50, 0x22, 0x0C, 0x0C, 0x85, 0x01],
                true
            )
            .0,
            b"-----A---B"
        );
    }
}
