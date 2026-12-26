//! `filter` (PLRM §3.13) on a file, string or procedure source: the data
//! decoded at once into a new file, the source advanced past what the
//! filter consumed. And `eexec`'s decryption (Type 1 font programs).

use std::io::Read;
use std::rc::Rc;

use super::interp::{err, Interp, R};
use super::object::{Obj, PsDict, PsFile};
use super::scan;

/// Decoded data at most.
const MAX_OUTPUT: usize = 256 * 1024 * 1024;

/// Plain text of an `eexec` section (binary or hexadecimal), and how much
/// of `data` it took: up to the zeros that close it.
pub(super) fn eexec(data: &[u8]) -> (Vec<u8>, usize) {
    // The section ends where 64 zero digits begin (the trailer before
    // `cleartomark`).
    let mut end = data.len();
    let mut run = 0usize;
    let mut run_start = 0;
    for (i, &b) in data.iter().enumerate() {
        if b == b'0' {
            if run == 0 {
                run_start = i;
            }
            run += 1;
            if run >= 64 {
                end = run_start;
                break;
            }
        } else if !b.is_ascii_whitespace() {
            run = 0;
        }
    }
    let body = &data[..end];
    let start = body
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    let hex = body.len() >= start + 4 && body[start..start + 4].iter().all(u8::is_ascii_hexdigit);
    let cipher: Vec<u8> = if hex {
        let digits: Vec<u8> = body
            .iter()
            .filter_map(|&b| (b as char).to_digit(16).map(|d| d as u8))
            .collect();
        digits
            .chunks(2)
            .map(|p| p[0] << 4 | p.get(1).copied().unwrap_or(0))
            .collect()
    } else {
        body[start..].to_vec()
    };
    let mut r: u16 = 55665;
    let mut plain = Vec::with_capacity(cipher.len());
    for c in cipher {
        plain.push(c ^ (r >> 8) as u8);
        r = (u16::from(c).wrapping_add(r))
            .wrapping_mul(52845)
            .wrapping_add(22719);
    }
    (plain.split_off(4.min(plain.len())), end)
}

pub(super) fn filter(it: &mut Interp) -> R {
    let name = match it.pop()? {
        Obj::Name(n, _) => n,
        _ => return err("typecheck"),
    };
    // Optional parameters (a dictionary, or SubFileDecode's count and
    // string).
    let mut params = PsDict::new();
    let mut sub: Option<(i64, Vec<u8>)> = None;
    if &*name == "SubFileDecode" {
        let eod = it.pop_string()?.bytes();
        let count = it.pop_int()?;
        sub = Some((count, eod));
    } else if let Some(Obj::Dict(_)) = it.ostack.last() {
        // A dictionary under the source? The source is on top, so a
        // dictionary on top means parameters were given.
        if let Obj::Dict(d) = it.pop()? {
            params = d;
        }
    }
    let src = it.pop()?;
    let (raw, file): (Vec<u8>, Option<PsFile>) = match &src {
        Obj::File(f) => {
            let st = f.0.borrow();
            (
                st.data[st.pos.min(st.data.len())..].to_vec(),
                Some(f.clone()),
            )
        }
        Obj::Str(s, _) => (s.bytes(), None),
        Obj::Array(..) => {
            // A procedure: called until it returns an empty string.
            let mut data = Vec::new();
            for _ in 0..100_000 {
                it.call(src.clone())?;
                let s = it.pop_string()?.bytes();
                if s.is_empty() || data.len() > MAX_OUTPUT {
                    break;
                }
                data.extend_from_slice(&s);
            }
            (data, None)
        }
        _ => return err("typecheck"),
    };
    let (out, used) = match &*name {
        "ASCIIHexDecode" => {
            let end = raw
                .iter()
                .position(|&b| b == b'>')
                .map_or(raw.len(), |p| p + 1);
            let digits: Vec<u8> = raw[..end]
                .iter()
                .filter_map(|&b| (b as char).to_digit(16).map(|d| d as u8))
                .collect();
            (
                digits
                    .chunks(2)
                    .map(|p| p[0] << 4 | p.get(1).copied().unwrap_or(0))
                    .collect(),
                end,
            )
        }
        "ASCII85Decode" => scan::ascii85_until_end(&raw),
        "RunLengthDecode" => run_length(&raw),
        "LZWDecode" => lzw(&raw),
        "FlateDecode" => {
            let mut d = flate2::read::ZlibDecoder::new(&raw[..]);
            let mut out = Vec::new();
            let _ = (&mut d).take(MAX_OUTPUT as u64).read_to_end(&mut out);
            let used = d.total_in() as usize;
            (out, used)
        }
        "SubFileDecode" => {
            let (count, eod) = sub.unwrap_or((0, Vec::new()));
            if eod.is_empty() {
                let n = if count > 0 {
                    (count as usize).min(raw.len())
                } else {
                    raw.len()
                };
                (raw[..n].to_vec(), n)
            } else {
                let mut found = 0;
                let mut i = 0;
                let mut end = raw.len();
                while i + eod.len() <= raw.len() {
                    if raw[i..i + eod.len()] == eod[..] {
                        if found == count {
                            end = i;
                            break;
                        }
                        found += 1;
                        i += eod.len();
                    } else {
                        i += 1;
                    }
                }
                (raw[..end].to_vec(), (end + eod.len()).min(raw.len()))
            }
        }
        "DCTDecode" => {
            // Kept encoded (decoded by `image`): up to the JPEG's end.
            let end = raw
                .windows(2)
                .position(|w| w == [0xFF, 0xD9])
                .map_or(raw.len(), |p| p + 2);
            (raw[..end].to_vec(), end)
        }
        "NullEncode" | "NullDecode" => (raw.clone(), raw.len()),
        _ => return err("undefined"),
    };
    let _ = params;
    it.alloc(out.len())?;
    if let Some(f) = file {
        let mut st = f.0.borrow_mut();
        st.pos = (st.pos + used).min(st.data.len());
    }
    it.push(Obj::File(PsFile::new(Rc::new(out), 0)))
}

fn run_length(data: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() && out.len() < MAX_OUTPUT {
        let n = data[i] as usize;
        i += 1;
        if n == 128 {
            break;
        }
        if n < 128 {
            let end = (i + n + 1).min(data.len());
            out.extend_from_slice(&data[i..end]);
            i = end;
        } else if let Some(&b) = data.get(i) {
            out.extend(std::iter::repeat_n(b, 257 - n));
            i += 1;
        }
    }
    (out, i)
}

fn lzw(data: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut table: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
    table.push(Vec::new());
    table.push(Vec::new());
    let (mut acc, mut nbits, mut width) = (0u32, 0u32, 9u32);
    let mut prev: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        acc = (acc << 8) | u32::from(b);
        nbits += 8;
        while nbits >= width {
            let code = ((acc >> (nbits - width)) & ((1 << width) - 1)) as usize;
            nbits -= width;
            if code == 256 {
                table.truncate(258);
                width = 9;
                prev = None;
                continue;
            }
            if code == 257 {
                return (out, i + 1);
            }
            let entry = if code < table.len() {
                table[code].clone()
            } else if let Some(p) = prev.filter(|_| code == table.len()) {
                let mut e = table[p].clone();
                e.push(table[p][0]);
                e
            } else {
                return (out, i + 1);
            };
            out.extend_from_slice(&entry);
            if out.len() > MAX_OUTPUT {
                return (out, i + 1);
            }
            if let Some(p) = prev {
                if table.len() < 4096 {
                    let mut e = table[p].clone();
                    e.push(entry[0]);
                    table.push(e);
                }
            }
            prev = Some(code);
            let next = table.len() + 1;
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
    (out, data.len())
}
