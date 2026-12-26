//! Lossless JPEG (ITU-T T.81, process 14: SOF3), the compression of Canon
//! CR2 and of most compressed DNGs: Huffman-coded differences against one
//! of seven predictors, components interleaved sample by sample.

use super::{bad, Result};

/// A Huffman table: `(code length, code) -> symbol`, as lookup arrays.
#[derive(Clone, Default)]
struct Huffman {
    /// For each length 1..=16: first code, number of codes, index of its
    /// first symbol.
    first: [i32; 17],
    count: [i32; 17],
    index: [i32; 17],
    symbols: Vec<u8>,
}

impl Huffman {
    fn new(counts: &[u8], symbols: &[u8]) -> Self {
        let mut h = Huffman {
            symbols: symbols.to_vec(),
            ..Default::default()
        };
        let (mut code, mut k) = (0i32, 0i32);
        for len in 1..=16 {
            h.first[len] = code;
            h.count[len] = i32::from(counts[len - 1]);
            h.index[len] = k;
            code += h.count[len];
            k += h.count[len];
            code <<= 1;
        }
        h
    }
}

/// The frame of a lossless JPEG stream.
#[derive(Debug, Clone, Copy)]
pub(super) struct Frame {
    pub precision: u32,
    pub height: usize,
    pub width: usize,
    pub components: usize,
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
    /// A marker (other than a stuffed FF00) was reached: zeros from here.
    marker: bool,
    /// The data ended without a marker: the stream was cut short.
    ended: bool,
}

impl BitReader<'_> {
    fn fill(&mut self) {
        while self.bits <= 56 {
            let mut byte = 0u8;
            if !self.marker {
                match self.data.get(self.pos) {
                    Some(&0xFF) => {
                        if self.data.get(self.pos + 1) == Some(&0) {
                            byte = 0xFF;
                            self.pos += 2;
                        } else {
                            self.marker = true;
                        }
                    }
                    Some(&b) => {
                        byte = b;
                        self.pos += 1;
                    }
                    None => {
                        self.marker = true;
                        self.ended = true;
                    }
                }
            }
            self.buf |= u64::from(byte) << (56 - self.bits);
            self.bits += 8;
        }
    }

    fn bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.fill();
        let v = (self.buf >> (64 - n)) as u32;
        self.buf <<= n;
        self.bits -= n;
        v
    }

    fn decode(&mut self, h: &Huffman) -> Result<u32> {
        let mut code = 0i32;
        for len in 1..=16 {
            code = (code << 1) | self.bits(1) as i32;
            if code - h.first[len] < h.count[len] {
                let i = (h.index[len] + code - h.first[len]) as usize;
                return h
                    .symbols
                    .get(i)
                    .map(|&s| u32::from(s))
                    .ok_or_else(|| bad("table de Huffman invalide"));
            }
        }
        Err(bad("code de Huffman invalide"))
    }

    /// Skips to the restart marker the stream is at.
    fn restart(&mut self) {
        self.buf = 0;
        self.bits = 0;
        self.marker = false;
        while self.pos + 1 < self.data.len() {
            if self.data[self.pos] == 0xFF && (0xD0..=0xD7).contains(&self.data[self.pos + 1]) {
                self.pos += 2;
                return;
            }
            self.pos += 1;
        }
    }
}

/// Decodes a lossless JPEG stream: its frame, and every sample, row by
/// row, components interleaved (`width * components` per row). A stream
/// cut short decodes as far as it goes (the rest is zero) -- `Ok` with
/// `complete == false`.
pub(super) fn decode(data: &[u8]) -> Result<(Frame, Vec<u16>, bool)> {
    let mut tables: [Option<Huffman>; 4] = Default::default();
    let mut frame = None;
    let mut restart_interval = 0usize;
    let mut at = 2;
    if data.get(..2) != Some(&[0xFF, 0xD8]) {
        return Err(bad("JPEG sans perte : début absent"));
    }
    loop {
        // Next marker.
        while data.get(at).is_some_and(|&b| b != 0xFF) {
            at += 1;
        }
        while data.get(at + 1) == Some(&0xFF) {
            at += 1;
        }
        let marker = *data
            .get(at + 1)
            .ok_or_else(|| bad("JPEG sans perte : marqueur absent"))?;
        let len = data
            .get(at + 2..at + 4)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
            .ok_or_else(|| bad("JPEG sans perte tronqué"))?;
        let body = data
            .get(at + 4..at + 2 + len)
            .ok_or_else(|| bad("JPEG sans perte tronqué"))?;
        match marker {
            0xC4 => {
                let mut p = 0;
                while p + 17 <= body.len() {
                    let id = usize::from(body[p] & 3);
                    let counts = &body[p + 1..p + 17];
                    let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
                    let symbols = body
                        .get(p + 17..p + 17 + total)
                        .ok_or_else(|| bad("table de Huffman tronquée"))?;
                    tables[id] = Some(Huffman::new(counts, symbols));
                    p += 17 + total;
                }
            }
            0xC3 => {
                if body.len() < 6 {
                    return Err(bad("en-tête JPEG sans perte invalide"));
                }
                let f = Frame {
                    precision: u32::from(body[0]),
                    height: usize::from(u16::from_be_bytes([body[1], body[2]])),
                    width: usize::from(u16::from_be_bytes([body[3], body[4]])),
                    components: usize::from(body[5]),
                };
                if f.components == 0 || f.components > 4 || f.precision < 2 || f.precision > 16 {
                    return Err(bad("en-tête JPEG sans perte invalide"));
                }
                frame = Some(f);
            }
            0xC0..=0xCF if marker != 0xC4 && marker != 0xC8 && marker != 0xCC => {
                return Err(bad("JPEG avec perte là où un JPEG sans perte est attendu"));
            }
            0xDD => {
                restart_interval = usize::from(u16::from_be_bytes([
                    body[0],
                    body.get(1).copied().unwrap_or(0),
                ]));
            }
            0xDA => {
                let f = frame.ok_or_else(|| bad("JPEG sans perte sans en-tête de trame"))?;
                let n = usize::from(*body.first().unwrap_or(&0));
                let mut table_of = Vec::new();
                for i in 0..n.min(4) {
                    let t = usize::from(body.get(2 + i * 2).copied().unwrap_or(0) >> 4) & 3;
                    table_of.push(
                        tables[t]
                            .clone()
                            .ok_or_else(|| bad("table de Huffman absente"))?,
                    );
                }
                if table_of.len() != f.components {
                    return Err(bad("composantes JPEG sans perte incohérentes"));
                }
                let predictor = u32::from(body.get(1 + n * 2).copied().unwrap_or(1));
                let point = u32::from(body.get(3 + n * 2).copied().unwrap_or(0) & 15);
                let (out, complete) = scan(
                    &data[at + 2 + len..],
                    f,
                    &table_of,
                    predictor,
                    point,
                    restart_interval,
                )?;
                return Ok((f, out, complete));
            }
            0xD9 => return Err(bad("JPEG sans perte sans données")),
            _ => {}
        }
        at += 2 + len;
    }
}

fn scan(
    data: &[u8],
    f: Frame,
    tables: &[Huffman],
    predictor: u32,
    point: u32,
    restart_interval: usize,
) -> Result<(Vec<u16>, bool)> {
    let row = f.width * f.components;
    let total = row
        .checked_mul(f.height)
        .filter(|&t| t <= 1 << 30)
        .ok_or_else(|| bad("JPEG sans perte trop grand"))?;
    let mut out = vec![0u16; total];
    let mut r = BitReader {
        data,
        pos: 0,
        buf: 0,
        bits: 0,
        marker: false,
        ended: false,
    };
    let initial = 1i32 << (f.precision - point - 1);
    let mask = (1i32 << f.precision) - 1;
    let mut until_restart = restart_interval;
    let mut fresh = true; // first row since the start or a restart
    for y in 0..f.height {
        for x in 0..f.width {
            if restart_interval > 0 && until_restart == 0 {
                r.restart();
                until_restart = restart_interval;
                fresh = true;
            }
            for (c, table) in tables.iter().enumerate().take(f.components) {
                let i = y * row + x * f.components + c;
                // A code no table has: damaged data -- what's decoded stays.
                let Ok(len) = r.decode(table) else {
                    return Ok((out, false));
                };
                let diff = match len {
                    0 => 0,
                    16 => 32768,
                    l => {
                        let v = r.bits(l) as i32;
                        if v < 1 << (l - 1) {
                            v - (1 << l) + 1
                        } else {
                            v
                        }
                    }
                };
                let left = |out: &[u16]| i32::from(out[i - f.components]);
                let above = |out: &[u16]| i32::from(out[i - row]);
                let corner = |out: &[u16]| i32::from(out[i - row - f.components]);
                let pred = if fresh && x == 0 && (y == 0 || restart_interval > 0) {
                    initial
                } else if fresh || y == 0 {
                    if x == 0 {
                        above(&out)
                    } else {
                        left(&out)
                    }
                } else if x == 0 {
                    above(&out)
                } else {
                    match predictor {
                        1 => left(&out),
                        2 => above(&out),
                        3 => corner(&out),
                        4 => left(&out) + above(&out) - corner(&out),
                        5 => left(&out) + ((above(&out) - corner(&out)) >> 1),
                        6 => above(&out) + ((left(&out) - corner(&out)) >> 1),
                        7 => (left(&out) + above(&out)) >> 1,
                        _ => left(&out),
                    }
                };
                out[i] = ((pred + diff) & mask) as u16;
            }
            if restart_interval > 0 {
                until_restart -= 1;
            }
            if x == f.width - 1 {
                fresh = false;
            }
        }
    }
    Ok((out, !r.ended))
}
