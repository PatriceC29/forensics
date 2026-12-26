//! Fujifilm's compressed RAF data (lossless, and the "compressed" lossy
//! mode): a 16-byte header ("IS", sizes, bit depth, Bayer or X-Trans), then
//! the sensor cut into vertical blocks of 768 columns coded independently,
//! six rows at a time. Each color's samples are predicted from their
//! neighbors on the rows above, the prediction error coded with an
//! adaptive Golomb-Rice code chosen by the quantized local gradient (the
//! lossy mode also quantizes the error, with a step given per six rows).
//! Written from the format's documented reverse engineering (LibRaw's
//! `fuji_compressed.cpp` description of it); verified sample-exact against
//! LibRaw.

use super::bits::BitPump;
use super::{bad, Cfa, Result, Sensor};

/// Line buffers: two rows above plus the six rows' worth for each color
/// (red and blue every other row, green every row).
const R0: usize = 0;
const R2: usize = 2;
const R3: usize = 3;
const R4: usize = 4;
const G0: usize = 5;
const G2: usize = 7;
const G3: usize = 8;
const G4: usize = 9;
const G5: usize = 10;
const G6: usize = 11;
const G7: usize = 12;
const B0: usize = 13;
const B2: usize = 15;
const B3: usize = 16;
const B4: usize = 17;
const LINES: usize = 18;

const MIN_VALUE: i32 = 0x40;

/// The data's own header.
pub(super) struct Header {
    lossless: bool,
    xtrans: bool,
    bits: u32,
    pub width: usize,
    pub height: usize,
    block_width: usize,
    blocks: usize,
    lines: usize,
}

impl Header {
    /// The header at the start of `data`, if it is one this decoder reads.
    pub(super) fn parse(d: &[u8]) -> Option<Header> {
        let be = |at: usize| {
            d.get(at..at + 2)
                .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        };
        if be(0)? != 0x4953 {
            return None;
        }
        let (lossless, raw_type, bits) = (*d.get(2)?, *d.get(3)?, u32::from(*d.get(4)?));
        let (height, rounded, width, block) = (be(5)?, be(7)?, be(9)?, be(11)?);
        let (blocks, lines) = (usize::from(*d.get(13)?), be(14)?);
        let ok = lossless <= 1
            && (6..=0x4002).contains(&height)
            && height % 6 == 0
            && block == 0x300
            && (0x300..=0x4200).contains(&width)
            && width % 24 == 0
            && rounded <= 0x4200
            && rounded >= block
            && rounded % block == 0
            && rounded - width < block
            && (1..=0x10).contains(&blocks)
            && blocks == rounded / block
            && (1..=0xAAB).contains(&lines)
            && lines == height / 6
            && matches!(bits, 12 | 14 | 16)
            && matches!(raw_type, 0 | 16);
        ok.then_some(Header {
            lossless: lossless == 1,
            xtrans: raw_type == 16,
            bits,
            width,
            height,
            block_width: block,
            blocks,
            lines,
        })
    }
}

/// One quantization table: gradients to classes.
#[derive(Clone, Default)]
struct QTable {
    table: Vec<i8>,
    q_base: i32,
    max_grad: i32,
    grad_mult: i32,
    total_values: i32,
    raw_bits: u32,
}

fn log2ceil(mut v: i32) -> u32 {
    let mut r = 0;
    if v > 0 {
        v -= 1;
        loop {
            r += 1;
            v >>= 1;
            if v == 0 {
                break;
            }
        }
    }
    r
}

/// Classes -4..=4 of every difference -max..=max, by the thresholds `qp`.
fn qlut(qp: [i32; 5]) -> Vec<i8> {
    (-qp[4]..=qp[4])
        .map(|v| {
            if v <= -qp[3] {
                -4
            } else if v <= -qp[2] {
                -3
            } else if v <= -qp[1] {
                -2
            } else if v < -qp[0] {
                -1
            } else if v <= qp[0] {
                0
            } else if v < qp[1] {
                1
            } else if v < qp[2] {
                2
            } else if v < qp[3] {
                3
            } else {
                4
            }
        })
        .collect()
}

/// The main table for step `q_base`; also the code length limit.
fn main_table(max: i32, q_base: i32) -> (QTable, i32) {
    let mut qp = [
        q_base,
        3 * q_base + 0x12,
        5 * q_base + 0x43,
        7 * q_base + 0x114,
        max,
    ];
    if qp[1] > max || qp[1] < q_base + 1 {
        qp[1] = q_base + 1;
    }
    if qp[2] < qp[1] || qp[2] > max {
        qp[2] = qp[1];
    }
    if qp[3] < qp[2] || qp[3] > max {
        qp[3] = qp[2];
    }
    let total_values = (qp[4] + 2 * q_base) / (2 * q_base + 1) + 1;
    let t = QTable {
        table: qlut(qp),
        q_base,
        max_grad: 0,
        grad_mult: 9,
        total_values,
        raw_bits: log2ceil(total_values),
    };
    (t, 4 * log2ceil(qp[4] + 1) as i32)
}

/// The lossy mode's three fixed tables for small gradients.
fn small_tables(max: i32) -> [QTable; 3] {
    let make = |q_base: i32, max_grad: i32, divisor: i32, t: [i32; 3]| {
        let q1 = if max >= t[0] { t[0] } else { q_base + 1 };
        let q2 = if max >= t[1] { t[1] } else { q1 };
        let q3 = if max >= t[2] { t[2] } else { q2 };
        let total_values = (max + divisor - 1) / divisor + 1;
        QTable {
            table: qlut([q_base, q1, q2, q3, max]),
            q_base,
            max_grad,
            grad_mult: 3,
            total_values,
            raw_bits: log2ceil(total_values),
        }
    };
    [
        make(0, 5, 1, [0x12, 0x43, 0x114]),
        make(1, 6, 3, [0x15, 0x48, 0x11B]),
        make(2, 7, 5, [0x18, 0x4D, 0x122]),
    ]
}

/// Adaptive code statistics, per gradient class.
#[derive(Clone, Copy)]
struct Grad {
    sum: i32,
    count: i32,
}

#[derive(Clone)]
struct Grads {
    main: [Grad; 41],
    small: [[Grad; 5]; 3],
}

impl Grads {
    fn new(main: &QTable, small: &[QTable; 3]) -> Self {
        let init = |t: &QTable| Grad {
            sum: 2.max((t.total_values + 0x20) >> 6),
            count: 1,
        };
        Grads {
            main: [init(main); 41],
            small: std::array::from_fn(|k| [init(&small[k]); 5]),
        }
    }
}

/// One block's decoder.
struct Block<'a> {
    bits: BitPump<'a>,
    width: usize,
    max: i32,
    max_bits: i32,
    main: QTable,
    small: [QTable; 3],
    even: [Grads; 3],
    odd: [Grads; 3],
    buf: Vec<u16>,
    errors: bool,
}

#[derive(Clone, Copy)]
enum Even {
    Sample,
    Interpolate,
}

impl Block<'_> {
    fn at(&self, i: isize) -> i32 {
        usize::try_from(i)
            .ok()
            .and_then(|i| self.buf.get(i))
            .map_or(0, |&v| i32::from(v))
    }

    /// Index of sample `pos` of line `line`.
    fn cur(&self, line: usize, pos: usize) -> isize {
        (line * (self.width + 2) + 1 + pos) as isize
    }

    fn store(&mut self, i: isize, v: i32) {
        if let Some(x) = usize::try_from(i).ok().and_then(|i| self.buf.get_mut(i)) {
            *x = v.clamp(0, self.max) as u16;
        }
    }

    /// The quantization table and statistics for this neighborhood.
    fn choose(&self, d1: i32, d2: i32) -> Option<usize> {
        (1..4)
            .take_while(|&i| self.main.q_base >= i as i32)
            .find(|&i| d1 + d2 <= self.small[i - 1].max_grad)
    }

    fn code(&mut self, odd: bool, set: usize, small: Option<usize>, grad: i32) -> (i32, i32) {
        let t = small.map_or(&self.main, |i| &self.small[i - 1]);
        let (raw_bits, total, q_base) = (t.raw_bits, t.total_values, t.q_base);
        let g = grad.unsigned_abs() as usize;
        let stats = if odd {
            &mut self.odd[set]
        } else {
            &mut self.even[set]
        };
        let entry = match small {
            Some(i) => stats.small[i - 1].get_mut(g),
            None => stats.main.get_mut(g),
        };
        let Some(entry) = entry else {
            self.errors = true;
            return (0, 2 * q_base + 1);
        };
        let zeros = self.bits.zeros() as i32;
        let mut code = if zeros < self.max_bits - raw_bits as i32 - 1 {
            let mut d = 0u32;
            if entry.count < entry.sum {
                while d <= 14 {
                    d += 1;
                    if (entry.count << d) >= entry.sum {
                        break;
                    }
                }
            }
            self.bits.get(d) as i32 + (zeros << d)
        } else {
            self.bits.get(raw_bits) as i32 + 1
        };
        if code < 0 || code >= total {
            self.errors = true;
        }
        code = if code & 1 == 1 {
            -1 - code / 2
        } else {
            code / 2
        };
        entry.sum = entry.sum.saturating_add(code.abs());
        if entry.count == MIN_VALUE {
            entry.sum >>= 1;
            entry.count >>= 1;
        }
        entry.count += 1;
        (code, 2 * q_base + 1)
    }

    fn wrap(&self, v: i32, small: Option<usize>) -> i32 {
        let t = small.map_or(&self.main, |i| &self.small[i - 1]);
        let step = 2 * t.q_base + 1;
        if v < -t.q_base {
            v + t.total_values * step
        } else if v > t.q_base + self.max {
            v - t.total_values * step
        } else {
            v
        }
    }

    fn gradient(&self, small: Option<usize>, a: i32, b: i32) -> i32 {
        let t = small.map_or(&self.main, |i| &self.small[i - 1]);
        let q = |v: i32| i32::from(t.table.get((self.max + v) as usize).copied().unwrap_or(0));
        t.grad_mult * q(a) + q(b)
    }

    fn sample_even(&mut self, line: usize, pos: usize, set: usize) {
        let w = self.width as isize;
        let c = self.cur(line, pos);
        let (rb, rc, rd, rf) = (
            self.at(c - 2 - w),
            self.at(c - 3 - w),
            self.at(c - 1 - w),
            self.at(c - 4 - 2 * w),
        );
        let (dcb, dfb, ddb) = ((rc - rb).abs(), (rf - rb).abs(), (rd - rb).abs());
        let small = self.choose(dfb, dcb);
        let grad = self.gradient(small, rb - rf, rc - rb);
        let interp = if dcb > dfb && dcb > ddb {
            rf + rd + 2 * rb
        } else if ddb > dcb && ddb > dfb {
            rf + rc + 2 * rb
        } else {
            rd + rc + 2 * rb
        };
        let (code, step) = self.code(false, set, small, grad);
        let v = if grad < 0 {
            (interp >> 2) - code * step
        } else {
            (interp >> 2) + code * step
        };
        let v = self.wrap(v, small);
        self.store(c, v.max(0));
    }

    fn sample_odd(&mut self, line: usize, pos: usize, set: usize) {
        let w = self.width as isize;
        let c = self.cur(line, pos);
        let (ra, rb, rc, rd, rg) = (
            self.at(c - 1),
            self.at(c - 2 - w),
            self.at(c - 3 - w),
            self.at(c - 1 - w),
            self.at(c + 1),
        );
        let small = self.choose((rb - rc).abs(), (rc - ra).abs());
        let grad = self.gradient(small, rb - rc, rc - ra);
        let interp = if (rb > rc && rb > rd) || (rb < rc && rb < rd) {
            (rg + ra + 2 * rb) >> 2
        } else {
            (ra + rg) >> 1
        };
        let (code, step) = self.code(true, set, small, grad);
        let v = if grad < 0 {
            interp - code * step
        } else {
            interp + code * step
        };
        let v = self.wrap(v, small);
        self.store(c, v.max(0));
    }

    fn interpolate_even(&mut self, line: usize, pos: usize) {
        let w = self.width as isize;
        let c = self.cur(line, pos);
        let (rb, rc, rd, rf) = (
            self.at(c - 2 - w),
            self.at(c - 3 - w),
            self.at(c - 1 - w),
            self.at(c - 4 - 2 * w),
        );
        let (dcb, dfb, ddb) = ((rc - rb).abs(), (rf - rb).abs(), (rd - rb).abs());
        let v = if dcb > dfb && dcb > ddb {
            (rf + rd + 2 * rb) >> 2
        } else if ddb > dcb && ddb > dfb {
            (rf + rc + 2 * rb) >> 2
        } else {
            (rd + rc + 2 * rb) >> 2
        };
        self.store(c, v);
    }

    /// Two lines decoded together: even positions first, the odd ones
    /// trailing behind (they need the even ones on both sides).
    fn pass(&mut self, a: usize, b: usize, ops: impl Fn(usize) -> (Even, Even), set: usize) {
        let w = self.width;
        let (mut e, mut o) = (0usize, 1usize);
        while e < w || o < w {
            if e < w {
                let (oa, ob) = ops(e);
                for (line, op) in [(a, oa), (b, ob)] {
                    match op {
                        Even::Sample => self.sample_even(line, e, set),
                        Even::Interpolate => self.interpolate_even(line, e),
                    }
                }
                e += 2;
            }
            if e > 8 {
                self.sample_odd(a, o, set);
                self.sample_odd(b, o, set);
                o += 2;
            }
        }
    }

    /// Each line from `start` to `end` borrows its edges from the one above.
    fn extend(&mut self, start: usize, end: usize) {
        let w2 = self.width + 2;
        for i in start..=end {
            self.buf[i * w2] = self.buf[(i - 1) * w2 + 1];
            self.buf[i * w2 + w2 - 1] = self.buf[(i - 1) * w2 + w2 - 2];
        }
    }

    fn six_rows(&mut self, xtrans: bool) {
        use Even::{Interpolate as I, Sample as S};
        let pick = |cond: bool| if cond { S } else { I };
        let red = |s: &mut Self| s.extend(R2, R4);
        let green = |s: &mut Self| s.extend(G2, G7);
        let blue = |s: &mut Self| s.extend(B2, B4);
        if xtrans {
            self.pass(R2, G2, |_| (I, S), 0);
            red(self);
            green(self);
            self.pass(G3, B2, |_| (S, I), 1);
            green(self);
            blue(self);
            self.pass(R3, G4, |p| (pick(p & 3 != 0), I), 2);
            red(self);
            green(self);
            self.pass(G5, B3, |p| (S, pick(p & 3 != 2)), 0);
            green(self);
            blue(self);
            self.pass(R4, G6, |p| (pick(p & 3 != 2), S), 1);
            red(self);
            green(self);
            self.pass(G7, B4, |p| (I, pick(p & 3 != 0)), 2);
        } else {
            for (i, (a, b)) in [(R2, G2), (G3, B2), (R3, G4), (G5, B3), (R4, G6), (G7, B4)]
                .into_iter()
                .enumerate()
            {
                self.pass(a, b, |_| (S, S), i % 3);
                if i + 1 < 6 {
                    if i % 2 == 0 {
                        red(self);
                        green(self);
                    } else {
                        green(self);
                        blue(self);
                    }
                }
            }
        }
        green(self);
        blue(self);
    }

    /// The decoded lines become the next ones' context; the rest restarts.
    fn advance(&mut self) {
        let w2 = self.width + 2;
        for (to, from) in [
            (R0, R3),
            (R0 + 1, R4),
            (G0, G6),
            (G0 + 1, G7),
            (B0, B3),
            (B0 + 1, B4),
        ] {
            self.buf.copy_within(from * w2..(from + 1) * w2, to * w2);
        }
        for (first, n) in [(R2, 3), (G2, 6), (B2, 3)] {
            self.buf[first * w2..(first + n) * w2].fill(0);
            self.buf[first * w2] = self.buf[(first - 1) * w2 + 1];
            self.buf[first * w2 + w2 - 1] = self.buf[(first - 1) * w2 + w2 - 2];
        }
    }
}

/// Decodes the compressed data (header included) into `s` (the header's
/// size); `cfa` places each color's samples.
pub(super) fn decode(h: &Header, data: &[u8], s: &mut Sensor) -> Result<()> {
    let max = (1i32 << h.bits) - 1;
    let lw = if h.xtrans {
        h.block_width * 2 / 3
    } else {
        h.block_width >> 1
    };
    let body = data.get(16..).ok_or_else(|| bad("RAF compressé tronqué"))?;
    let sizes: Vec<usize> = (0..h.blocks)
        .map(|b| {
            body.get(b * 4..b * 4 + 4)
                .map_or(0, |x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize)
        })
        .collect();
    let mut at = (4 * h.blocks + 0xF) & !0xF;
    let line_step = (h.lines + 0xF) & !0xF;
    let q_bases = if h.lossless {
        None
    } else {
        let q = body.get(at..).unwrap_or(&[]);
        at += h.blocks * line_step;
        Some(q)
    };
    let mut offsets = Vec::with_capacity(h.blocks);
    for &size in &sizes {
        offsets.push(at);
        at = at.saturating_add(size);
    }
    let (main, max_bits) = main_table(max, 0);
    let small = small_tables(max);
    let cfa = s.cfa.clone();
    let width = s.width;
    // Blocks are independent: one thread each, each returning its columns.
    let results: Vec<(Vec<u16>, bool)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..h.blocks)
            .map(|b| {
                let (main, small, cfa) = (main.clone(), small.clone(), cfa.clone());
                let src = body.get(offsets[b]..).unwrap_or(&[]);
                let src = &src[..sizes[b].min(src.len())];
                let truncated = src.len() < sizes[b];
                let qb = q_bases.map(|q| q.get(b * line_step..).unwrap_or(&[]));
                let block_cols = if b + 1 == h.blocks {
                    width.saturating_sub(h.block_width * b)
                } else {
                    h.block_width
                };
                scope.spawn(move || {
                    let grads = Grads::new(&main, &small);
                    let mut block = Block {
                        bits: BitPump::new(src),
                        width: lw,
                        max,
                        max_bits,
                        main,
                        small,
                        even: [grads.clone(), grads.clone(), grads.clone()],
                        odd: [grads.clone(), grads.clone(), grads],
                        buf: vec![0; LINES * (lw + 2)],
                        errors: false,
                    };
                    let mut out = vec![0u16; block_cols * h.height];
                    let mut q_base = -1;
                    for line in 0..h.lines {
                        if let Some(qb) = qb {
                            let q = i32::from(qb.get(line).copied().unwrap_or(0));
                            if line == 0 || q != q_base {
                                q_base = q;
                                let (t, mb) = main_table(max, q);
                                block.main = t;
                                block.max_bits = mb;
                                let g = Grads::new(&block.main, &block.small);
                                for k in 0..3 {
                                    block.even[k].main = g.main;
                                    block.odd[k].main = g.main;
                                }
                            }
                        }
                        block.six_rows(h.xtrans);
                        block.advance_out(&cfa, line, block_cols, &mut out);
                        block.advance();
                        if block.bits.exhausted {
                            return (out, true);
                        }
                    }
                    (out, truncated || block.errors)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|j| j.join().unwrap_or_else(|_| (Vec::new(), true)))
            .collect()
    });
    for (b, (cols, partial)) in results.into_iter().enumerate() {
        s.partial |= partial;
        let n = if b + 1 == h.blocks {
            width.saturating_sub(h.block_width * b)
        } else {
            h.block_width
        };
        if n == 0 {
            continue;
        }
        for (y, row) in cols.chunks(n).enumerate().take(h.height) {
            let start = y * width + h.block_width * b;
            if let Some(dst) = s.data.get_mut(start..start + row.len()) {
                dst.copy_from_slice(row);
            }
        }
    }
    Ok(())
}

impl Block<'_> {
    /// Copies the six decoded rows of `line` into the block's columns.
    fn advance_out(&self, cfa: &Cfa, line: usize, cols: usize, out: &mut [u16]) {
        let w2 = self.width + 2;
        for r in 0..6 {
            let row = line * 6 + r;
            for px in 0..cols {
                let (buf_line, index) = match cfa {
                    Cfa::XTrans(_) => {
                        let index = (((px * 2 / 3) & !1) | ((px % 3) & 1)) + ((px % 3) >> 1);
                        (Self::line_of(cfa.color(px, r), r), index)
                    }
                    _ => (Self::line_of(cfa.color(px, r), r), px >> 1),
                };
                let v = self
                    .buf
                    .get(buf_line * w2 + 1 + index)
                    .copied()
                    .unwrap_or(0);
                if let Some(o) = out.get_mut(row * cols + px) {
                    *o = v;
                }
            }
        }
    }

    fn line_of(color: u8, row: usize) -> usize {
        match color {
            0 => R2 + (row >> 1),
            2 => B2 + (row >> 1),
            _ => G2 + row,
        }
    }
}
