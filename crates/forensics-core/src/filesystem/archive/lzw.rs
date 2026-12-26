//! Unix `compress` (`.Z`) -- adaptive LZW, hand-written after the classic
//! `ncompress` decoder's behaviour: 9- to `maxbits`-bit codes, LSB first;
//! in block mode code 256 clears the table; and the format's one quirk --
//! codes are written in groups of eight, so whenever the code width grows
//! (or the table is cleared) the reader skips the rest of the current group
//! of eight codes at the *old* width, counted since the last such change.

use std::io::{self, Read};

const CLEAR: usize = 256;
const MAX_BITS: u32 = 16;

pub struct ZReader<R: Read> {
    input: R,
    /// Bits read but not yet consumed (LSB first), and how many.
    bits: u64,
    nbits: u32,
    /// Codes read at the current width since it last changed.
    codes: u64,
    max_bits: u32,
    block_mode: bool,
    n_bits: u32,
    max_code: usize,
    free_ent: usize,
    old_code: Option<usize>,
    fin_char: u8,
    prefix: Vec<u16>,
    suffix: Vec<u8>,
    /// Decoded bytes not handed out yet.
    out: Vec<u8>,
    out_at: usize,
    done: bool,
}

impl<R: Read> ZReader<R> {
    pub fn new(mut input: R) -> io::Result<Self> {
        let mut h = [0u8; 3];
        input.read_exact(&mut h)?;
        if h[0] != 0x1f || h[1] != 0x9d {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not a .Z file"));
        }
        let max_bits = (h[2] & 0x1f) as u32;
        if !(9..=MAX_BITS).contains(&max_bits) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad .Z code width",
            ));
        }
        let size = 1usize << max_bits;
        let block_mode = h[2] & 0x80 != 0;
        Ok(Self {
            input,
            bits: 0,
            nbits: 0,
            codes: 0,
            max_bits,
            block_mode,
            n_bits: 9,
            max_code: (1 << 9) - 1,
            free_ent: if block_mode { 257 } else { 256 },
            old_code: None,
            fin_char: 0,
            prefix: vec![0; size],
            suffix: (0..size).map(|i| i as u8).collect(),
            out: Vec::new(),
            out_at: 0,
            done: false,
        })
    }

    /// The next `n` bits, or `None` at the end of the input.
    fn take(&mut self, n: u32) -> io::Result<Option<usize>> {
        while self.nbits < n {
            let mut b = [0u8; 1];
            if self.input.read(&mut b)? == 0 {
                return Ok(None);
            }
            self.bits |= (b[0] as u64) << self.nbits;
            self.nbits += 8;
        }
        let v = (self.bits & ((1u64 << n) - 1)) as usize;
        self.bits >>= n;
        self.nbits -= n;
        Ok(Some(v))
    }

    /// Skips the rest of the current group of eight codes at the current
    /// width, before that width changes.
    fn align(&mut self) -> io::Result<()> {
        let rest = (8 - self.codes % 8) % 8;
        for _ in 0..rest {
            if self.take(self.n_bits)?.is_none() {
                break;
            }
        }
        self.codes = 0;
        Ok(())
    }

    /// Decodes the next code into `out`; `false` at the end of the data.
    fn step(&mut self) -> io::Result<bool> {
        if self.free_ent > self.max_code && self.n_bits < self.max_bits {
            self.align()?;
            self.n_bits += 1;
            self.max_code = (1 << self.n_bits) - 1;
        }
        let Some(code) = self.take(self.n_bits)? else {
            return Ok(false);
        };
        self.codes += 1;
        if code == CLEAR && self.block_mode {
            self.align()?;
            self.n_bits = 9;
            self.max_code = (1 << 9) - 1;
            self.free_ent = 256; // the next addition lands on the unused 256
            return Ok(true);
        }
        let Some(old) = self.old_code else {
            if code > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bad first .Z code",
                ));
            }
            self.fin_char = code as u8;
            self.old_code = Some(code);
            self.out.push(code as u8);
            return Ok(true);
        };
        let start = self.out.len();
        let mut c = code;
        if c >= self.free_ent {
            if c > self.free_ent {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt .Z data",
                ));
            }
            self.out.push(self.fin_char);
            c = old;
        }
        let mut guard = 0usize;
        while c >= 256 {
            self.out.push(self.suffix[c]);
            c = self.prefix[c] as usize;
            guard += 1;
            if guard > self.prefix.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt .Z data",
                ));
            }
        }
        self.fin_char = c as u8;
        self.out.push(self.fin_char);
        self.out[start..].reverse();
        if self.free_ent < self.prefix.len() {
            self.prefix[self.free_ent] = old as u16;
            self.suffix[self.free_ent] = self.fin_char;
            self.free_ent += 1;
        }
        self.old_code = Some(code);
        Ok(true)
    }
}

impl<R: Read> Read for ZReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.out_at >= self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.out.clear();
            self.out_at = 0;
            while self.out.len() < 64 * 1024 {
                if !self.step()? {
                    self.done = true;
                    break;
                }
            }
        }
        let n = buf.len().min(self.out.len() - self.out_at);
        buf[..n].copy_from_slice(&self.out[self.out_at..self.out_at + n]);
        self.out_at += n;
        Ok(n)
    }
}
