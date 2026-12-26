//! Bit readers shared by the RAW decoders: most significant bit first
//! (Nikon, Pentax, Sony, Olympus) with Huffman tables decoded through a
//! lookup on the next bits.

/// Reads bits most significant first; past the data, zeros (`exhausted`
/// then says the data was cut short).
pub(super) struct BitPump<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
    pub exhausted: bool,
}

impl<'a> BitPump<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
            exhausted: false,
        }
    }

    fn fill(&mut self) {
        while self.bits <= 56 {
            let byte = match self.data.get(self.pos) {
                Some(&b) => b,
                None => {
                    self.exhausted = true;
                    0
                }
            };
            self.pos += 1;
            self.buf |= u64::from(byte) << (56 - self.bits);
            self.bits += 8;
        }
    }

    pub(super) fn peek(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.fill();
        (self.buf >> (64 - n)) as u32
    }

    pub(super) fn skip(&mut self, n: u32) {
        if n == 0 {
            return;
        }
        self.fill();
        self.buf <<= n;
        self.bits -= n;
    }

    pub(super) fn get(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.skip(n);
        v
    }

    /// A Huffman symbol through `table`.
    pub(super) fn huff(&mut self, table: &Lookup) -> u32 {
        let entry = table.table[self.peek(table.bits) as usize];
        self.skip(u32::from(entry >> 8));
        u32::from(entry & 0xFF)
    }

    /// Counts zero bits up to the next one, which it consumes too (a
    /// unary code). Past the data, stops counting once exhausted.
    pub(super) fn zeros(&mut self) -> u32 {
        let mut n = 0;
        loop {
            self.fill();
            let lz = self.buf.leading_zeros().min(self.bits);
            if lz < self.bits {
                self.skip(lz + 1);
                return n + lz;
            }
            n += self.bits;
            self.buf = 0;
            self.bits = 0;
            if self.exhausted {
                return n;
            }
        }
    }
}

/// A Huffman decoding table: for every value of the next `bits` bits,
/// `(code length << 8) | symbol`.
pub(super) struct Lookup {
    pub bits: u32,
    pub table: Vec<u16>,
}

impl Lookup {
    /// From code counts per length (1..=16) and symbols, canonical codes
    /// (JPEG-style, as Nikon's and others' tables are written).
    pub(super) fn canonical(counts: &[u8; 16], symbols: &[u8]) -> Lookup {
        let bits = (1..=16).rev().find(|&l| counts[l - 1] > 0).unwrap_or(1) as u32;
        let mut table = vec![0u16; 1 << bits];
        let (mut code, mut k) = (0u32, 0usize);
        for len in 1..=bits {
            for _ in 0..counts[len as usize - 1] {
                let sym = u16::from(symbols.get(k).copied().unwrap_or(0));
                let shift = bits - len;
                let start = (code << shift) as usize;
                let end = ((code + 1) << shift) as usize;
                for e in table.iter_mut().take(end.min(1 << bits)).skip(start) {
                    *e = ((len as u16) << 8) | sym;
                }
                code += 1;
                k += 1;
            }
            code <<= 1;
        }
        // Codes the table doesn't define: length `bits`, symbol 0 (damaged
        // data decodes to something, never loops).
        for e in table.iter_mut() {
            if *e == 0 {
                *e = (bits as u16) << 8;
            }
        }
        Lookup { bits, table }
    }
}

/// The signed difference of `len` bits (JPEG's "extend"); `len` 16 is
/// -32768 in the lossless JPEG convention.
pub(super) fn diff(pump: &mut BitPump, len: u32) -> i32 {
    match len {
        0 => 0,
        16 => -32768,
        l => {
            let v = pump.get(l) as i32;
            if v & (1 << (l - 1)) == 0 {
                v - (1 << l) + 1
            } else {
                v
            }
        }
    }
}
