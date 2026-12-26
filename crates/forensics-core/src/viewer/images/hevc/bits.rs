//! NAL units to RBSP (emulation prevention removed) and the bit reader of
//! the parameter sets and slice headers (H.265 7.2, 9.2).

use super::{bad, Result};

/// `nal`'s payload with every emulation-prevention byte (`00 00 03`) taken
/// out.
pub(super) fn unescape(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &b in nal {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

pub(super) struct Bits<'a> {
    data: &'a [u8],
    /// Position in bits.
    pos: usize,
}

impl<'a> Bits<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(super) fn bit(&mut self) -> Result<u32> {
        let byte = *self
            .data
            .get(self.pos >> 3)
            .ok_or_else(|| bad("fin de données inattendue"))?;
        let bit = (byte >> (7 - (self.pos & 7))) & 1;
        self.pos += 1;
        Ok(u32::from(bit))
    }

    pub(super) fn flag(&mut self) -> Result<bool> {
        Ok(self.bit()? == 1)
    }

    /// `n` bits (n <= 32), most significant first.
    pub(super) fn u(&mut self, n: u32) -> Result<u32> {
        let mut v = 0u64;
        for _ in 0..n {
            v = (v << 1) | u64::from(self.bit()?);
        }
        Ok(v as u32)
    }

    /// Exp-Golomb, unsigned (`ue(v)`), at most 32 leading zeros.
    pub(super) fn ue(&mut self) -> Result<u32> {
        let mut zeros = 0;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return Err(bad("code Exp-Golomb invalide"));
            }
        }
        let rest = self.u(zeros)?;
        Ok(((1u64 << zeros) - 1 + u64::from(rest)).min(u64::from(u32::MAX)) as u32)
    }

    /// Exp-Golomb, signed (`se(v)`).
    pub(super) fn se(&mut self) -> Result<i32> {
        let k = self.ue()?;
        let magnitude = k.div_ceil(2) as i32;
        Ok(if k % 2 == 1 { magnitude } else { -magnitude })
    }

    pub(super) fn skip(&mut self, n: usize) -> Result<()> {
        self.pos += n;
        if self.pos > self.data.len() * 8 {
            return Err(bad("fin de données inattendue"));
        }
        Ok(())
    }

    /// The byte the reader is in, rounded up (after `byte_alignment()`).
    pub(super) fn byte_pos(&self) -> usize {
        self.pos.div_ceil(8)
    }

    pub(super) fn is_aligned(&self) -> bool {
        self.pos.is_multiple_of(8)
    }
}
