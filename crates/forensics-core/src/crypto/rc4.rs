//! RC4, for the legacy formats that still use it (the header of an Access
//! database, the standard security handler of old PDFs): a stream cipher
//! applied in place, the same call encrypting and decrypting.

pub(crate) fn apply(key: &[u8], data: &mut [u8]) {
    if key.is_empty() {
        return;
    }
    Rc4::new(key).apply(data);
}

/// RC4's state, for a stream decrypted piece by piece.
#[derive(Clone)]
pub(crate) struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    /// The state after the key schedule (`key` not empty).
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (k, v) in s.iter_mut().enumerate() {
            *v = k as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, usize::from(j));
        }
        Rc4 { s, i: 0, j: 0 }
    }

    /// Applies the next bytes of the key stream to `data`.
    pub(crate) fn apply(&mut self, data: &mut [u8]) {
        let s = &mut self.s;
        for byte in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(s[usize::from(self.i)]);
            s.swap(usize::from(self.i), usize::from(self.j));
            *byte ^= s[usize::from(s[usize::from(self.i)].wrapping_add(s[usize::from(self.j)]))];
        }
    }
}

#[cfg(test)]
mod tests {
    /// RFC 6229 / the classic vector: key "Key", plaintext "Plaintext".
    #[test]
    fn matches_the_published_vector() {
        let mut data = *b"Plaintext";
        super::apply(b"Key", &mut data);
        assert_eq!(data, [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
    }
}
