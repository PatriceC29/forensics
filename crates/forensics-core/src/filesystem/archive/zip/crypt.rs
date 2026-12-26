//! Encrypted ZIP entries, opened with the case's passwords (the empty one,
//! then `crypto::document_passwords`: the trousseau, what was typed this
//! session) -- never guessed.
//!
//! - **PKWARE's traditional encryption** ("ZipCrypto", APPNOTE 6.1): three
//!   32-bit keys stirred by the password, a 12-byte header first whose last
//!   byte is the CRC's high byte (the DOS time's when the sizes follow the
//!   data, flag bit 3): one chance in 256 that a wrong password passes it,
//!   so the entry's CRC is checked once it is read ([`super::item`]).
//! - **WinZip's AES** (AE-1, AE-2; method 99 and extra field 0x9901: the
//!   strength, the real method): a salt (8, 12 or 16 bytes), a 2-byte
//!   password check, the data, a 10-byte authentication code. Keys from
//!   PBKDF2-HMAC-SHA1 (1 000 rounds): the AES key, the HMAC key, the check;
//!   AES in counter mode, the counter little-endian from 1.
//!
//! Format: PKWARE's APPNOTE and WinZip's AES specification (described, not
//! copied). The bytes are untrusted: every length is checked against the
//! entry's own.

use std::io::{self, Read};
use std::sync::Arc;

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};

use super::super::SourceReader;
use crate::datasource::DataSource;

/// How an entry is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    /// PKWARE's: the byte the header's last must equal.
    ZipCrypto { check: u8 },
    /// WinZip's: 1 (AES-128), 2 (AES-192), 3 (AES-256).
    Aes { strength: u8 },
}

/// The passwords tried: the empty one, then the case's.
pub(crate) fn candidates() -> Vec<String> {
    super::super::password_candidates()
}

// --- PKWARE ------------------------------------------------------------------

fn crc_table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, v) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *v = c;
        }
        t
    })
}

fn crc_byte(crc: u32, b: u8) -> u32 {
    crc_table()[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8)
}

#[derive(Clone)]
struct Keys([u32; 3]);

impl Keys {
    fn new(password: &[u8]) -> Self {
        let mut k = Keys([0x1234_5678, 0x2345_6789, 0x3456_7890]);
        for &b in password {
            k.update(b);
        }
        k
    }
    fn update(&mut self, b: u8) {
        self.0[0] = crc_byte(self.0[0], b);
        self.0[1] = self.0[1]
            .wrapping_add(self.0[0] & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        self.0[2] = crc_byte(self.0[2], (self.0[1] >> 24) as u8);
    }
    fn decrypt(&mut self, c: u8) -> u8 {
        let t = (self.0[2] | 2) as u16;
        let p = c ^ ((t.wrapping_mul(t ^ 1)) >> 8) as u8;
        self.update(p);
        p
    }
}

struct ZipCryptoReader<R> {
    inner: R,
    keys: Keys,
}

impl<R: Read> Read for ZipCryptoReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        for b in &mut buf[..n] {
            *b = self.keys.decrypt(*b);
        }
        Ok(n)
    }
}

// --- WinZip AES ---------------------------------------------------------------

enum AesKey {
    K128(aes::Aes128),
    K192(aes::Aes192),
    K256(aes::Aes256),
}

impl AesKey {
    fn encrypt(&self, block: &mut [u8; 16]) {
        let mut a = Array::from(*block);
        match self {
            AesKey::K128(c) => c.encrypt_block(&mut a),
            AesKey::K192(c) => c.encrypt_block(&mut a),
            AesKey::K256(c) => c.encrypt_block(&mut a),
        }
        *block = a.into();
    }
}

struct AesCtrReader<R> {
    inner: R,
    key: AesKey,
    counter: u128,
    stream: [u8; 16],
    used: usize,
}

impl<R: Read> Read for AesCtrReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        for b in &mut buf[..n] {
            if self.used == 16 {
                self.counter = self.counter.wrapping_add(1);
                self.stream = self.counter.to_le_bytes();
                self.key.encrypt(&mut self.stream);
                self.used = 0;
            }
            *b ^= self.stream[self.used];
            self.used += 1;
        }
        Ok(n)
    }
}

/// The entry's data (`csize` bytes from `start`) as its compressed stream
/// opened with `password`, and that stream's length; `None` when the password
/// fails the entry's check.
pub(crate) fn open_one(
    source: &Arc<dyn DataSource>,
    start: u64,
    csize: u64,
    scheme: Scheme,
    password: &str,
) -> io::Result<Option<(Box<dyn Read + Send>, u64)>> {
    let reader = |pos: u64, end: u64| SourceReader {
        source: Arc::clone(source),
        pos,
        end,
    };
    let short = || io::Error::new(io::ErrorKind::InvalidData, "ZIP entry too short");
    match scheme {
        Scheme::ZipCrypto { check } => {
            if csize < 12 {
                return Err(short());
            }
            let header = source.read_range(start..start + 12)?;
            if header.len() < 12 {
                return Err(short());
            }
            let mut keys = Keys::new(password.as_bytes());
            let mut last = 0;
            for &b in &header {
                last = keys.decrypt(b);
            }
            Ok((last == check).then(|| {
                (
                    Box::new(ZipCryptoReader {
                        inner: reader(start + 12, start + csize),
                        keys,
                    }) as Box<dyn Read + Send>,
                    csize - 12,
                )
            }))
        }
        Scheme::Aes { strength } => {
            let (salt_len, key_len) = match strength {
                1 => (8usize, 16usize),
                2 => (12, 24),
                3 => (16, 32),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown WinZip AES strength",
                    ))
                }
            };
            let overhead = salt_len as u64 + 2 + 10;
            if csize < overhead {
                return Err(short());
            }
            let head = source.read_range(start..start + salt_len as u64 + 2)?;
            if head.len() < salt_len + 2 {
                return Err(short());
            }
            let (salt, check) = head.split_at(salt_len);
            let mut derived = vec![0u8; 2 * key_len + 2];
            pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), salt, 1000, &mut derived);
            if derived[2 * key_len..] != *check {
                return Ok(None);
            }
            let k = &derived[..key_len];
            let key = match key_len {
                16 => AesKey::K128(aes::Aes128::new_from_slice(k).map_err(io::Error::other)?),
                24 => AesKey::K192(aes::Aes192::new_from_slice(k).map_err(io::Error::other)?),
                _ => AesKey::K256(aes::Aes256::new_from_slice(k).map_err(io::Error::other)?),
            };
            let data_start = start + salt_len as u64 + 2;
            let len = csize - overhead;
            Ok(Some((
                Box::new(AesCtrReader {
                    inner: reader(data_start, data_start + len),
                    key,
                    counter: 0,
                    stream: [0; 16],
                    used: 16,
                }),
                len,
            )))
        }
    }
}

/// CRC-32 of `bytes` (the entry's check once read).
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(0xFFFF_FFFFu32, |c, &b| crc_byte(c, b))
}
