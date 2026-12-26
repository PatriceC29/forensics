//! Windows' Encrypting File System (EFS): a file's data encrypted with its
//! own key (the FEK), the FEK encrypted for each user who may read it with
//! that user's RSA public key, in the file's `$EFS` stream; the user's
//! private key kept in their profile, protected by DPAPI -- opened with the
//! user's session password, a password of the case (never guessed).
//!
//! - **`$EFS`** (`$LOGGED_UTILITY_STREAM`): a header whose offsets at 0x40
//!   and 0x44 lead to the arrays of data decryption fields (the users) and
//!   data recovery fields (the recovery agents); each array a count, then
//!   fields of a length, a credential offset, the encrypted FEK's size and
//!   offset. The FEK is RSA-encrypted (PKCS#1 v1.5), little-endian; once
//!   decrypted: the key's length (0), its algorithm (8: `0x6610` AES-256,
//!   `0x6603` 3DES), the key from 16.
//! - **The private key**: a CryptoAPI container (`Crypto\RSA\<SID>\<name>`):
//!   ten 32-bit lengths, then the name, a hash, the signature key pair and
//!   the exchange key pair (public, private, export flag). EFS uses the
//!   exchange pair; its private part is a DPAPI blob (no entropy, on
//!   Windows 11) holding `RSA2`, the modulus' padded
//!   length, the bit length, the public exponent, then the modulus, the two
//!   primes, the CRT exponents and coefficient, the private exponent (all
//!   little-endian).
//! - **The data**: each 512-byte sector on its own, AES-256-CBC (3DES-CBC),
//!   the IV the sector's offset in the file added to two constants (one for
//!   3DES).
//!
//! Format: ntfs-3g's `ntfsdecrypt` and `layout.h`, mimikatz and impacket
//! for the key container (described, not copied). Checked on a volume a
//! Windows 11 user encrypted files on. Not handled: DESX (Windows 2000),
//! keys kept by CNG (`Crypto\Keys`) or on a smart card.

use super::x509::RsaPrivateKey;

const CALG_3DES: u32 = 0x6603;
const CALG_AES_256: u32 = 0x6610;
/// Data decryption or recovery fields of one file at most.
const MAX_FIELDS: usize = 256;

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The encrypted FEKs of an `$EFS` stream (users' first, then the recovery
/// agents'), each little-endian as stored.
pub fn encrypted_feks(efs: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    for array_at in [0x40, 0x44] {
        let Some(at) = le32(efs, array_at).filter(|&a| a != 0).map(|a| a as usize) else {
            continue;
        };
        let count = le32(efs, at).unwrap_or(0) as usize;
        let mut field = at + 4;
        for _ in 0..count.min(MAX_FIELDS) {
            let (Some(len), Some(size), Some(offset)) = (
                le32(efs, field),
                le32(efs, field + 8),
                le32(efs, field + 12),
            ) else {
                break;
            };
            let from = field.saturating_add(offset as usize);
            if let Some(fek) = efs.get(from..from.saturating_add(size as usize)) {
                out.push(fek);
            }
            if len < 16 {
                break;
            }
            field = field.saturating_add(len as usize);
        }
    }
    out
}

/// The exchange key pair's private part of a CryptoAPI container: a DPAPI
/// blob, for [`rsa_private_key`] once decrypted.
pub fn container_exchange_private(container: &[u8]) -> Option<&[u8]> {
    let l = |k: usize| le32(container, 4 * k).map(|v| v as usize);
    let (name, si_pub, si_priv, ex_pub, ex_priv, hash, si_exp) =
        (l(2)?, l(3)?, l(4)?, l(5)?, l(6)?, l(7)?, l(8)?);
    let at = [name, hash, si_pub, si_priv, si_exp, ex_pub]
        .iter()
        .try_fold(40usize, |a, &n| a.checked_add(n))?;
    container.get(at..at.checked_add(ex_priv)?)
}

/// An `RSA2` private key blob (a container's, once DPAPI let it out).
pub fn rsa_private_key(blob: &[u8]) -> Option<RsaPrivateKey> {
    if blob.get(..4)? != b"RSA2" {
        return None;
    }
    let len = le32(blob, 4)? as usize;
    let bits = le32(blob, 8)? as usize;
    if !(512..=16384).contains(&bits) || len < bits / 8 || len > bits / 8 + 64 {
        return None;
    }
    let half = len / 2;
    let n_at = 20;
    let d_at = n_at + len + 5 * half;
    // Little-endian there.
    let number = |at: usize, len: usize| -> Option<Vec<u8>> {
        Some(blob.get(at..at + len)?.iter().rev().copied().collect())
    };
    Some(RsaPrivateKey {
        n: number(n_at, bits / 8)?,
        e: number(16, 4)?,
        d: number(d_at, bits / 8)?,
    })
}

/// A file's encryption key.
#[derive(Clone)]
pub struct Fek {
    algorithm: u32,
    key: Vec<u8>,
}

impl std::fmt::Debug for Fek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Fek({:#x})", self.algorithm)
    }
}

/// The FEK `encrypted` (little-endian, from [`encrypted_feks`]) holds, when
/// `key` is the one it was encrypted for: PKCS#1 v1.5 padding and a FEK of a
/// known algorithm, or nothing.
pub fn open_fek(key: &RsaPrivateKey, encrypted: &[u8]) -> Option<Fek> {
    if encrypted.len() != key.n.len() {
        return None;
    }
    let c: Vec<u8> = encrypted.iter().rev().copied().collect();
    let m = key.decrypt_raw(&c)?;
    // 00, 02, padding, 00, the FEK.
    let padded = m.strip_prefix(&[0, 2])?;
    let zero = padded.iter().position(|&b| b == 0)?;
    if zero < 8 {
        return None;
    }
    let fek = &padded[zero + 1..];
    let key_len = le32(fek, 0)? as usize;
    let algorithm = le32(fek, 8)?;
    let wanted = match algorithm {
        CALG_AES_256 => 32,
        CALG_3DES => 24,
        _ => return None,
    };
    if key_len != wanted {
        return None;
    }
    Some(Fek {
        algorithm,
        key: fek.get(16..16 + key_len)?.to_vec(),
    })
}

impl Fek {
    /// Decrypts `data`, whole 512-byte sectors starting at `offset` in the
    /// file (a multiple of 512), in place.
    pub fn decrypt(&self, offset: u64, data: &mut [u8]) {
        use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
        for (k, sector) in data.chunks_exact_mut(512).enumerate() {
            let at = offset + 512 * k as u64;
            match self.algorithm {
                CALG_AES_256 => {
                    let mut iv = [0u8; 16];
                    iv[..8]
                        .copy_from_slice(&0x5816_657b_e916_1312u64.wrapping_add(at).to_le_bytes());
                    iv[8..]
                        .copy_from_slice(&0x1989_adbe_4491_8961u64.wrapping_add(at).to_le_bytes());
                    if let Ok(d) = cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.key, &iv) {
                        let _ = d.decrypt_padded::<NoPadding>(sector);
                    }
                }
                _ => {
                    let iv = 0x1691_1962_9891_ad13u64.wrapping_add(at).to_le_bytes();
                    if let Ok(d) = cbc::Decryptor::<des::TdesEde3>::new_from_slices(&self.key, &iv)
                    {
                        let _ = d.decrypt_padded::<NoPadding>(sector);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damaged_input_never_panics() {
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..2000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let len = (rng % 600) as usize;
            let bytes: Vec<u8> = (0..len).map(|i| (rng >> (i % 56)) as u8).collect();
            let _ = encrypted_feks(&bytes);
            let _ = container_exchange_private(&bytes);
            let mut b = bytes.clone();
            if b.len() >= 4 {
                b[..4].copy_from_slice(b"RSA2");
            }
            let _ = rsa_private_key(&b);
        }
    }
}
