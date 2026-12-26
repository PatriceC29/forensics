//! The NT hash SAM keeps for each local account (`SAM\Domains\Account\Users\
//! <rid>\V`, undocumented by Microsoft but reverse-engineered and widely
//! implemented -- `secretsdump.py`, `creddump`, RegRipper's `samparse` --
//! against [MS-SAMR]'s §2.2.11 (encrypting a hash with the RID) and the
//! equivalent fields. **The NT hash is MD4 of the password: this never
//! recovers the password**, only lets it be *checked* against a candidate
//! already known (the case's own trousseau) -- the same verification an
//! actual logon performs, never a guess of new material.
//!
//! The RC4 layer (Windows up to 2012, `Revision` 1) and the AES layer
//! (2016 and later, `Revision` 2) of the "hashed boot key" are both read;
//! [`crate::crypto::lsa::boot_key`] gives the boot key this builds on.
//!
//! Untrusted bytes: every offset is checked against what is there; a
//! malformed `F` or `V` value gives `None`, never a panic. The pure byte
//! functions (`_from_*`) are the tested core; the `Hive`-reading ones
//! around them just look the values up.

use aes::cipher::{block_padding::NoPadding, Array, BlockModeDecrypt, KeyIvInit};
use des::cipher::{BlockCipherDecrypt, KeyInit};
use md5::{Digest, Md5};

use crate::filesystem::archive::le32;
use crate::registry::{Hive, Key};

const QWERTY: &[u8] = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0";
const DIGITS: &[u8] = b"0123456789012345678901234567890123456789\0";
const NT_PASSWORD: &[u8] = b"NTPASSWORD\0";

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// AES-128-CBC decryption, the IV given, no padding removed (as the public
/// implementations read it: a trailing partial block, if any, is dropped).
fn aes_cbc(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    let whole = data.len() - data.len() % 16;
    let mut buf = data.get(..whole)?.to_vec();
    cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
        .ok()?
        .decrypt_padded::<NoPadding>(&mut buf)
        .ok()?;
    Some(buf)
}

fn des_ecb_decrypt(key: &[u8; 8], block: &[u8; 8]) -> [u8; 8] {
    let cipher = des::Des::new(&Array::from(*key));
    let mut buf = Array::from(*block);
    cipher.decrypt_block(&mut buf);
    buf.into()
}

/// The "hashed boot key", from an `F` value of `SAM\Domains\Account` (offset
/// 0x68 on: `Revision` 1 is RC4 under `MD5(salt + QWERTY + boot key +
/// DIGITS)`, its checksum verified; `Revision` 2 is AES under the boot key
/// itself, no further check available).
fn hashed_boot_key_from_f(f: &[u8], boot_key: &[u8; 16]) -> Option<[u8; 16]> {
    let key0 = f.get(0x68..)?;
    match *key0.first()? {
        1 => {
            let salt: &[u8; 16] = key0.get(8..24)?.try_into().ok()?;
            let sealed: &[u8; 32] = key0.get(24..56)?.try_into().ok()?;
            let rc4_key = md5(&[salt, QWERTY, boot_key, DIGITS]);
            let mut out = *sealed;
            crate::crypto::rc4::apply(&rc4_key, &mut out);
            let check = md5(&[&out[..16], DIGITS, &out[..16], QWERTY]);
            (check == out[16..32]).then(|| out[..16].try_into().ok())?
        }
        2 => {
            let data_len = le32(key0, 12)? as usize;
            let salt: &[u8; 16] = key0.get(16..32)?.try_into().ok()?;
            let data = key0.get(32..32 + data_len)?;
            aes_cbc(boot_key, salt, data)?.get(..16)?.try_into().ok()
        }
        _ => None,
    }
}

pub fn hashed_boot_key(sam: &Hive, boot_key: &[u8; 16]) -> Option<[u8; 16]> {
    hashed_boot_key_from_f(
        &sam.value(&sam.key("SAM\\Domains\\Account")?, "F")?.data,
        boot_key,
    )
}

/// A 7-byte DES key expanded to 8 with the parity-bit scheme of [MS-SAMR]
/// §2.2.11.1.4.
fn transform_key(input: &[u8; 7]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = input[0] >> 1;
    out[1] = ((input[0] & 1) << 6) | (input[1] >> 2);
    out[2] = ((input[1] & 3) << 5) | (input[2] >> 3);
    out[3] = ((input[2] & 7) << 4) | (input[3] >> 4);
    out[4] = ((input[3] & 0xf) << 3) | (input[4] >> 5);
    out[5] = ((input[4] & 0x1f) << 2) | (input[5] >> 6);
    out[6] = ((input[5] & 0x3f) << 1) | (input[6] >> 7);
    out[7] = input[6] & 0x7f;
    for b in &mut out {
        *b <<= 1;
    }
    out
}

/// §2.2.11.1.3: `Key1`/`Key2` derived from the account's RID (little-endian).
fn rid_keys(rid: u32) -> ([u8; 8], [u8; 8]) {
    let b = rid.to_le_bytes();
    (
        transform_key(&[b[0], b[1], b[2], b[3], b[0], b[1], b[2]]),
        transform_key(&[b[3], b[0], b[1], b[2], b[3], b[0], b[1]]),
    )
}

/// §2.2.11.1.1: an NT (or LM) hash of 16 bytes, RC4-encrypted (`encrypted`)
/// under the hashed boot key and `rid`, then DES-encrypted with the RID keys.
fn decrypt_hash(hashed_boot_key: &[u8; 16], rid: u32, encrypted: &[u8; 16]) -> [u8; 16] {
    let rc4_key = md5(&[hashed_boot_key, &rid.to_le_bytes(), NT_PASSWORD]);
    let mut key = *encrypted;
    crate::crypto::rc4::apply(&rc4_key, &mut key);
    let (k1, k2) = rid_keys(rid);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&des_ecb_decrypt(&k1, key[..8].try_into().unwrap()));
    out[8..].copy_from_slice(&des_ecb_decrypt(&k2, key[8..].try_into().unwrap()));
    out
}

/// The AES-sealed layout (2016 and later): `Salt` and the 16-byte ciphertext
/// are at a fixed place in the blob the `V` value's hash field holds (after a
/// 24-byte header: `PekID`, `Revision`, `DataOffset`, `Salt`).
fn decrypt_hash_aes(hashed_boot_key: &[u8; 16], rid: u32, blob: &[u8]) -> Option<[u8; 16]> {
    let salt: &[u8; 16] = blob.get(8..24)?.try_into().ok()?;
    let key = aes_cbc(&hashed_boot_key[..16], salt, blob.get(24..)?)?;
    let key: &[u8; 16] = key.get(..16)?.try_into().ok()?;
    let (k1, k2) = rid_keys(rid);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&des_ecb_decrypt(&k1, key[..8].try_into().ok()?));
    out[8..].copy_from_slice(&des_ecb_decrypt(&k2, key[8..].try_into().ok()?));
    Some(out)
}

/// The slice of `v` an offset/length pair of the `V` value's fixed header
/// (12 bytes apart, `index` 0-based, the data past the 0xCC header) names.
fn v_blob(v: &[u8], index: usize) -> Option<&[u8]> {
    let off = le32(v, index * 12)? as usize;
    let len = le32(v, index * 12 + 4)? as usize;
    v.get(0xCC + off..0xCC + off + len)
}

/// The NT hash a `V` value holds for `rid`, given the hashed boot key.
/// `None` when the account has none (a group, a template) or `v` is damaged.
fn nt_hash_from_v(v: &[u8], rid: u32, hashed_boot_key: &[u8; 16]) -> Option<[u8; 16]> {
    // Index 14 of the fixed header: `NTHashOffset`/`NTHashLength`.
    let field = v_blob(v, 14)?;
    if field.len() < 3 {
        return None;
    }
    // Byte 2 (the hash blob's own `Revision`, low byte): 1 is the old RC4
    // layout (`PekID` + `Revision` + a 16-byte hash), anything else the AES one.
    if field[2] == 1 {
        Some(decrypt_hash(
            hashed_boot_key,
            rid,
            field.get(4..20)?.try_into().ok()?,
        ))
    } else {
        decrypt_hash_aes(hashed_boot_key, rid, field)
    }
}

/// The NT hash of `user` (a key of `SAM\Domains\Account\Users`), given the
/// hashed boot key.
pub fn nt_hash(sam: &Hive, user: &Key, hashed_boot_key: &[u8; 16]) -> Option<[u8; 16]> {
    let rid = u32::from_str_radix(&user.name, 16).ok()?;
    nt_hash_from_v(&sam.value(user, "V")?.data, rid, hashed_boot_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_boot_key_rc4_round_trips() {
        let boot_key = [0x11u8; 16];
        let real_hbk = [0x33u8; 16];
        let salt = [0x22u8; 16];
        let checksum = md5(&[&real_hbk, DIGITS, &real_hbk, QWERTY]);
        let mut sealed = [0u8; 32];
        sealed[..16].copy_from_slice(&real_hbk);
        sealed[16..].copy_from_slice(&checksum);
        let rc4_key = md5(&[&salt, QWERTY, &boot_key, DIGITS]);
        crate::crypto::rc4::apply(&rc4_key, &mut sealed);
        let mut f = vec![0u8; 0x68];
        f.extend(1u32.to_le_bytes()); // Revision
        f.extend(0u32.to_le_bytes()); // Length (unread)
        f.extend(salt);
        f.extend(sealed);
        assert_eq!(hashed_boot_key_from_f(&f, &boot_key), Some(real_hbk));
        // A wrong boot key fails the checksum.
        assert_eq!(hashed_boot_key_from_f(&f, &[0u8; 16]), None);
    }

    #[test]
    fn hashed_boot_key_aes_round_trips() {
        use aes::cipher::{BlockCipherEncrypt, KeyInit as AesKeyInit};
        let boot_key = [0x44u8; 16];
        let salt = [0x55u8; 16];
        let real_hbk = *b"sixteen byte key";
        // One block of CBC by hand: block ^ IV, then AES-encrypt.
        let mut block = real_hbk;
        for (b, i) in block.iter_mut().zip(&salt) {
            *b ^= i;
        }
        let cipher = aes::Aes128::new(&Array::from(boot_key));
        let mut buf = Array::from(block);
        cipher.encrypt_block(&mut buf);
        let cipher_bytes: [u8; 16] = buf.into();
        let mut f = vec![0u8; 0x68];
        f.extend(2u32.to_le_bytes()); // Revision
        f.extend(0u32.to_le_bytes()); // Length (unread)
        f.extend(0u32.to_le_bytes()); // CheckSumLen (unread)
        f.extend(16u32.to_le_bytes()); // DataLen
        f.extend(salt);
        f.extend(cipher_bytes);
        assert_eq!(hashed_boot_key_from_f(&f, &boot_key), Some(real_hbk));
    }

    #[test]
    fn nt_hash_rc4_round_trips() {
        use des::cipher::{BlockCipherEncrypt, KeyInit as DesKeyInit};
        let hbk = [7u8; 16];
        let rid = 1001u32;
        let real_hash = [0x11u8; 16];
        let (k1, k2) = rid_keys(rid);
        let encrypt = |key: &[u8; 8], block: &[u8]| -> [u8; 8] {
            let cipher = des::Des::new(&Array::from(*key));
            let mut buf = Array::from(<[u8; 8]>::try_from(block).unwrap());
            cipher.encrypt_block(&mut buf);
            buf.into()
        };
        let mut sealed = [0u8; 16];
        sealed[..8].copy_from_slice(&encrypt(&k1, &real_hash[..8]));
        sealed[8..].copy_from_slice(&encrypt(&k2, &real_hash[8..]));
        let rc4_key = md5(&[&hbk, &rid.to_le_bytes(), NT_PASSWORD]);
        crate::crypto::rc4::apply(&rc4_key, &mut sealed);
        // Field layout: PekID (2) + Revision (2, low byte 1) + the 16-byte hash.
        let mut field = vec![0u8, 0, 1, 0];
        field.extend(sealed);
        let mut v = vec![0u8; 0xCC];
        v[14 * 12..14 * 12 + 4].copy_from_slice(&0u32.to_le_bytes());
        v[14 * 12 + 4..14 * 12 + 8].copy_from_slice(&(field.len() as u32).to_le_bytes());
        v.extend(&field);
        assert_eq!(nt_hash_from_v(&v, rid, &hbk), Some(real_hash));
    }

    #[test]
    fn damaged_values_never_panic() {
        for len in 0..200 {
            let f = vec![0xffu8; len];
            let _ = hashed_boot_key_from_f(&f, &[1u8; 16]);
            let v = vec![0xffu8; len];
            let _ = nt_hash_from_v(&v, 1, &[1u8; 16]);
        }
        // A length claiming more than the field holds.
        let mut v = vec![0u8; 0xCC];
        v[14 * 12..14 * 12 + 4].copy_from_slice(&0u32.to_le_bytes());
        v[14 * 12 + 4..14 * 12 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(nt_hash_from_v(&v, 1, &[1u8; 16]).is_none());
    }
}
