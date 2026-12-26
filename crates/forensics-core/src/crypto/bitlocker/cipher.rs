//! Per-sector decryption — the one place actual volume bytes get
//! decrypted, entirely on vetted RustCrypto primitives (`aes`/`cbc`/
//! `xts-mode`), never a hand implementation of AES/CBC/XTS itself. See
//! `keys.rs` for how the FVEK this needs is derived.
//!
//! Elephant Diffuser (`libbde` encryption methods `0x8000`/`0x8001`) is
//! deliberately not implemented — it isn't just a mode of AES, it's a
//! whole extra transform (`[FERGUSON06]`) with no existing reference
//! implementation to build against (unlike CBC/CCM/XTS, which RustCrypto
//! already implements correctly and this module only wires up). A volume
//! using it is rejected with a clear error in [`SectorCipher::from_fvek`]
//! rather than silently producing wrong plaintext.

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockCipherEncrypt, BlockModeDecrypt, InnerIvInit, KeyInit};
use aes::{Aes128, Aes256};
use xts_mode::{get_tweak_default, Xts128};

use super::keys::FvekMaterial;
use crate::error::ForensicsError;

fn fmt_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::BitLocker(msg.into())
}

const ENC_AES128_CBC: u32 = 0x8002;
const ENC_AES256_CBC: u32 = 0x8003;
const ENC_AES128_XTS: u32 = 0x8004;
const ENC_AES256_XTS: u32 = 0x8005;
const ENC_AES128_CBC_DIFFUSER: u32 = 0x8000;
const ENC_AES256_CBC_DIFFUSER: u32 = 0x8001;

pub enum SectorCipher {
    Cbc128(Box<Aes128>),
    Cbc256(Box<Aes256>),
    Xts128(Box<Xts128<Aes128>>),
    Xts256(Box<Xts128<Aes256>>),
}

/// Hand-written rather than derived: the inner cipher types don't
/// implement `Debug` themselves (a good default for key-schedule state --
/// nothing here should print), and a derive would need them to. Prints
/// only which variant this is, never any key material.
impl std::fmt::Debug for SectorCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Cbc128(_) => "Cbc128",
            Self::Cbc256(_) => "Cbc256",
            Self::Xts128(_) => "Xts128",
            Self::Xts256(_) => "Xts256",
        };
        f.debug_tuple(name).finish()
    }
}

impl SectorCipher {
    pub fn from_fvek(fvek: &FvekMaterial) -> Result<Self, ForensicsError> {
        match fvek.encryption_method {
            ENC_AES128_CBC_DIFFUSER | ENC_AES256_CBC_DIFFUSER => Err(fmt_err(
                "ce volume BitLocker utilise l'Elephant Diffuser, non pris en charge \
                 (voir TODO.md) -- seuls AES-CBC et AES-XTS sans diffuseur le sont",
            )),
            ENC_AES128_CBC => {
                let key: [u8; 16] = fvek
                    .key_data
                    .get(..16)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| fmt_err("FVEK AES-128-CBC de taille inattendue"))?;
                Ok(Self::Cbc128(Box::new(Aes128::new(&key.into()))))
            }
            ENC_AES256_CBC => {
                let key: [u8; 32] = fvek
                    .key_data
                    .get(..32)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| fmt_err("FVEK AES-256-CBC de taille inattendue"))?;
                Ok(Self::Cbc256(Box::new(Aes256::new(&key.into()))))
            }
            ENC_AES128_XTS => {
                let (k1, k2) = split_key::<16>(&fvek.key_data, "AES-128-XTS")?;
                Ok(Self::Xts128(Box::new(Xts128::new(
                    Aes128::new(&k1.into()),
                    Aes128::new(&k2.into()),
                ))))
            }
            ENC_AES256_XTS => {
                let (k1, k2) = split_key::<32>(&fvek.key_data, "AES-256-XTS")?;
                Ok(Self::Xts256(Box::new(Xts128::new(
                    Aes256::new(&k1.into()),
                    Aes256::new(&k2.into()),
                ))))
            }
            other => Err(fmt_err(format!(
                "méthode de chiffrement BitLocker 0x{other:08x} non reconnue"
            ))),
        }
    }

    /// Decrypts one sector in place. `offset` is where the sector's bytes
    /// physically sit in the partition -- for the relocated volume-header
    /// region that is the relocated copy's position, not the logical 0,
    /// 512, ... it is shown at (verified against a real AES-CBC volume; see
    /// `source.rs`). Both ciphers derive their IV/tweak from it.
    pub fn decrypt_sector(&self, offset: u64, sector_size: usize, buf: &mut [u8]) {
        debug_assert_eq!(buf.len(), sector_size);
        match self {
            Self::Cbc128(ecb) => decrypt_cbc_128(ecb.as_ref(), offset, buf),
            Self::Cbc256(ecb) => decrypt_cbc_256(ecb.as_ref(), offset, buf),
            Self::Xts128(xts) => {
                let sector_number = offset / sector_size as u64;
                xts.decrypt_sector(buf, get_tweak_default(sector_number as u128));
            }
            Self::Xts256(xts) => {
                let sector_number = offset / sector_size as u64;
                xts.decrypt_sector(buf, get_tweak_default(sector_number as u128));
            }
        }
    }
}

fn split_key<const N: usize>(
    data: &[u8],
    label: &str,
) -> Result<([u8; N], [u8; N]), ForensicsError> {
    if data.len() < 2 * N {
        return Err(fmt_err(format!("FVEK {label} de taille inattendue")));
    }
    let mut k1 = [0u8; N];
    let mut k2 = [0u8; N];
    k1.copy_from_slice(&data[..N]);
    k2.copy_from_slice(&data[N..2 * N]);
    Ok((k1, k2))
}

/// AES-CBC with an IV derived per `libbde`: the sector's byte offset, as a
/// 16-byte little-endian value, AES-ECB-encrypted with the FVEK itself
/// (not a separate key) — computed here via the same `Aes128`/`Aes256`
/// instance reused for the CBC decryption below (`inner_iv_init` hands
/// that already-key-scheduled instance straight to the CBC decryptor,
/// rather than re-deriving it from raw key bytes on every sector), since
/// AES-ECB of a single block is exactly what
/// `BlockCipherEncrypt::encrypt_block` is. Two concrete instantiations
/// (128/256) rather than one generic function: `Array<u8, N>`'s `From<[u8;
/// 16]>` doesn't resolve through a generic `BlockSize` type parameter, and
/// there are only ever these two block ciphers to support.
fn decrypt_cbc_128(ecb: &Aes128, sector_offset: u64, buf: &mut [u8]) {
    let iv_bytes = ecb_encrypt_offset(ecb, sector_offset);
    let decryptor =
        <cbc::Decryptor<Aes128> as InnerIvInit>::inner_iv_init(ecb.clone(), &iv_bytes.into());
    decryptor
        .decrypt_padded::<NoPadding>(buf)
        .expect("sector buffer is always a whole multiple of the AES block size");
}

fn decrypt_cbc_256(ecb: &Aes256, sector_offset: u64, buf: &mut [u8]) {
    let iv_bytes = ecb_encrypt_offset(ecb, sector_offset);
    let decryptor =
        <cbc::Decryptor<Aes256> as InnerIvInit>::inner_iv_init(ecb.clone(), &iv_bytes.into());
    decryptor
        .decrypt_padded::<NoPadding>(buf)
        .expect("sector buffer is always a whole multiple of the AES block size");
}

fn ecb_encrypt_offset<C: BlockCipherEncrypt>(ecb: &C, sector_offset: u64) -> [u8; 16] {
    let mut iv: [u8; 16] = [0u8; 16];
    iv[0..8].copy_from_slice(&sector_offset.to_le_bytes());
    let mut block = aes::cipher::Block::<C>::try_from(iv.as_slice()).unwrap();
    ecb.encrypt_block(&mut block);
    let out: &[u8] = block.as_ref();
    out.try_into().unwrap()
}

#[cfg(test)]
mod tests;
