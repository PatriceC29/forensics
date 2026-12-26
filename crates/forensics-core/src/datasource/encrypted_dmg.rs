//! A DMG created with encryption (`hdiutil create -encryption AES-128|AES-256`,
//! Disk Utility's "chiffrement"): the file starts with an `encrcdsa` header
//! (version 2) instead of the image itself, which is encrypted behind it. Opened
//! with the case's passwords (`crypto::document_passwords`: the empty one, the
//! trousseau, what was typed this session -- never guessed); what comes out is
//! the image as `hdiutil` would see it unlocked (a UDIF image, read by
//! `dmg_image`, or a plain disk).
//!
//! Layout, big-endian: `encrcdsa`, the version, the IV size, the cipher (AES:
//! `0x80000001`) and its key bits at 0x18, the HMAC's at 0x20, the image's UUID
//! at 0x24, the block size at 0x34 (512), the plain size at 0x38, the encrypted
//! data's offset at 0x40, then the key blobs: their count at 0x48, each a type
//! (1: a password), an offset and a size. A password blob: the key derivation
//! (PBKDF2-HMAC-SHA1: its rounds at 0x8, the salt's size at 0xC, the salt from
//! 0x10), the IV of the key's own encryption (size at 0x30, IV from 0x34), the
//! encrypted key's size at 0x64 and the key from 0x68 -- 3DES-EDE in CBC with
//! the derived key, PKCS#7 padding; once open, the AES key, the HMAC-SHA1 key,
//! then `CKIE` and a zero. Each 512-byte block is AES-CBC on its own, its IV the first 16 bytes of
//! HMAC-SHA1(HMAC key, block number as a big-endian u32).
//!
//! Format: dmg2img's `vfdecrypt`, John the Ripper's `dmg2john` (described, not
//! copied); checked on images `hdiutil` made (AES-128, AES-256; compressed and
//! read-write).

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, Mac};

use super::{DataSource, SourceMetadata};

/// The file's first bytes.
pub const MAGIC: &[u8; 8] = b"encrcdsa";
/// What an encrypted DMG no password of the case opens is refused with.
pub const LOCKED: &str =
    "image disque (DMG) chiffrée : aucun des mots de passe du cas ne l'ouvre -- \
ajoutez le bon aux secrets du cas (menu Source), puis ajoutez ou rouvrez l'image";
/// PBKDF2 rounds at most (`hdiutil` uses about 500 000).
const MAX_ROUNDS: u32 = 10_000_000;
const BLOCK: u64 = 512;

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Whether `source` starts like an encrypted DMG.
pub fn detect(source: &dyn DataSource) -> bool {
    source.read_range(0..8).is_ok_and(|h| h == MAGIC)
}

/// What the header says, and the password blobs.
struct Header {
    key_bits: usize,
    data_offset: u64,
    data_size: u64,
    blobs: Vec<Vec<u8>>,
}

fn header(source: &dyn DataSource) -> Option<Header> {
    let h = source.read_range(0..0x4000).ok()?;
    if h.get(..8)? != MAGIC || be32(&h, 8)? != 2 {
        return None;
    }
    let key_bits = be32(&h, 0x18)? as usize;
    if !matches!(key_bits, 128 | 256) || be32(&h, 0x34)? as u64 != BLOCK {
        return None;
    }
    let count = (be32(&h, 0x48)? as usize).min(16);
    let mut blobs = Vec::new();
    for k in 0..count {
        let at = 0x4C + 20 * k;
        let (kind, offset, size) = (be32(&h, at)?, be64(&h, at + 4)?, be64(&h, at + 12)?);
        if kind == 1 && size <= 0x2000 {
            blobs.push(source.read_range(offset..offset.checked_add(size)?).ok()?);
        }
    }
    Some(Header {
        key_bits,
        data_offset: be64(&h, 0x40)?,
        data_size: be64(&h, 0x38)?,
        blobs,
    })
}

/// The AES and HMAC keys a password blob gives with `password`.
fn unwrap(blob: &[u8], password: &str, key_bits: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let rounds = be32(blob, 0x8)?;
    let salt_len = be32(blob, 0xC)? as usize;
    let iv_len = be32(blob, 0x30)? as usize;
    let wrapped_len = be32(blob, 0x64)? as usize;
    if rounds == 0 || rounds > MAX_ROUNDS || salt_len > 32 || iv_len != 8 {
        return None;
    }
    let salt = blob.get(0x10..0x10 + salt_len)?;
    let iv = blob.get(0x34..0x34 + iv_len)?;
    let wrapped = blob.get(0x68..0x68usize.checked_add(wrapped_len)?)?;
    if wrapped.is_empty() || wrapped.len() % 8 != 0 {
        return None;
    }
    let mut kek = [0u8; 24];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), salt, rounds, &mut kek);
    let mut plain = wrapped.to_vec();
    cbc::Decryptor::<des::TdesEde3>::new_from_slices(&kek, iv)
        .ok()?
        .decrypt_padded::<NoPadding>(&mut plain)
        .ok()?;
    // PKCS#7: a wrong password leaves garbage there.
    let pad = *plain.last()? as usize;
    if pad == 0
        || pad > 8
        || plain.len() < pad
        || plain[plain.len() - pad..]
            .iter()
            .any(|&b| b as usize != pad)
    {
        return None;
    }
    plain.truncate(plain.len() - pad);
    let aes = key_bits / 8;
    // One wrong password in 256 passes the padding: what follows the two keys is checked too.
    let rest = plain.get(aes + 20..)?;
    if !(rest.is_empty() || rest.starts_with(b"CKIE")) {
        return None;
    }
    Some((
        plain.get(..aes)?.to_vec(),
        plain.get(aes..aes + 20)?.to_vec(),
    ))
}

/// Whether `password` opens the encrypted DMG `source`.
pub fn password_opens(source: &dyn DataSource, password: &str) -> bool {
    header(source).is_some_and(|h| {
        h.blobs
            .iter()
            .any(|b| unwrap(b, password, h.key_bits).is_some())
    })
}

/// `source` (an encrypted DMG) opened with the case's passwords: the image
/// behind it, decrypted; `Err` with [`LOCKED`] when none opens it.
pub fn open(source: Arc<dyn DataSource>) -> Result<Decrypted, String> {
    let h = header(source.as_ref()).ok_or("image disque (DMG) chiffrée : en-tête illisible")?;
    for password in crate::crypto::document_passwords::candidates() {
        for blob in &h.blobs {
            if let Some((aes, hmac)) = unwrap(blob, &password, h.key_bits) {
                let mut metadata = source.metadata().clone();
                let available = source.len().saturating_sub(h.data_offset);
                metadata.size = h.data_size.min(available);
                return Ok(Decrypted {
                    source,
                    aes,
                    hmac,
                    data_offset: h.data_offset,
                    metadata,
                    last: Mutex::new(None),
                });
            }
        }
    }
    Err(LOCKED.into())
}

/// The image behind an encrypted DMG's header, read a block at a time.
pub struct Decrypted {
    source: Arc<dyn DataSource>,
    aes: Vec<u8>,
    hmac: Vec<u8>,
    data_offset: u64,
    metadata: SourceMetadata,
    /// The last blocks decrypted (reads come in small pieces).
    last: Mutex<Option<(u64, Vec<u8>)>>,
}

impl Decrypted {
    fn decrypt_blocks(&self, first: u64, data: &mut [u8]) {
        for (k, block) in data.chunks_exact_mut(BLOCK as usize).enumerate() {
            let n = (first + k as u64) as u32;
            let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&self.hmac)
                .expect("HMAC takes any key length");
            mac.update(&n.to_be_bytes());
            let iv = mac.finalize().into_bytes();
            let iv = &iv[..16];
            let _ = match self.aes.len() {
                16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(&self.aes, iv)
                    .map(|d| d.decrypt_padded::<NoPadding>(block).map(|_| ())),
                _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.aes, iv)
                    .map(|d| d.decrypt_padded::<NoPadding>(block).map(|_| ())),
            };
        }
    }
}

/// Blocks decrypted at a time when a read is small.
const SPAN: u64 = 128;

impl DataSource for Decrypted {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let size = self.metadata.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset);
        let first = offset / BLOCK;
        let last = (offset + want)
            .div_ceil(BLOCK)
            .max(first + SPAN.min((size.div_ceil(BLOCK)).saturating_sub(first)));
        let mut cache = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = match &*cache {
            Some((at, bytes)) => {
                !(*at <= first
                    && at + (bytes.len() as u64) / BLOCK >= (offset + want).div_ceil(BLOCK))
            }
            None => true,
        };
        if fresh {
            let from = self.data_offset + first * BLOCK;
            let mut bytes = self
                .source
                .read_range(from..self.data_offset + last * BLOCK)?;
            bytes.truncate(bytes.len() / BLOCK as usize * BLOCK as usize);
            self.decrypt_blocks(first, &mut bytes);
            *cache = Some((first, bytes));
        }
        let (at, bytes) = cache.as_ref().expect("filled above");
        let from = (offset - at * BLOCK) as usize;
        let n = bytes.len().saturating_sub(from).min(want as usize);
        buf[..n].copy_from_slice(&bytes[from..from + n]);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::datasource::dmg_image::DmgDataSource;
    use crate::datasource::provider::SourceProvider;

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/dmg")
            .join(name)
    }

    /// Images `hdiutil` made with a password (`motdepasse`, invented): a
    /// compressed one in AES-128 (a UDIF image behind the header) and a
    /// read-write one in AES-256 (a plain GPT disk): closed without the
    /// password, and with it the disk, its HFS+ volume, the file in it.
    #[test]
    fn encrypted_images_open_with_a_password_of_the_case() {
        let _guard = crate::crypto::document_passwords::test_guard();
        for name in ["encrypted_aes128_udzo.dmg", "encrypted_aes256_udrw.dmg"] {
            let path = fixture(name);
            crate::crypto::document_passwords::set(vec!["autre".into()]);
            let err = DmgDataSource::open(&path).err().expect(name).to_string();
            assert!(
                err.contains("aucun des mots de passe du cas"),
                "{name}: {err}"
            );
            // Nor through the raw image fallback the registry tries next.
            let raw = crate::datasource::raw_image::RawImageProvider
                .open(&crate::datasource::provider::OpenHint::Image(path.clone()));
            assert!(raw.is_err(), "{name}");

            crate::crypto::document_passwords::set(vec!["autre".into(), "motdepasse".into()]);
            let disk: Arc<dyn DataSource> = Arc::new(DmgDataSource::open(&path).expect(name));
            let (scheme, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
                .identify(disk.as_ref())
                .unwrap()
                .expect(name);
            assert_eq!(scheme, "GPT", "{name}");
            let registry = crate::filesystem::FileSystemRegistry::with_defaults();
            let fs = parts
                .iter()
                .find_map(|p| {
                    let view: Arc<dyn DataSource> =
                        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
                            Arc::clone(&disk),
                            p.start,
                            p.size,
                            "p".into(),
                        ));
                    registry.mount(view).ok().flatten()
                })
                .expect(name);
            let f = fs.open_file("/secret.txt").expect(name);
            assert_eq!(
                f.read_range(0..f.len()).unwrap(),
                "Le texte secret de la preuve, dans une image chiffrée.\n".as_bytes(),
                "{name}"
            );
        }
        crate::crypto::document_passwords::set(Vec::new());
    }

    /// Among two thousand wrong passwords, a few leave a valid padding: none is taken for
    /// the right one.
    #[test]
    fn a_wrong_password_whose_padding_is_valid_is_refused() {
        use aes::cipher::BlockModeEncrypt;
        let mut kek = [0u8; 24];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(b"motdepasse", &[9; 20], 1, &mut kek);
        let mut wrapped = [&[0x5A; 36][..], b"CKIE\0", &[7; 7]].concat();
        cbc::Encryptor::<des::TdesEde3>::new_from_slices(&kek, &[7; 8])
            .unwrap()
            .encrypt_padded::<NoPadding>(&mut wrapped, 48)
            .unwrap();
        let mut blob = vec![0u8; 0x68];
        for (at, n) in [(0x8, 1u32), (0xC, 20), (0x30, 8), (0x64, 48)] {
            blob[at..at + 4].copy_from_slice(&n.to_be_bytes());
        }
        blob[0x10..0x24].fill(9);
        blob[0x34..0x3C].fill(7);
        blob.extend(wrapped);
        let keys = unwrap(&blob, "motdepasse", 128).unwrap();
        assert_eq!(keys, (vec![0x5A; 16], vec![0x5A; 20]));
        assert!((0..2000).all(|n| unwrap(&blob, &format!("faux{n}"), 128).is_none()));
    }

    #[test]
    fn damaged_headers_never_panic() {
        let mut bytes = std::fs::read(fixture("encrypted_aes128_udzo.dmg")).unwrap();
        // Few rounds: every mutation then derives a key quickly.
        bytes[0x68..0x6C].copy_from_slice(&10u32.to_be_bytes());
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..300 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let mut m = bytes[..0x400].to_vec();
            let at = 8 + rng as usize % (m.len() - 8);
            m[at] ^= (rng >> 32) as u8 | 1;
            let src = crate::datasource::memory::BytesSource::new(m);
            if let Some(h) = header(&src) {
                for blob in &h.blobs {
                    if be32(blob, 8).is_some_and(|r| r <= 1000) {
                        let _ = unwrap(blob, "x", h.key_bits);
                    }
                }
            }
        }
    }
}
