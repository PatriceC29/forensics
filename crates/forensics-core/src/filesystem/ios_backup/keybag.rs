//! What an encrypted iOS backup (iOS 10 and newer) keeps its files with.
//!
//! `Manifest.plist` holds a *keybag* (`BackupKeyBag`: tag/length/value
//! records) and the wrapped key of `Manifest.db` (`ManifestKey`: a 4-byte
//! little-endian protection class and a 40-byte AES-wrapped key). The
//! backup's password gives the key that unwraps the keybag's class keys:
//! PBKDF2-HMAC-SHA256 with the double-protection salt and count (`DPSL`,
//! `DPIC`) when the keybag has them (iOS 10.2 and newer), then
//! PBKDF2-HMAC-SHA1 with `SALT` and `ITER` (10 million on a recent phone:
//! about a second a password). Each file's own key (`EncryptionKey` in its
//! `MBFile` record, same layout as `ManifestKey`) is unwrapped by its class
//! key, and the file is AES-256-CBC with a zero IV and PKCS#7 padding.
//!
//! A right password is told by the RFC 3394 integrity value of an unwrapped
//! key; nothing else of the backup is trusted before that.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
use sha1::Sha1;
use sha2::Sha256;

use crate::datasource::{BackendKind, DataSource, SourceMetadata};

/// Iterations a keybag may ask for at most: a damaged or hostile one must
/// not hang the application (a phone asks for 10 million).
const MAX_ITERATIONS: u32 = 100_000_000;
/// Class keys of a keybag at most (a phone has about a dozen).
const MAX_CLASSES: usize = 64;
const BLOCK: u64 = 16;

/// `WRAP` bit: the class key is wrapped with the passcode-derived key.
const WRAP_PASSCODE: u32 = 2;

/// The records of a TLV list: a 4-character tag, a big-endian length, the
/// value. A truncated last record ends the list.
fn records(data: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        let tag = data.get(at..at + 4)?;
        let len = u32::from_be_bytes(data.get(at + 4..at + 8)?.try_into().ok()?) as usize;
        let value = data.get(at + 8..at.checked_add(8)?.checked_add(len)?)?;
        at += 8 + len;
        Some((tag, value))
    })
}

fn be32(v: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(v.try_into().ok()?))
}

struct ClassRecord {
    class: u32,
    wrap: u32,
    wrapped: Vec<u8>,
}

/// A backup's keybag, read but not yet opened.
pub(super) struct Keybag {
    salt: Vec<u8>,
    iterations: u32,
    double_salt: Option<Vec<u8>>,
    double_iterations: Option<u32>,
    classes: Vec<ClassRecord>,
}

/// The class keys a password opened.
#[derive(Clone)]
pub(super) struct ClassKeys(HashMap<u32, Vec<u8>>);

impl Keybag {
    pub(super) fn parse(data: &[u8]) -> Option<Keybag> {
        let mut bag = Keybag {
            salt: Vec::new(),
            iterations: 0,
            double_salt: None,
            double_iterations: None,
            classes: Vec::new(),
        };
        let mut seen_uuid = false;
        let mut current: Option<ClassRecord> = None;
        for (tag, value) in records(data) {
            match tag {
                // The first UUID is the keybag's; each next one starts a class.
                b"UUID" => {
                    if seen_uuid {
                        if let Some(c) = current.take() {
                            bag.classes.push(c);
                        }
                        current = Some(ClassRecord {
                            class: 0,
                            wrap: 0,
                            wrapped: Vec::new(),
                        });
                    }
                    seen_uuid = true;
                }
                b"SALT" if current.is_none() => bag.salt = value.to_vec(),
                b"ITER" if current.is_none() => bag.iterations = be32(value)?,
                b"DPSL" if current.is_none() => bag.double_salt = Some(value.to_vec()),
                b"DPIC" if current.is_none() => bag.double_iterations = be32(value),
                b"CLAS" => {
                    if let Some(c) = current.as_mut() {
                        c.class = be32(value)?;
                    }
                }
                b"WRAP" => {
                    if let Some(c) = current.as_mut() {
                        c.wrap = be32(value)?;
                    }
                }
                b"WPKY" => {
                    if let Some(c) = current.as_mut() {
                        c.wrapped = value.to_vec();
                    }
                }
                _ => {}
            }
            if bag.classes.len() > MAX_CLASSES {
                return None;
            }
        }
        if let Some(c) = current {
            bag.classes.push(c);
        }
        let sane = |i: u32| (1..=MAX_ITERATIONS).contains(&i);
        (!bag.classes.is_empty()
            && !bag.salt.is_empty()
            && sane(bag.iterations)
            && bag.double_iterations.is_none_or(sane))
        .then_some(bag)
    }

    /// The class keys `password` opens, or `None` when it is not the password.
    pub(super) fn unlock(&self, password: &str) -> Option<ClassKeys> {
        #[cfg(test)]
        TRIED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(password.to_string());
        let mut key = [0u8; 32];
        match (&self.double_salt, self.double_iterations) {
            (Some(salt), Some(iterations)) => {
                let mut first = [0u8; 32];
                pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut first);
                pbkdf2::pbkdf2_hmac::<Sha1>(&first, &self.salt, self.iterations, &mut key);
            }
            _ => pbkdf2::pbkdf2_hmac::<Sha1>(
                password.as_bytes(),
                &self.salt,
                self.iterations,
                &mut key,
            ),
        }
        let keys: HashMap<u32, Vec<u8>> = self
            .classes
            .iter()
            .filter(|c| c.wrap & WRAP_PASSCODE != 0)
            .filter_map(|c| {
                let k = crate::apfs::keybag::unwrap_with(&key, &c.wrapped)?;
                (k.len() == 32).then_some((c.class, k))
            })
            .collect();
        (!keys.is_empty()).then_some(ClassKeys(keys))
    }

    /// [`unlock_any`](Self::unlock_any), the first `leading` passwords tried **one by one, alone, before
    /// any other**: the password recorded as having opened this backup is the right one but for a changed
    /// secret, and trying it among others in parallel would pay for as many derivations as there are
    /// threads (and wait for the slowest) -- one is all it takes.
    pub(super) fn unlock_leading(
        &self,
        passwords: &[String],
        leading: usize,
    ) -> Option<(ClassKeys, usize)> {
        let leading = leading.min(passwords.len());
        for (i, p) in passwords[..leading].iter().enumerate() {
            if let Some(keys) = self.unlock(p) {
                return Some((keys, i));
            }
        }
        self.unlock_any(&passwords[leading..])
            .map(|(keys, i)| (keys, i + leading))
    }

    /// The class keys the first of `passwords` that opens the keybag gives, and
    /// which password it was (its index), the passwords tried on several threads
    /// (each costs a slow derivation).
    pub(super) fn unlock_any(&self, passwords: &[String]) -> Option<(ClassKeys, usize)> {
        let found: Mutex<Option<(ClassKeys, usize)>> = Mutex::new(None);
        let next = AtomicUsize::new(0);
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(passwords.len())
            .min(8);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= passwords.len()
                        || found
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .is_some()
                    {
                        break;
                    }
                    if let Some(keys) = self.unlock(&passwords[i]) {
                        *found.lock().unwrap_or_else(PoisonError::into_inner) = Some((keys, i));
                        break;
                    }
                });
            }
        });
        found.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The passwords a derivation was made for (tests: which were tried, and which were not).
#[cfg(test)]
pub(super) static TRIED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The key bags opened in this session (by the SHA-256 of their bytes), with
/// their class keys and the password that opened them: a backup opened again
/// (a reload, another view) costs no derivation, and a password that opened
/// one backup is tried first on the others (two backups of the same phone).
/// Memory only, gone with the process.
static OPENED: Mutex<Vec<([u8; 32], ClassKeys, String)>> = Mutex::new(Vec::new());

/// Of the key bags opened this session, at most this many are kept.
const MAX_OPENED: usize = 64;

fn digest(raw: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    Sha256::digest(raw).into()
}

/// The class keys and password of key bag `raw` if it was opened this session.
pub(super) fn opened(raw: &[u8]) -> Option<(ClassKeys, String)> {
    let d = digest(raw);
    OPENED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|(k, ..)| *k == d)
        .map(|(_, keys, p)| (keys.clone(), p.clone()))
}

/// Remembers that `password` opened key bag `raw` (`keys`) for this session.
pub(super) fn remember(raw: &[u8], keys: &ClassKeys, password: &str) {
    let d = digest(raw);
    let mut all = OPENED.lock().unwrap_or_else(PoisonError::into_inner);
    if all.iter().any(|(k, ..)| *k == d) {
        return;
    }
    if all.len() >= MAX_OPENED {
        all.remove(0);
    }
    all.push((d, keys.clone(), password.to_string()));
}

/// The passwords that opened a backup this session, most recent first.
pub(super) fn passwords_that_opened() -> Vec<String> {
    OPENED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .rev()
        .map(|(.., p)| p.clone())
        .collect()
}

#[cfg(test)]
pub(super) fn forget_opened() {
    OPENED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

impl ClassKeys {
    /// The key a `ManifestKey`/`EncryptionKey` value wraps: its protection
    /// class (4 bytes, little-endian), then the wrapped key.
    pub(super) fn unwrap(&self, protected: &[u8]) -> Option<[u8; 32]> {
        let class = u32::from_le_bytes(protected.get(..4)?.try_into().ok()?);
        let key = crate::apfs::keybag::unwrap_with(self.0.get(&class)?, protected.get(4..)?)?;
        key.try_into().ok()
    }
}

impl ClassKeys {
    /// The plaintext of a keychain item's `v_Data` (`keychain-backup.plist`, version 3):
    /// version (4, little-endian), protection class (4), the length of the wrapped key
    /// (4), the key (AES-wrapped by the class key), then the item sealed with AES-256-GCM
    /// *without an IV* ([`gcm_open_without_iv`]), its 16-byte tag at the end. Checked on
    /// 3 201 items of a real backup: every one of classes 6 to 8 opens, with a valid tag
    /// each. `None` for another version, a class whose key the password did not open
    /// (9 to 11, "this device only": bound to the phone) or a failed tag.
    pub(super) fn open_keychain_item(&self, data: &[u8]) -> Option<Vec<u8>> {
        let word = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
        };
        if word(0)? != 3 {
            return None;
        }
        let class = word(4)? & 0xF;
        let wrapped_len = word(8)? as usize;
        if wrapped_len > 64 {
            return None;
        }
        let wrapped = data.get(12..12 + wrapped_len)?;
        let sealed = data.get(12 + wrapped_len..)?;
        let key = crate::apfs::keybag::unwrap_with(self.0.get(&class)?, wrapped)?;
        gcm_open_without_iv(&key, sealed)
    }
}

/// GCM multiplication in GF(2^128), blocks as big-endian numbers (NIST SP 800-38D).
fn gf_mul(x: u128, y: u128) -> u128 {
    let (mut z, mut v) = (0u128, y);
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        v = if v & 1 == 1 {
            (v >> 1) ^ (0xE1u128 << 120)
        } else {
            v >> 1
        };
    }
    z
}

/// AES-256-GCM as Apple's keychain does it: **no IV at all**, so the pre-counter
/// block is zero and the counter starts at 1 (a zero-length IV is no GCM the usual
/// libraries accept), no associated data, the 16-byte tag at the end of `sealed`.
fn gcm_open_without_iv(key: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let cipher = aes::Aes256::new_from_slice(key).ok()?;
    let encrypt = |block: [u8; 16]| -> [u8; 16] {
        let mut b = aes::Block::from(block);
        cipher.encrypt_block(&mut b);
        b.into()
    };
    let split = sealed.len().checked_sub(16)?;
    let (ciphertext, tag) = sealed.split_at(split);
    let h = u128::from_be_bytes(encrypt([0; 16]));
    let mut hash = 0u128;
    for chunk in ciphertext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        hash = gf_mul(hash ^ u128::from_be_bytes(block), h);
    }
    // The lengths: no associated data, then the ciphertext's, in bits.
    hash = gf_mul(hash ^ ((ciphertext.len() as u128) * 8), h);
    let expected = (hash ^ u128::from_be_bytes(encrypt([0; 16]))).to_be_bytes();
    if expected.as_slice() != tag {
        return None;
    }
    let mut plain = Vec::with_capacity(ciphertext.len());
    for (i, chunk) in ciphertext.chunks(16).enumerate() {
        let mut counter = [0u8; 16];
        counter[12..].copy_from_slice(&(i as u32 + 1).to_be_bytes());
        let stream = encrypt(counter);
        plain.extend(chunk.iter().zip(stream).map(|(c, s)| c ^ s));
    }
    Some(plain)
}

/// AES-256-CBC with a zero IV over `buf` (a whole number of blocks), the IV
/// being `iv` for a read that starts mid-file.
fn decrypt_blocks(key: &[u8; 32], iv: &[u8; 16], buf: &mut [u8]) -> Option<()> {
    cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
        .ok()?
        .decrypt_padded::<NoPadding>(buf)
        .ok()
        .map(|_| ())
}

/// An encrypted file as the plain bytes it holds, read where asked: a CBC
/// block needs only the ciphertext block before it.
pub(super) struct CbcSource {
    inner: Arc<dyn DataSource>,
    key: [u8; 32],
    len: u64,
    meta: SourceMetadata,
}

impl CbcSource {
    /// `None` when `inner` is not a whole number of blocks, or its padding is
    /// not PKCS#7 (a wrong key, or not an encrypted file).
    pub(super) fn new(inner: Arc<dyn DataSource>, key: [u8; 32]) -> Option<Self> {
        let total = inner.len();
        if !total.is_multiple_of(BLOCK) {
            return None;
        }
        let len = if total == 0 {
            0
        } else {
            // The padding says where the data ends.
            let from = total.saturating_sub(2 * BLOCK);
            let mut tail = inner.read_range(from..total).ok()?;
            let mut iv = [0u8; 16];
            if from > 0 {
                iv.copy_from_slice(&tail[..16]);
                tail.drain(..16);
            }
            decrypt_blocks(&key, &iv, &mut tail)?;
            let pad = u64::from(*tail.last()?);
            let valid = (1..=BLOCK).contains(&pad)
                && tail[tail.len() - pad as usize..]
                    .iter()
                    .all(|b| u64::from(*b) == pad);
            if !valid {
                return None;
            }
            total - pad
        };
        let meta = SourceMetadata {
            display_name: "decrypted".into(),
            backend_kind: BackendKind::LocalFile,
            origin_path: None,
            size: len,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        };
        Some(Self {
            inner,
            key,
            len,
            meta,
        })
    }
}

impl DataSource for CbcSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let end = self.len.min(offset + buf.len() as u64);
        let first = offset / BLOCK;
        let last = (end - 1) / BLOCK;
        // The block before the first one wanted is its IV (zero at the start).
        let from = first.saturating_sub(1) * BLOCK;
        let mut cipher = self.inner.read_range(from..(last + 1) * BLOCK)?;
        let mut iv = [0u8; 16];
        if first > 0 {
            if cipher.len() < 16 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            iv.copy_from_slice(&cipher[..16]);
            cipher.drain(..16);
        }
        if cipher.len() as u64 != (last - first + 1) * BLOCK {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        decrypt_blocks(&self.key, &iv, &mut cipher)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        let skip = (offset - first * BLOCK) as usize;
        let n = (end - offset) as usize;
        buf[..n].copy_from_slice(&cipher[skip..skip + n]);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.meta
    }
}
