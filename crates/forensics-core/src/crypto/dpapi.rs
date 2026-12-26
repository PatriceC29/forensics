//! Windows DPAPI: the master key files (`%APPDATA%\Microsoft\Protect\<SID>\<GUID>`)
//! and the blobs `CryptProtectData` makes (Chromium's `Local State` key, its
//! pre-v80 passwords and cookies). A master key file holds the user's master
//! key encrypted with a key derived from the user's password and SID; a blob
//! names the master key that encrypted it. Only the user's own password (or the
//! empty one) opens a master key here: domain and system keys are out of reach
//! of the evidence.
//!
//! The formats and derivations are the ones documented by `dpapick` and
//! `impacket`; they are checked against a master key file and blobs made by a
//! real Windows 11 (`testdata/dpapi`). Every length comes from the evidence
//! and is bounded by the bytes actually there; the PBKDF2 round count is capped.

use aes::cipher::{block_padding::NoPadding, block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, Mac};
use md4::Md4;
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};

/// More PBKDF2 rounds than any Windows writes (8 000 to 10 000 is usual).
const MAX_ROUNDS: u32 = 2_000_000;

/// The hash algorithms (`ALG_ID`) DPAPI uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_id(id: u32) -> Option<Hash> {
        Some(match id {
            // 0x8009 (`CALG_HMAC`) is what Windows XP writes: HMAC-SHA-1.
            0x8004 | 0x8009 => Hash::Sha1,
            0x800c => Hash::Sha256,
            0x800d => Hash::Sha384,
            0x800e => Hash::Sha512,
            _ => return None,
        })
    }

    fn digest_len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    fn block_len(self) -> usize {
        match self {
            Hash::Sha1 | Hash::Sha256 => 64,
            Hash::Sha384 | Hash::Sha512 => 128,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => Sha1::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<M: Mac + hmac::digest::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = <M as Mac>::new_from_slice(key).expect("HMAC takes any key length");
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().to_vec()
        }
        match self {
            Hash::Sha1 => run::<Hmac<Sha1>>(key, parts),
            Hash::Sha256 => run::<Hmac<Sha256>>(key, parts),
            Hash::Sha384 => run::<Hmac<Sha384>>(key, parts),
            Hash::Sha512 => run::<Hmac<Sha512>>(key, parts),
        }
    }

    /// **Not RFC 2898.** A real Windows-made master key only unwraps with
    /// this exact deviation: standard PBKDF2 re-hashes the *previous* block
    /// (`U_i = PRF(P, U_{i-1})`) before XOR-ing it in; Microsoft's own KDF
    /// instead re-hashes the *running XOR itself* each round. Confirmed
    /// against `testdata/dpapi`'s real master key file (`crypto::dpapi`'s
    /// own tests) and cross-checked against `dpapick3`'s independent
    /// reverse-engineering (its `crypto.pbkdf2`, which documents the same
    /// deviation). `pbkdf2::pbkdf2_hmac` -- textbook-correct -- never opens
    /// a real Windows master key file.
    fn pbkdf2(self, password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
        fn run<D: Mac + hmac::digest::KeyInit>(
            password: &[u8],
            salt: &[u8],
            rounds: u32,
            out: &mut [u8],
        ) {
            let mut block = 1u32;
            let mut at = 0;
            while at < out.len() {
                let mut msg = salt.to_vec();
                msg.extend(block.to_be_bytes());
                block += 1;
                let mut derived =
                    <D as Mac>::new_from_slice(password).expect("HMAC takes any key length");
                derived.update(&msg);
                let mut derived = derived.finalize().into_bytes().to_vec();
                for _ in 0..rounds.saturating_sub(1) {
                    let mut actual =
                        <D as Mac>::new_from_slice(password).expect("HMAC takes any key length");
                    actual.update(&derived);
                    let actual = actual.finalize().into_bytes();
                    for (d, a) in derived.iter_mut().zip(actual.as_slice()) {
                        *d ^= a;
                    }
                }
                let n = derived.len().min(out.len() - at);
                out[at..at + n].copy_from_slice(&derived[..n]);
                at += n;
            }
        }
        match self {
            Hash::Sha1 => run::<Hmac<Sha1>>(password, salt, rounds, out),
            Hash::Sha256 => run::<Hmac<Sha256>>(password, salt, rounds, out),
            Hash::Sha384 => run::<Hmac<Sha384>>(password, salt, rounds, out),
            Hash::Sha512 => run::<Hmac<Sha512>>(password, salt, rounds, out),
        }
    }
}

/// The ciphers (`ALG_ID`) DPAPI uses; always CBC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cipher {
    Tdes,
    Aes128,
    Aes192,
    Aes256,
}

impl Cipher {
    fn from_id(id: u32) -> Option<Cipher> {
        Some(match id {
            0x6603 => Cipher::Tdes,
            0x660e => Cipher::Aes128,
            0x660f => Cipher::Aes192,
            0x6610 => Cipher::Aes256,
            _ => return None,
        })
    }

    fn key_len(self) -> usize {
        match self {
            Cipher::Tdes | Cipher::Aes192 => 24,
            Cipher::Aes128 => 16,
            Cipher::Aes256 => 32,
        }
    }

    fn iv_len(self) -> usize {
        if self == Cipher::Tdes {
            8
        } else {
            16
        }
    }

    /// CBC decryption; `pkcs7` removes the padding, else the length must be whole blocks.
    fn decrypt(self, key: &[u8], iv: &[u8], data: &[u8], pkcs7: bool) -> Option<Vec<u8>> {
        fn run<D: BlockModeDecrypt>(d: D, data: &[u8], pkcs7: bool) -> Option<Vec<u8>> {
            let mut buf = data.to_vec();
            let n = if pkcs7 {
                d.decrypt_padded::<Pkcs7>(&mut buf).ok()?.len()
            } else {
                d.decrypt_padded::<NoPadding>(&mut buf).ok()?.len()
            };
            buf.truncate(n);
            Some(buf)
        }
        let key = key.get(..self.key_len())?;
        match self {
            Cipher::Tdes => run(
                cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv).ok()?,
                data,
                pkcs7,
            ),
            Cipher::Aes128 => run(
                cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv).ok()?,
                data,
                pkcs7,
            ),
            Cipher::Aes192 => run(
                cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv).ok()?,
                data,
                pkcs7,
            ),
            Cipher::Aes256 => run(
                cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).ok()?,
                data,
                pkcs7,
            ),
        }
    }
}

/// Bounds-checked little-endian reads.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(v)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }

    /// A length-prefixed field.
    fn field(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }
}

/// A GUID in its binary form (`Data1..3` little-endian) as lower-case text.
pub(crate) fn guid_text(b: &[u8]) -> Option<String> {
    let b: &[u8; 16] = b.try_into().ok()?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes(b[0..4].try_into().ok()?),
        u16::from_le_bytes(b[4..6].try_into().ok()?),
        u16::from_le_bytes(b[6..8].try_into().ok()?),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A master key file: its GUID and the encrypted master key.
#[derive(Debug)]
pub struct MasterKeyFile {
    /// The GUID in the file's name, lower case.
    pub guid: String,
    salt: [u8; 16],
    rounds: u32,
    hash: Hash,
    cipher: Cipher,
    data: Vec<u8>,
}

impl MasterKeyFile {
    pub fn parse(file: &[u8]) -> Option<MasterKeyFile> {
        let mut r = Reader { b: file, at: 0 };
        let version = r.u32()?;
        if !(1..=2).contains(&version) {
            return None;
        }
        r.bytes(8)?;
        let name = r.bytes(72)?;
        let units: Vec<u16> = name
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let guid = String::from_utf16(&units).ok()?.to_ascii_lowercase();
        r.bytes(12)?; // unknown, policy, flags
        let master_len = usize::try_from(r.u64()?).ok()?;
        r.bytes(24)?; // backup key, credential history, domain key lengths
        let blob = r.bytes(master_len)?;
        let mut m = Reader { b: blob, at: 0 };
        m.u32()?; // version
        let salt: [u8; 16] = m.bytes(16)?.try_into().ok()?;
        let rounds = m.u32()?;
        let hash = Hash::from_id(m.u32()?)?;
        let cipher = Cipher::from_id(m.u32()?)?;
        let data = blob.get(m.at..)?.to_vec();
        ((1..=MAX_ROUNDS).contains(&rounds) && !data.is_empty()).then_some(MasterKeyFile {
            guid,
            salt,
            rounds,
            hash,
            cipher,
            data,
        })
    }

    /// The master key (as DPAPI uses it: the SHA-1 of the 64 stored bytes) when
    /// `password` is the password of the user whose SID is `sid`. Both the local
    /// account's derivation (SHA-1 of the password) and the domain one (NTLM
    /// hash) are tried.
    pub fn unlock(&self, sid: &str, password: &str) -> Option<Vec<u8>> {
        let pw = utf16le(password);
        let sid = utf16le(&format!("{sid}\0"));
        let sha1_key = Hash::Sha1.hmac(&Sha1::digest(&pw), &[&sid]);
        let ntlm_key = Hash::Sha1.hmac(&Md4::digest(&pw), &[&sid]);
        [sha1_key, ntlm_key]
            .iter()
            .find_map(|prekey| self.unlock_with(prekey))
    }

    /// The master key of the **machine** (`S-1-5-18`), given the two 20-byte
    /// halves of the `DPAPI_SYSTEM` LSA secret ([`crate::crypto::lsa`]): each is
    /// tried as it is and as the SHA-1 HMAC of the SID, the file's own integrity
    /// check telling which one it was.
    pub fn unlock_system(&self, machine: &[u8], user: &[u8]) -> Option<Vec<u8>> {
        let sid = utf16le("S-1-5-18\0");
        [user, machine].iter().find_map(|half| {
            self.unlock_with(half)
                .or_else(|| self.unlock_with(&Hash::Sha1.hmac(half, &[&sid])))
        })
    }

    fn unlock_with(&self, prekey: &[u8]) -> Option<Vec<u8>> {
        let (klen, ilen) = (self.cipher.key_len(), self.cipher.iv_len());
        let mut derived = vec![0u8; klen + ilen];
        self.hash
            .pbkdf2(prekey, &self.salt, self.rounds, &mut derived);
        let clear = self
            .cipher
            .decrypt(&derived[..klen], &derived[klen..], &self.data, false)?;
        let dl = self.hash.digest_len();
        if clear.len() < 16 + dl + 64 {
            return None;
        }
        let key = &clear[clear.len() - 64..];
        let mac_key = self.hash.hmac(prekey, &[&clear[..16]]);
        let mac = self.hash.hmac(&mac_key, &[key]);
        (mac == clear[16..16 + dl]).then(|| Sha1::digest(key).to_vec())
    }
}

/// A DPAPI blob (`DATA_BLOB` as `CryptProtectData` outputs it).
#[derive(Debug)]
pub struct Blob {
    /// The master key's GUID, lower case.
    pub master_key: String,
    salt: Vec<u8>,
    cipher: Cipher,
    hash: Hash,
    data: Vec<u8>,
}

impl Blob {
    pub fn parse(b: &[u8]) -> Option<Blob> {
        let mut r = Reader { b, at: 0 };
        r.u32()?; // version
        r.bytes(16)?; // provider
        r.u32()?; // master key version
        let master_key = guid_text(r.bytes(16)?)?;
        r.u32()?; // flags
        r.field()?; // description
        let cipher = Cipher::from_id(r.u32()?)?;
        r.u32()?; // key length in bits
        let salt = r.field()?.to_vec();
        r.field()?; // strong
        let hash = Hash::from_id(r.u32()?)?;
        r.u32()?; // hash length in bits
        r.field()?; // HMAC key
        let data = r.field()?.to_vec();
        Some(Blob {
            master_key,
            salt,
            cipher,
            hash,
            data,
        })
    }

    /// The plain bytes, given the master key (from [`MasterKeyFile::unlock`]) and
    /// the entropy the caller gave `CryptProtectData`, if any.
    pub fn decrypt(&self, master_key: &[u8], entropy: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut session = self
            .hash
            .hmac(master_key, &[&self.salt, entropy.unwrap_or(&[])]);
        // `CryptDeriveKey`: a long key is hashed, a short one stretched with the ipad/opad construction.
        if session.len() > self.hash.block_len() {
            session = self.hash.hash(&session);
        }
        if session.len() < self.cipher.key_len() {
            let pad = |fill: u8| -> Vec<u8> {
                let mut p = vec![fill; self.hash.block_len()];
                for (p, s) in p.iter_mut().zip(&session) {
                    *p ^= s;
                }
                p
            };
            let mut stretched = self.hash.hash(&pad(0x36));
            stretched.extend(self.hash.hash(&pad(0x5c)));
            session = stretched;
        }
        let iv = vec![0u8; self.cipher.iv_len()];
        self.cipher.decrypt(&session, &iv, &self.data, true)
    }
}

/// Chrome's "application-bound" key record (Chrome 127+, `v20` values): what
/// is inside `os_crypt.app_bound_encrypted_key` once both its DPAPI layers
/// are peeled with ordinary [`Blob::parse`]/[`Blob::decrypt`] (the elevated
/// service's own -- offline, [`MasterKeyFile::unlock_system`] -- then, inside
/// that, the owning user's own, like any other blob of theirs). What comes
/// out is the service's own bookkeeping (the browser's path, a protection
/// level) and the real key, still sealed with a key `elevation_service.exe`
/// embeds for its build -- one secret of one executable, [`open_key`] never
/// embeds or fetches it, and stops there without it.
///
/// Design: Chrome's "Application-Bound Encryption" (Google's security blog,
/// July 2024); the record's own length-prefixed layout from public
/// reverse-engineering (a format reference, no code copied, per this
/// project's rule on third-party research). The two DPAPI layers are checked
/// against a real Windows image; the record itself only by its own length
/// fields, for lack of the service's key to check it against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBoundRecord {
    /// What the service checked before sealing the key for this install.
    pub protection_level: u8,
    /// The browser's own path, as the service normalized it.
    pub path: String,
    /// Which scheme seals the key: 1 is AES-256-GCM with the service's own
    /// key ([`open_key`]); another value is a later build's scheme, not read.
    pub flag: u8,
    /// Flag 1's own payload (after the flag byte): a 12-byte nonce, then the
    /// ciphertext and its GCM tag.
    key_blob: Vec<u8>,
}

/// A record's fields are never sized by an on-disk value without a bound:
/// Chrome's own path and key are a few hundred bytes, never more.
const MAX_APP_BOUND_FIELD: usize = 1 << 16;

/// `plain` is both DPAPI layers already peeled (an ordinary [`Blob::decrypt`]
/// of the inner, user-protected blob): `[length][protection level, path]
/// [length][flag, key blob]`, each length a 4-byte little-endian count of the
/// bytes right after it.
pub fn parse_app_bound_record(plain: &[u8]) -> Option<AppBoundRecord> {
    let u32_le = |at: usize| -> Option<usize> {
        usize::try_from(u32::from_le_bytes(plain.get(at..at + 4)?.try_into().ok()?)).ok()
    };
    let validation_len = u32_le(0).filter(|n| (1..=MAX_APP_BOUND_FIELD).contains(n))?;
    let validation = plain.get(4..4 + validation_len)?;
    let (level, path) = validation.split_first()?;
    let at = 4 + validation_len;
    let key_len = u32_le(at).filter(|n| (1..=MAX_APP_BOUND_FIELD).contains(n))?;
    let key_blob = plain.get(at + 4..at + 4 + key_len)?;
    let (flag, rest) = key_blob.split_first()?;
    Some(AppBoundRecord {
        protection_level: *level,
        path: String::from_utf8_lossy(path).into_owned(),
        flag: *flag,
        key_blob: rest.to_vec(),
    })
}

/// The browser's real 32-byte `os_crypt` key, when `elevation_key` (the
/// service's own embedded AES-256 key for this build) opens a flag-1 record.
pub fn open_app_bound_key(record: &AppBoundRecord, elevation_key: &[u8; 32]) -> Option<[u8; 32]> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit};
    if record.flag != 1 {
        return None;
    }
    let (nonce, ct) = (record.key_blob.get(..12)?, record.key_blob.get(12..)?);
    let cipher = Aes256Gcm::new_from_slice(elevation_key).ok()?;
    cipher
        .decrypt(nonce.try_into().ok()?, ct)
        .ok()?
        .try_into()
        .ok()
}

/// AES-CBC without padding (a whole number of blocks), the cipher by the key's
/// length (16, 24 or 32 bytes): what the Windows Vault encrypts its attributes with.
pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let cipher = match key.len() {
        16 => Cipher::Aes128,
        24 => Cipher::Aes192,
        32 => Cipher::Aes256,
        _ => return None,
    };
    cipher.decrypt(key, iv, data, false)
}

/// Chromium's own value encryption: `v10`/`v11` once `os_crypt`'s key is
/// unwrapped (`Blob::decrypt` of `Local State`'s `encrypted_key`), `v20` once
/// [`open_app_bound_key`]'s key is -- the wire shape is the same for all
/// three, a 12-byte nonce then ciphertext and tag, AES-256-GCM, no associated
/// data; only the key differs, and is the caller's to supply correctly.
/// `None` on any malformed or wrong-key input -- never a partial result.
pub fn chromium_gcm_decrypt(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit};
    let rest = [b"v10", b"v11", b"v20"]
        .iter()
        .find_map(|p| data.strip_prefix(*p))?;
    let (nonce, ct) = (rest.get(..12)?, rest.get(12..)?);
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    cipher.decrypt(nonce.try_into().ok()?, ct).ok()
}

/// Chromium's value encryption on macOS and Linux: `v10`/`v11` + ciphertext,
/// AES-128-CBC with sixteen spaces for IV (the key is PBKDF2 of a password,
/// `artifacts::browsers`). `None` on a wrong key or a padding that is not one.
pub fn chromium_cbc_decrypt(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let rest = data
        .strip_prefix(b"v10")
        .or_else(|| data.strip_prefix(b"v11"))?;
    let mut buf = rest.to_vec();
    let n = cbc::Decryptor::<aes::Aes128>::new_from_slices(key, &[b' '; 16])
        .ok()?
        .decrypt_padded::<Pkcs7>(&mut buf)
        .ok()?
        .len();
    buf.truncate(n);
    Some(buf)
}

#[cfg(test)]
mod tests;
