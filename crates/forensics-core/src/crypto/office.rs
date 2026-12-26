//! Office documents saved with a password (Word, Excel, PowerPoint 2007 and
//! later; LibreOffice): the document is an OLE2 container holding
//! `EncryptionInfo` and `EncryptedPackage`, the real `.docx`/`.xlsx`/`.pptx`
//! encrypted. Opened with the case's passwords (the empty one, the trousseau,
//! what was typed this session -- never guessed) and Excel's documented
//! default, `VelvetSweatshop` (a workbook protected without a password to
//! open).
//!
//! - **Agile** (version 4.4, Office 2010 and later): XML parameters; the key
//!   from the password by `spinCount` rounds of the named hash, unlocking the
//!   package's key, which decrypts 4 096-byte segments in AES-CBC, each with
//!   its own IV (the hash of the salt and the segment's number).
//! - **Standard** (version x.2, Office 2007): SHA-1, 50 000 rounds, AES-ECB.
//!
//! Format: [MS-OFFCRYPTO] 2.3.4 (described, not copied). The binary formats'
//! own encryption (RC4 of `.doc`/`.xls`/`.ppt`) is not handled.

use base64::Engine;
use sha1::Digest;

use crate::viewer::xml;

/// More rounds than this is damage, not Office (100 000 in practice).
const MAX_SPIN: u32 = 10_000_000;
/// Excel's password for a workbook protected without one to open it.
const EXCEL_DEFAULT: &str = "VelvetSweatshop";

/// Why a package stays closed.
#[derive(Debug, PartialEq, Eq)]
pub enum Closed {
    /// No password of the case opens it.
    NoPassword,
    /// An encryption this reader doesn't handle, or damage.
    Unsupported(String),
}

/// The decrypted package of an `EncryptionInfo` and `EncryptedPackage` pair.
pub fn decrypt(info: &[u8], package: &[u8]) -> Result<Vec<u8>, Closed> {
    let unsupported = |why: &str| Closed::Unsupported(why.to_string());
    let (major, minor) = (le16(info, 0), le16(info, 2));
    let scheme = match (major, minor) {
        (Some(4), Some(4)) => Scheme::Agile(Agile::parse(info.get(8..).unwrap_or(&[]))?),
        (Some(2..=4), Some(2)) => Scheme::Standard(Standard::parse(info)?),
        _ => return Err(unsupported("Office encryption of an unknown version")),
    };
    let size = package
        .get(..8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| unsupported("EncryptedPackage too short"))?;
    let data = &package[8..];
    let mut passwords = super::document_passwords::candidates();
    passwords.push(EXCEL_DEFAULT.to_string());
    for p in passwords {
        let pw: Vec<u8> = p.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let plain = match &scheme {
            Scheme::Agile(a) => a.key(&pw).map(|k| a.data(&k, data)),
            Scheme::Standard(s) => s.key(&pw).and_then(|k| aes_ecb(&k, data)),
        };
        if let Some(mut plain) = plain {
            plain.truncate(size.min(plain.len() as u64) as usize);
            return Ok(plain);
        }
    }
    Err(Closed::NoPassword)
}

enum Scheme {
    Agile(Agile),
    Standard(Standard),
}

#[derive(Clone, Copy)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn of(name: &str) -> Option<Hash> {
        Some(match name {
            "SHA1" | "SHA-1" => Hash::Sha1,
            "SHA256" => Hash::Sha256,
            "SHA384" => Hash::Sha384,
            "SHA512" => Hash::Sha512,
            _ => return None,
        })
    }

    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut d = D::new();
            for p in parts {
                d.update(p);
            }
            d.finalize().to_vec()
        }
        match self {
            Hash::Sha1 => run::<sha1::Sha1>(parts),
            Hash::Sha256 => run::<sha2::Sha256>(parts),
            Hash::Sha384 => run::<sha2::Sha384>(parts),
            Hash::Sha512 => run::<sha2::Sha512>(parts),
        }
    }
}

/// `v` cut, or padded with `0x36`, to `len` bytes.
fn fit(mut v: Vec<u8>, len: usize) -> Vec<u8> {
    v.resize(len, 0x36);
    v
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let whole = data.len() / 16 * 16;
    super::dpapi::aes_cbc_decrypt(key, iv, &data[..whole])
}

// --- Agile --------------------------------------------------------------------

struct Agile {
    /// The package's parameters: salt, hash, block size.
    data_salt: Vec<u8>,
    data_hash: Hash,
    data_block: usize,
    /// The password's: salt, hash, rounds, key length, the sealed values.
    salt: Vec<u8>,
    hash: Hash,
    spin: u32,
    key_len: usize,
    block: usize,
    hash_len: usize,
    verifier_input: Vec<u8>,
    verifier_hash: Vec<u8>,
    key_value: Vec<u8>,
}

const BLOCK_VERIFIER_INPUT: [u8; 8] = [0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79];
const BLOCK_VERIFIER_HASH: [u8; 8] = [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e];
const BLOCK_KEY: [u8; 8] = [0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6];

impl Agile {
    fn parse(xml_bytes: &[u8]) -> Result<Agile, Closed> {
        let bad = |why: &str| Closed::Unsupported(format!("Office Agile encryption: {why}"));
        let root = xml::parse(xml_bytes).map_err(|_| bad("unreadable XML"))?;
        let key_data = root.find("keyData").ok_or_else(|| bad("no keyData"))?;
        // The password's encryptor (a certificate's has no spinCount).
        let mut keys = Vec::new();
        root.find_all("encryptedKey", &mut keys);
        let pw = keys
            .into_iter()
            .find(|k| k.attr("spinCount").is_some())
            .ok_or_else(|| bad("no password key"))?;
        for e in [key_data, pw] {
            if e.attr("cipherAlgorithm") != Some("AES")
                || e.attr("cipherChaining") != Some("ChainingModeCBC")
            {
                return Err(bad("not AES-CBC"));
            }
        }
        let b64 = |e: &xml::El, n: &str| {
            e.attr(n)
                .and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok())
                .ok_or_else(|| bad(n))
        };
        let num = |e: &xml::El, n: &str| {
            e.attr(n)
                .and_then(|v| v.parse::<u32>().ok())
                .ok_or_else(|| bad(n))
        };
        let hash = |e: &xml::El| {
            e.attr("hashAlgorithm")
                .and_then(Hash::of)
                .ok_or_else(|| bad("hash"))
        };
        let key_bits = num(pw, "keyBits")?;
        let block = num(pw, "blockSize")? as usize;
        let data_block = num(key_data, "blockSize")? as usize;
        let spin = num(pw, "spinCount")?;
        if !matches!(key_bits, 128 | 192 | 256) || block != 16 || data_block != 16 {
            return Err(bad("key or block size"));
        }
        if spin > MAX_SPIN {
            return Err(bad("spinCount"));
        }
        Ok(Agile {
            data_salt: b64(key_data, "saltValue")?,
            data_hash: hash(key_data)?,
            data_block,
            salt: b64(pw, "saltValue")?,
            hash: hash(pw)?,
            spin,
            key_len: key_bits as usize / 8,
            block,
            hash_len: num(pw, "hashSize")? as usize,
            verifier_input: b64(pw, "encryptedVerifierHashInput")?,
            verifier_hash: b64(pw, "encryptedVerifierHashValue")?,
            key_value: b64(pw, "encryptedKeyValue")?,
        })
    }

    /// The package's key, when `pw` (UTF-16LE) is the password.
    fn key(&self, pw: &[u8]) -> Option<Vec<u8>> {
        let mut h = self.hash.digest(&[&self.salt, pw]);
        for i in 0..self.spin {
            h = self.hash.digest(&[&i.to_le_bytes(), &h]);
        }
        let derive = |block: &[u8]| fit(self.hash.digest(&[&h, block]), self.key_len);
        let iv = fit(self.salt.clone(), self.block);
        let input = cbc(&derive(&BLOCK_VERIFIER_INPUT), &iv, &self.verifier_input)?;
        let expected = cbc(&derive(&BLOCK_VERIFIER_HASH), &iv, &self.verifier_hash)?;
        let input = input.get(..self.salt.len())?;
        let actual = self.hash.digest(&[input]);
        let n = self.hash_len.min(actual.len());
        if expected.get(..n)? != actual.get(..n)? {
            return None;
        }
        let key = cbc(&derive(&BLOCK_KEY), &iv, &self.key_value)?;
        Some(key.get(..self.key_len)?.to_vec())
    }

    /// The package decrypted: 4 096-byte segments, each with its own IV.
    fn data(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for (i, seg) in data.chunks(4096).enumerate() {
            let iv = fit(
                self.data_hash
                    .digest(&[&self.data_salt, &(i as u32).to_le_bytes()]),
                self.data_block,
            );
            match cbc(key, &iv, seg) {
                Some(plain) => out.extend(plain),
                None => break,
            }
        }
        out
    }
}

// --- Standard -----------------------------------------------------------------

struct Standard {
    salt: Vec<u8>,
    key_len: usize,
    verifier: Vec<u8>,
    verifier_hash: Vec<u8>,
}

impl Standard {
    fn parse(info: &[u8]) -> Result<Standard, Closed> {
        let bad = |why: &str| Closed::Unsupported(format!("Office Standard encryption: {why}"));
        let header_size = le32(info, 8).ok_or_else(|| bad("header"))? as usize;
        let header = info
            .get(12..12usize.saturating_add(header_size))
            .ok_or_else(|| bad("header"))?;
        let alg = le32(header, 8).ok_or_else(|| bad("header"))?;
        let key_bits = le32(header, 16).ok_or_else(|| bad("header"))?;
        if !matches!(alg, 0x660E..=0x6610) || !matches!(key_bits, 128 | 192 | 256) {
            return Err(bad("not AES (RC4 CryptoAPI)"));
        }
        let v = &info[12 + header_size..];
        let salt_len = le32(v, 0).ok_or_else(|| bad("verifier"))? as usize;
        if salt_len != 16 {
            return Err(bad("salt size"));
        }
        let get = |from: usize, len: usize| {
            v.get(from..from + len)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| bad("verifier"))
        };
        Ok(Standard {
            salt: get(4, 16)?,
            key_len: key_bits as usize / 8,
            verifier: get(20, 16)?,
            verifier_hash: get(40, 32)?,
        })
    }

    fn key(&self, pw: &[u8]) -> Option<Vec<u8>> {
        let sha1 = |parts: &[&[u8]]| Hash::Sha1.digest(parts);
        let mut h = sha1(&[&self.salt, pw]);
        for i in 0u32..50_000 {
            h = sha1(&[&i.to_le_bytes(), &h]);
        }
        let h = sha1(&[&h, &0u32.to_le_bytes()]);
        let pad = |c: u8| {
            let mut b = [c; 64];
            for (x, y) in b.iter_mut().zip(&h) {
                *x ^= y;
            }
            sha1(&[&b])
        };
        let key = [pad(0x36), pad(0x5c)].concat()[..self.key_len].to_vec();
        let v = aes_ecb(&key, &self.verifier)?;
        let vh = aes_ecb(&key, &self.verifier_hash)?;
        (sha1(&[&v]) == vh[..20]).then_some(key)
    }
}

fn aes_ecb(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{Array, BlockCipherDecrypt, KeyInit};
    fn run<C: BlockCipherDecrypt + KeyInit>(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let c = C::new_from_slice(key).ok()?;
        let mut out = data[..data.len() / 16 * 16].to_vec();
        for chunk in out.chunks_exact_mut(16) {
            let mut a = Array::try_from(&*chunk).ok()?;
            c.decrypt_block(&mut a);
            chunk.copy_from_slice(&a);
        }
        Some(out)
    }
    match key.len() {
        16 => run::<aes::Aes128>(key, data),
        24 => run::<aes::Aes192>(key, data),
        32 => run::<aes::Aes256>(key, data),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::ole::Cfb;
    use std::sync::Arc;

    fn streams(name: &str) -> (Vec<u8>, Vec<u8>) {
        let path = format!(
            "{}/testdata/office/encrypted/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(path).unwrap();
        let cfb = Cfb::open(Arc::new(crate::viewer::testing::MemorySource::new(bytes))).unwrap();
        (
            cfb.read("/EncryptionInfo").unwrap(),
            cfb.read("/EncryptedPackage").unwrap(),
        )
    }

    fn plain(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/testdata/office/encrypted/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// Real files (msoffcrypto-tool's, password `Password1234_`): closed
    /// without it, decrypted to the very bytes its authors' tool gives.
    #[test]
    fn agile_and_standard_packages_open_with_a_password_of_the_case() {
        let _guard = super::super::document_passwords::test_guard();
        for (file, expected) in [
            ("example_password.docx", Some("example.docx")),
            (
                "ecma376standard_password.docx",
                Some("ecma376standard_password_plain.docx"),
            ),
            ("ecma376agile_sha1_password.xlsx", None),
        ] {
            let (info, package) = streams(file);
            super::super::document_passwords::set(vec!["autre".into()]);
            assert_eq!(decrypt(&info, &package), Err(Closed::NoPassword), "{file}");
            super::super::document_passwords::set(vec!["autre".into(), "Password1234_".into()]);
            let out = decrypt(&info, &package).unwrap();
            assert!(out.starts_with(b"PK\x03\x04"), "{file}");
            if let Some(expected) = expected {
                assert_eq!(out, plain(expected), "{file}");
            }
        }
        super::super::document_passwords::set(Vec::new());
    }

    #[test]
    fn damaged_encryption_info_never_panics() {
        let (info, package) = streams("example_password.docx");
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        // The XML ends the stream: a cut breaks it before any key is derived.
        for n in 0..100 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let mut i = info.clone();
            i.truncate((rng as usize) % i.len());
            let _ = decrypt(&i, &package);
            // A cut package derives keys (100 000 rounds): a few only.
            if n % 25 == 0 {
                let mut p = package.clone();
                p.truncate((rng >> 20) as usize % p.len());
                let _ = decrypt(&info, &p);
            }
        }
    }
}
