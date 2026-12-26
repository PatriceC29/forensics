//! The passwords a Mozilla profile (Thunderbird, Firefox) saves: `logins.json`
//! holds user names and passwords encrypted with a key kept in `key4.db`
//! (NSS), itself protected by the profile's **master password** (empty unless
//! the user set one). Pure Rust on RustCrypto primitives -- no `libnss3`, no C
//! on evidence; `key4.db` is read by [`crate::sqlite`], the hand-written
//! read-only reader.
//!
//! The chain, as NSS and `firefox_decrypt` describe it:
//! 1. `metaData` row `password`: `item1` = the global salt, `item2` = an
//!    encrypted check value that decrypts to `password-check` with the right
//!    master password.
//! 2. `nssPrivate` row whose `a102` is the key id `f8000...01`: `a11` = the
//!    login key, encrypted the same way (3DES: its first 24 bytes).
//! 3. Each login field: base64 of `SEQUENCE { key id, SEQUENCE { cipher OID,
//!    IV }, ciphertext }`, 3DES-CBC (or AES-256-CBC) with PKCS#7 padding.
//!
//! The two ways a blob is encrypted: the old `pbeWithSha1AndTripleDES-CBC`
//! (a SHA-1/HMAC-SHA1 key schedule) and PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC),
//! what Firefox and Thunderbird write today. Verified on a real Firefox
//! profile (PBES2, 3DES logins); the old scheme and AES-encrypted logins are
//! written from the formats' descriptions and round-trip tested only.
//!
//! The legacy **`key3.db`** (Berkeley DB 1.85 hash file, Firefox/Thunderbird
//! before 58, with the logins in `signons.sqlite`) is read too: its pages are
//! parsed by [`hash_pairs`] and its entries rebuilt as the same blobs `key4.db`
//! holds, so one decryption serves both. Everything here works on
//! bytes that come from evidence: every length is checked against what is
//! left, every number from disk is bounded, nothing panics.

use aes::cipher::{BlockModeDecrypt, KeyIvInit};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::sqlite::{self, Database, Value};

/// The `a102` value of the key NSS keeps the login key under.
const LOGIN_KEY_ID: [u8; 16] = [0xf8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

// OID contents (the bytes after tag and length).
const OID_PBE_SHA1_3DES: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];

/// PBKDF2 rounds worth honouring: NSS writes 10 000; a damaged file claiming
/// billions must not hang the app.
const MAX_ROUNDS: u32 = 5_000_000;
const MAX_SALT: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NssError {
    /// Not an NSS key database, or damaged.
    Unreadable(String),
    /// Only the legacy `key3.db` / an unknown scheme.
    Unsupported(String),
}

impl std::fmt::Display for NssError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NssError::Unreadable(m) | NssError::Unsupported(m) => f.write_str(m),
        }
    }
}

/// What `key4.db` holds that decryption needs: small, so it is kept in the
/// case and the passwords can be tried later (a password added to the
/// case's secrets afterwards) without the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMaterial {
    pub global_salt: Vec<u8>,
    /// `metaData.item2`, encrypted `password-check`.
    pub check: Vec<u8>,
    /// `nssPrivate.a11`, the encrypted login key.
    pub wrapped_key: Vec<u8>,
}

impl KeyMaterial {
    /// Reads the material out of a `key4.db`.
    pub fn read(db: &Database) -> Result<KeyMaterial, NssError> {
        let bad = |e: crate::error::ForensicsError| NssError::Unreadable(e.to_string());
        let meta = db
            .table("metaData")
            .map_err(bad)?
            .ok_or_else(|| NssError::Unsupported("no metaData table (not a key4.db)".into()))?;
        let cols = sqlite::table_columns(&meta.sql);
        let col = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
        let (id, item1, item2) = (col("id"), col("item1"), col("item2"));
        let (Some(id), Some(item1), Some(item2)) = (id, item1, item2) else {
            return Err(NssError::Unreadable("unexpected metaData columns".into()));
        };
        let mut password_row = None;
        db.scan(meta.root, &mut |_, values| {
            if values.get(id).and_then(Value::as_text) == Some("password") {
                password_row = Some((
                    values
                        .get(item1)
                        .and_then(Value::as_blob)
                        .map(<[u8]>::to_vec),
                    values
                        .get(item2)
                        .and_then(Value::as_blob)
                        .map(<[u8]>::to_vec),
                ));
                return false;
            }
            true
        })
        .map_err(bad)?;
        let Some((Some(global_salt), Some(check))) = password_row else {
            return Err(NssError::Unreadable("no password row in metaData".into()));
        };

        let private = db
            .table("nssPrivate")
            .map_err(bad)?
            .ok_or_else(|| NssError::Unreadable("no nssPrivate table".into()))?;
        let cols = sqlite::table_columns(&private.sql);
        let col = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
        let (Some(a11), a102) = (col("a11"), col("a102")) else {
            return Err(NssError::Unreadable("unexpected nssPrivate columns".into()));
        };
        // The login key's row; failing that, the first key there is.
        let (mut wanted, mut first) = (None, None);
        db.scan(private.root, &mut |_, values| {
            let Some(blob) = values.get(a11).and_then(Value::as_blob) else {
                return true;
            };
            let is_login_key = a102
                .and_then(|i| values.get(i))
                .and_then(Value::as_blob)
                .is_some_and(|id| id == LOGIN_KEY_ID);
            if is_login_key {
                wanted = Some(blob.to_vec());
                return false;
            }
            first.get_or_insert_with(|| blob.to_vec());
            true
        })
        .map_err(bad)?;
        let wrapped_key = wanted
            .or(first)
            .ok_or_else(|| NssError::Unreadable("no key in nssPrivate".into()))?;
        Ok(KeyMaterial {
            global_salt,
            check,
            wrapped_key,
        })
    }

    /// Reads the material out of a legacy `key3.db` (the whole file): the
    /// `global-salt`, the `password-check` entry (version, salt length,
    /// nickname length, salt, nickname, OID, 16 encrypted bytes) and the
    /// login key's record (the same three-byte header and salt and nickname,
    /// then the DER `EncryptedPrivateKeyInfo`). Both are rebuilt as the DER
    /// blobs `key4.db` has, so [`KeyMaterial::unlock`] needs no second path.
    pub fn read_key3(file: &[u8]) -> Result<KeyMaterial, NssError> {
        let bad = |m: &str| NssError::Unreadable(m.to_string());
        let pairs = hash_pairs(file).ok_or_else(|| bad("not a Berkeley DB hash file"))?;
        let get = |k: &[u8]| {
            pairs
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_slice())
        };
        let global_salt = get(b"global-salt")
            .ok_or_else(|| bad("no global-salt in key3.db"))?
            .to_vec();
        let pc = get(b"password-check").ok_or_else(|| bad("no password-check in key3.db"))?;
        let salt_len = usize::from(*pc.get(1).ok_or_else(|| bad("short password-check"))?);
        let entry_salt = pc
            .get(3..3 + salt_len)
            .filter(|_| salt_len <= MAX_SALT)
            .ok_or_else(|| bad("short password-check"))?;
        let encrypted = pc
            .len()
            .checked_sub(16)
            .and_then(|from| pc.get(from..))
            .ok_or_else(|| bad("short password-check"))?;
        let seq = |parts: &[Vec<u8>]| der(0x30, &parts.concat());
        let check = seq(&[
            seq(&[
                der(0x06, OID_PBE_SHA1_3DES),
                seq(&[der(0x04, entry_salt), der(0x02, &[1])]),
            ]),
            der(0x04, encrypted),
        ]);
        // The login key's record; failing that, the first one that is none of
        // the three bookkeeping entries.
        let record = get(&LOGIN_KEY_ID)
            .or_else(|| {
                pairs
                    .iter()
                    .find(|(k, _)| {
                        ![&b"Version"[..], b"global-salt", b"password-check"]
                            .contains(&k.as_slice())
                    })
                    .map(|(_, v)| v.as_slice())
            })
            .ok_or_else(|| bad("no key in key3.db"))?;
        let start = 3
            + usize::from(*record.get(1).unwrap_or(&0))
            + usize::from(*record.get(2).unwrap_or(&0));
        let wrapped_key = record
            .get(start..)
            .filter(|d| d.first() == Some(&0x30))
            .or_else(|| {
                // A layout this reading does not know: the first SEQUENCE.
                record
                    .iter()
                    .position(|&b| b == 0x30)
                    .and_then(|i| record.get(i..))
            })
            .ok_or_else(|| bad("unreadable key record in key3.db"))?
            .to_vec();
        Ok(KeyMaterial {
            global_salt,
            check,
            wrapped_key,
        })
    }

    /// The login key, when `password` is the master password.
    pub fn unlock(&self, password: &str) -> Option<LoginKey> {
        let check = decrypt_pbe(&self.check, &self.global_salt, password.as_bytes())?;
        if !check.starts_with(b"password-check") {
            return None;
        }
        let payload = decrypt_pbe(&self.wrapped_key, &self.global_salt, password.as_bytes())?;
        // `key4.db` wraps the raw key; `key3.db` a PKCS#8 `PrivateKeyInfo` whose
        // RSA-shaped private exponent is the 24-byte triple-DES key.
        let key = pkcs8_secret(&payload).unwrap_or(payload);
        (key.len() >= 24).then_some(LoginKey(key))
    }

    pub fn to_json(&self) -> serde_json::Value {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        serde_json::json!({
            "globalSalt": b64(&self.global_salt),
            "check": b64(&self.check),
            "wrappedKey": b64(&self.wrapped_key),
        })
    }

    pub fn from_json(v: &serde_json::Value) -> Option<KeyMaterial> {
        let get = |k: &str| {
            let s = v.get(k)?.as_str()?;
            base64::engine::general_purpose::STANDARD.decode(s).ok()
        };
        Some(KeyMaterial {
            global_salt: get("globalSalt")?,
            check: get("check")?,
            wrapped_key: get("wrappedKey")?,
        })
    }
}

/// The key that decrypts a login's fields.
pub struct LoginKey(Vec<u8>);

impl LoginKey {
    /// A `logins.json` field (`encryptedUsername`/`encryptedPassword`), as
    /// text. `None`: not base64, not the expected structure, wrong key, or
    /// not UTF-8.
    pub fn decrypt(&self, field: &str) -> Option<String> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(field.trim())
            .ok()?;
        let (_, seq, _) = tlv(&raw)?;
        let parts = children(seq)?;
        // key id, cipher parameters, ciphertext
        let [(_, _), (0x30, cipher), (0x04, ct)] = parts.as_slice() else {
            return None;
        };
        let c = children(cipher)?;
        let [(0x06, oid), (0x04, iv)] = c.as_slice() else {
            return None;
        };
        let plain = if *oid == OID_DES_EDE3_CBC {
            des3_cbc_decrypt(self.0.get(..24)?, iv, ct)?
        } else if *oid == OID_AES256_CBC {
            aes256_cbc_decrypt(self.0.get(..32)?, iv, ct)?
        } else {
            return None;
        };
        String::from_utf8(plain).ok()
    }
}

/// The key of a `key3.db` record once decrypted: `PrivateKeyInfo { version,
/// algorithm, OCTET STRING { SEQUENCE { version, modulus, publicExponent,
/// privateExponent ... } } }`, the private exponent (the 4th integer) being
/// the 24 key bytes NSS stored. `None` when the bytes are not that structure
/// (`key4.db`'s raw key).
fn pkcs8_secret(payload: &[u8]) -> Option<Vec<u8>> {
    let (0x30, info, _) = tlv(payload)? else {
        return None;
    };
    let parts = children(info)?;
    let [(0x02, _), (0x30, _), (0x04, octets)] = parts.as_slice() else {
        return None;
    };
    let (0x30, rsa, _) = tlv(octets)? else {
        return None;
    };
    let ints = children(rsa)?;
    let (0x02, exponent) = *ints.get(3)? else {
        return None;
    };
    let exponent = exponent.strip_prefix(&[0]).unwrap_or(exponent);
    (exponent.len() == 24).then(|| exponent.to_vec())
}

// --- The legacy key3.db: a Berkeley DB 1.85 hash file ---

/// Pages read at most from a `key3.db` (it is a few pages).
const MAX_PAGES: usize = 4096;

/// A DER element: `tag`, the length, the content.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n <= 0xFF => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// Every key/data pair of the hash pages of a Berkeley DB 1.85 file (what
/// Mozilla's `dbm` writes): header ints in the byte order the magic shows,
/// pages in the one its `lorder` field says (little-endian in every
/// `key3.db` seen, whatever the header's). A page is `n`, then `n` offsets
/// (key, data, key, data...), the free-space and overflow words; the keys
/// and data are packed from the end of the page, the first pair last. Pairs
/// too big for a page (`BIGPAIR` chains) and pages that are not hash pages
/// (bitmaps) are skipped: a key database's entries are small.
fn hash_pairs(file: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let magic = file.get(0..4)?;
    let header_be = match magic {
        [0x00, 0x06, 0x15, 0x61] => true,
        [0x61, 0x15, 0x06, 0x00] => false,
        _ => return None,
    };
    let int = |at: usize| -> Option<u32> {
        let b: [u8; 4] = file.get(at..at + 4)?.try_into().ok()?;
        Some(if header_be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let bsize = usize::try_from(int(12)?).ok()?;
    if !(256..=65536).contains(&bsize) || !bsize.is_power_of_two() {
        return None;
    }
    let pages_le = int(8)? != 4321;
    let hdrpages = usize::try_from(int(0x3c)?).ok()?.clamp(1, 64);
    let mut out = Vec::new();
    for page in file.chunks_exact(bsize).skip(hdrpages).take(MAX_PAGES) {
        let word = |i: usize| -> Option<usize> {
            let b: [u8; 2] = page.get(i * 2..i * 2 + 2)?.try_into().ok()?;
            Some(usize::from(if pages_le {
                u16::from_le_bytes(b)
            } else {
                u16::from_be_bytes(b)
            }))
        };
        let Some(n) = word(0) else { continue };
        if n == 0 || n % 2 != 0 || n > bsize / 4 {
            continue;
        }
        let Some(offs) = (1..=n).map(word).collect::<Option<Vec<usize>>>() else {
            continue;
        };
        for pair in 0..n / 2 {
            let (key_at, data_at) = (offs[2 * pair], offs[2 * pair + 1]);
            let key_end = if pair == 0 { bsize } else { offs[2 * pair - 1] };
            if data_at <= key_at && key_at < key_end && key_end <= bsize {
                out.push((
                    page[key_at..key_end].to_vec(),
                    page[data_at..key_at].to_vec(),
                ));
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

// --- NSS's encrypted blobs ---

/// `SEQUENCE { SEQUENCE { OID, params }, OCTET STRING }` decrypted with
/// `password` and the global salt.
fn decrypt_pbe(blob: &[u8], global_salt: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    let (_, seq, _) = tlv(blob)?;
    let top = children(seq)?;
    let [(0x30, algo), (0x04, ct)] = top.as_slice() else {
        return None;
    };
    let a = children(algo)?;
    let (0x06, oid) = *a.first()? else {
        return None;
    };
    let params = a.get(1)?;
    if oid == OID_PBE_SHA1_3DES {
        let p = children(params.1)?;
        let (0x04, salt) = *p.first()? else {
            return None;
        };
        if salt.len() > MAX_SALT {
            return None;
        }
        let (key, iv) = old_key_schedule(global_salt, password, salt);
        des3_cbc_decrypt(&key, &iv, ct)
    } else if oid == OID_PBES2 {
        // PBES2-params: SEQUENCE { KDF SEQUENCE { OID pbkdf2, params }, cipher SEQUENCE { OID, IV } }
        let p = children(params.1)?;
        let [(0x30, kdf), (0x30, cipher)] = p.as_slice() else {
            return None;
        };
        let k = children(kdf)?;
        let [(0x06, _), (0x30, kdf_params)] = k.as_slice() else {
            return None;
        };
        let kp = children(kdf_params)?;
        let (0x04, salt) = *kp.first()? else {
            return None;
        };
        let (0x02, rounds) = *kp.get(1)? else {
            return None;
        };
        let rounds = u32::try_from(be_uint(rounds)?)
            .ok()
            .filter(|r| (1..=MAX_ROUNDS).contains(r))?;
        if salt.len() > MAX_SALT {
            return None;
        }
        // Optional key length, then the optional PRF (HMAC-SHA1 when absent).
        let prf = kp
            .iter()
            .skip(2)
            .find(|(t, _)| *t == 0x30)
            .and_then(|(_, p)| children(p))
            .and_then(|c| c.first().map(|(_, o)| *o));
        let sha256 = match prf {
            None => false,
            Some(o) if o == OID_HMAC_SHA256 => true,
            Some(o) if o == OID_HMAC_SHA1 => false,
            Some(_) => return None,
        };
        let c = children(cipher)?;
        let [(0x06, enc), (0x04, iv)] = c.as_slice() else {
            return None;
        };
        if *enc != OID_AES256_CBC {
            return None;
        }
        // NSS writes the 16-byte IV as 14 bytes, the DER header `04 0e`
        // being implied.
        let iv: Vec<u8> = if iv.len() == 14 {
            [&[0x04, 0x0e][..], iv].concat()
        } else {
            iv.to_vec()
        };
        let seed = Sha1::new()
            .chain_update(global_salt)
            .chain_update(password)
            .finalize();
        let mut key = [0u8; 32];
        if sha256 {
            pbkdf2::pbkdf2_hmac::<Sha256>(&seed, salt, rounds, &mut key);
        } else {
            pbkdf2::pbkdf2_hmac::<Sha1>(&seed, salt, rounds, &mut key);
        }
        aes256_cbc_decrypt(&key, &iv, ct)
    } else {
        None
    }
}

/// `pbeWithSha1AndTripleDES-CBC`'s key and IV (NSS `nsspkcs5`, one round).
fn old_key_schedule(global_salt: &[u8], password: &[u8], salt: &[u8]) -> ([u8; 24], [u8; 8]) {
    let hp = Sha1::new()
        .chain_update(global_salt)
        .chain_update(password)
        .finalize();
    let mut pes = salt.to_vec();
    pes.resize(salt.len().max(20), 0);
    let chp = Sha1::new().chain_update(hp).chain_update(salt).finalize();
    let mac = |parts: &[&[u8]]| {
        let mut m = <Hmac<Sha1> as Mac>::new_from_slice(&chp).expect("HMAC takes any key length");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes()
    };
    let k1 = mac(&[&pes, salt]);
    let tk = mac(&[&pes]);
    let k2 = mac(&[&tk, salt]);
    let k: Vec<u8> = k1.iter().chain(k2.iter()).copied().collect();
    let (mut key, mut iv) = ([0u8; 24], [0u8; 8]);
    key.copy_from_slice(&k[..24]);
    iv.copy_from_slice(&k[k.len() - 8..]);
    (key, iv)
}

fn des3_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    unpad_decrypt(
        cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv).ok()?,
        ct,
    )
}

fn aes256_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    unpad_decrypt(
        cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).ok()?,
        ct,
    )
}

fn unpad_decrypt<D: BlockModeDecrypt>(d: D, ct: &[u8]) -> Option<Vec<u8>> {
    let mut buf = ct.to_vec();
    let n = d
        .decrypt_padded::<aes::cipher::block_padding::Pkcs7>(&mut buf)
        .ok()?
        .len();
    buf.truncate(n);
    Some(buf)
}

// --- A just-enough DER reader: bounds-checked, no recursion, no allocation
// sized by the data (a `Vec` of at most `MAX_CHILDREN` slices). ---

const MAX_CHILDREN: usize = 32;

/// One element: its tag, its content, and what follows it.
fn tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |a, b| a << 8 | usize::from(*b));
        (len, &rest[n..])
    };
    (len <= rest.len()).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The elements of a constructed value.
fn children(mut content: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while !content.is_empty() {
        if out.len() == MAX_CHILDREN {
            return None;
        }
        let (tag, c, rest) = tlv(content)?;
        out.push((tag, c));
        content = rest;
    }
    Some(out)
}

fn be_uint(b: &[u8]) -> Option<u64> {
    let b = match b {
        [0, rest @ ..] => rest,
        _ => b,
    };
    (b.len() <= 8).then(|| b.iter().fold(0u64, |a, x| a << 8 | u64::from(*x)))
}

#[cfg(test)]
pub(crate) mod tests;
