//! PKCS#12 (`.pfx`, `.p12`, RFC 7292): the certificates and private keys a
//! file exports, opened with its password -- what "Importer un certificat"
//! puts into the case's store (`case::certificates`). The password is checked
//! by the file's own MAC (PKCS#12's or PBMAC1, SHA-1 and SHA-2), else by the
//! decryption itself: a padding, a key that parses. Read: the bags of keys (plain or shrouded) and of X.509
//! certificates, encrypted by PBES2 (PBKDF2, AES-CBC or 3DES: what Windows and
//! OpenSSL 3 write) or by PKCS#12's own 3DES; RC2 (an old export's certificate
//! bag) is not read -- its key, encrypted apart, still is.

use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use super::x509::{children, element, element_of};

/// What a PKCS#12 file holds.
#[derive(Debug, Default)]
pub struct Contents {
    /// DER certificates.
    pub certificates: Vec<Vec<u8>>,
    /// DER private keys (PKCS#8).
    pub keys: Vec<Vec<u8>>,
    /// Bags left closed (RC2, an unknown scheme).
    pub unread: usize,
}

/// Why a file was not opened.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a PKCS#12 file.
    NotPkcs12,
    /// None of the passwords is its.
    WrongPassword,
}

const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01,
];
const SHROUDED_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const CERT_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
];
const X509_CERTIFICATE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
const PBE_SHA1_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];
const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const PBMAC1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0e];
const HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
const SHA1_OID: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const SHA256_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA384_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const SHA512_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// Key derivations of a file at most this many rounds: more is a file made to
/// hang the application (real ones: 1 to 600 000), or a scheme this does not
/// read ([`rounds`]).
const MAX_ITERATIONS: u64 = 1_000_000;
/// Bags read at most.
const MAX_BAGS: usize = 1024;

/// An INTEGER as a number.
fn number(int: &[u8]) -> Option<u64> {
    (int.len() <= 8).then(|| int.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b)))
}

/// The rounds an INTEGER says, `None` beyond [`MAX_ITERATIONS`]: fewer would make
/// another key, and call the right password wrong.
fn rounds(int: &[u8]) -> Option<u64> {
    number(int)
        .map(|n| n.max(1))
        .filter(|n| *n <= MAX_ITERATIONS)
}

/// An OCTET STRING's bytes, primitive or (BER) constructed of primitive pieces.
fn octets(tag: u8, value: &[u8]) -> Option<Vec<u8>> {
    match tag {
        0x04 => Some(value.to_vec()),
        0x24 => Some(
            children(value, 4096)
                .into_iter()
                .filter(|(t, _)| *t == 0x04)
                .flat_map(|(_, v)| v.to_vec())
                .collect(),
        ),
        _ => None,
    }
}

/// PKCS#12's key derivation (RFC 7292 appendix B.2) with SHA-1 or SHA-2, whose
/// blocks are `V` bytes (64, 128 for SHA-384 and SHA-512): `id` 1 a key, 2 an IV, 3 a MAC key; `password` already as BMPString.
fn kdf<D: Digest, const V: usize>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    id: u8,
    len: usize,
) -> Vec<u8> {
    let fill = |s: &[u8]| -> Vec<u8> {
        if s.is_empty() {
            return Vec::new();
        }
        let n = V * s.len().div_ceil(V);
        s.iter().copied().cycle().take(n).collect()
    };
    let mut i: Vec<u8> = fill(salt);
    i.extend(fill(password));
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let mut h = D::new();
        h.update([id; V]);
        h.update(&i);
        let mut a = h.finalize();
        for _ in 1..iterations {
            a = D::digest(&a);
        }
        out.extend_from_slice(&a);
        let b: Vec<u8> = a.iter().copied().cycle().take(V).collect();
        for block in i.chunks_mut(V) {
            let mut carry = 1u16;
            for k in (0..V).rev() {
                let sum = u16::from(block[k]) + u16::from(b[k]) + carry;
                block[k] = sum as u8;
                carry = sum >> 8;
            }
        }
    }
    out.truncate(len);
    out
}

/// A password, as text (PBES2) and as PKCS#12 hands it to its own key
/// derivation: BMPString with its two zero bytes.
struct Pass<'a> {
    text: &'a str,
    bmp: Vec<u8>,
}

/// The ways `password` may have been written: the empty one is, depending on
/// the writer, no bytes at all (Windows) or the two zero bytes (OpenSSL).
fn passes(password: &str) -> Vec<Pass<'_>> {
    let bmp = password
        .encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_be_bytes)
        .collect();
    let mut out = vec![Pass {
        text: password,
        bmp,
    }];
    if password.is_empty() {
        out.push(Pass {
            text: password,
            bmp: Vec::new(),
        });
    }
    out
}

/// Why something encrypted stayed closed.
enum Closed {
    /// Not with this password.
    Password,
    /// A scheme this does not read, or a malformed one: no password will do.
    Scheme,
}

fn cbc_decrypt(cipher: &[u8], key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut buf = data.to_vec();
    let n = match cipher {
        AES256_CBC => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .ok()?
            .len(),
        AES192_CBC => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .ok()?
            .len(),
        AES128_CBC => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .ok()?
            .len(),
        DES_EDE3_CBC => cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .ok()?
            .len(),
        _ => return None,
    };
    buf.truncate(n);
    Some(buf)
}

/// `data` encrypted under the algorithm `alg` (an AlgorithmIdentifier's content)
/// with `password`, decrypted.
fn decrypt(alg: &[u8], pass: &Pass, data: &[u8]) -> Result<Vec<u8>, Closed> {
    let (cipher, key, iv) = content_key(alg, pass).ok_or(Closed::Scheme)?;
    cbc_decrypt(cipher, &key, &iv, data).ok_or(Closed::Password)
}

/// The cipher `alg` says, with the key and the IV `pass` gives; `None`: a scheme
/// this does not read.
fn content_key<'a>(alg: &'a [u8], pass: &Pass) -> Option<(&'a [u8], Vec<u8>, Vec<u8>)> {
    let (0x06, oid, params) = element(alg)? else {
        return None;
    };
    let (_, params, _) = element(params)?;
    if oid == PBE_SHA1_3DES {
        let p = children(params, 2);
        let [(0x04, salt), (0x02, iter)] = p.as_slice() else {
            return None;
        };
        let iterations = rounds(iter)?;
        let key = kdf::<Sha1, 64>(&pass.bmp, salt, iterations, 1, 24);
        let iv = kdf::<Sha1, 64>(&pass.bmp, salt, iterations, 2, 8);
        return Some((DES_EDE3_CBC, key, iv));
    }
    if oid != PBES2 {
        return None;
    }
    let p = children(params, 2);
    let [(0x30, kdf_alg), (0x30, scheme)] = p.as_slice() else {
        return None;
    };
    let (0x06, cipher, iv) = element(scheme)? else {
        return None;
    };
    let (0x04, iv, _) = element(iv)? else {
        return None;
    };
    let (key_len, block) = match cipher {
        AES256_CBC => (32, 16),
        AES192_CBC => (24, 16),
        AES128_CBC => (16, 16),
        DES_EDE3_CBC => (24, 8),
        _ => return None,
    };
    if iv.len() != block {
        return None;
    }
    let key = pbkdf2_key(kdf_alg, pass, Some(key_len))?;
    Some((cipher, key, iv.to_vec()))
}

/// The key PBKDF2, as `alg` (an AlgorithmIdentifier's content) sets it, makes of
/// `pass`: `len` bytes, else as many as its own `keyLength` says.
fn pbkdf2_key(alg: &[u8], pass: &Pass, len: Option<usize>) -> Option<Vec<u8>> {
    let (0x06, PBKDF2, params) = element(alg)? else {
        return None;
    };
    let (_, params, _) = element(params)?;
    // salt, iterationCount, keyLength?, prf (HMAC-SHA-1 when not said).
    let p = children(params, 4);
    let [(0x04, salt), (0x02, iter), rest @ ..] = p.as_slice() else {
        return None;
    };
    let iterations = u32::try_from(rounds(iter)?).ok()?;
    let said = rest.iter().find(|(t, _)| *t == 0x02);
    let len = match len {
        Some(len) => len,
        None => usize::try_from(number(said?.1)?)
            .ok()
            .filter(|n| (1..=64).contains(n))?,
    };
    let prf = match rest.iter().find(|(t, _)| *t == 0x30) {
        Some((_, prf)) => element(prf)?.1,
        None => HMAC_SHA1,
    };
    let mut key = vec![0u8; len];
    let text = pass.text.as_bytes();
    match prf {
        HMAC_SHA1 => pbkdf2::pbkdf2::<Hmac<Sha1>>(text, salt, iterations, &mut key),
        HMAC_SHA256 => pbkdf2::pbkdf2::<Hmac<Sha256>>(text, salt, iterations, &mut key),
        HMAC_SHA384 => pbkdf2::pbkdf2::<Hmac<Sha384>>(text, salt, iterations, &mut key),
        HMAC_SHA512 => pbkdf2::pbkdf2::<Hmac<Sha512>>(text, salt, iterations, &mut key),
        _ => return None,
    }
    .ok()?;
    Some(key)
}

/// Whether `expected` is the HMAC of `data` under `key`, with the hash of the
/// HMAC `oid`; `None` for another.
fn hmac_is(oid: &[u8], key: &[u8], data: &[u8], expected: &[u8]) -> Option<bool> {
    macro_rules! check {
        ($hash:ty) => {{
            let mut m = Hmac::<$hash>::new_from_slice(key).ok()?;
            m.update(data);
            m.verify_slice(expected).is_ok()
        }};
    }
    Some(match oid {
        HMAC_SHA1 => check!(Sha1),
        HMAC_SHA256 => check!(Sha256),
        HMAC_SHA384 => check!(Sha384),
        HMAC_SHA512 => check!(Sha512),
        _ => return None,
    })
}

/// The MAC of `auth_safe` under `password`: `Some(true)` when it matches,
/// `Some(false)` when not, `None` when it is not one this reads -- it then says
/// nothing of the password.
fn mac_matches(mac_data: &[u8], pass: &Pass, auth_safe: &[u8]) -> Option<bool> {
    let parts = children(mac_data, 3);
    let [(0x30, digest_info), (0x04, salt), rest @ ..] = parts.as_slice() else {
        return None;
    };
    let di = children(digest_info, 2);
    let [(0x30, alg), (0x04, expected)] = di.as_slice() else {
        return None;
    };
    let (_, oid, params) = element(alg)?;
    if oid == PBMAC1 {
        // RFC 9579: { keyDerivationFunc, messageAuthScheme }; the salt and the
        // rounds beside it are not used.
        let p = children(element(params)?.1, 2);
        let [(0x30, kdf_alg), (0x30, scheme)] = p.as_slice() else {
            return None;
        };
        let key = pbkdf2_key(kdf_alg, pass, None)?;
        return hmac_is(element(scheme)?.1, &key, auth_safe, expected);
    }
    let rounds = match rest.first() {
        Some((_, said)) => rounds(said)?,
        None => 1,
    };
    let pw = &pass.bmp;
    let (hmac, key) = match oid {
        SHA1_OID => (HMAC_SHA1, kdf::<Sha1, 64>(pw, salt, rounds, 3, 20)),
        SHA256_OID => (HMAC_SHA256, kdf::<Sha256, 64>(pw, salt, rounds, 3, 32)),
        SHA384_OID => (HMAC_SHA384, kdf::<Sha384, 128>(pw, salt, rounds, 3, 48)),
        SHA512_OID => (HMAC_SHA512, kdf::<Sha512, 128>(pw, salt, rounds, 3, 64)),
        _ => return None,
    };
    hmac_is(hmac, &key, auth_safe, expected)
}

/// What one password makes of a file.
#[derive(Default)]
struct Attempt {
    contents: Contents,
    /// Something encrypted opened: the password is the file's.
    opened: bool,
    /// Something encrypted another password would open.
    refused: bool,
}

impl Attempt {
    /// `result` of a decryption, taken into account.
    fn note(&mut self, result: Result<Vec<u8>, Closed>) -> Option<Vec<u8>> {
        match result {
            Ok(data) => {
                self.opened = true;
                return Some(data);
            }
            Err(Closed::Password) => self.refused = true,
            Err(Closed::Scheme) => {}
        }
        self.contents.unread += 1;
        None
    }
}

/// The bags of a SafeContents into `out`.
fn read_bags(safe: &[u8], pass: &Pass, out: &mut Attempt) {
    let Some((0x30, bags, _)) = element(safe) else {
        out.contents.unread += 1;
        return;
    };
    for (_, bag) in children(bags, MAX_BAGS) {
        let parts = children(bag, 3);
        let (Some((0x06, id)), Some((0xa0, value))) = (parts.first(), parts.get(1)) else {
            continue;
        };
        let Some((_, value, _)) = element(value) else {
            continue;
        };
        match *id {
            // Its value is read without its tag and length.
            KEY_BAG => out.contents.keys.push(element_of(0x30, value)),
            SHROUDED_KEY_BAG => {
                let ep = children(value, 2);
                let key = match ep.as_slice() {
                    [(0x30, alg), (0x04, data)] => {
                        decrypt(alg, pass, data).and_then(|key| match element(&key) {
                            Some((0x30, _, [])) => Ok(key),
                            // A padding that happened to pass.
                            _ => Err(Closed::Password),
                        })
                    }
                    _ => Err(Closed::Scheme),
                };
                if let Some(key) = out.note(key) {
                    out.contents.keys.push(key);
                }
            }
            CERT_BAG => {
                let cp = children(value, 2);
                if let [(0x06, kind), (0xa0, cert)] = cp.as_slice() {
                    if *kind == X509_CERTIFICATE {
                        if let Some(der) = element(cert).and_then(|(t, v, _)| octets(t, v)) {
                            out.contents.certificates.push(der);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// The content of an `EncryptedData`: `{ version, { type, algorithm, [0] content } }`.
fn encrypted_data(content: &[u8], pass: &Pass) -> Result<Vec<u8>, Closed> {
    let parts = || {
        let (_, ed, _) = element(content)?;
        let (_, eci) = *children(ed, 2).get(1)?;
        let e = children(eci, 3);
        let [(0x06, _), (0x30, alg), (tag, data)] = e.as_slice() else {
            return None;
        };
        let data = match tag {
            0x80 => data.to_vec(),
            0xa0 => octets(0x24, data)?,
            _ => return None,
        };
        Some((*alg, data))
    };
    let (alg, data) = parts().ok_or(Closed::Scheme)?;
    let safe = decrypt(alg, pass, &data)?;
    match element(&safe) {
        Some((0x30, _, [])) => Ok(safe),
        // A padding that happened to pass.
        _ => Err(Closed::Password),
    }
}

/// What `pass` opens of the file, when it is its password -- or when no password
/// would open more.
fn attempt(auth_safe: &[u8], mac: Option<&[u8]>, pass: &Pass) -> Option<Contents> {
    let verified = match mac.and_then(|m| mac_matches(m, pass, auth_safe)) {
        Some(false) => return None,
        verified => verified.is_some(),
    };
    let mut out = Attempt::default();
    let (_, infos, _) = element(auth_safe)?;
    for (_, info) in children(infos, MAX_BAGS) {
        let p = children(info, 2);
        match p.as_slice() {
            [(0x06, DATA), (0xa0, c)] => {
                if let Some(safe) = element(c).and_then(|(t, v, _)| octets(t, v)) {
                    read_bags(&safe, pass, &mut out);
                }
            }
            [(0x06, ENCRYPTED_DATA), (0xa0, c)] => {
                if let Some(safe) = out.note(encrypted_data(c, pass)) {
                    read_bags(&safe, pass, &mut out);
                }
            }
            _ => {}
        }
    }
    (verified || out.opened || !out.refused).then_some(out.contents)
}

/// Opens `bytes` with the first of `passwords` that is its. They are tried side
/// by side: a file made with 600 000 rounds takes 70 ms for each, and a case may
/// hold a thousand.
pub fn open(bytes: &[u8], passwords: &[String]) -> Result<(Contents, String), Error> {
    let (0x30, pfx, _) = element(bytes).ok_or(Error::NotPkcs12)? else {
        return Err(Error::NotPkcs12);
    };
    let parts = children(pfx, 3);
    let [(0x02, version), (0x30, auth_safe), rest @ ..] = parts.as_slice() else {
        return Err(Error::NotPkcs12);
    };
    if number(version) != Some(3) {
        return Err(Error::NotPkcs12);
    }
    let ci = children(auth_safe, 2);
    let [(0x06, DATA), (0xa0, content)] = ci.as_slice() else {
        return Err(Error::NotPkcs12);
    };
    let auth_safe = element(content)
        .and_then(|(t, v, _)| octets(t, v))
        .filter(|safe| matches!(element(safe), Some((0x30, ..))))
        .ok_or(Error::NotPkcs12)?;
    let mac = rest.iter().find(|(t, _)| *t == 0x30).map(|(_, v)| *v);
    let passes: Vec<Pass> = passwords.iter().flat_map(|p| passes(p)).collect();

    let next = AtomicUsize::new(0);
    // The first of the list to open the file, whichever thread is ahead: those
    // before it were all taken before it, and end their try.
    let first = AtomicUsize::new(usize::MAX);
    let found: Mutex<Option<(usize, Contents)>> = Mutex::new(None);
    let work = || loop {
        let i = next.fetch_add(1, Ordering::SeqCst);
        if i >= passes.len() || i > first.load(Ordering::SeqCst) {
            break;
        }
        if let Some(contents) = attempt(&auth_safe, mac, &passes[i]) {
            let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
            if found.as_ref().is_none_or(|(j, _)| i < *j) {
                *found = Some((i, contents));
                first.store(i, Ordering::SeqCst);
            }
        }
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    std::thread::scope(|s| {
        for _ in 1..threads.min(passes.len()) {
            s.spawn(work);
        }
        work();
    });
    found
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
        .map(|(i, contents)| (contents, passes[i].text.to_string()))
        .ok_or(Error::WrongPassword)
}

#[cfg(test)]
mod tests;
