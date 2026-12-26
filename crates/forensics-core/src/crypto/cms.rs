//! CMS `EnvelopedData` (RFC 5652, PKCS#7): a content encrypted with a random key,
//! that key encrypted for each recipient's RSA public key -- what an encrypted
//! S/MIME message carries (`smime.p7m`) and what a PDF encrypted for
//! certificates keeps in its `/Recipients` (Adobe.PubSec). Opened with the RSA
//! keys of the case's certificates (`crypto::case_keys`): key transport by
//! PKCS#1 v1.5 or OAEP (SHA-1, SHA-2), content in AES-CBC (128, 192, 256) or
//! 3DES-CBC, or in AES-GCM (`AuthEnvelopedData`, RFC 5083: what Outlook,
//! OpenSSL and GnuPG write today), whose tag is checked. Not read: RC2 and DES (old
//! exports), the recipients of an elliptic-curve key (key agreement). Read as
//! BER: OpenSSL writes S/MIME with lengths left open.

use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};

use super::x509::{self, RsaPrivateKey};

const ENVELOPED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03];
/// Its content is authenticated: a tag follows it.
const AUTH_ENVELOPED_DATA: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
];
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const RSAES_OAEP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07];
const AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const AES128_GCM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x06];
const AES192_GCM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x1a];
const AES256_GCM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e];
const DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
const RC2_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x02];
const DES_CBC: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x07];

/// Nesting read at most.
const MAX_DEPTH: usize = 32;
/// Recipients tried at most (each costs an RSA operation per key of its size).
const MAX_RECIPIENTS: usize = 64;

/// Who a message was encrypted for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The issuer of the recipient's certificate and its serial (hexadecimal), or
    /// the certificate's subject key identifier.
    pub issuer: String,
    pub serial: String,
    pub key_id: Option<String>,
    /// Encrypted for an RSA key (else a key agreement, an elliptic curve: not read).
    pub rsa: bool,
}

/// What opening an `EnvelopedData` came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    NotEnveloped,
    /// None of the keys is a recipient's.
    NoKey,
    /// A recipient's key opened it, the content's cipher is not one this reads.
    Unsupported(&'static str),
}

/// The content, and which of the keys opened it.
#[derive(Debug)]
pub struct Opened {
    pub content: Vec<u8>,
    pub key: usize,
}

/// A BER element at the start of `b`: its tag, its content, what follows --
/// definite lengths, and the indefinite one of a constructed element (its content
/// then ends at the end-of-contents octets).
fn tlv(b: &[u8], depth: usize) -> Option<(u8, &[u8], &[u8])> {
    if depth > MAX_DEPTH {
        return None;
    }
    if b.get(1) != Some(&0x80) {
        return x509::element(b);
    }
    let tag = b[0];
    if tag & 0x20 == 0 {
        return None;
    }
    let body = &b[2..];
    let mut at = 0;
    loop {
        let rest = body.get(at..)?;
        if rest.starts_with(&[0, 0]) {
            return Some((tag, &body[..at], &rest[2..]));
        }
        let (_, _, after) = tlv(rest, depth + 1)?;
        at = body.len() - after.len();
    }
}

fn parts(content: &[u8], depth: usize, max: usize) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() && out.len() < max {
        let Some((tag, value, after)) = tlv(rest, depth) else {
            break;
        };
        out.push((tag, value));
        rest = after;
    }
    out
}

/// An OCTET STRING's bytes (`primitive`, `constructed`: the tags it may have,
/// implicit ones included), its constructed pieces joined.
fn octets(tag: u8, value: &[u8], primitive: u8, depth: usize) -> Option<Vec<u8>> {
    if tag == primitive || tag == 0x04 {
        return Some(value.to_vec());
    }
    if tag != (primitive | 0x20) && tag != 0x24 {
        return None;
    }
    let mut out = Vec::new();
    for (t, v) in parts(value, depth + 1, 1 << 16) {
        out.extend(octets(t, v, 0x04, depth + 1)?);
    }
    Some(out)
}

/// The hashes OAEP is used with.
#[derive(Clone, Copy)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn of(oid: &[u8]) -> Option<Self> {
        match oid {
            [0x2b, 0x0e, 0x03, 0x02, 0x1a] => Some(Hash::Sha1),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, n] => match n {
                1 => Some(Hash::Sha256),
                2 => Some(Hash::Sha384),
                3 => Some(Hash::Sha512),
                _ => None,
            },
            _ => None,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => Sha1::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// How a content key was padded before RSA.
#[derive(Clone, Copy)]
enum Padding {
    Pkcs1,
    Oaep {
        hash: Hash,
        mgf: Hash,
    },
    /// Not read: this recipient stays closed, the others are tried.
    Unknown,
}

struct KeyTrans<'a> {
    recipient: Recipient,
    padding: Padding,
    encrypted_key: &'a [u8],
}

struct Enveloped<'a> {
    recipients: Vec<KeyTrans<'a>>,
    cipher: &'a [u8],
    iv: Vec<u8>,
    content: Vec<u8>,
    /// The tag of an `AuthEnvelopedData`, and what it covers beside the content.
    tag: Vec<u8>,
    covered: Vec<u8>,
    /// Its nonce is not in the structure of the standard: GnuPG wrote it ([`unpadded`]).
    bare_nonce: bool,
}

/// The padding an `RSAES-OAEP-params` says: its hash and its mask's, each SHA-1
/// when not said (RFC 4055).
fn oaep(params: &[u8]) -> Padding {
    // [0] hashAlgorithm, [1] maskGenAlgorithm { MGF1, hash }, [2] pSourceAlgorithm.
    let params = parts(params, 1, 3);
    let field = |tag: u8| {
        params
            .iter()
            .find(|(t, _)| *t == tag)
            .and_then(|(_, v)| tlv(v, 1))
            .map(|(_, alg, _)| alg)
    };
    let hash_of = |alg: &[u8]| tlv(alg, 2).and_then(|(_, oid, _)| Hash::of(oid));
    let hash = field(0xa0).map_or(Some(Hash::Sha1), hash_of);
    let mgf = field(0xa1).map_or(Some(Hash::Sha1), |alg| {
        let (_, _mgf1, rest) = tlv(alg, 2)?;
        hash_of(tlv(rest, 2)?.1)
    });
    match (hash, mgf) {
        (Some(hash), Some(mgf)) => Padding::Oaep { hash, mgf },
        _ => Padding::Unknown,
    }
}

fn parse(der: &[u8]) -> Option<Enveloped<'_>> {
    let (0x30, ci, _) = tlv(der, 0)? else {
        return None;
    };
    let ci = parts(ci, 1, 2);
    let [(0x06, ENVELOPED_DATA | AUTH_ENVELOPED_DATA), (0xa0, content)] = ci.as_slice() else {
        return None;
    };
    let (0x30, ed, _) = tlv(content, 2)? else {
        return None;
    };
    let ed = parts(ed, 3, 7);
    // version, [0] originatorInfo?, recipientInfos, encryptedContentInfo, then
    // [1] authAttrs?, mac of an AuthEnvelopedData.
    let mut it = ed.iter().skip(1).skip_while(|(t, _)| *t == 0xa0);
    let (0x31, infos) = *it.next()? else {
        return None;
    };
    let (0x30, eci) = *it.next()? else {
        return None;
    };
    let (mut tag, mut covered) = (Vec::new(), Vec::new());
    for (t, value) in it {
        match t {
            // Covered as the SET it is, not under the tag it is sent with.
            0xa1 if tag.is_empty() => covered = x509::element_of(0x31, value),
            0x04 => tag = value.to_vec(),
            _ => {}
        }
    }
    let mut recipients = Vec::new();
    for (tag, info) in parts(infos, 4, MAX_RECIPIENTS) {
        let p = parts(info, 5, 4);
        // KeyTransRecipientInfo: version, rid, keyEncryptionAlgorithm, encryptedKey.
        let (0x30, [(0x02, _), (rid_tag, rid), (0x30, alg), (0x04, ek)]) = (tag, p.as_slice())
        else {
            // A key agreement ([1]), a KEK ([2]), a password ([3]): not an RSA key.
            if tag != 0x30 {
                recipients.push(KeyTrans {
                    recipient: Recipient {
                        issuer: String::new(),
                        serial: String::new(),
                        key_id: None,
                        rsa: false,
                    },
                    padding: Padding::Unknown,
                    encrypted_key: &[],
                });
            }
            continue;
        };
        let recipient = if *rid_tag == 0x30 {
            let ias = parts(rid, 6, 2);
            let (issuer, serial) = match ias.as_slice() {
                [(0x30, name), (0x02, serial)] => {
                    (x509::name(name), x509::hex(&x509::unsigned(serial)))
                }
                _ => Default::default(),
            };
            Recipient {
                issuer,
                serial,
                key_id: None,
                rsa: true,
            }
        } else {
            Recipient {
                issuer: String::new(),
                serial: String::new(),
                key_id: Some(x509::hex(rid)),
                rsa: true,
            }
        };
        let padding = match tlv(alg, 6) {
            Some((_, x509::RSA_ENCRYPTION, _)) => Padding::Pkcs1,
            Some((_, RSAES_OAEP, params)) => oaep(tlv(params, 6).map_or(&[][..], |(_, p, _)| p)),
            _ => Padding::Unknown,
        };
        recipients.push(KeyTrans {
            recipient,
            padding,
            encrypted_key: ek,
        });
    }
    let eci = parts(eci, 4, 3);
    let [(0x06, _), (0x30, alg), rest @ ..] = eci.as_slice() else {
        return None;
    };
    let (0x06, cipher, params) = tlv(alg, 5)? else {
        return None;
    };
    // The IV, or GCM's parameters: { nonce, the tag's length }.
    let params = tlv(params, 5);
    let bare_nonce = params.is_some_and(|(t, _, _)| t != 0x30);
    let iv = params
        .and_then(|(t, v, _)| match t {
            0x30 => tlv(v, 6).and_then(|(t, v, _)| octets(t, v, 0x04, 6)),
            _ => octets(t, v, 0x04, 5),
        })
        .unwrap_or_default();
    let content = match rest.first() {
        Some((tag, v)) => octets(*tag, v, 0x80, 4)?,
        None => Vec::new(),
    };
    Some(Enveloped {
        recipients,
        cipher,
        iv,
        content,
        tag,
        covered,
        bare_nonce,
    })
}

/// Who `der` (a ContentInfo of EnvelopedData) was encrypted for.
pub fn recipients(der: &[u8]) -> Result<Vec<Recipient>, Error> {
    Ok(parse(der)
        .ok_or(Error::NotEnveloped)?
        .recipients
        .into_iter()
        .map(|r| r.recipient)
        .collect())
}

fn mgf1(hash: Hash, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 64);
    let mut block = seed.to_vec();
    for counter in 0u32.. {
        if out.len() >= len {
            break;
        }
        block.truncate(seed.len());
        block.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hash.digest(&block));
    }
    out.truncate(len);
    out
}

fn oaep_unpad(m: &[u8], hash: Hash, mgf: Hash) -> Option<Vec<u8>> {
    let label = hash.digest(b"");
    let h = label.len();
    if m.len() < 2 * h + 2 || m[0] != 0 {
        return None;
    }
    let (masked_seed, masked_db) = m[1..].split_at(h);
    let seed: Vec<u8> = masked_seed
        .iter()
        .zip(mgf1(mgf, masked_db, h))
        .map(|(a, b)| a ^ b)
        .collect();
    let db: Vec<u8> = masked_db
        .iter()
        .zip(mgf1(mgf, &seed, masked_db.len()))
        .map(|(a, b)| a ^ b)
        .collect();
    if db[..h] != label[..] {
        return None;
    }
    let one = db[h..].iter().position(|&b| b != 0)? + h;
    (db[one] == 1).then(|| db[one + 1..].to_vec())
}

/// The content key `encrypted` holds for `key`, when it was encrypted for it.
fn unwrap_key(key: &RsaPrivateKey, encrypted: &[u8], padding: Padding) -> Option<Vec<u8>> {
    let padded = key.decrypt_raw(encrypted)?;
    match padding {
        Padding::Unknown => None,
        Padding::Oaep { hash, mgf } => oaep_unpad(&padded, hash, mgf),
        Padding::Pkcs1 => {
            if padded.get(..2)? != [0, 2] {
                return None;
            }
            let zero = padded[2..].iter().position(|&b| b == 0)? + 2;
            (zero >= 10).then(|| padded[zero + 1..].to_vec())
        }
    }
}

/// The content's key length for `cipher`, when this reads it.
fn key_len(cipher: &[u8]) -> Result<usize, Error> {
    match cipher {
        AES128_CBC | AES128_GCM => Ok(16),
        AES192_CBC | AES192_GCM => Ok(24),
        AES256_CBC | AES256_GCM => Ok(32),
        DES_EDE3_CBC => Ok(24),
        RC2_CBC => Err(Error::Unsupported("RC2")),
        DES_CBC => Err(Error::Unsupported("DES")),
        _ => Err(Error::Unsupported("an unknown cipher")),
    }
}

/// AES-GCM's content, when `tag` (12 to 16 bytes) says it is whole and `key` its
/// key; `None` for a nonce of neither 12 bytes (Outlook, OpenSSL) nor 16 (GnuPG,
/// Bouncy Castle).
fn gcm(key: &[u8], nonce: &[u8], data: &[u8], tag: &[u8], covered: &[u8]) -> Option<Vec<u8>> {
    use aes::{Aes128, Aes192, Aes256};
    use aes_gcm::aead::consts::{U12, U13, U14, U15, U16};
    use aes_gcm::{AeadInOut, AesGcm, KeyInit};
    let mut buf = data.to_vec();
    macro_rules! open {
        ($($len:literal $size:ty),*) => {
            match (key.len(), nonce.len(), tag.len()) {
                $(
                    (16, 12, $len) => open!(Aes128, U12, $size),
                    (24, 12, $len) => open!(Aes192, U12, $size),
                    (32, 12, $len) => open!(Aes256, U12, $size),
                    (16, 16, $len) => open!(Aes128, U16, $size),
                    (24, 16, $len) => open!(Aes192, U16, $size),
                    (32, 16, $len) => open!(Aes256, U16, $size),
                )*
                _ => return None,
            }
        };
        ($aes:ty, $nonce:ty, $tag:ty) => {
            AesGcm::<$aes, $nonce, $tag>::new_from_slice(key)
                .ok()?
                .decrypt_inout_detached(
                    nonce.try_into().ok()?,
                    covered,
                    buf.as_mut_slice().into(),
                    tag.try_into().ok()?,
                )
        };
    }
    open!(12 U12, 13 U13, 14 U14, 15 U15, 16 U16).ok()?;
    Some(buf)
}

/// `content` without the padding GnuPG (2.5.24) gives what it encrypts in AES-GCM, which has no
/// use for one and shows it.
fn unpadded(mut content: Vec<u8>) -> Vec<u8> {
    if let Some(&n @ 1..=16) = content.last() {
        let kept = content.len() - usize::from(n).min(content.len());
        if content.len().is_multiple_of(16) && content[kept..].iter().all(|b| *b == n) {
            content.truncate(kept);
        }
    }
    content
}

fn decrypt(cipher: &[u8], key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    fn run<D: BlockModeDecrypt>(d: D, data: &[u8]) -> Option<Vec<u8>> {
        let mut buf = data.to_vec();
        let n = d.decrypt_padded::<Pkcs7>(&mut buf).ok()?.len();
        buf.truncate(n);
        Some(buf)
    }
    match cipher {
        AES128_CBC => run(
            cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv).ok()?,
            data,
        ),
        AES192_CBC => run(
            cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv).ok()?,
            data,
        ),
        AES256_CBC => run(
            cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).ok()?,
            data,
        ),
        DES_EDE3_CBC => run(
            cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv).ok()?,
            data,
        ),
        _ => None,
    }
}

/// Opens `der` (a ContentInfo of EnvelopedData) with the first of `keys` that is
/// a recipient's.
pub fn open<K: AsRef<RsaPrivateKey>>(der: &[u8], keys: &[K]) -> Result<Opened, Error> {
    let env = parse(der).ok_or(Error::NotEnveloped)?;
    let wanted = key_len(env.cipher);
    let readable = |r: &&KeyTrans| r.recipient.rsa && !matches!(r.padding, Padding::Unknown);
    for r in env.recipients.iter().filter(readable) {
        for (i, key) in keys.iter().map(AsRef::as_ref).enumerate() {
            if key.n.len() != r.encrypted_key.len() {
                continue;
            }
            let Some(cek) = unwrap_key(key, r.encrypted_key, r.padding) else {
                continue;
            };
            let len = wanted.as_ref().map_err(|e| match e {
                Error::Unsupported(why) => Error::Unsupported(why),
                _ => Error::NoKey,
            })?;
            // A key of the wrong length is a padding that happened to pass.
            if cek.len() != *len {
                continue;
            }
            let content = match env.cipher {
                AES128_GCM | AES192_GCM | AES256_GCM => {
                    gcm(&cek, &env.iv, &env.content, &env.tag, &env.covered).map(|c| {
                        if env.bare_nonce {
                            unpadded(c)
                        } else {
                            c
                        }
                    })
                }
                cbc => decrypt(cbc, &cek, &env.iv, &env.content),
            };
            if let Some(content) = content {
                return Ok(Opened { content, key: i });
            }
        }
    }
    Err(Error::NoKey)
}

/// Whether `der`, perhaps only its beginning, is a `SignedData`: its type is its
/// first element.
pub fn says_signed(der: &[u8]) -> bool {
    der.get(..der.len().min(32))
        .is_some_and(|head| head.windows(SIGNED_DATA.len()).any(|w| w == SIGNED_DATA))
}

/// The content a `SignedData` carries within itself (an "opaque" signed S/MIME
/// message, `smime-type=signed-data`): its bytes, the signature not checked.
/// `None` for anything else, or a signature detached from its content.
pub fn signed_content(der: &[u8]) -> Option<Vec<u8>> {
    let (0x30, ci, _) = tlv(der, 0)? else {
        return None;
    };
    let ci = parts(ci, 1, 2);
    let [(0x06, SIGNED_DATA), (0xa0, content)] = ci.as_slice() else {
        return None;
    };
    let (0x30, sd, _) = tlv(content, 2)? else {
        return None;
    };
    // version, digestAlgorithms, encapContentInfo { eContentType, [0] eContent }.
    let sd = parts(sd, 3, 3);
    let (0x30, encap) = *sd.get(2)? else {
        return None;
    };
    let encap = parts(encap, 4, 2);
    let [(0x06, _), (0xa0, e)] = encap.as_slice() else {
        return None;
    };
    let (tag, value, _) = tlv(e, 5)?;
    octets(tag, value, 0x04, 5)
}

#[cfg(test)]
mod tests;
