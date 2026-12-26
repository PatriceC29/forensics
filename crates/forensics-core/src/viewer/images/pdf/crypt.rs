//! The standard security handler of PDF (ISO 32000-1 §7.6, -2 §7.6) opened
//! with the **empty user password** first -- the case of the documents that
//! only restrict printing or copying (an owner password) and that every viewer
//! opens without asking -- then with the **user passwords the case knows**
//! (`crypto::document_passwords`, fed by the case's secrets). RC4 40 and 128
//! bits (V1, V2), the crypt filters of V4 (RC4 or AES-128) and AES-256 of V5
//! (revisions 5 and 6). A document none of them opens stays locked: nothing is
//! ever guessed, and an owner password is not tried.
//!
//! The public-key handler (`Adobe.PubSec`, §7.6.5): the file key is made from a
//! seed each recipient's CMS envelope holds (`/Recipients`, of the encryption
//! dictionary or of its crypt filter), opened with the RSA keys of the case's
//! certificates (`crypto::case_keys`, `crypto::cms`).
//!
//! Strings and streams are decrypted as each object is loaded (`Doc::get`),
//! with a key per object (V1-V4) or the file key (V5). Streams inside an
//! object stream are not encrypted on their own: the object stream is.

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use md5::{Digest, Md5};
use sha2::{Sha256, Sha384, Sha512};

use super::object::{Dict, Obj, Stream};
use crate::crypto::rc4;

/// §7.6.3.3, the padding string of the key derivation.
const PAD: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

#[derive(Debug, Clone, Copy, PartialEq)]
enum Method {
    Identity,
    Rc4,
    AesV2,
    AesV3,
}

#[derive(Debug)]
pub(super) struct Crypt {
    key: Vec<u8>,
    streams: Method,
    strings: Method,
    encrypt_metadata: bool,
}

/// What the trailer's `/Encrypt` made of the document.
pub(super) enum Setup {
    Crypt(Crypt),
    /// Not the standard handler, or a password is needed.
    Locked,
}

fn bytes<'a>(d: &'a Dict, key: &[u8]) -> &'a [u8] {
    d.get(key).and_then(Obj::as_str).unwrap_or(&[])
}

/// The handler's method named by crypt filter `name` of `/CF`.
fn filter_method(enc: &Dict, name: &[u8]) -> Method {
    if name == b"Identity" {
        return Method::Identity;
    }
    let cf = enc.get(b"CF").and_then(Obj::as_dict);
    let entry = cf.and_then(|cf| cf.get(name)).and_then(Obj::as_dict);
    match entry.and_then(|e| e.get(b"CFM")).and_then(Obj::as_name) {
        Some(b"V2") => Method::Rc4,
        Some(b"AESV2") => Method::AesV2,
        Some(b"AESV3") => Method::AesV3,
        _ => Method::Identity,
    }
}

/// The bytes a password is tried as: UTF-8, and Latin-1 when that differs
/// (the old revisions took PDFDocEncoding, close to it).
fn encodings(password: &str) -> Vec<Vec<u8>> {
    let mut out = vec![password.as_bytes().to_vec()];
    if password.chars().all(|c| (c as u32) < 256) {
        let latin: Vec<u8> = password.chars().map(|c| c as u8).collect();
        if latin != out[0] {
            out.push(latin);
        }
    }
    out
}

/// The document's key when one of `passwords` (the empty one first) is its
/// user password.
pub(super) fn setup(enc: &Dict, id0: &[u8], passwords: &[String]) -> Setup {
    let public = match enc.get(b"Filter").and_then(Obj::as_name) {
        Some(b"Standard") => false,
        Some(b"Adobe.PubSec") => true,
        _ => return Setup::Locked,
    };
    let int = |k: &[u8]| enc.get(k).and_then(Obj::as_int);
    let (v, r) = (int(b"V").unwrap_or(0), int(b"R").unwrap_or(0));
    let encrypt_metadata = enc
        .get(b"EncryptMetadata")
        .and_then(Obj::as_bool)
        .unwrap_or(true);
    let (o, u) = (bytes(enc, b"O"), bytes(enc, b"U"));
    let name = |k: &[u8]| {
        enc.get(k)
            .and_then(Obj::as_name)
            .unwrap_or(b"Identity")
            .to_vec()
    };
    let (streams, strings) = match v {
        1 | 2 => (Method::Rc4, Method::Rc4),
        4 | 5 => (
            filter_method(enc, &name(b"StmF")),
            filter_method(enc, &name(b"StrF")),
        ),
        _ => return Setup::Locked,
    };
    if public {
        return match public_key(enc, v, &name(b"StmF"), streams, encrypt_metadata) {
            Some(key) => Setup::Crypt(Crypt {
                key,
                streams,
                strings,
                encrypt_metadata,
            }),
            None => Setup::Locked,
        };
    }
    let tries = std::iter::once(String::new())
        .chain(passwords.iter().cloned())
        .flat_map(|p| encodings(&p));
    let mut found = None;
    for pw in tries {
        let key = if v == 5 {
            file_key_v5(enc, r, u, &pw)
        } else {
            if o.len() < 32 || u.len() < 16 {
                return Setup::Locked;
            }
            let n = match (v, r) {
                (4, _) => 16,
                (_, 2) => 5,
                _ => (int(b"Length").unwrap_or(40) / 8).clamp(5, 16) as usize,
            };
            let d = derive_key(
                &pw,
                o,
                int(b"P").unwrap_or(0) as u32,
                id0,
                r,
                n,
                encrypt_metadata,
            );
            let len = if r == 2 { 32 } else { 16 };
            (expected_u(&d, r, id0).get(..len) == u.get(..len)).then_some(d)
        };
        if key.is_some() {
            found = key;
            break;
        }
    }
    let Some(key) = found else {
        return Setup::Locked;
    };
    Setup::Crypt(Crypt {
        key,
        streams,
        strings,
        encrypt_metadata,
    })
}

/// The public-key handler's file key (§7.6.5.2): the hash -- SHA-1, SHA-256 for
/// AES-256 -- of the seed (the first 20 bytes a recipient's envelope holds), of
/// every recipient's envelope as stored, in order, and of four 0xFF bytes when
/// the metadata stays in the clear; cut to the key's length.
fn public_key(
    enc: &Dict,
    v: i64,
    stream_filter: &[u8],
    method: Method,
    encrypt_metadata: bool,
) -> Option<Vec<u8>> {
    let strings = |o: &Obj| -> Vec<Vec<u8>> {
        match o {
            Obj::Array(a) => a
                .iter()
                .filter_map(Obj::as_str)
                .map(<[u8]>::to_vec)
                .collect(),
            o => o.as_str().map(|s| vec![s.to_vec()]).unwrap_or_default(),
        }
    };
    let filter = enc
        .get(b"CF")
        .and_then(Obj::as_dict)
        .and_then(|cf| cf.get(stream_filter))
        .and_then(Obj::as_dict);
    let recipients = filter
        .and_then(|f| f.get(b"Recipients"))
        .or_else(|| enc.get(b"Recipients"))
        .map(strings)
        .unwrap_or_default();
    let (_, keys) = crate::crypto::case_keys::get();
    if recipients.is_empty() || keys.is_empty() {
        return None;
    }
    // Each try is RSA operations: bounded, whatever the document holds.
    let seed = recipients.iter().take(64).find_map(|r| {
        let opened = crate::crypto::cms::open(r, &keys).ok()?;
        opened.content.get(..20).map(<[u8]>::to_vec)
    })?;
    let mut data = seed;
    for r in &recipients {
        data.extend_from_slice(r);
    }
    if !encrypt_metadata && v >= 4 {
        data.extend_from_slice(&[0xFF; 4]);
    }
    let length = |d: Option<&Dict>| d.and_then(|d| d.get(b"Length")).and_then(Obj::as_int);
    Some(match method {
        Method::AesV3 => Sha256::digest(&data).to_vec(),
        Method::AesV2 => sha1::Sha1::digest(&data)[..16].to_vec(),
        _ => {
            // The key's length in bits (a crypt filter's, else the dictionary's).
            let bits =
                length(filter)
                    .or(length(Some(enc)))
                    .unwrap_or(if v >= 4 { 128 } else { 40 });
            let n = (bits / 8).clamp(5, 16) as usize;
            sha1::Sha1::digest(&data)[..n].to_vec()
        }
    })
}

/// Algorithm 2: the file key made from `password`.
fn derive_key(
    password: &[u8],
    o: &[u8],
    p: u32,
    id0: &[u8],
    r: i64,
    n: usize,
    encrypt_metadata: bool,
) -> Vec<u8> {
    // The password cut or padded to 32 bytes with the padding string.
    let mut padded = [0u8; 32];
    let used = password.len().min(32);
    padded[..used].copy_from_slice(&password[..used]);
    padded[used..].copy_from_slice(&PAD[..32 - used]);
    let mut h = Md5::new();
    h.update(padded);
    h.update(&o[..32]);
    h.update(p.to_le_bytes());
    h.update(id0);
    if r >= 4 && !encrypt_metadata {
        h.update([0xFF; 4]);
    }
    let mut d = h.finalize().to_vec();
    if r >= 3 {
        for _ in 0..50 {
            d = Md5::digest(&d[..n]).to_vec();
        }
    }
    d.truncate(n);
    d
}

/// Algorithms 4 and 5: the `/U` the key should give (R2: 32 bytes; R3 and
/// later: its first 16).
fn expected_u(key: &[u8], r: i64, id0: &[u8]) -> Vec<u8> {
    if r == 2 {
        let mut x = PAD.to_vec();
        rc4::apply(key, &mut x);
        return x;
    }
    let mut h = Md5::new();
    h.update(PAD);
    h.update(id0);
    let mut x = h.finalize().to_vec();
    rc4::apply(key, &mut x);
    for i in 1..=19u8 {
        let k: Vec<u8> = key.iter().map(|b| b ^ i).collect();
        rc4::apply(&k, &mut x);
    }
    x
}

/// §7.6.4.3.3 (R6) and the Adobe extension level 3 (R5): the hash of the
/// password (at most 127 bytes) with a salt.
fn hash_v5(r: i64, password: &[u8], salt: &[u8]) -> Vec<u8> {
    let password = &password[..password.len().min(127)];
    let mut k = Sha256::digest([password, salt].concat()).to_vec();
    if r < 6 {
        return k;
    }
    let mut round = 0usize;
    loop {
        // K1 = (password + K + user data) x 64; the user data is empty.
        let unit = [password, &k].concat();
        let mut e: Vec<u8> = unit.iter().copied().cycle().take(unit.len() * 64).collect();
        let len = e.len();
        let Ok(enc) = cbc::Encryptor::<aes::Aes128>::new_from_slices(&k[..16], &k[16..32]) else {
            return k;
        };
        if enc.encrypt_padded::<NoPadding>(&mut e, len).is_err() {
            return k;
        }
        // The first 16 bytes as a number modulo 3 (256 = 1 modulo 3).
        let m = e[..16].iter().map(|&b| usize::from(b)).sum::<usize>() % 3;
        k = match m {
            0 => Sha256::digest(&e).to_vec(),
            1 => Sha384::digest(&e).to_vec(),
            _ => Sha512::digest(&e).to_vec(),
        };
        round += 1;
        let last = usize::from(*e.last().unwrap_or(&0));
        if round >= 64 && last <= round - 32 {
            break;
        }
        if round > 4_096 {
            break;
        }
    }
    k.truncate(32);
    k
}

fn file_key_v5(enc: &Dict, r: i64, u: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    if !(5..=6).contains(&r) || u.len() < 48 {
        return None;
    }
    // U = hash (32) + validation salt (8) + key salt (8).
    let check = hash_v5(r, password, &u[32..40]);
    if check[..32] != u[..32] {
        return None;
    }
    let ue = bytes(enc, b"UE");
    if ue.len() < 32 {
        return None;
    }
    let intermediate = hash_v5(r, password, &u[40..48]);
    let mut key = ue[..32].to_vec();
    let dec =
        cbc::Decryptor::<aes::Aes256>::new_from_slices(&intermediate[..32], &[0u8; 16]).ok()?;
    dec.decrypt_padded::<NoPadding>(&mut key).ok()?;
    Some(key)
}

impl Crypt {
    fn object_key(&self, n: u32, gen: u16, method: Method) -> Vec<u8> {
        if method == Method::AesV3 {
            return self.key.clone();
        }
        let mut h = Md5::new();
        h.update(&self.key);
        h.update(&n.to_le_bytes()[..3]);
        h.update(gen.to_le_bytes());
        if method == Method::AesV2 {
            h.update(b"sAlT");
        }
        let mut k = h.finalize().to_vec();
        k.truncate((self.key.len() + 5).min(16));
        k
    }

    fn decrypt(&self, n: u32, gen: u16, method: Method, data: &[u8]) -> Vec<u8> {
        match method {
            Method::Identity => data.to_vec(),
            Method::Rc4 => {
                let mut out = data.to_vec();
                rc4::apply(&self.object_key(n, gen, method), &mut out);
                out
            }
            Method::AesV2 | Method::AesV3 => {
                let key = self.object_key(n, gen, method);
                if data.len() < 32 {
                    return Vec::new();
                }
                let (iv, body) = data.split_at(16);
                let body = &body[..body.len() / 16 * 16];
                let mut out = body.to_vec();
                let ok = if method == Method::AesV2 {
                    cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, iv)
                        .ok()
                        .and_then(|d| d.decrypt_padded::<NoPadding>(&mut out).ok().map(|_| ()))
                } else {
                    cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, iv)
                        .ok()
                        .and_then(|d| d.decrypt_padded::<NoPadding>(&mut out).ok().map(|_| ()))
                };
                if ok.is_none() {
                    return Vec::new();
                }
                // PKCS#7: the last byte says how many bytes of padding.
                if let Some(&pad) = out.last() {
                    if (1..=16).contains(&pad) && usize::from(pad) <= out.len() {
                        out.truncate(out.len() - usize::from(pad));
                    }
                }
                out
            }
        }
    }

    /// `o` (object `n`, generation `gen`) with its strings and stream data decrypted.
    pub(super) fn object(&self, n: u32, gen: u16, o: &Obj) -> Obj {
        match o {
            Obj::Str(s) => Obj::Str(std::rc::Rc::new(self.decrypt(n, gen, self.strings, s))),
            Obj::Array(a) => Obj::Array(std::rc::Rc::new(
                a.iter().map(|x| self.object(n, gen, x)).collect(),
            )),
            Obj::Dict(d) => Obj::Dict(std::rc::Rc::new(self.dict(n, gen, d))),
            Obj::Stream(s) => {
                let kind = s.dict.get(b"Type").and_then(Obj::as_name);
                let plain = kind == Some(b"XRef")
                    || (kind == Some(b"Metadata") && !self.encrypt_metadata)
                    || has_identity_crypt_filter(&s.dict);
                Obj::Stream(std::rc::Rc::new(Stream {
                    dict: self.dict(n, gen, &s.dict),
                    raw: if plain {
                        s.raw.clone()
                    } else {
                        self.decrypt(n, gen, self.streams, &s.raw)
                    },
                }))
            }
            other => other.clone(),
        }
    }

    fn dict(&self, n: u32, gen: u16, d: &Dict) -> Dict {
        Dict(
            d.0.iter()
                .map(|(k, v)| (k.clone(), self.object(n, gen, v)))
                .collect(),
        )
    }
}

/// `/Filter [/Crypt]` with the default `/Identity`: the stream is stored in the clear.
fn has_identity_crypt_filter(d: &Dict) -> bool {
    let is_crypt = |o: &Obj| o.as_name() == Some(b"Crypt");
    let crypt = match d.get(b"Filter") {
        Some(o) if is_crypt(o) => true,
        Some(Obj::Array(a)) => a.first().is_some_and(is_crypt),
        _ => false,
    };
    if !crypt {
        return false;
    }
    let params = match d.get(b"DecodeParms") {
        Some(Obj::Dict(p)) => Some((**p).clone()),
        Some(Obj::Array(a)) => a.first().and_then(Obj::as_dict).cloned(),
        _ => None,
    };
    params
        .and_then(|p| p.get(b"Name").and_then(Obj::as_name).map(<[u8]>::to_vec))
        .is_none_or(|n| n == b"Identity")
}

#[cfg(test)]
mod tests {
    use super::super::{extract_text, extract_text_with};
    use super::*;

    const ID: &[u8] = b"0123456789abcdef";
    const O: [u8; 32] = [7; 32];

    fn pdf(encrypt: &str, content: &[u8], id_hex: &str) -> Vec<u8> {
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [4 0 R] /Count 1 /Resources << /Font << /F1 3 0 R >> >> >>"
                .to_vec(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 5 0 R >>".to_vec(),
            [
                format!("<< /Length {} >>\nstream\n", content.len()).into_bytes(),
                content.to_vec(),
                b"\nendstream".to_vec(),
            ]
            .concat(),
            encrypt.as_bytes().to_vec(),
        ];
        let mut out = b"%PDF-1.6\n".to_vec();
        let mut offsets = Vec::new();
        for (i, o) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend(format!("{} 0 obj\n", i + 1).bytes());
            out.extend(o);
            out.extend(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).bytes());
        for o in offsets {
            out.extend(format!("{o:010} 00000 n \n").bytes());
        }
        out.extend(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R /Encrypt 6 0 R /ID [<{id_hex}> <{id_hex}>] >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .bytes(),
        );
        out
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    const TEXT: &[u8] = b"BT /F1 12 Tf 10 250 Td (Secret page) Tj ET";

    #[test]
    fn a_document_with_only_an_owner_password_opens_with_rc4() {
        let key = derive_key(b"", &O, (-4i32) as u32, ID, 3, 16, true);
        let mut u = expected_u(&key, 3, ID);
        u.resize(32, 0);
        let mut content = TEXT.to_vec();
        let object_key = Crypt {
            key,
            streams: Method::Rc4,
            strings: Method::Rc4,
            encrypt_metadata: true,
        }
        .object_key(5, 0, Method::Rc4);
        rc4::apply(&object_key, &mut content);
        let enc = format!(
            "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <{}> /U <{}> >>",
            hex(&O),
            hex(&u)
        );
        let t = extract_text(&pdf(&enc, &content, &hex(ID)), 10, 1 << 20).unwrap();
        assert_eq!(t.text.trim(), "Secret page");
    }

    #[test]
    fn aes_128_through_crypt_filters_opens_too() {
        let key = derive_key(b"", &O, (-4i32) as u32, ID, 4, 16, true);
        let mut u = expected_u(&key, 4, ID);
        u.resize(32, 0);
        let c = Crypt {
            key,
            streams: Method::AesV2,
            strings: Method::AesV2,
            encrypt_metadata: true,
        };
        let object_key = c.object_key(5, 0, Method::AesV2);
        let iv = [9u8; 16];
        let mut body = TEXT.to_vec();
        let plain_len = body.len();
        body.resize(plain_len + 16 - plain_len % 16, 0);
        let n = cbc::Encryptor::<aes::Aes128>::new_from_slices(&object_key, &iv)
            .unwrap()
            .encrypt_padded::<aes::cipher::block_padding::Pkcs7>(&mut body, plain_len)
            .unwrap()
            .len();
        body.truncate(n);
        let content = [iv.to_vec(), body].concat();
        let enc = format!(
            "<< /Filter /Standard /V 4 /R 4 /Length 128 /P -4 /O <{}> /U <{}> \
             /CF << /StdCF << /CFM /AESV2 /AuthEvent /DocOpen /Length 16 >> >> /StmF /StdCF /StrF /StdCF >>",
            hex(&O),
            hex(&u)
        );
        let t = extract_text(&pdf(&enc, &content, &hex(ID)), 10, 1 << 20).unwrap();
        assert_eq!(t.text.trim(), "Secret page");
    }

    /// Documents pyHanko encrypted for a certificate (AES-256, and AES-128 through
    /// crypt filters): locked without its key, open once the case's certificates
    /// hold it.
    #[test]
    fn a_document_encrypted_for_a_certificate_opens_with_its_key() {
        let _guard = crate::crypto::document_passwords::test_guard();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/certificates");
        let key = crate::crypto::x509::rsa_private_key(
            &std::fs::read(format!("{dir}/key_pkcs8.der")).unwrap(),
        )
        .unwrap();
        for name in ["pubsec_aes256.pdf", "pubsec_aes128.pdf"] {
            let pdf = std::fs::read(format!("{dir}/{name}")).unwrap();
            crate::crypto::case_keys::set(Vec::new());
            assert!(extract_text(&pdf, 10, 1 << 20).is_err(), "{name}");
            crate::crypto::case_keys::set(vec![crate::crypto::case_keys::of(key.clone())]);
            let t = extract_text(&pdf, 10, 1 << 20).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(t.text.trim(), "Secret page", "{name}");
        }
        crate::crypto::case_keys::set(Vec::new());
    }

    #[test]
    fn a_document_that_needs_a_password_stays_locked() {
        let enc = format!(
            "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <{}> /U <{}> >>",
            hex(&O),
            hex(&[1u8; 32])
        );
        assert!(extract_text(&pdf(&enc, b"junk", &hex(ID)), 10, 1 << 20).is_err());
    }

    #[test]
    fn the_aes_256_hash_of_revision_6_is_stable() {
        // Revision 5 is one SHA-256; revision 6 runs the 2.B loop at least 64 rounds.
        let salt = [3u8; 8];
        assert_eq!(hash_v5(5, b"", &salt), Sha256::digest(salt).to_vec());
        let h = hash_v5(6, b"", &salt);
        assert_eq!(h.len(), 32);
        assert_eq!(h, hash_v5(6, b"", &salt));
        assert_ne!(h, hash_v5(5, b"", &salt));
        assert_ne!(h, hash_v5(6, b"pw", &salt));
    }

    /// A document locked with a user password opens once the case knows it.
    #[test]
    fn a_document_opens_with_a_password_the_case_knows() {
        // Revision 3, RC4: the key comes from the password.
        let key = derive_key(b"s\xe9same", &O, (-4i32) as u32, ID, 3, 16, true);
        let mut u = expected_u(&key, 3, ID);
        u.resize(32, 0);
        let mut content = TEXT.to_vec();
        let object_key = Crypt {
            key,
            streams: Method::Rc4,
            strings: Method::Rc4,
            encrypt_metadata: true,
        }
        .object_key(5, 0, Method::Rc4);
        rc4::apply(&object_key, &mut content);
        let enc = format!(
            "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <{}> /U <{}> >>",
            hex(&O),
            hex(&u)
        );
        let file = pdf(&enc, &content, &hex(ID));
        assert!(extract_text_with(&file, 10, 1 << 20, &[]).is_err());
        // The Latin-1 form of "sésame" is what the old revisions hash.
        let known = vec!["wrong".to_string(), "sésame".to_string()];
        let t = extract_text_with(&file, 10, 1 << 20, &known).unwrap();
        assert_eq!(t.text.trim(), "Secret page");
    }

    #[test]
    fn aes_256_revision_6_opens_with_its_user_password() {
        let (vsalt, ksalt, file_key) = ([5u8; 8], [6u8; 8], [42u8; 32]);
        let mut u = hash_v5(6, b"hunter2", &vsalt);
        u.extend_from_slice(&vsalt);
        u.extend_from_slice(&ksalt);
        let intermediate = hash_v5(6, b"hunter2", &ksalt);
        let mut ue = file_key.to_vec();
        let n = ue.len();
        cbc::Encryptor::<aes::Aes256>::new_from_slices(&intermediate[..32], &[0u8; 16])
            .unwrap()
            .encrypt_padded::<NoPadding>(&mut ue, n)
            .unwrap();
        let iv = [9u8; 16];
        let mut body = TEXT.to_vec();
        let plain_len = body.len();
        body.resize(plain_len + 16 - plain_len % 16, 0);
        let n = cbc::Encryptor::<aes::Aes256>::new_from_slices(&file_key, &iv)
            .unwrap()
            .encrypt_padded::<aes::cipher::block_padding::Pkcs7>(&mut body, plain_len)
            .unwrap()
            .len();
        body.truncate(n);
        let content = [iv.to_vec(), body].concat();
        let enc = format!(
            "<< /Filter /Standard /V 5 /R 6 /Length 256 /P -4 /O <{}> /U <{}> /UE <{}> \
             /CF << /StdCF << /CFM /AESV3 /AuthEvent /DocOpen /Length 32 >> >> /StmF /StdCF /StrF /StdCF >>",
            hex(&[0u8; 48]),
            hex(&u),
            hex(&ue)
        );
        let file = pdf(&enc, &content, &hex(ID));
        assert!(extract_text_with(&file, 10, 1 << 20, &[]).is_err());
        let t = extract_text_with(&file, 10, 1 << 20, &["hunter2".to_string()]).unwrap();
        assert_eq!(t.text.trim(), "Secret page");
    }
}
