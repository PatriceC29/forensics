//! X.509 certificates and RSA private keys, read from their DER: what the
//! case's certificate store (`case::certificates`) shows of a certificate and
//! what a module that decrypts with a private key needs (EFS). Hand-written
//! and bounded: only the fields named here are read, a malformed element is
//! `None`, never a panic.

use sha1::{Digest, Sha1};

/// A DER element at the start of `b`: its tag, its content, what follows.
/// Lengths of up to four bytes (a 4 GiB element is more than any this reads).
pub(crate) fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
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
            .fold(0usize, |l, &x| (l << 8) | usize::from(x));
        (len, &rest[n..])
    };
    (len <= rest.len()).then(|| (tag, &rest[..len], &rest[len..]))
}

/// `content` written as a DER element: its tag, its length, itself.
pub(crate) fn element_of(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// The elements of a constructed element's content, in order (at most `max`).
pub(crate) fn children(mut content: &[u8], max: usize) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while !content.is_empty() && out.len() < max {
        let Some((tag, value, rest)) = element(content) else {
            break;
        };
        out.push((tag, value));
        content = rest;
    }
    out
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const BIT_STRING: u8 = 0x03;
/// `rsaEncryption` (1.2.840.113549.1.1.1).
pub(crate) const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
const ORGANIZATIONAL_UNIT: &[u8] = &[0x55, 0x04, 0x0b];
const EMAIL: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];

/// What a certificate says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// Its subject's common name (else organisation, unit or e-mail address).
    pub subject: String,
    pub issuer: String,
    /// The serial number, hexadecimal.
    pub serial: String,
    /// `YYYY-MM-DD HH:MM:SS`, UTC.
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    /// SHA-1 of the whole certificate, hexadecimal: Windows' "thumbprint", the
    /// name an EFS file gives the certificate of each key that may open it.
    pub thumbprint: String,
    /// The RSA modulus, big-endian without leading zeros (what pairs the
    /// certificate with its private key); `None` for another kind of key.
    pub rsa_modulus: Option<Vec<u8>>,
}

/// An INTEGER's bytes without the leading zeros of its sign.
pub(crate) fn unsigned(int: &[u8]) -> Vec<u8> {
    let start = int.iter().position(|&b| b != 0).unwrap_or(int.len());
    int[start..].to_vec()
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A Name's most telling part: its common name, else its organisation, unit or e-mail.
pub(crate) fn name(der: &[u8]) -> String {
    let mut found: Vec<(&[u8], String)> = Vec::new();
    for (_, set) in children(der, 64) {
        for (_, pair) in children(set, 8) {
            let parts = children(pair, 2);
            if let [(0x06, oid), (_, value)] = parts.as_slice() {
                // A BMPString is UTF-16 big-endian; the others are text.
                let text = if parts[1].0 == 0x1e {
                    let units: Vec<u16> = value
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    String::from_utf8_lossy(value).into_owned()
                };
                found.push((oid, text));
            }
        }
    }
    [COMMON_NAME, ORGANIZATION, ORGANIZATIONAL_UNIT, EMAIL]
        .iter()
        .find_map(|want| {
            found
                .iter()
                .find(|(oid, _)| oid == want)
                .map(|(_, t)| t.clone())
        })
        .unwrap_or_default()
}

/// A UTCTime or GeneralizedTime as `YYYY-MM-DD HH:MM:SS`.
fn time(tag: u8, value: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(value).ok()?;
    let full = match tag {
        // Two-digit years: 50 and above are the 1900s (RFC 5280).
        0x17 => {
            let yy: u32 = s.get(..2)?.parse().ok()?;
            format!("{}{s}", if yy >= 50 { "19" } else { "20" })
        }
        0x18 => s.to_string(),
        _ => return None,
    };
    let d = full.get(..14)?;
    d.bytes().all(|b| b.is_ascii_digit()).then(|| {
        format!(
            "{}-{}-{} {}:{}:{}",
            &d[..4],
            &d[4..6],
            &d[6..8],
            &d[8..10],
            &d[10..12],
            &d[12..14]
        )
    })
}

/// The RSA modulus of a SubjectPublicKeyInfo, if its key is RSA.
fn rsa_modulus(spki: &[u8]) -> Option<Vec<u8>> {
    let parts = children(spki, 2);
    let [(SEQUENCE, alg), (BIT_STRING, bits)] = parts.as_slice() else {
        return None;
    };
    let (_, oid, _) = element(alg)?;
    if oid != RSA_ENCRYPTION {
        return None;
    }
    let (SEQUENCE, key, _) = element(bits.get(1..)?)? else {
        return None;
    };
    let (INTEGER, n, _) = element(key)? else {
        return None;
    };
    Some(unsigned(n))
}

/// Reads a DER certificate.
pub fn certificate(der: &[u8]) -> Option<Certificate> {
    let (SEQUENCE, cert, _) = element(der)? else {
        return None;
    };
    let (SEQUENCE, tbs, _) = element(cert)? else {
        return None;
    };
    let mut fields = children(tbs, 16).into_iter();
    let mut first = fields.next()?;
    // `[0] version`, optional.
    if first.0 == 0xa0 {
        first = fields.next()?;
    }
    let (INTEGER, serial) = first else {
        return None;
    };
    let _signature = fields.next()?;
    let (SEQUENCE, issuer) = fields.next()? else {
        return None;
    };
    let (SEQUENCE, validity) = fields.next()? else {
        return None;
    };
    let (SEQUENCE, subject) = fields.next()? else {
        return None;
    };
    let (SEQUENCE, spki) = fields.next()? else {
        return None;
    };
    let times = children(validity, 2);
    let at = |i: usize| times.get(i).and_then(|(t, v)| time(*t, v));
    let whole = der.len() - element(der)?.2.len();
    Some(Certificate {
        subject: name(subject),
        issuer: name(issuer),
        serial: hex(&unsigned(serial)),
        not_before: at(0),
        not_after: at(1),
        thumbprint: hex(&Sha1::digest(&der[..whole])),
        rsa_modulus: rsa_modulus(spki),
    })
}

/// A certificate in PEM (`-----BEGIN CERTIFICATE-----`) or DER: its DER.
pub fn certificate_der(bytes: &[u8]) -> Option<Vec<u8>> {
    if certificate(bytes).is_some() {
        let whole = bytes.len() - element(bytes)?.2.len();
        return Some(bytes[..whole].to_vec());
    }
    pem(bytes, "CERTIFICATE")
        .into_iter()
        .find(|d| certificate(d).is_some())
}

/// Every PEM block of `label` in `bytes`, decoded.
pub fn pem(bytes: &[u8], label: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    let text = String::from_utf8_lossy(bytes);
    let (begin, end) = (
        format!("-----BEGIN {label}-----"),
        format!("-----END {label}-----"),
    );
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(at) = rest.find(&begin) {
        let body = &rest[at + begin.len()..];
        let Some(stop) = body.find(&end) else {
            break;
        };
        let b64: String = body[..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) {
            out.push(der);
        }
        rest = &body[stop + end.len()..];
    }
    out
}

/// An RSA private key: big-endian, without leading zeros.
#[derive(Clone, PartialEq, Eq)]
pub struct RsaPrivateKey {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
    pub d: Vec<u8>,
}

impl RsaPrivateKey {
    /// What `encrypted` (big-endian) was for this key, its padding included, as long as the
    /// modulus; `None` for a number the modulus does not hold.
    pub fn decrypt_raw(&self, encrypted: &[u8]) -> Option<Vec<u8>> {
        use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
        use crypto_bigint::{BoxedUint, Odd};
        let len = self.n.len();
        let bits = u32::try_from(len).ok()?.checked_mul(8)?;
        let number = |b: &[u8]| BoxedUint::from_be_slice(b, bits).ok();
        let (n, d, c) = (number(&self.n)?, number(&self.d)?, number(encrypted)?);
        if c >= n {
            return None;
        }
        let modulus = BoxedMontyParams::new_vartime(Odd::new(n).into_option()?);
        let plain = BoxedMontyForm::new(c, &modulus).pow(&d).retrieve();
        let plain = plain.to_be_bytes();
        Some(plain[plain.len() - len..].to_vec())
    }
}

impl AsRef<RsaPrivateKey> for RsaPrivateKey {
    fn as_ref(&self) -> &RsaPrivateKey {
        self
    }
}

impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RsaPrivateKey({} bits)", self.n.len() * 8)
    }
}

/// An RSA private key in DER: PKCS#1 `RSAPrivateKey` (what the iPhone's keychain
/// keeps) or PKCS#8 `PrivateKeyInfo` (what a `.pfx` and a PEM `PRIVATE KEY` hold).
pub fn rsa_private_key(der: &[u8]) -> Option<RsaPrivateKey> {
    let (SEQUENCE, seq, _) = element(der)? else {
        return None;
    };
    let parts = children(seq, 10);
    // PKCS#8: version, algorithm, the PKCS#1 key in an OCTET STRING.
    if let [(INTEGER, _), (SEQUENCE, alg), (OCTET_STRING, key), ..] = parts.as_slice() {
        let (_, oid, _) = element(alg)?;
        return (oid == RSA_ENCRYPTION)
            .then(|| rsa_private_key(key))
            .flatten();
    }
    // PKCS#1: version, n, e, d, p, q, dp, dq, qinv.
    let ints: Vec<&[u8]> = parts
        .iter()
        .take_while(|(t, _)| *t == INTEGER)
        .map(|(_, v)| *v)
        .collect();
    if ints.len() < 4 {
        return None;
    }
    let (n, e, d) = (unsigned(ints[1]), unsigned(ints[2]), unsigned(ints[3]));
    // 512 to 16 384 bits: anything else is not a key this reads.
    ((64..=2048).contains(&n.len()) && !d.is_empty()).then_some(RsaPrivateKey { n, e, d })
}

#[cfg(test)]
mod tests;
