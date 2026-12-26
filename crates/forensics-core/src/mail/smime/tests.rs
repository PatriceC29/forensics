use super::*;
use crate::crypto::{case_keys, x509};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/certificates");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}")).unwrap()
}

fn alice() -> CaseKey {
    CaseKey {
        thumbprint: "21242487527b88ed2f83d19a23fb61d56d964fff".into(),
        ..case_keys::of(x509::rsa_private_key(&fixture("key_pkcs8.der")).unwrap())
    }
}

/// A message OpenSSL encrypted for Alice's certificate: marked encrypted by the
/// list, named for her without the key, read decrypted with it.
#[test]
fn an_smime_message_reads_decrypted_with_a_key_of_the_case() {
    let raw = fixture("smime.eml");
    let s = crate::mail::message::summarize(&raw);
    assert_eq!(s.pgp, Some(crate::mail::message::PgpKind::Encrypted));
    let (recipients, outcome) = open(&raw, &[]).unwrap();
    assert_eq!(recipients[0].issuer, "Alice Martin");
    assert!(matches!(outcome, Outcome::NoKey));
    let (_, outcome) = open(&raw, &[alice()]).unwrap();
    let Outcome::Decrypted { bytes, key, signed } = outcome else {
        panic!("not decrypted: {outcome:?}");
    };
    assert_eq!((key, signed), (0, false));
    let d = crate::mail::message::detail(&bytes).unwrap();
    assert_eq!(
        d.text.as_deref().map(str::trim),
        Some("Le message secret, chiffré pour Alice.")
    );
    assert!(d.headers.iter().any(|h| h.name == "X-Forensics-Decrypted"
        && h.value.contains("21242487527b88ed2f83d19a23fb61d56d964fff")));
    // Not an S/MIME message: nothing to open.
    assert!(open(b"From: a@x.org\r\n\r\nhello", &[alice()]).is_none());
}

/// Signed then encrypted (Outlook's way, an opaque signed-data inside): the
/// signed content is shown.
#[test]
fn a_signed_then_encrypted_message_shows_what_was_signed() {
    let (_, outcome) = open(&fixture("smime_signed.eml"), &[alice()]).unwrap();
    let Outcome::Decrypted { bytes, signed, .. } = outcome else {
        panic!("not decrypted: {outcome:?}");
    };
    assert!(signed);
    let d = crate::mail::message::detail(&bytes).unwrap();
    assert_eq!(
        d.text.as_deref().map(str::trim),
        Some("Signé puis chiffré, comme Outlook.")
    );
}

/// Only an encrypted message is marked so: not one signed (its type said, or only
/// by its content), compressed, or that only carries certificates.
#[test]
fn only_an_encrypted_message_is_marked_encrypted() {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let enveloped = b64(&fixture("aes256.p7m"));
    // ContentInfo { signedData, ... }, its beginning.
    let signed = b64(&[
        0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x80,
    ]);
    for (kind, body, encrypted) in [
        ("; smime-type=enveloped-data", &enveloped, true),
        ("; smime-type=authEnveloped-data", &enveloped, true),
        ("", &enveloped, true),
        ("", &signed, false),
        ("; smime-type=signed-data", &signed, false),
        ("; smime-type=certs-only", &signed, false),
        ("; smime-type=compressed-data", &enveloped, false),
    ] {
        let raw = format!(
            "From: a@x.org\r\nMIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime{kind}; \
             name=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}\r\n"
        );
        let marked = crate::mail::message::summarize(raw.as_bytes())
            .pgp
            .is_some();
        assert_eq!(marked, encrypted, "{kind}");
    }
}
