use super::*;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/certificates");
const INNER: &[u8] =
    "Content-Type: text/plain; charset=utf-8\r\n\r\nLe message secret, chiffré pour Alice.\r\n"
        .as_bytes();

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}")).unwrap()
}

fn alice() -> RsaPrivateKey {
    x509::rsa_private_key(&fixture("key_pkcs8.der")).unwrap()
}

/// What OpenSSL encrypts for Alice's certificate opens with her key: AES-256 and
/// 3DES (PKCS#1 v1.5), AES-128 with OAEP, a stream with its lengths left open, and AES-GCM.
#[test]
fn what_openssl_encrypts_for_a_certificate_opens_with_its_key() {
    for name in [
        "aes256.p7m",
        "des3.p7m",
        "oaep.p7m",
        "oaep_sha384.p7m",
        "oaep_sha256_mgf1_sha1.p7m",
        "ber.p7m",
        // AuthEnvelopedData.
        "aes128gcm.p7m",
        "aes192gcm.p7m",
        "aes256gcm.p7m",
    ] {
        let opened = open(&fixture(name), &[alice()]).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(opened.content, INNER, "{name}");
        assert_eq!(opened.key, 0);
        let r = recipients(&fixture(name)).unwrap();
        assert_eq!(r.len(), 1, "{name}");
        assert_eq!(
            (r[0].issuer.as_str(), r[0].serial.as_str()),
            ("Alice Martin", "1234abcd")
        );
    }
}

/// What others than OpenSSL write in AES-GCM: GnuPG 2.5 (a nonce of 16 bytes outside the
/// standard's structure, a padding, a tag of 12 bytes) and Bouncy Castle (a nonce of 16 bytes, a
/// recipient named by its key's identifier; its own test message and key).
#[test]
fn what_gnupg_and_bouncy_castle_encrypt_in_gcm_opens_too() {
    for name in ["gpgsm_aes128gcm.p7m", "gpgsm_aes256gcm.p7m"] {
        let opened = open(&fixture(name), &[alice()]).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(opened.content, INNER, "{name}");
    }
    let key = x509::rsa_private_key(&fixture("bouncycastle_key.der")).unwrap();
    let der = fixture("bouncycastle_aes128gcm.p7m");
    assert_eq!(open(&der, &[key]).unwrap().content, b"auth-enveloped data");
    assert_eq!(recipients(&der).unwrap()[0].key_id.as_deref(), Some("01"));
    // Only a whole padding goes.
    let mut text = vec![b'a'; 14];
    text.extend([2, 2]);
    assert_eq!(unpadded(text.clone()), [b'a'; 14]);
    text[14] = 1;
    assert_eq!(unpadded(text.clone()), text);
    assert_eq!(unpadded(vec![2, 2]), [2, 2]);
    assert!(unpadded(Vec::new()).is_empty());
}

#[test]
fn a_message_for_someone_else_says_so_and_names_them() {
    assert_eq!(
        open(&fixture("other.p7m"), &[alice()]).unwrap_err(),
        Error::NoKey
    );
    assert_eq!(
        recipients(&fixture("other.p7m")).unwrap()[0].issuer,
        "Bob Durand"
    );
    assert_eq!(
        open(&fixture("cert.der"), &[alice()]).unwrap_err(),
        Error::NotEnveloped
    );
}

/// A recipient encrypted for in a way this does not read (OAEP with SHA-224) does
/// not keep another's key from opening the message, and is still named.
#[test]
fn an_unread_recipient_does_not_close_the_message_to_the_others() {
    let der = fixture("two_recipients.p7m");
    assert_eq!(open(&der, &[alice()]).unwrap().content, INNER);
    let names: Vec<String> = recipients(&der)
        .unwrap()
        .into_iter()
        .map(|r| r.issuer)
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"Bob Durand".to_string()));
}

/// A content changed since is not shown: AES-GCM's tag says so.
#[test]
fn an_authenticated_content_changed_since_does_not_open() {
    let mut der = fixture("aes256gcm.p7m");
    // The tag is the last 16 bytes, its header of two before it: the content ends there.
    let last = der.len() - 19;
    der[last] ^= 1;
    assert_eq!(open(&der, &[alice()]).unwrap_err(), Error::NoKey);
}

#[test]
fn damaged_enveloped_data_never_panics() {
    for name in [
        "aes256.p7m",
        "ber.p7m",
        "two_recipients.p7m",
        "aes128gcm.p7m",
    ] {
        let good = fixture(name);
        for n in 0..good.len() {
            let _ = open(&good[..n], &[alice()]);
            let mut bad = good.clone();
            bad[n] ^= 0x5a;
            let _ = open(&bad, &[alice()]);
            let _ = recipients(&bad);
        }
    }
}
