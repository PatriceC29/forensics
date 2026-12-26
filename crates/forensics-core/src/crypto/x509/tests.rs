use super::*;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/certificates");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}")).unwrap()
}

/// What openssl says of the fixture: `openssl x509 -noout -fingerprint -sha1 -dates -serial`.
#[test]
fn a_certificate_says_who_it_is_for_and_its_thumbprint() {
    let c = certificate(&fixture("cert.der")).unwrap();
    assert_eq!(c.subject, "Alice Martin");
    assert_eq!(c.issuer, "Alice Martin");
    assert_eq!(c.serial, "1234abcd");
    assert_eq!(c.thumbprint, "21242487527b88ed2f83d19a23fb61d56d964fff");
    assert_eq!(c.not_before.as_deref(), Some("2026-12-21 14:00:03"));
    assert_eq!(c.not_after.as_deref(), Some("2036-12-18 14:00:03"));
    assert_eq!(c.rsa_modulus.as_ref().map(Vec::len), Some(128));
    // The same from its PEM.
    assert_eq!(
        certificate_der(&fixture("cert.pem")).unwrap(),
        fixture("cert.der")
    );
}

#[test]
fn an_rsa_private_key_is_read_from_pkcs1_and_pkcs8_and_pairs_with_its_certificate() {
    let one = rsa_private_key(&fixture("key_pkcs1.der")).unwrap();
    let eight = rsa_private_key(&fixture("key_pkcs8.der")).unwrap();
    assert_eq!(one, eight);
    assert_eq!(one.e, [1, 0, 1]);
    assert_eq!(
        Some(one.n),
        certificate(&fixture("cert.der")).unwrap().rsa_modulus
    );
}

#[test]
fn damaged_certificates_and_keys_never_panic() {
    for name in ["cert.der", "key_pkcs1.der", "key_pkcs8.der"] {
        let good = fixture(name);
        for n in 0..good.len() {
            let _ = certificate(&good[..n]);
            let _ = rsa_private_key(&good[..n]);
            let mut bad = good.clone();
            bad[n] ^= 0x5a;
            let _ = certificate(&bad);
            let _ = rsa_private_key(&bad);
        }
    }
    assert!(certificate(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
}
