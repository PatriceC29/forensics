use super::*;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/certificates");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}")).unwrap()
}

fn pw(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// OpenSSL 3's default (PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC, a SHA-256 MAC) and
/// the 3DES of PKCS#12 itself (a SHA-1 MAC): the certificate and its key, with the
/// password that opens them.
#[test]
fn a_pfx_gives_its_certificate_and_key_with_its_password() {
    let cert = fixture("cert.der");
    let key = super::super::x509::rsa_private_key(&fixture("key_pkcs8.der")).unwrap();
    for name in ["aes.pfx", "des3.pfx"] {
        let (c, password) = open(&fixture(name), &pw(&["", "wrong", "Secret123"])).unwrap();
        assert_eq!(password, "Secret123", "{name}");
        assert_eq!(c.certificates, std::slice::from_ref(&cert), "{name}");
        assert_eq!(c.keys.len(), 1, "{name}");
        assert_eq!(
            super::super::x509::rsa_private_key(&c.keys[0]).as_ref(),
            Some(&key),
            "{name}"
        );
        assert_eq!(c.unread, 0, "{name}");
        assert_eq!(
            open(&fixture(name), &pw(&["", "wrong"])).unwrap_err(),
            Error::WrongPassword
        );
    }
    // An export without a password.
    let (c, password) = open(&fixture("empty.pfx"), &pw(&[""])).unwrap();
    assert_eq!(
        (password.as_str(), c.certificates.len(), c.keys.len()),
        ("", 1, 1)
    );
    assert_eq!(
        open(&fixture("cert.der"), &pw(&[""])).unwrap_err(),
        Error::NotPkcs12
    );
}

/// The other MACs OpenSSL writes (SHA-384, SHA-512, PBMAC1): the wrong passwords
/// are told from the right one, whatever comes first in the list.
#[test]
fn a_pfx_with_a_sha2_or_pbmac1_mac_opens_with_its_password_only() {
    for name in ["mac_sha384.pfx", "mac_sha512.pfx", "pbmac1.pfx"] {
        let (c, password) = open(&fixture(name), &pw(&["", "wrong", "Secret123"])).unwrap();
        assert_eq!(password, "Secret123", "{name}");
        assert_eq!(
            (c.certificates.len(), c.keys.len(), c.unread),
            (1, 1, 0),
            "{name}"
        );
        assert_eq!(
            open(&fixture(name), &pw(&["", "wrong"])).unwrap_err(),
            Error::WrongPassword,
            "{name}"
        );
    }
}

/// No MAC, the certificate in the clear, its key encrypted: the password is asked
/// for the key, never the file taken for open without it.
#[test]
fn a_pfx_without_a_mac_is_not_open_while_its_key_is_closed() {
    let pfx = fixture("nomac_clear_cert.pfx");
    assert_eq!(
        open(&pfx, &pw(&["", "wrong"])).unwrap_err(),
        Error::WrongPassword
    );
    let (c, password) = open(&pfx, &pw(&["", "wrong", "Secret123"])).unwrap();
    assert_eq!(password, "Secret123");
    assert_eq!((c.certificates.len(), c.keys.len(), c.unread), (1, 1, 0));
}

/// An unknown MAC and unknown encryptions: no password is asked in vain, what
/// stays closed is counted.
#[test]
fn a_pfx_protected_in_an_unknown_way_says_so() {
    let mut pfx = fixture("mac_sha512.pfx");
    for oid in [PBES2, SHA512_OID] {
        while let Some(at) = pfx.windows(oid.len()).position(|w| w == oid) {
            pfx[at + oid.len() - 1] = 0x7f;
        }
    }
    let (c, _) = open(&pfx, &pw(&["", "wrong"])).unwrap();
    assert_eq!((c.certificates.len(), c.keys.len(), c.unread), (0, 0, 2));
}

/// More rounds than this makes: the right password is not said to be wrong.
#[test]
fn a_pfx_with_too_many_rounds_is_not_read_whatever_the_password() {
    let (c, _) = open(&fixture("rounds.pfx"), &pw(&["", "Secret123"])).unwrap();
    assert_eq!((c.certificates.len(), c.keys.len(), c.unread), (0, 0, 2));
}

/// Passwords are tried side by side: the first of the list that opens still wins.
#[test]
fn the_first_password_that_opens_wins() {
    let mut list: Vec<String> = (0..200).map(|i| format!("wrong {i}")).collect();
    list.extend(pw(&["Secret123", "after", "Secret123"]));
    let (_, password) = open(&fixture("aes.pfx"), &list).unwrap();
    assert_eq!(password, "Secret123");
}

#[test]
fn a_damaged_pfx_never_panics() {
    for name in ["des3.pfx", "pbmac1.pfx", "mac_sha512.pfx"] {
        damaged(name);
    }
}

fn damaged(name: &str) {
    let good = fixture(name);
    let passwords = pw(&["Secret123"]);
    for n in (0..good.len()).step_by(7) {
        let _ = open(&good[..n], &passwords);
        let mut bad = good.clone();
        bad[n] ^= 0x5a;
        let _ = open(&bad, &passwords);
    }
}
