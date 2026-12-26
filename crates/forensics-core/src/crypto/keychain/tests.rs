use super::*;

const PASSWORD: &str = "tr0ub4dor-test";

/// A keychain made by `security create-keychain -p tr0ub4dor-test` on macOS, with
/// `security add-generic-password` (Chrome Safe Storage, Brave Safe Storage) and
/// `add-internet-password` (jean@example.org, www.example.org, `/login`).
fn fixture() -> &'static [u8] {
    include_bytes!("../../../testdata/keychain/test.keychain-db")
}

#[test]
fn the_items_are_listed_in_the_clear_and_their_secrets_open_with_the_password() {
    let k = Keychain::parse(fixture()).unwrap();
    let items = k.items();
    assert_eq!(items.len(), 3);
    let chrome = &items[0];
    assert_eq!(chrome.class, Class::Generic);
    assert_eq!(
        (chrome.service.as_str(), chrome.account.as_str()),
        ("Chrome Safe Storage", "Chrome")
    );
    assert_eq!(chrome.created, "20261026102852Z");
    let web = &items[2];
    assert_eq!(web.class, Class::Internet);
    assert_eq!(
        (
            web.service.as_str(),
            web.account.as_str(),
            web.path.as_str()
        ),
        ("www.example.org", "jean@example.org", "/login")
    );
    assert_eq!(web.protocol, "htps");

    let open = k.unlock(PASSWORD).expect("the password opens it");
    let secret = |i: &Item| String::from_utf8(open.secret(i).unwrap()).unwrap();
    assert_eq!(secret(&items[0]), "dGVzdC1jaHJvbWUta2V5LTEyMw==");
    assert_eq!(secret(&items[1]), "brave-secret-key");
    assert_eq!(secret(&items[2]), "p@ss wörd");
}

#[test]
fn another_password_opens_nothing() {
    let k = Keychain::parse(fixture()).unwrap();
    assert!(k.unlock("not the password").is_none());
    assert!(k.unlock("").is_none());
}

#[test]
fn a_damaged_keychain_never_panics() {
    let base = fixture().to_vec();
    let mut seed = 99u32;
    for _ in 0..300 {
        let mut b = base.clone();
        for _ in 0..20 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed as usize >> 4) % b.len();
            b[at] ^= (seed >> 3) as u8 | 1;
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        b.truncate(b.len() - (seed as usize >> 8) % (b.len() / 2));
        if let Some(k) = Keychain::parse(&b) {
            for i in k.items() {
                if let Some(open) = k.unlock(PASSWORD) {
                    let _ = open.secret(&i);
                }
            }
        }
    }
    assert!(Keychain::parse(&[]).is_none());
    assert!(Keychain::parse(b"kych").is_none());
}

/// `FORENSICS_KEYCHAIN=<a keychain file>`: its items (never their secrets).
#[test]
#[ignore]
fn real_keychain() {
    let Ok(path) = std::env::var("FORENSICS_KEYCHAIN") else {
        return;
    };
    let data = std::fs::read(path).unwrap();
    let k = Keychain::parse(&data).expect("a keychain");
    for i in k.items() {
        println!(
            "{:?} label={:?} account={:?} service={:?} proto={:?} port={} path={:?} created={}",
            i.class, i.label, i.account, i.service, i.protocol, i.port, i.path, i.created
        );
    }
}

/// macOS 26.4 and later: the passphrase is the HMAC-SHA-256 of the password
/// keyed by the entropy file (RFC 4231, test case 2, for the construction), the
/// file is a property list of one `data`, and it is named after the keychain's salt.
#[test]
fn an_entropy_file_is_read_and_turned_into_the_passphrase() {
    let key = b"Jefe";
    let tag = entropy_passphrase(key, "what do ya want for nothing?").unwrap();
    let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // The file as `securityd` writes it, with an invented key.
    let file = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<data>\nAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n</data>\n</plist>\n";
    let entropy = entropy_from_plist(file).unwrap();
    assert_eq!(entropy.len(), 32);
    assert_eq!(entropy[..4], [0, 1, 2, 3]);
    // Anything else is not one.
    assert!(entropy_from_plist(b"<plist><string>x</string></plist>").is_none());
    assert!(entropy_from_plist(b"garbage").is_none());

    // A keychain made on an older macOS has no entropy file, and one is no help to it.
    let k = Keychain::parse(fixture()).unwrap();
    let path = k.entropy_path().unwrap();
    assert!(path.starts_with("/private/var/db/SystemKeys/") && path.len() == 27 + 40);
    assert!(k.unlock_with_entropy(PASSWORD, &entropy).is_none());
    assert!(k.unlock(PASSWORD).is_some());
}

#[test]
fn the_volume_root_is_what_precedes_the_users_folder() {
    assert_eq!(
        volume_root("/Users/ann/Library/Keychains/login.keychain-db"),
        ""
    );
    assert_eq!(volume_root("/Volumes/mac/Users/Users/ann"), "/Volumes/mac");
    assert_eq!(
        volume_root("/Volumes/old/Data/Users/Users/ann/Library"),
        "/Volumes/old/Data"
    );
    assert_eq!(
        volume_root("/Volumes/x/Library/Keychains/System.keychain"),
        "/Volumes/x"
    );
    assert_eq!(volume_root("/Library/Keychains/System.keychain"), "");
}
