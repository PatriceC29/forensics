use aes::cipher::{BlockModeEncrypt, KeyIvInit};
use base64::Engine;

use super::*;

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}
fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}
fn oid(o: &[u8]) -> Vec<u8> {
    der(0x06, o)
}
fn octets(b: &[u8]) -> Vec<u8> {
    der(0x04, b)
}
fn int(n: u32) -> Vec<u8> {
    der(0x02, &n.to_be_bytes())
}

fn pad_encrypt<E: BlockModeEncrypt>(e: E, plain: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; plain.len() + 16];
    buf[..plain.len()].copy_from_slice(plain);
    let n = e
        .encrypt_padded::<aes::cipher::block_padding::Pkcs7>(&mut buf, plain.len())
        .unwrap()
        .len();
    buf.truncate(n);
    buf
}

fn des3_encrypt(key: &[u8], iv: &[u8], plain: &[u8]) -> Vec<u8> {
    pad_encrypt(
        cbc::Encryptor::<des::TdesEde3>::new_from_slices(key, iv).unwrap(),
        plain,
    )
}

fn aes_encrypt(key: &[u8], iv: &[u8], plain: &[u8]) -> Vec<u8> {
    pad_encrypt(
        cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv).unwrap(),
        plain,
    )
}

/// A PBES2 blob (PBKDF2-HMAC-SHA256 + AES-256-CBC) as NSS writes it.
pub(crate) fn pbes2(global_salt: &[u8], password: &str, plain: &[u8]) -> Vec<u8> {
    let (salt, rounds) = ([7u8; 20], 1000);
    let seed = Sha1::new()
        .chain_update(global_salt)
        .chain_update(password)
        .finalize();
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(&seed, &salt, rounds, &mut key);
    let iv14 = [9u8; 14];
    let iv = [&[0x04, 0x0e][..], &iv14].concat();
    let ct = aes_encrypt(&key, &iv, plain);
    let kdf = seq(&[
        &oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c]),
        &seq(&[
            &octets(&salt),
            &int(rounds),
            &int(32),
            &seq(&[&oid(OID_HMAC_SHA256), &[0x05, 0x00]]),
        ]),
    ]);
    let cipher = seq(&[&oid(OID_AES256_CBC), &octets(&iv14)]);
    seq(&[
        &seq(&[&oid(OID_PBES2), &seq(&[&kdf, &cipher])]),
        &octets(&ct),
    ])
}

/// A `pbeWithSha1AndTripleDES-CBC` blob.
pub(crate) fn old_pbe(global_salt: &[u8], password: &str, plain: &[u8]) -> Vec<u8> {
    let salt = [3u8; 20];
    let (key, iv) = old_key_schedule(global_salt, password.as_bytes(), &salt);
    let ct = des3_encrypt(&key, &iv, plain);
    seq(&[
        &seq(&[&oid(OID_PBE_SHA1_3DES), &seq(&[&octets(&salt), &int(1)])]),
        &octets(&ct),
    ])
}

pub(crate) fn material(
    wrap: fn(&[u8], &str, &[u8]) -> Vec<u8>,
    password: &str,
    login_key: &[u8],
) -> KeyMaterial {
    let global_salt = b"global-salt-0123456789".to_vec();
    KeyMaterial {
        check: wrap(&global_salt, password, b"password-check\x02\x02"),
        wrapped_key: wrap(&global_salt, password, login_key),
        global_salt,
    }
}

/// A `logins.json` field: key id, cipher, ciphertext.
pub(crate) fn login_field(key: &[u8], text: &str) -> String {
    let iv = [5u8; 8];
    let ct = des3_encrypt(&key[..24], &iv, text.as_bytes());
    let blob = seq(&[
        &octets(&LOGIN_KEY_ID),
        &seq(&[&oid(OID_DES_EDE3_CBC), &octets(&iv)]),
        &octets(&ct),
    ]);
    base64::engine::general_purpose::STANDARD.encode(blob)
}

#[test]
fn the_master_password_unlocks_a_pbes2_key_and_decrypts_logins() {
    let key = [0x42u8; 24];
    let m = material(pbes2, "", &key);
    let login = m.unlock("").expect("the empty master password");
    assert_eq!(
        login
            .decrypt(&login_field(&key, "jean@example.org"))
            .as_deref(),
        Some("jean@example.org")
    );
    assert!(m.unlock("wrong").is_none());

    let m = material(pbes2, "s3cret", &key);
    assert!(m.unlock("").is_none());
    assert!(m.unlock("s3cret").is_some());
}

#[test]
fn the_old_sha1_triple_des_scheme_works_too() {
    let key = [0x17u8; 24];
    let m = material(old_pbe, "pw", &key);
    assert!(m.unlock("").is_none());
    let login = m.unlock("pw").unwrap();
    assert_eq!(
        login.decrypt(&login_field(&key, "p@ss wörd")).as_deref(),
        Some("p@ss wörd")
    );
}

#[test]
fn key_material_survives_the_case() {
    let m = material(pbes2, "", &[1u8; 24]);
    assert_eq!(KeyMaterial::from_json(&m.to_json()), Some(m));
    assert_eq!(KeyMaterial::from_json(&serde_json::json!({})), None);
}

#[test]
fn damaged_input_is_refused_not_panicked_on() {
    let m = material(pbes2, "", &[1u8; 24]);
    let blob = m.check.clone();
    let key = LoginKey(vec![0u8; 24]);
    let raw = base64::engine::general_purpose::STANDARD
        .decode(login_field(&[0u8; 24], "x"))
        .unwrap();
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    // Every truncation and a byte flip at every position.
    for n in 0..blob.len() {
        let _ = decrypt_pbe(&blob[..n], &m.global_salt, b"");
        let mut b = blob.clone();
        b[n] ^= 0xff;
        let _ = decrypt_pbe(&b, &m.global_salt, b"");
    }
    for n in 0..raw.len() {
        let _ = key.decrypt(&b64(&raw[..n]));
        let mut flipped = raw.clone();
        flipped[n] ^= 0xff;
        let _ = key.decrypt(&b64(&flipped));
    }
    // A length claiming more than there is, and absurd numbers.
    assert!(tlv(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 1]).is_none());
    assert_eq!(be_uint(&[0xff; 9]), None);
}

/// `FORENSICS_NSS_PROFILE`: a Firefox/Thunderbird profile folder of this
/// machine (`key4.db` + `logins.json`). Counts what decrypts with the empty
/// master password; never prints a user name or a password.
#[test]
#[ignore]
fn real_profile_decrypts() {
    use crate::datasource::file_source::FileDataSource;
    use std::sync::Arc;

    let Ok(dir) = std::env::var("FORENSICS_NSS_PROFILE") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    let src = Arc::new(FileDataSource::open(&dir.join("key4.db")).unwrap());
    let db = Database::open(src, None).unwrap();
    let m = KeyMaterial::read(&db).unwrap();
    let Some(key) = m.unlock("") else {
        println!("a master password is set");
        return;
    };
    let text = std::fs::read_to_string(dir.join("logins.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let logins = v["logins"].as_array().unwrap();
    let (mut users, mut passwords) = (0, 0);
    for l in logins {
        users += l["encryptedUsername"]
            .as_str()
            .and_then(|f| key.decrypt(f))
            .is_some() as usize;
        passwords += l["encryptedPassword"]
            .as_str()
            .and_then(|f| key.decrypt(f))
            .is_some() as usize;
    }
    println!(
        "{} logins, {users} user names and {passwords} passwords decrypted",
        logins.len()
    );
    assert_eq!(users, logins.len());
    assert_eq!(passwords, logins.len());
}

/// `FORENSICS_KEY3_PROFILE`: a legacy profile folder (`key3.db` +
/// `signons.sqlite`). Counts what decrypts with the empty master password;
/// never prints a user name or a password.
#[test]
#[ignore]
fn real_key3_profile_decrypts() {
    use crate::datasource::file_source::FileDataSource;
    use std::sync::Arc;

    let Ok(dir) = std::env::var("FORENSICS_KEY3_PROFILE") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    let m = KeyMaterial::read_key3(&std::fs::read(dir.join("key3.db")).unwrap()).unwrap();
    let Some(key) = m.unlock("") else {
        println!("a master password is set");
        return;
    };
    let src = Arc::new(FileDataSource::open(&dir.join("signons.sqlite")).unwrap());
    let db = Database::open(src, None).unwrap();
    let logins = crate::mail::thunderbird::read_signons(&db);
    let ok = |f: &Option<String>| f.as_deref().and_then(|f| key.decrypt(f)).is_some() as usize;
    let users: usize = logins.iter().map(|l| ok(&l.encrypted_username)).sum();
    let passwords: usize = logins.iter().map(|l| ok(&l.encrypted_password)).sum();
    println!(
        "{} logins, {users} user names and {passwords} passwords decrypted",
        logins.len()
    );
    assert!(!logins.is_empty());
    assert_eq!(users, logins.len());
    assert_eq!(passwords, logins.len());
}

/// One Berkeley DB hash page (little-endian words), keys and data packed from
/// the end, the first pair last.
fn hash_page(bsize: usize, pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut page = vec![0u8; bsize];
    let n = pairs.len() * 2;
    let mut words = vec![n as u16];
    let mut end = bsize;
    for (key, data) in pairs {
        let key_at = end - key.len();
        let data_at = key_at - data.len();
        page[key_at..end].copy_from_slice(key);
        page[data_at..key_at].copy_from_slice(data);
        words.extend([key_at as u16, data_at as u16]);
        end = data_at;
    }
    words.extend([end as u16 - 2, end as u16]);
    for (i, w) in words.iter().enumerate() {
        page[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
    }
    page
}

/// A `key3.db` as Mozilla writes it: a big-endian header (`lorder` 1234, one
/// header page), a bitmap-like page, then the hash page of the entries.
fn key3_file(password: &str, login_key: &[u8; 24]) -> Vec<u8> {
    let global_salt = b"global-salt-0123456789".to_vec();
    // password-check: version, salt length, nickname length, salt, nickname,
    // OID (length-prefixed), the 16 encrypted bytes.
    let salt = [3u8; 20];
    let (k, iv) = old_key_schedule(&global_salt, password.as_bytes(), &salt);
    let enc = des3_encrypt(&k, &iv, b"password-check\x02\x02");
    let mut check = vec![3, 20, 1];
    check.extend(salt);
    check.push(0);
    check.push(OID_PBE_SHA1_3DES.len() as u8);
    check.extend(OID_PBE_SHA1_3DES);
    check.extend(&enc[..16]);
    // The key record: header, then PKCS#8 { RSA-shaped { 0, modulus, e, d } }.
    let rsa = seq(&[
        &der(0x02, &[0]),
        &der(0x02, &[0, 0xf8, 0, 1]),
        &der(0x02, &[0]),
        &der(0x02, login_key),
    ]);
    let pkcs8 = seq(&[
        &der(0x02, &[0]),
        &seq(&[
            &oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]),
            &der(0x05, &[]),
        ]),
        &octets(&rsa),
    ]);
    let mut record = vec![3, 0, 1, 0];
    record.extend(old_pbe(&global_salt, password, &pkcs8));
    let bsize = 1024usize;
    let mut file = vec![0u8; bsize];
    file[0..4].copy_from_slice(&[0x00, 0x06, 0x15, 0x61]);
    file[4..8].copy_from_slice(&2u32.to_be_bytes());
    file[8..12].copy_from_slice(&1234u32.to_be_bytes());
    file[12..16].copy_from_slice(&(bsize as u32).to_be_bytes());
    file[0x3c..0x40].copy_from_slice(&1u32.to_be_bytes());
    file.extend(hash_page(
        bsize,
        &[
            (b"Version", &[3]),
            (b"password-check", &check),
            (b"global-salt", &global_salt),
        ],
    ));
    file.extend(hash_page(bsize, &[(&LOGIN_KEY_ID, &record)]));
    // A bitmap page: all ones, no pairs.
    file.extend(vec![0xffu8; bsize]);
    file
}

#[test]
fn a_legacy_key3_db_unlocks_and_decrypts_like_key4() {
    let key = [0x2au8; 24];
    let file = key3_file("", &key);
    let m = KeyMaterial::read_key3(&file).unwrap();
    assert_eq!(m.global_salt, b"global-salt-0123456789");
    let login = m.unlock("").expect("the empty master password");
    assert_eq!(
        login
            .decrypt(&login_field(&key, "u@example.org"))
            .as_deref(),
        Some("u@example.org")
    );
    let locked = KeyMaterial::read_key3(&key3_file("s3cret", &key)).unwrap();
    assert!(locked.unlock("").is_none());
    assert!(locked.unlock("s3cret").is_some());
    assert!(KeyMaterial::read_key3(b"SQLite format 3\0 and so on").is_err());
}

#[test]
fn a_damaged_key3_db_is_refused_not_panicked_on() {
    let file = key3_file("", &[1u8; 24]);
    for n in 0..file.len().min(3000) {
        let _ = KeyMaterial::read_key3(&file[..n]);
        let mut f = file.clone();
        f[n] ^= 0xff;
        if let Ok(m) = KeyMaterial::read_key3(&f) {
            let _ = m.unlock("");
        }
    }
}

/// `FORENSICS_NSS_E01=<image.E01>`: every Thunderbird/Firefox profile of the
/// image's users (`key4.db` or `key3.db`, with `logins.json` or
/// `signons.sqlite`), what decrypts with the empty master password. Never
/// prints a user name or a password.
#[test]
#[ignore]
fn real_image_profiles_decrypt() {
    use crate::datasource::DataSource;
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    use std::sync::Arc;

    let Ok(path) = std::env::var("FORENSICS_NSS_E01") else {
        return;
    };
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = crate::filesystem::FileSystemRegistry::with_defaults().mount(view)
        else {
            continue;
        };
        let Ok(users) = fs.read_dir("/Users") else {
            continue;
        };
        for u in users {
            for base in [
                format!("/Users/{}/AppData/Roaming/Thunderbird/Profiles", u.name),
                format!("/Users/{}/AppData/Roaming/Mozilla/Firefox/Profiles", u.name),
            ] {
                let Ok(profiles) = fs.read_dir(&base) else {
                    continue;
                };
                for prof in profiles {
                    let dir = format!("{base}/{}", prof.name);
                    let read = |name: &str| -> Option<Vec<u8>> {
                        let f = fs.open_file(&format!("{dir}/{name}")).ok()?;
                        f.read_range(0..f.len().min(64 << 20)).ok()
                    };
                    let material = if let Some(k4) = read("key4.db") {
                        let src: Arc<dyn DataSource> =
                            Arc::from(fs.open_file(&format!("{dir}/key4.db")).unwrap());
                        let _ = k4;
                        Database::open(src, None)
                            .ok()
                            .and_then(|db| KeyMaterial::read(&db).ok())
                            .map(|m| ("key4.db", m))
                    } else {
                        read("key3.db")
                            .and_then(|b| KeyMaterial::read_key3(&b).ok())
                            .map(|m| ("key3.db", m))
                    };
                    // FORENSICS_NSS_EXPORT=<dir>: the profile's files, copied out
                    // (an end-to-end run of the Mail treatment needs them).
                    if let Ok(out) = std::env::var("FORENSICS_NSS_EXPORT") {
                        let to = std::path::Path::new(&out).join(&prof.name);
                        std::fs::create_dir_all(&to).unwrap();
                        for name in [
                            "prefs.js",
                            "key4.db",
                            "key3.db",
                            "logins.json",
                            "signons.sqlite",
                        ] {
                            if let Some(b) = read(name) {
                                std::fs::write(to.join(name), b).unwrap();
                            }
                        }
                    }
                    let Some((kind, m)) = material else {
                        println!("{dir}: no readable key database");
                        continue;
                    };
                    let key = m.unlock("");
                    let mut logins: Vec<crate::mail::thunderbird::Login> = Vec::new();
                    if let Some(j) = read("logins.json") {
                        logins =
                            crate::mail::thunderbird::parse_logins(&String::from_utf8_lossy(&j));
                    } else if let Ok(f) = fs.open_file(&format!("{dir}/signons.sqlite")) {
                        let src: Arc<dyn DataSource> = Arc::from(f);
                        if let Ok(db) = Database::open(src, None) {
                            logins = crate::mail::thunderbird::read_signons(&db);
                        }
                    }
                    let ok = |f: &Option<String>| {
                        key.as_ref()
                            .zip(f.as_deref())
                            .and_then(|(k, f)| k.decrypt(f))
                            .is_some() as usize
                    };
                    let users_ok: usize = logins.iter().map(|l| ok(&l.encrypted_username)).sum();
                    let pw_ok: usize = logins.iter().map(|l| ok(&l.encrypted_password)).sum();
                    println!(
                        "{dir}: {kind}, master password {}, {} logins, {users_ok} user names and {pw_ok} passwords decrypted",
                        if key.is_some() { "empty" } else { "SET" },
                        logins.len()
                    );
                }
            }
        }
    }
}
