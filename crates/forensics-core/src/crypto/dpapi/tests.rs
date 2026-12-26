use base64::Engine;

use super::*;

/// Made by a real Windows 11 (`testdata/dpapi/README.txt`).
const SID: &str = "S-1-5-21-3345648576-684554976-2149614977-1002";
const PASSWORD: &str = "Dpapi-Test1!";
const PLAIN: &[u8] = b"Forensics DPAPI ground truth 2026";

fn master() -> MasterKeyFile {
    MasterKeyFile::parse(include_bytes!(
        "../../../testdata/dpapi/masterkey-9bcd0f80-907f-4c50-9824-d94d2be57fce"
    ))
    .expect("a master key file")
}

fn blob(b64: &str) -> Blob {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .unwrap();
    Blob::parse(&raw).expect("a blob")
}

#[test]
fn windows_own_master_key_opens_with_the_users_password() {
    let m = master();
    assert_eq!(m.guid, "9bcd0f80-907f-4c50-9824-d94d2be57fce");
    assert!(m.unlock(SID, "wrong").is_none());
    assert!(m.unlock(SID, "").is_none());
    assert!(m.unlock("S-1-5-21-1-2-3-1001", PASSWORD).is_none());
    assert_eq!(m.unlock(SID, PASSWORD).map(|k| k.len()), Some(20));
}

#[test]
fn windows_own_blobs_decrypt_with_that_master_key() {
    let key = master().unlock(SID, PASSWORD).unwrap();
    let plain = blob(include_str!("../../../testdata/dpapi/blob.b64"));
    assert_eq!(plain.master_key, "9bcd0f80-907f-4c50-9824-d94d2be57fce");
    assert_eq!(plain.decrypt(&key, None).as_deref(), Some(PLAIN));
    assert_eq!(plain.decrypt(&key, Some(b"entropy")), None);

    let with = blob(include_str!("../../../testdata/dpapi/blob_entropy.b64"));
    assert_eq!(with.decrypt(&key, Some(b"entropy")).as_deref(), Some(PLAIN));
    assert_eq!(with.decrypt(&key, None), None);
    assert_eq!(with.decrypt(&key, Some(b"other")), None);
}

#[test]
fn damaged_dpapi_input_never_panics() {
    let file =
        include_bytes!("../../../testdata/dpapi/masterkey-9bcd0f80-907f-4c50-9824-d94d2be57fce");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(include_str!("../../../testdata/dpapi/blob.b64").trim())
        .unwrap();
    for n in 0..file.len() {
        let _ = MasterKeyFile::parse(&file[..n]);
        let mut f = file.to_vec();
        f[n] ^= 0xff;
        // A flipped round count may be huge: parse caps it, so unlock stays quick.
        if let Some(m) = MasterKeyFile::parse(&f) {
            let _ = m.unlock(SID, "x");
        }
    }
    let key = vec![7u8; 20];
    for n in 0..raw.len() {
        let _ = Blob::parse(&raw[..n]);
        let mut f = raw.clone();
        f[n] ^= 0xff;
        if let Some(b) = Blob::parse(&f) {
            let _ = b.decrypt(&key, None);
        }
    }
}

/// `FORENSICS_DPAPI_MASTER_KEY=<file>|<SID>|<password>`: a master key file taken
/// from an image, with the password to try (the empty one is common on test
/// machines). Prints whether it opens; never prints the key.
#[test]
#[ignore]
fn real_master_key_opens() {
    let Ok(spec) = std::env::var("FORENSICS_DPAPI_MASTER_KEY") else {
        return;
    };
    let p: Vec<&str> = spec.splitn(3, '|').collect();
    let m = MasterKeyFile::parse(&std::fs::read(p[0]).unwrap()).expect("a master key file");
    println!(
        "{} ({:?}, {:?}, {} rounds): {}",
        m.guid,
        m.cipher,
        m.hash,
        m.rounds,
        if m.unlock(p[1], p.get(2).copied().unwrap_or("")).is_some() {
            "opens"
        } else {
            "does not open"
        }
    );
}

/// A record built the way Chrome's own would be, for a chosen elevation key:
/// `[len][level, path][len][flag, nonce, ciphertext, tag]`.
fn app_bound_record(level: u8, path: &str, key: &[u8; 32], real_key: &[u8; 32]) -> Vec<u8> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit};
    let mut validation = vec![level];
    validation.extend_from_slice(path.as_bytes());
    let nonce = [9u8; 12];
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let sealed = cipher
        .encrypt((&nonce).into(), real_key.as_slice())
        .unwrap();
    let mut key_blob = vec![1u8]; // flag 1
    key_blob.extend_from_slice(&nonce);
    key_blob.extend_from_slice(&sealed);
    let mut out = (validation.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(&validation);
    out.extend_from_slice(&(key_blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&key_blob);
    out
}

#[test]
fn an_app_bound_record_opens_with_its_elevation_key_and_only_with_it() {
    let key = [3u8; 32];
    let real_key = [7u8; 32];
    let plain = app_bound_record(2, "C:\\Program Files\\Google\\Chrome", &key, &real_key);
    let record = parse_app_bound_record(&plain).unwrap();
    assert_eq!(record.protection_level, 2);
    assert_eq!(record.path, "C:\\Program Files\\Google\\Chrome");
    assert_eq!(record.flag, 1);
    assert_eq!(open_app_bound_key(&record, &key), Some(real_key));
    let mut wrong = key;
    wrong[0] ^= 1;
    assert_eq!(open_app_bound_key(&record, &wrong), None);
    // A later build's own scheme (not flag 1): parsed, not opened.
    let mut other_flag = plain.clone();
    let at = 4 + 1 + "C:\\Program Files\\Google\\Chrome".len() + 4;
    other_flag[at] = 3;
    let record = parse_app_bound_record(&other_flag).unwrap();
    assert_eq!(record.flag, 3);
    assert_eq!(open_app_bound_key(&record, &key), None);
}

#[test]
fn a_damaged_app_bound_record_never_panics() {
    let plain = app_bound_record(1, "C:\\x", &[1; 32], &[2; 32]);
    for n in 0..plain.len() {
        let _ = parse_app_bound_record(&plain[..n]);
        let mut f = plain.clone();
        f[n] ^= 0xff;
        if let Some(r) = parse_app_bound_record(&f) {
            let _ = open_app_bound_key(&r, &[1; 32]);
        }
    }
    // Huge length fields: refused, never an allocation sized by them.
    let mut huge = plain.clone();
    huge[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_app_bound_record(&huge).is_none());
}

/// A `v20` value, through the same primitive as `v10`/`v11`, once the real
/// key is known (the app-bound chain's last step, [`open_app_bound_key`]).
#[test]
fn a_v20_value_decrypts_like_v10_and_v11_once_its_key_is_known() {
    let key = [5u8; 32];
    let sealed = {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit};
        let nonce = [1u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut out = b"v20".to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&cipher.encrypt((&nonce).into(), &b"hunter2"[..]).unwrap());
        out
    };
    assert_eq!(
        chromium_gcm_decrypt(&key, &sealed).as_deref(),
        Some(&b"hunter2"[..])
    );
    assert_eq!(chromium_gcm_decrypt(&[6; 32], &sealed), None);
}
