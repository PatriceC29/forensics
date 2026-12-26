use std::collections::HashMap;

use base64::Engine;

use super::*;
use crate::datasource::memory::BytesSource;

const LIBRARY: &str = "/filesystem2/mobile/Containers/Data/Application/U1/Library";
/// A key with bytes above 0x7f and a zero byte: the passphrase is what comes before the zero.
const KEY: [u8; 32] = [
    0xae, 0x41, 0xe2, 0x5d, 0xf1, 0x7f, 0x26, 0x80, 0x76, 0x57, 0x9a, 0xa9, 0x67, 0x37, 0xd4, 0xa8,
    0x65, 0x73, 0xdf, 0x05, 0x00, 0xdd, 0xf2, 0x7f, 0x29, 0xeb, 0xb5, 0x83, 0x86, 0x72, 0xcc, 0x4f,
];
const SCHEMA: &str = "
CREATE TABLE ecdPersistentAlbum ('__objectid' integer primary key, 'createdDate', 'albumType', 'syncId', 'password', 'deletedDate', 'modifiedDate', 'title', 'isDecoy');
CREATE TABLE ecdPersistentMediaItem ('__objectid' integer primary key, 'imageWidth', 'modifiedDate', 'totalEncryptedSize', 'createdDate', 'syncId', 'isDecoy', 'encryptionKey', 'favoriteDate', 'fileType', 'albumSyncId', 'trashedDate', 'imageHeight', 'largeFileExt');
CREATE TABLE ecdPersistentTresspassRecord ('__objectid' integer primary key, 'date', 'isEncrypted', 'longitude', 'thumbFileName', 'latitude', 'deviceName', 'loginType', 'syncId', 'fileName');
INSERT INTO ecdPersistentAlbum VALUES (1, 1767225600, 'Main', 'AL-MAIN', NULL, NULL, 1767225600, 'Main Album', 0);
INSERT INTO ecdPersistentAlbum VALUES (2, 1767226000, 'Default', 'AL-SECRET', '2468', NULL, 1767226100, 'Holidays', 0);
INSERT INTO ecdPersistentMediaItem VALUES (1, 640, 1767226200, 4096, 1767226200.5, 'P-ONE', 0, 'BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=', NULL, 'photo', 'AL-SECRET', NULL, 480, 'jpeg');
INSERT INTO ecdPersistentTresspassRecord VALUES (1, 1767227000, 1, 2.5, 'T-th.jpg', 48.75, 'Phone of someone', 'pin', 'TR-1', 'T.jpg');
";

fn keychain(items: &[(&str, &str, &[u8])]) -> Vec<u8> {
    let items: Vec<serde_json::Value> = items
        .iter()
        .map(|(svce, acct, v)| {
            serde_json::json!({
                "table": "genp",
                "agrp": "TEAM123.com.enchantedcloud.photovault",
                "svce": svce,
                "acct": acct,
                "v_Data_b64": base64::engine::general_purpose::STANDARD.encode(v),
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({ "items": items })).unwrap()
}

fn defaults(installation: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>ppv_keychainID</key><string>{installation}</string></dict></plist>"#
    )
    .into_bytes()
}

fn rows(files: HashMap<String, Vec<u8>>, store: Vec<u8>) -> Vec<NewArtifact> {
    let path = format!("{LIBRARY}/PPV.ecd");
    let sibling = |p: &str| -> Option<Arc<dyn DataSource>> {
        files
            .get(p)
            .map(|b| Arc::new(BytesSource::new(b.clone())) as Arc<dyn DataSource>)
    };
    read(&Input {
        path: &path,
        source: Arc::new(BytesSource::new(store)),
        sibling: &sibling,
    })
    .unwrap()
}

fn store() -> Vec<u8> {
    Cipher::sealed_v4_for_tests(SCHEMA, &passphrase(&KEY), ROUNDS)
}

#[test]
fn the_passphrase_is_the_keys_bytes_as_characters_up_to_a_zero() {
    assert_eq!(passphrase(b"ab\xe9c\0zz"), "abéc".as_bytes());
    assert_eq!(
        passphrase(&KEY).len(),
        20 + KEY[..20].iter().filter(|b| **b > 0x7f).count()
    );
    assert!(is_store("/x/containers/data/application/u/library/ppv.ecd"));
    assert!(!is_store("/x/library/ppv_backup.ecd"));
}

#[test]
fn the_vault_opens_with_the_installations_key_and_tells_its_pin_albums_pictures_and_intruders() {
    let mut files = HashMap::new();
    // An earlier installation's items stay in the keychain: its key does not open the store.
    files.insert(
        "/_Backup/Keychain-backup (decrypted).json".to_string(),
        keychain(&[
            ("INST-OLD", "ppv_dateHash", &[9; 32]),
            ("INST-OLD", "ppv_uuidHash1", b"0000"),
            ("INST-NEW", "ppv_dateHash", &KEY),
            ("INST-NEW", "ppv_uuidHash1", b"1234"),
        ]),
    );
    files.insert(
        format!("{LIBRARY}/ppv_defaults.plist"),
        defaults("INST-NEW"),
    );
    files.insert(format!("{LIBRARY}/PPV_Pics/P-ONE.jpeg"), vec![0; 32]);
    let rows = rows(files, store());
    let field =
        |r: &NewArtifact, k: &str| r.data.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let entry = |e: &str| -> Vec<&NewArtifact> {
        rows.iter()
            .filter(|r| field(r, "vault_entry").as_deref() == Some(e))
            .collect()
    };
    let vault = entry("vault")[0];
    assert_eq!(field(vault, "password").as_deref(), Some("1234"));
    assert_eq!(field(vault, "installation").as_deref(), Some("INST-NEW"));
    let albums = entry("album");
    assert_eq!(albums.len(), 2);
    let holidays = albums
        .iter()
        .find(|a| a.title.as_deref() == Some("Holidays"))
        .unwrap();
    assert_eq!(field(holidays, "password").as_deref(), Some("2468"));
    assert_eq!(holidays.occurred.as_deref(), Some("2026-01-01 00:06:40"));
    let photo = entry("photo")[0];
    assert_eq!(field(photo, "album").as_deref(), Some("Holidays"));
    assert_eq!(field(photo, "album_password").as_deref(), Some("2468"));
    assert_eq!(field(photo, "dimensions").as_deref(), Some("640 x 480"));
    assert_eq!(photo.occurred.as_deref(), Some("2026-01-01 00:10:00"));
    assert_eq!(
        field(photo, "file").as_deref(),
        Some(format!("{LIBRARY}/PPV_Pics/P-ONE.jpeg").as_str())
    );
    // Its thumbnail is not in the volume: not named.
    assert!(field(photo, "thumbnail").is_none());
    assert_eq!(
        field(photo, KEY_COLUMN).as_deref(),
        Some("BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=")
    );
    let intruder = entry("intruder")[0];
    assert_eq!(
        field(intruder, "device").as_deref(),
        Some("Phone of someone")
    );
    assert_eq!(
        field(intruder, "coordinates").as_deref(),
        Some("48.750000, 2.500000")
    );
    assert_eq!(field(intruder, "file").as_deref(), Some("T.jpg"));
}

#[test]
fn without_the_keychain_or_with_a_wrong_key_the_vault_says_it_is_locked() {
    let locked = |files: HashMap<String, Vec<u8>>| {
        let rows = rows(files, store());
        assert_eq!(rows.len(), 1);
        rows[0].data["state"].as_str().unwrap().to_string()
    };
    assert!(locked(HashMap::new()).contains("not in the extraction's keychain"));
    let mut files = HashMap::new();
    files.insert(
        "/_Backup/Keychain-backup (decrypted).json".to_string(),
        keychain(&[("INST", "ppv_dateHash", &[1; 32])]),
    );
    assert!(locked(files).contains("no key of the keychain opens"));
}

#[test]
fn a_damaged_store_never_panics() {
    let mut files = HashMap::new();
    files.insert(
        "/_Backup/Keychain-backup (decrypted).json".to_string(),
        keychain(&[("INST", "ppv_dateHash", &KEY)]),
    );
    let good = store();
    for cut in [0, 15, 100, 4096, 5000, good.len() - 1] {
        let _ = rows(files.clone(), good[..cut].to_vec());
    }
    let mut flipped = good.clone();
    for i in (4096..flipped.len()).step_by(997) {
        flipped[i] ^= 0x5a;
    }
    let _ = rows(files, flipped);
}

/// A real vault (`FORENSICS_PPV_LIBRARY`: its `Library` folder, `FORENSICS_PPV_KEYCHAIN`: the
/// extraction's keychain): every row.
#[test]
#[ignore]
fn real_photo_vault() {
    let _keys = crate::crypto::attachment_keys::test_lock();
    let (Ok(library), Ok(keychain)) = (
        std::env::var("FORENSICS_PPV_LIBRARY"),
        std::env::var("FORENSICS_PPV_KEYCHAIN"),
    ) else {
        return;
    };
    let mut files = HashMap::new();
    files.insert(
        "/filesystem2/extra/KeychainDump/backup_keychain_v2.plist".to_string(),
        std::fs::read(&keychain).unwrap(),
    );
    files.insert(
        "/extra/KeychainDump/backup_keychain_v2.plist".to_string(),
        std::fs::read(&keychain).unwrap(),
    );
    files.insert(
        format!("{LIBRARY}/ppv_defaults.plist"),
        std::fs::read(format!("{library}/ppv_defaults.plist")).unwrap(),
    );
    for e in std::fs::read_dir(format!("{library}/PPV_Pics")).unwrap() {
        let e = e.unwrap();
        files.insert(
            format!("{LIBRARY}/PPV_Pics/{}", e.file_name().to_string_lossy()),
            vec![],
        );
    }
    let mut keys = HashMap::new();
    for r in rows(files, std::fs::read(format!("{library}/PPV.ecd")).unwrap()) {
        println!("{:?} {:?} {:?}", r.occurred, r.title, r.data);
        let key = r
            .data
            .get(KEY_COLUMN)
            .and_then(|k| k.as_str())
            .map(|k| base64::engine::general_purpose::STANDARD.decode(k).unwrap());
        for column in FILE_COLUMNS {
            if let (Some(k), Some(p)) = (&key, r.data.get(column).and_then(|p| p.as_str())) {
                let name = p.rsplit('/').next().unwrap().to_string();
                keys.insert(
                    name,
                    crate::crypto::attachment_keys::Entry {
                        key: k.clone(),
                        size: 0,
                        title: None,
                        block: None,
                        app: Some("Private Photo Vault"),
                        encoding: None,
                    },
                );
            }
        }
    }
    // The pictures, opened as the browser opens them once the case holds their keys.
    let names: Vec<String> = keys.keys().cloned().collect();
    crate::crypto::attachment_keys::set(keys);
    for name in names {
        let src: Arc<dyn DataSource> = Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
                "{library}/PPV_Pics/{name}"
            )))
            .unwrap(),
        );
        let fs = crate::filesystem::embedded::open(src, Some(&name))
            .unwrap()
            .unwrap();
        let entries = fs.read_dir("/").unwrap();
        let plain = fs
            .open_entry(&format!("/{}", entries[0].name), Some(&entries[0].address))
            .unwrap();
        let head = plain.read_range(0..4).unwrap();
        println!(
            "{name}: {} {} bytes, starts {head:02x?}",
            entries[0].name,
            plain.len()
        );
        assert_eq!(&head[..2], &[0xff, 0xd8]);
    }
}
