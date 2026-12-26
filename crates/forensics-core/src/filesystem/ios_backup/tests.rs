use super::*;

fn archive(size: i64, modified: i64) -> Vec<u8> {
    archive_with_key(size, modified, None)
}

fn archive_with_key(size: i64, modified: i64, key: Option<Vec<u8>>) -> Vec<u8> {
    let mut record = plist::Dictionary::new();
    record.insert("Size".into(), plist::Value::Integer(size.into()));
    record.insert(
        "LastModified".into(),
        plist::Value::Integer(modified.into()),
    );
    record.insert("Birth".into(), plist::Value::Integer(0.into()));
    let mut objects = vec![
        "$null".into(),
        plist::Value::Dictionary(plist::Dictionary::new()),
    ];
    if let Some(key) = key {
        let mut data = plist::Dictionary::new();
        data.insert("NS.data".into(), plist::Value::Data(key));
        record.insert(
            "EncryptionKey".into(),
            plist::Value::Uid(plist::Uid::new(2)),
        );
        objects.push(plist::Value::Dictionary(data));
    }
    objects[1] = plist::Value::Dictionary(record);
    let mut top = plist::Dictionary::new();
    top.insert("root".into(), plist::Value::Uid(plist::Uid::new(1)));
    let mut doc = plist::Dictionary::new();
    doc.insert("$archiver".into(), "NSKeyedArchiver".into());
    doc.insert("$objects".into(), plist::Value::Array(objects));
    doc.insert("$top".into(), plist::Value::Dictionary(top));
    let mut out = Vec::new();
    plist::Value::Dictionary(doc)
        .to_writer_binary(&mut out)
        .unwrap();
    out
}

fn plist_file(encrypted: bool) -> Vec<u8> {
    let mut d = plist::Dictionary::new();
    d.insert("IsEncrypted".into(), encrypted.into());
    d.insert("Device Name".into(), "iPhone de Test".into());
    d.insert("Product Version".into(), "17.4".into());
    d.insert("Phone Number".into(), "+33 6 12 34 56 78".into());
    let mut out = Vec::new();
    plist::Value::Dictionary(d).to_writer_xml(&mut out).unwrap();
    out
}

/// (fileID, domain, relativePath, flags, bytes)
const ROWS: [(&str, &str, &str, i64, &[u8]); 7] = [
    ("aa00", "HomeDomain", "Library", 2, b""),
    ("ab11", "HomeDomain", "Library/SMS/sms.db", 1, b"SMSDATA"),
    (
        "cd22",
        "MediaDomain",
        "Media/DCIM/100APPLE/IMG_1.JPG",
        1,
        b"JPEG",
    ),
    (
        "ef33",
        "AppDomainGroup-group.net.whatsapp.WhatsApp.shared",
        "ChatStorage.sqlite",
        1,
        b"WA",
    ),
    (
        "1244",
        "WirelessDomain",
        "Library/CallHistory/call_history.db",
        1,
        b"CALLS",
    ),
    ("9955", "HomeDomain", "Library/Link", 4, b""),
    ("7766", "HomeDomain", "Library/../../escape", 1, b"X"),
];

fn backup(encrypted: bool) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    std::fs::write(root.join("Info.plist"), plist_file(false)).unwrap();
    std::fs::write(root.join("Manifest.plist"), plist_file(encrypted)).unwrap();
    std::fs::write(root.join("Status.plist"), plist_file(false)).unwrap();
    let db = rusqlite::Connection::open(root.join("Manifest.db")).unwrap();
    db.execute(
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)",
        [],
    )
    .unwrap();
    for (id, domain, rel, flags, bytes) in ROWS {
        db.execute(
            "INSERT INTO Files VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                id,
                domain,
                rel,
                flags,
                archive(bytes.len() as i64, 1_700_000_000)
            ],
        )
        .unwrap();
        if flags == 1 {
            std::fs::create_dir_all(root.join(&id[..2])).unwrap();
            std::fs::write(root.join(&id[..2]).join(id), bytes).unwrap();
        }
    }
    drop(db);
    d
}

#[test]
fn the_device_tree_is_rebuilt_from_the_manifest() {
    let d = backup(false);
    let fs = IosBackupFs::open_host(d.path()).unwrap();
    let info = fs.info().unwrap();
    assert_eq!(info.fs_type, "iOS backup");
    assert_eq!(info.label.as_deref(), Some("iPhone de Test"));
    // Where the backup was found is said.
    let folder = info
        .properties
        .iter()
        .find(|p| p.key == "backupFolder")
        .expect("the original location");
    assert!(matches!(&folder.value, FsPropertyValue::Text(t) if !t.is_empty()));

    let sms = fs.read_dir("/private/var/mobile/Library/SMS").unwrap();
    assert_eq!(sms.len(), 1);
    assert_eq!(sms[0].name, "sms.db");
    assert_eq!(sms[0].address, "ibk:ab11");
    assert_eq!(sms[0].logical_size, 7);
    assert_eq!(sms[0].modified.as_deref(), Some("2023-11-14 22:13:20"));
    // A zero `Birth` is "not set".
    assert_eq!(sms[0].created, None);
    assert_eq!(
        fs.open_file("/private/var/mobile/Library/SMS/sms.db")
            .unwrap()
            .read_range(0..7)
            .unwrap(),
        b"SMSDATA"
    );
    // The media domain and the home domain share /private/var/mobile.
    let mobile: Vec<_> = fs
        .read_dir("/private/var/mobile")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(mobile.contains(&"Library".to_string()) && mobile.contains(&"Media".to_string()));
    // The rules written for an extraction see the paths they expect.
    assert!(fs
        .open_file("/private/var/mobile/Containers/Shared/AppGroup/group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite")
        .is_ok());
    assert!(fs
        .open_file("/private/var/wireless/Library/CallHistory/call_history.db")
        .is_ok());
}

#[test]
fn entries_open_by_address_and_nothing_climbs_out() {
    let d = backup(false);
    let fs = IosBackupFs::open_host(d.path()).unwrap();
    assert_eq!(
        fs.open_entry("/__probe__", Some("ibk:cd22"))
            .unwrap()
            .read_range(0..4)
            .unwrap(),
        b"JPEG"
    );
    // An address is a file ID, never a path.
    assert!(fs.open_entry("/x", Some("ibk:../Info")).is_err());
    assert!(fs.open_entry("/x", Some("ibk:!Manifest.db")).is_err());
    assert!(fs.read_dir("/../").is_err());
    // `..` in a relative path is dropped, not followed.
    assert!(fs.open_file("/private/var/mobile/Library/escape").is_ok());
    // A folder has no bytes; a link is listed as a link.
    assert!(fs
        .open_file("/private/var/mobile/Library")
        .unwrap()
        .is_empty());
    let lib = fs.read_dir("/private/var/mobile/Library").unwrap();
    let link = lib.iter().find(|e| e.name == "Link").unwrap();
    assert!(link.attributes.contains(&"symlink"));
    assert!(fs
        .read_dir("/private/var/mobile/Library/SMS/sms.db")
        .is_err());
}

#[test]
fn the_backups_own_plists_are_listed_apart() {
    let d = backup(false);
    let fs = IosBackupFs::open_host(d.path()).unwrap();
    let meta = fs.read_dir("/_Backup").unwrap();
    assert_eq!(meta.len(), 3);
    assert!(fs
        .open_entry("/", Some("ibk:!Info.plist"))
        .unwrap()
        .read_range(0..5)
        .is_ok());
}

#[test]
fn an_encrypted_backup_says_so() {
    let d = backup(true);
    let Err(e) = IosBackupFs::open_host(d.path()) else {
        panic!("opened");
    };
    assert!(e.to_string().contains("encrypted"), "{e}");
}

#[test]
fn a_backup_is_told_by_its_files() {
    assert!(looks_like_backup([
        "Info.plist",
        "Manifest.db",
        "Manifest.plist",
        "Status.plist",
        "ab"
    ]));
    assert!(!looks_like_backup(["Info.plist", "Manifest.plist"]));
    // A UFED extraction's `Snapshot`: `info.plist`, no `Status.plist`.
    assert!(looks_like_backup([
        "Manifest.db",
        "Manifest.plist",
        "info.plist",
        "00"
    ]));
    assert!(!looks_like_backup(["Manifest.db", "info.plist"]));
}

#[test]
fn damaged_manifest_never_panics() {
    let d = backup(false);
    let good = std::fs::read(d.path().join("Manifest.db")).unwrap();
    for cut in (0..good.len()).step_by(97) {
        std::fs::write(d.path().join("Manifest.db"), &good[..cut]).unwrap();
        let _ = IosBackupFs::open_host(d.path());
    }
    let mut bad = good.clone();
    for i in (100..bad.len()).step_by(13) {
        bad[i] ^= 0x5a;
    }
    std::fs::write(d.path().join("Manifest.db"), &bad).unwrap();
    let _ = IosBackupFs::open_host(d.path());
}

/// The way a case meets one: the backup is a folder of a computer's volume,
/// and the volume's inventory walks the device tree it rebuilds.
#[test]
fn a_backup_inside_a_computers_volume_is_walked_like_a_volume() {
    use crate::inventory::{inventory_volume, InventorySink};
    use crate::job::CancellationToken;

    struct Rows(Vec<(Option<i64>, crate::case::file_refs::NewFile)>);
    impl InventorySink for Rows {
        fn write_dir(
            &mut self,
            parent: Option<i64>,
            files: &[crate::case::file_refs::NewFile],
        ) -> Result<Vec<i64>, String> {
            let first = self.0.len() as i64;
            self.0.extend(files.iter().map(|f| (parent, f.clone())));
            Ok((first..first + files.len() as i64).collect())
        }
    }

    let computer = tempfile::tempdir().unwrap();
    let folder = computer.path().join("Users/x/MobileSync/Backup/UDID");
    std::fs::create_dir_all(folder.parent().unwrap()).unwrap();
    let made = backup(false);
    std::fs::rename(made.path(), &folder).unwrap();
    std::mem::forget(made);

    let host: Arc<dyn FileSystem> = Arc::new(HostFolderFs::open(computer.path()).unwrap());
    let fs = IosBackupFs::open_in(host, "/Users/x/MobileSync/Backup/UDID").unwrap();
    assert_eq!(
        display_name(fs.store.as_ref(), "/Users/x/MobileSync/Backup/UDID").as_deref(),
        Some("iPhone de Test")
    );
    let mut sink = Rows(Vec::new());
    inventory_volume(&fs, &mut sink, &CancellationToken::new(), None, &mut |_| {}).unwrap();
    let sms = sink
        .0
        .iter()
        .find(|(_, f)| f.path == "/private/var/mobile/Library/SMS/sms.db")
        .expect("sms.db is in the file table");
    assert_eq!(sms.1.address, "ibk:ab11");
    assert_eq!(sms.1.size_bytes, Some(7));
}

// ---- an encrypted backup (iOS 10.2 and newer: double-protection keybag) ----

mod encrypted {
    use aes::cipher::{
        block_padding::Pkcs7, BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit,
    };
    use sha1::Sha1;
    use sha2::Sha256;

    use super::*;

    const PASSWORD: &str = "correct horse";
    const CLASS: u32 = 3;
    const ITER: u32 = 1000;
    const DPIC: u32 = 100;

    fn tlv(tag: &[u8; 4], value: &[u8]) -> Vec<u8> {
        let mut out = tag.to_vec();
        out.extend((value.len() as u32).to_be_bytes());
        out.extend(value);
        out
    }

    /// RFC 3394 AES key wrap.
    fn wrap(kek: &[u8], key: &[u8]) -> Vec<u8> {
        let cipher = aes::Aes256::new_from_slice(kek).unwrap();
        let n = key.len() / 8;
        let mut a = [0xA6u8; 8];
        let mut r: Vec<[u8; 8]> = key.chunks(8).map(|c| c.try_into().unwrap()).collect();
        #[allow(clippy::needless_range_loop)]
        for j in 0..6 {
            for i in 0..n {
                let mut block = [0u8; 16];
                block[..8].copy_from_slice(&a);
                block[8..].copy_from_slice(&r[i]);
                let mut b = aes::Block::from(block);
                cipher.encrypt_block(&mut b);
                let t = (n * j + i + 1) as u64;
                a.copy_from_slice(&b[..8]);
                for (x, y) in a.iter_mut().zip(t.to_be_bytes()) {
                    *x ^= y;
                }
                r[i].copy_from_slice(&b[8..]);
            }
        }
        [a.to_vec(), r.concat()].concat()
    }

    fn cbc(key: &[u8], plain: &[u8]) -> Vec<u8> {
        let mut buf = plain.to_vec();
        buf.resize(plain.len() + 16, 0);
        let n = cbc::Encryptor::<aes::Aes256>::new_from_slices(key, &[0u8; 16])
            .unwrap()
            .encrypt_padded::<Pkcs7>(&mut buf, plain.len())
            .unwrap()
            .len();
        buf.truncate(n);
        buf
    }

    fn keybag(passcode_key: &[u8], class_key: &[u8]) -> Vec<u8> {
        let mut bag = Vec::new();
        bag.extend(tlv(b"VERS", &5u32.to_be_bytes()));
        bag.extend(tlv(b"TYPE", &1u32.to_be_bytes()));
        bag.extend(tlv(b"UUID", &[1u8; 16]));
        bag.extend(tlv(b"SALT", &[7u8; 20]));
        bag.extend(tlv(b"ITER", &ITER.to_be_bytes()));
        bag.extend(tlv(b"DPWT", &1u32.to_be_bytes()));
        bag.extend(tlv(b"DPIC", &DPIC.to_be_bytes()));
        bag.extend(tlv(b"DPSL", &[9u8; 20]));
        bag.extend(tlv(b"UUID", &[2u8; 16]));
        bag.extend(tlv(b"CLAS", &CLASS.to_be_bytes()));
        bag.extend(tlv(b"WRAP", &2u32.to_be_bytes()));
        bag.extend(tlv(b"KTYP", &0u32.to_be_bytes()));
        bag.extend(tlv(b"WPKY", &wrap(passcode_key, class_key)));
        bag
    }

    fn protected(class_key: &[u8], key: &[u8]) -> Vec<u8> {
        [CLASS.to_le_bytes().to_vec(), wrap(class_key, key)].concat()
    }

    pub fn backup() -> tempfile::TempDir {
        let d = super::backup(true);
        let root = d.path();
        let mut first = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(PASSWORD.as_bytes(), &[9u8; 20], DPIC, &mut first);
        let mut passcode_key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha1>(&first, &[7u8; 20], ITER, &mut passcode_key);
        let class_key = [0x42u8; 32];
        let manifest_key = [0x11u8; 32];

        let mut manifest = plist::Dictionary::new();
        manifest.insert("IsEncrypted".into(), true.into());
        manifest.insert(
            "BackupKeyBag".into(),
            plist::Value::Data(keybag(&passcode_key, &class_key)),
        );
        manifest.insert(
            "ManifestKey".into(),
            plist::Value::Data(protected(&class_key, &manifest_key)),
        );
        let mut out = Vec::new();
        plist::Value::Dictionary(manifest)
            .to_writer_binary(&mut out)
            .unwrap();
        std::fs::write(root.join("Manifest.plist"), out).unwrap();

        // Every file is encrypted with a key of its own, named in its record.
        let db = rusqlite::Connection::open(root.join("Manifest.db")).unwrap();
        for (n, (id, _, _, flags, bytes)) in ROWS.iter().enumerate() {
            if *flags != 1 {
                continue;
            }
            let file_key = [0x70 + n as u8; 32];
            db.execute(
                "UPDATE Files SET file = ?1 WHERE fileID = ?2",
                rusqlite::params![
                    archive_with_key(
                        bytes.len() as i64,
                        1_700_000_000,
                        Some(protected(&class_key, &file_key))
                    ),
                    id
                ],
            )
            .unwrap();
            std::fs::write(root.join(&id[..2]).join(id), cbc(&file_key, bytes)).unwrap();
        }
        drop(db);
        let plain = std::fs::read(root.join("Manifest.db")).unwrap();
        std::fs::write(root.join("Manifest.db"), cbc(&manifest_key, &plain)).unwrap();
        d
    }

    fn open(d: &tempfile::TempDir, passwords: &[&str]) -> Result<IosBackupFs, ForensicsError> {
        let store: Arc<dyn FileSystem> = Arc::new(HostFolderFs::open(d.path()).unwrap());
        let passwords: Vec<String> = passwords.iter().map(|p| p.to_string()).collect();
        IosBackupFs::open_with(store, "/", &passwords)
    }

    #[test]
    fn the_right_password_opens_the_tree_and_every_file() {
        let _guard = crate::crypto::document_passwords::test_guard();
        let d = backup();
        let fs = open(&d, &["nope", PASSWORD, "neither"]).unwrap();
        assert_eq!(
            fs.open_file("/private/var/mobile/Library/SMS/sms.db")
                .unwrap()
                .read_range(0..7)
                .unwrap(),
            b"SMSDATA"
        );
        let jpeg = fs.open_entry("/x", Some("ibk:cd22")).unwrap();
        assert_eq!(jpeg.len(), 4);
        // Read in the middle of the file, and past its end.
        assert_eq!(jpeg.read_range(1..3).unwrap(), b"PE");
        assert_eq!(jpeg.read_range(2..99).unwrap(), b"EG");
        // The backup's own plists are not encrypted files.
        assert!(!fs
            .open_entry("/", Some("ibk:!Info.plist"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_properties_say_which_password_opened_the_backup() {
        let _guard = crate::crypto::document_passwords::test_guard();
        let d = backup();
        let fs = open(&d, &["nope", PASSWORD, "neither"]).unwrap();
        let shown = |fs: &IosBackupFs| {
            fs.info().unwrap().properties.into_iter().find_map(|p| {
                (p.key == "backupPassword").then(|| match p.value {
                    FsPropertyValue::Text(t) => t,
                    other => panic!("{other:?}"),
                })
            })
        };
        assert_eq!(shown(&fs).as_deref(), Some(PASSWORD));
    }

    /// The password recorded as opening the backup is tried first, and a key
    /// bag opened once this session opens again without any password: each
    /// wrong one costs a slow derivation.
    #[test]
    fn the_recorded_password_comes_first_and_an_opened_backup_opens_again_at_once() {
        let _guard = crate::crypto::document_passwords::test_guard();
        keybag::forget_opened();
        let d = backup();
        let store: Arc<dyn FileSystem> = Arc::new(HostFolderFs::open(d.path()).unwrap());
        // The case's passwords: none is the right one -- the recorded one is.
        crate::crypto::document_passwords::set(vec!["a".into(), "b".into()]);
        let fs = IosBackupFs::open_preferring(store.clone(), "/", Some(PASSWORD)).unwrap();
        assert_eq!(fs.password(), Some(PASSWORD));
        // Opened again with no right password anywhere: from the session.
        crate::crypto::document_passwords::set(Vec::new());
        let again = IosBackupFs::open_preferring(store.clone(), "/", None).unwrap();
        assert_eq!(again.password(), Some(PASSWORD));
        // The explicit list stays explicit.
        assert!(IosBackupFs::open_with(store, "/", &["wrong".to_string()]).is_err());
        keybag::forget_opened();
    }

    /// The password recorded as opening the backup is tried alone: the others -- a case's whole trousseau --
    /// are not derived at all when it is right (each derivation costs seconds, and tried in parallel they
    /// would be waited for), and are when it is not.
    #[test]
    fn the_recorded_password_is_tried_alone_and_the_others_only_when_it_fails() {
        let _guard = crate::crypto::document_passwords::test_guard();
        keybag::forget_opened();
        let d = backup();
        let store: Arc<dyn FileSystem> = Arc::new(HostFolderFs::open(d.path()).unwrap());
        let others: Vec<String> = (1..=6)
            .map(|n| format!("zz-not-the-password-{n}"))
            .collect();
        crate::crypto::document_passwords::set(others.clone());
        let tried = |name: &str| {
            keybag::TRIED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|t| t.starts_with(name))
                .count()
        };
        let fs = IosBackupFs::open_preferring(store.clone(), "/", Some(PASSWORD)).unwrap();
        assert_eq!(fs.password(), Some(PASSWORD));
        assert_eq!(tried("zz-not-the-password-"), 0);
        // A recorded password that no longer opens: the others are tried, and the right one found.
        keybag::forget_opened();
        crate::crypto::document_passwords::set(
            others
                .iter()
                .cloned()
                .chain([PASSWORD.to_string()])
                .collect(),
        );
        let fs = IosBackupFs::open_preferring(store, "/", Some("zz-recorded-but-changed")).unwrap();
        assert_eq!(fs.password(), Some(PASSWORD));
        assert!(tried("zz-not-the-password-") >= 1);
        assert_eq!(tried("zz-recorded-but-changed"), 1);
        keybag::forget_opened();
    }

    /// Checking a password costs the slow derivation: a right one is remembered for the session, so that
    /// the backup then opens without another; a wrong one is remembered nowhere.
    #[test]
    fn a_password_checked_right_opens_the_backup_without_another_derivation() {
        let _guard = crate::crypto::document_passwords::test_guard();
        keybag::forget_opened();
        crate::crypto::document_passwords::set(Vec::new());
        let d = backup();
        let store: Arc<dyn FileSystem> = Arc::new(HostFolderFs::open(d.path()).unwrap());
        assert!(!IosBackupFs::password_opens(store.as_ref(), "/", "wrong").unwrap());
        assert!(keybag::passwords_that_opened().is_empty());
        assert!(IosBackupFs::password_opens(store.as_ref(), "/", PASSWORD).unwrap());
        assert_eq!(keybag::passwords_that_opened(), vec![PASSWORD.to_string()]);
        // No password anywhere: the session's key bag opens it.
        let fs = IosBackupFs::open_preferring(store, "/", None).unwrap();
        assert_eq!(fs.password(), Some(PASSWORD));
        keybag::forget_opened();
    }

    #[test]
    fn a_wrong_or_missing_password_leaves_it_locked() {
        let _guard = crate::crypto::document_passwords::test_guard();
        let d = backup();
        for passwords in [&["wrong"][..], &[][..]] {
            let Err(e) = open(&d, passwords) else {
                panic!("opened");
            };
            assert!(e.is_locked(), "{e}");
        }
        let store = HostFolderFs::open(d.path()).unwrap();
        assert!(IosBackupFs::password_opens(&store, "/", PASSWORD).unwrap());
        assert!(!IosBackupFs::password_opens(&store, "/", "wrong").unwrap());
    }

    #[test]
    fn reads_of_a_long_file_cross_block_boundaries() {
        let _guard = crate::crypto::document_passwords::test_guard();
        let key = [0x33u8; 32];
        let plain: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let source = CbcSource::new(Arc::new(BytesSource::new(cbc(&key, &plain))), key).unwrap();
        assert_eq!(source.len(), 1000);
        for (from, to) in [
            (0, 1000),
            (15, 17),
            (16, 32),
            (31, 700),
            (999, 1000),
            (500, 501),
        ] {
            assert_eq!(
                source.read_range(from..to).unwrap(),
                plain[from as usize..to as usize]
            );
        }
        // A wrong key is not mistaken for data.
        assert!(CbcSource::new(Arc::new(BytesSource::new(cbc(&key, &plain))), [0u8; 32]).is_none());
    }

    #[test]
    fn a_damaged_keybag_never_panics() {
        let _guard = crate::crypto::document_passwords::test_guard();
        let d = backup();
        let good = std::fs::read(d.path().join("Manifest.plist")).unwrap();
        for cut in (0..good.len()).step_by(11) {
            std::fs::write(d.path().join("Manifest.plist"), &good[..cut]).unwrap();
            let _ = open(&d, &[PASSWORD]);
        }
        let mut bad = good.clone();
        for i in (0..bad.len()).step_by(7) {
            bad[i] ^= 0x5a;
        }
        std::fs::write(d.path().join("Manifest.plist"), &bad).unwrap();
        let _ = open(&d, &[PASSWORD]);
        for noise in 0..64u8 {
            let _ = Keybag::parse(&[noise; 200]);
        }
    }
}

/// What tells the backups of a list apart: the phone's name, its model and the
/// date of the backup (UTC).
#[test]
fn a_backup_is_named_by_its_phone_its_model_and_its_date() {
    let info =
        |name: Option<&str>, product: Option<&str>, kind: Option<&str>, date: Option<&str>| {
            BackupInfo {
                device_name: name.map(String::from),
                product_name: product.map(String::from),
                product_type: kind.map(String::from),
                backup_date: date.map(String::from),
                ..Default::default()
            }
        };
    assert_eq!(
        info(
            Some("iPhone"),
            Some("iPhone 13 Pro Max"),
            Some("iPhone14,3"),
            Some("2025-01-02 03:04:05")
        )
        .label()
        .as_deref(),
        Some("iPhone · iPhone 13 Pro Max · 2025-01-02 03:04:05 UTC")
    );
    // No model name: the identifier; no date: none.
    assert_eq!(
        info(Some("iPhone de Paul"), None, Some("iPhone14,3"), None)
            .label()
            .as_deref(),
        Some("iPhone de Paul · iPhone14,3")
    );
    assert_eq!(
        info(None, None, None, Some("2025-01-02 03:04:05"))
            .label()
            .as_deref(),
        Some("2025-01-02 03:04:05 UTC")
    );
    assert_eq!(info(None, None, None, None).label(), None);
}

/// A symbolic link has no file in the backup: opened by address, as the browser
/// does, it has no bytes (not an error about a file that was never there); a
/// file the manifest lists but the folder lacks says so in words.
#[test]
fn a_link_opens_empty_by_address_and_a_missing_file_says_it_is_missing() {
    let computer = tempfile::tempdir().unwrap();
    let folder = computer.path().join("Users/x/MobileSync/Backup/UDID");
    std::fs::create_dir_all(folder.parent().unwrap()).unwrap();
    let made = backup(false);
    std::fs::rename(made.path(), &folder).unwrap();
    std::mem::forget(made);
    // The manifest lists this file; the folder no longer has it.
    std::fs::remove_file(folder.join("ab").join("ab11")).unwrap();

    let host: Arc<dyn FileSystem> = Arc::new(HostFolderFs::open(computer.path()).unwrap());
    let fs = IosBackupFs::open_in(host, "/Users/x/MobileSync/Backup/UDID").unwrap();
    let entry = |dir: &str, name: &str| {
        fs.read_dir(dir)
            .unwrap()
            .into_iter()
            .find(|e| e.name == name)
            .unwrap()
    };
    let link = entry("/private/var/mobile/Library", "Link");
    assert_eq!(link.attributes, ["symlink"]);
    let source = fs
        .open_entry("/HomeDomain/Library/Link", Some(&link.address))
        .unwrap();
    assert_eq!(source.len(), 0);
    let sms = entry("/private/var/mobile/Library/SMS", "sms.db");
    let err = fs
        .open_entry("/private/var/mobile/Library/SMS/sms.db", Some(&sms.address))
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("has no file ab11"), "{err}");
}

/// What the derivation that opens an encrypted backup costs on this machine (`DPIC` is 10 000 000 from
/// iOS 10.2): PBKDF2-HMAC-SHA-256 (the hardware SHA-2 instructions where the processor has them), then
/// PBKDF2-HMAC-SHA-1 for 10 000 rounds. Run with `--ignored --nocapture`.
#[test]
#[ignore]
fn the_derivation_that_unlocks_a_backup_takes_this_long() {
    use sha2::Sha256;
    let start = std::time::Instant::now();
    let mut first = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(b"password", b"saltsaltsaltsalt", 10_000_000, &mut first);
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(&first, b"saltsaltsaltsalt", 10_000, &mut key);
    eprintln!("10 000 000 + 10 000 rounds: {:?}", start.elapsed());
}

/// A file the manifest names and the backup's folder lacks (an iMazing version
/// keeps only what changed) is refused without the volume being asked for it, and
/// each of the folder's subfolders is listed once, however many files are opened.
#[test]
fn files_missing_from_the_folder_are_refused_without_asking_the_volume() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Counting {
        inner: HostFolderFs,
        opens: AtomicUsize,
        listings: AtomicUsize,
    }
    impl FileSystem for Counting {
        fn info(&self) -> Result<crate::filesystem::FsInfo, ForensicsError> {
            self.inner.info()
        }
        fn name_compare(&self) -> crate::filesystem::NameCompare {
            self.inner.name_compare()
        }
        fn read_dir(&self, path: &str) -> Result<Vec<crate::filesystem::DirEntry>, ForensicsError> {
            self.listings.fetch_add(1, Ordering::Relaxed);
            self.inner.read_dir(path)
        }
        fn read_dir_raw(
            &self,
            path: &str,
            address: Option<&str>,
        ) -> Result<Vec<crate::filesystem::DirEntry>, ForensicsError> {
            self.inner.read_dir_raw(path, address)
        }
        fn open_file(
            &self,
            path: &str,
        ) -> Result<Box<dyn crate::datasource::DataSource>, ForensicsError> {
            self.opens.fetch_add(1, Ordering::Relaxed);
            self.inner.open_file(path)
        }
    }
    let d = backup(false);
    // sms.db's file (`ab11`) gone from the folder; the manifest still names it.
    std::fs::remove_file(d.path().join("ab").join("ab11")).unwrap();
    let store = Arc::new(Counting {
        inner: HostFolderFs::open(d.path()).unwrap(),
        opens: AtomicUsize::new(0),
        listings: AtomicUsize::new(0),
    });
    let fs = IosBackupFs::open_in(store.clone(), "/").unwrap();
    let (opens, listings) = (
        store.opens.load(Ordering::Relaxed),
        store.listings.load(Ordering::Relaxed),
    );
    for _ in 0..3 {
        let err = fs
            .open_entry("/x", Some("ibk:ab11"))
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("has no file ab11"), "{err}");
    }
    assert_eq!(
        store.opens.load(Ordering::Relaxed),
        opens,
        "never asked for"
    );
    assert_eq!(
        store.listings.load(Ordering::Relaxed),
        listings + 1,
        "its subfolder listed once"
    );
    // A file that is there still opens.
    assert_eq!(
        fs.open_entry("/x", Some("ibk:cd22"))
            .unwrap()
            .read_range(0..4)
            .unwrap(),
        b"JPEG"
    );
}

/// `FORENSICS_IOS_BACKUP_E01` (a disk image), `FORENSICS_IOS_BACKUP_DIR` (a
/// backup's folder on its largest volume): every file the manifest names opened
/// by address, as a treatment does -- how many open, how many the folder lacks,
/// and how long it takes.
#[test]
#[ignore]
fn real_backup_files_open_by_address() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(image), Ok(dir)) = (
        std::env::var("FORENSICS_IOS_BACKUP_E01"),
        std::env::var("FORENSICS_IOS_BACKUP_DIR"),
    ) else {
        return;
    };
    let t = std::time::Instant::now();
    let image: Arc<dyn crate::datasource::DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&image)).unwrap());
    println!("image opened in {:.1} s", t.elapsed().as_secs_f64());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let biggest = parts.iter().max_by_key(|p| p.size).unwrap();
    let view: Arc<dyn crate::datasource::DataSource> = Arc::new(PartitionViewSource::new(
        image,
        biggest.start,
        biggest.size,
        "p".into(),
    ));
    let t = std::time::Instant::now();
    let store: Arc<dyn FileSystem> = Arc::from(
        crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(view)
            .unwrap()
            .unwrap(),
    );
    println!("volume mounted in {:.1} s", t.elapsed().as_secs_f64());
    let t = std::time::Instant::now();
    let fs = IosBackupFs::open_in(store, &dir).unwrap();
    println!("opened in {:.1} s", t.elapsed().as_secs_f64());
    let mut addresses = Vec::new();
    let mut stack = vec!["/".to_string()];
    while let Some(d) = stack.pop() {
        for e in fs.read_dir(&d).unwrap_or_default() {
            if e.name == "." || e.name == ".." {
                continue;
            }
            if e.is_dir {
                stack.push(format!("{}/{}", d.trim_end_matches('/'), e.name));
            } else {
                addresses.push(e.address);
            }
        }
    }
    let t = std::time::Instant::now();
    let (mut opened, mut missing) = (0, 0);
    for a in &addresses {
        match fs.open_entry("/__probe__", Some(a)) {
            Ok(_) => opened += 1,
            Err(_) => missing += 1,
        }
    }
    println!(
        "{} files: {opened} open, {missing} not in the folder, {:.1} s",
        addresses.len(),
        t.elapsed().as_secs_f64()
    );
}

/// How long each backup under `FORENSICS_IOS_BACKUP_ROOT` (a folder of the biggest
/// volume of `FORENSICS_IOS_BACKUP_E01`, searched 6 folders deep) takes to open.
#[test]
#[ignore]
fn real_backups_open_times() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(image), Ok(root)) = (
        std::env::var("FORENSICS_IOS_BACKUP_E01"),
        std::env::var("FORENSICS_IOS_BACKUP_ROOT"),
    ) else {
        return;
    };
    let image: Arc<dyn crate::datasource::DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&image)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let biggest = parts.iter().max_by_key(|p| p.size).unwrap();
    let view: Arc<dyn crate::datasource::DataSource> = Arc::new(PartitionViewSource::new(
        image,
        biggest.start,
        biggest.size,
        "p".into(),
    ));
    // Wrapped as the application wraps every volume.
    let store: Arc<dyn FileSystem> = Arc::from(crate::filesystem::container::ContainerFs::wrap(
        crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(view)
            .unwrap()
            .unwrap(),
    ));
    let mut backups = Vec::new();
    let mut stack = vec![(root, 0)];
    while let Some((d, depth)) = stack.pop() {
        let entries = store.read_dir(&d).unwrap_or_default();
        if entries.iter().any(|e| !e.is_dir && e.name == "Manifest.db") {
            backups.push(d.clone());
            continue;
        }
        if depth < 6 {
            for e in entries
                .iter()
                .filter(|e| e.is_dir && e.name != "." && e.name != "..")
            {
                stack.push((format!("{}/{}", d.trim_end_matches('/'), e.name), depth + 1));
            }
        }
    }
    for b in backups {
        let t = std::time::Instant::now();
        let r = IosBackupFs::open_in(Arc::clone(&store), &b);
        println!(
            "{:6.1} s  {}  {b}",
            t.elapsed().as_secs_f64(),
            match &r {
                Ok(fs) => format!(
                    "{} nodes{}",
                    fs.nodes.len(),
                    if fs.info.encrypted { ", encrypted" } else { "" }
                ),
                Err(e) => format!("error: {e}"),
            }
        );
    }
}
