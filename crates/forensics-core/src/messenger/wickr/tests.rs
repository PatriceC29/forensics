use std::sync::Arc;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};

use super::*;
use crate::datasource::memory::BytesSource;

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A value sealed the way the application does: `0 | IV | tag | ciphertext`.
fn seal(plain: &[u8], key: &[u8], iv: u8) -> Vec<u8> {
    let iv = [iv; 12];
    let mut out = Aes256Gcm::new_from_slice(&key[1..])
        .unwrap()
        .encrypt((&iv).into(), plain)
        .unwrap();
    let tag = out.split_off(out.len() - 16);
    let mut sealed = vec![0u8];
    sealed.extend(iv);
    sealed.extend(tag);
    sealed.extend(out);
    sealed
}

fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

fn len(field: u64, body: &[u8]) -> Vec<u8> {
    let mut out = varint(field << 3 | 2);
    out.extend(varint(body.len() as u64));
    out.extend(body);
    out
}

fn num(field: u64, n: u64) -> Vec<u8> {
    let mut out = varint(field << 3);
    out.extend(varint(n));
    out
}

fn double(field: u64, d: f64) -> Vec<u8> {
    let mut out = varint(field << 3 | 1);
    out.extend(d.to_bits().to_le_bytes());
    out
}

fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

const ME: &str = "me@example.org";
const PEER: &str = "peer@example.org";
const PEER_HASH: &str = "aaaa";
const ME_HASH: &str = "bbbb";

/// Keys and keychain items, invented: `(items, zph, storage keys)`.
fn keys() -> (Vec<u8>, Vec<u8>, StorageKeys) {
    let mut devid = vec![7u8; 32];
    devid.extend_from_slice(b"00000000-0000-0000-0000-000000000001");
    assert_eq!(devid.len(), DEVID_LEN);
    let mut active = vec![0u8];
    active.extend([9u8; 32]);
    let local: Vec<u8> = std::iter::once(0u8).chain(1..=32).collect();
    let remote: Vec<u8> = std::iter::once(0u8).chain(101..=132).collect();
    let storage = cat(&[num(1, 1), len(2, &local), len(3, &remote)]);
    let zph = seal(
        &seal(&storage, &active, 2),
        &system_key(&devid, BUNDLE_ID).unwrap(),
        1,
    );
    let mut items = devid;
    items.extend(&active);
    (
        items,
        zph,
        StorageKeys {
            local,
            remote: Some(remote),
        },
    )
}

fn value(b: &[u8]) -> String {
    format!("x'{}'", to_hex(b))
}

fn store(files: &[String]) -> (Store, StorageKeys) {
    let (items, zph, expected) = keys();
    let local = expected.local.clone();
    let body = |parts: &[Vec<u8>], at: u64| {
        let mut all = vec![len(1, PEER.as_bytes())];
        all.extend_from_slice(parts);
        all.push(num(21, at));
        value(&seal(&cat(&all), &local, 5))
    };
    let mine = |parts: &[Vec<u8>], at: u64| {
        let mut all = vec![len(1, ME.as_bytes())];
        all.extend_from_slice(parts);
        all.push(num(21, at));
        value(&seal(&cat(&all), &local, 6))
    };
    let text = |t: &str| len(2, &cat(&[len(1, t.as_bytes()), num(8, 2)]));
    let file_key: Vec<u8> = std::iter::once(0u8).chain(50..82).collect();
    let file = len(
        5,
        &cat(&[
            len(
                1,
                &cat(&[
                    len(1, b"image/jpeg"),
                    len(2, b"cat.jpg"),
                    num(3, 11),
                    len(5, b"GUID-1"),
                    len(6, &file_key),
                ]),
            ),
            len(2, &cat(&[num(1, 3), num(2, 4)])),
        ]),
    );
    let call = len(6, &len(2, &cat(&[len(1, b"c"), num(2, 96), num(3, 1)])));
    let place = len(9, &cat(&[double(1, 38.5), double(2, -77.25), num(3, 0)]));
    let room = len(
        4,
        &len(
            1,
            &cat(&[num(1, 1), len(5, &cat(&[num(1, 30), len(3, b"Test Room")]))]),
        ),
    );
    let reaction = len(
        16,
        &cat(&[len(1, "👍".as_bytes()), len(2, ME_HASH.as_bytes())]),
    );
    let sql = format!(
        "CREATE TABLE ZSECEX_ACCOUNT (Z_PK INTEGER, ZUSERNAME BLOB, ZPH BLOB);
         CREATE TABLE ZSECEX_USER (Z_PK INTEGER, ZUSERID BLOB, ZUSERALIAS BLOB, ZCUSTOMNAME BLOB, ZUSERNAME BLOB);
         CREATE TABLE ZWICKR_MESSAGE (Z_PK INTEGER, ZCONVO INTEGER, ZTIMESTAMP REAL, ZMSGID TEXT, ZBODY BLOB, ZISSTARRED INTEGER, ZFULLTYPE INTEGER);
         INSERT INTO ZSECEX_ACCOUNT VALUES (1, {me}, {zph});
         INSERT INTO ZSECEX_USER VALUES (1, {meh}, {mea}, NULL, NULL), (2, {peh}, {pea}, {pn}, NULL);
         INSERT INTO ZWICKR_MESSAGE VALUES
           (1, 1, 0, 'm1', {m1}, 0, 1000),
           (2, 1, 0, 'm2', {m2}, 0, 1000),
           (3, 1, 0, 'm3', {m3}, 0, 6000),
           (4, 1, 0, 'm4', {m4}, 0, 7000),
           (5, 1, 0, 'm5', {m5}, 0, 8000),
           (6, 2, 0, 'm6', {m6}, 0, 4001),
           (7, 2, 0, 'm7', {m7}, 0, 1000);",
        me = value(&seal(ME.as_bytes(), &local, 10)),
        zph = value(&zph),
        meh = value(&seal(ME_HASH.as_bytes(), &local, 11)),
        mea = value(&seal(ME.as_bytes(), &local, 12)),
        peh = value(&seal(PEER_HASH.as_bytes(), &local, 13)),
        pea = value(&seal(PEER.as_bytes(), &local, 14)),
        pn = value(&seal(b"Pat", &local, 15)),
        m1 = body(&[text("Hello"), reaction], 1_700_000_000),
        m2 = mine(
            &[text("Hi back"), len(12, b"m1")],
            1_700_000_060,
        ),
        m3 = mine(&[file], 1_700_000_120),
        m4 = body(&[call], 1_700_000_180),
        m5 = mine(&[place], 1_700_000_240),
        m6 = mine(&[room], 1_700_000_300),
        m7 = mine(&[text("In the room")], 1_700_000_360),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&sql).unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let found = keys_of(&db, &items, BUNDLE_ID).expect("the chain opens");
    (read(&db, &found, files), expected)
}

#[test]
fn the_keychains_two_items_open_the_stores_keys_and_a_wrong_one_does_not() {
    let (items, zph, expected) = keys();
    let (devid, active) = items.split_at(DEVID_LEN);
    assert_eq!(storage_keys(&zph, devid, active, BUNDLE_ID), Some(expected));
    // Another bundle, another device id, another account key: nothing opens.
    assert!(storage_keys(&zph, devid, active, "com.example").is_none());
    let mut other = devid.to_vec();
    other[40] ^= 1;
    assert!(storage_keys(&zph, &other, active, BUNDLE_ID).is_none());
    let mut wrong = active.to_vec();
    wrong[5] ^= 1;
    assert!(storage_keys(&zph, devid, &wrong, BUNDLE_ID).is_none());
    // A flipped bit in a sealed value fails its tag.
    let mut damaged = zph.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert!(storage_keys(&damaged, devid, active, BUNDLE_ID).is_none());
}

#[test]
fn messages_files_calls_places_replies_reactions_and_rooms_are_read() {
    let files = vec!["/g/downloads/guid-1".to_string()];
    let (s, _) = store(&files);
    assert_eq!(s.account.id.as_deref(), Some(ME));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(m("m1").text.as_deref(), Some("Hello"));
    assert!(!m("m1").from_me);
    assert_eq!(m("m1").sent.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(m("m1").reactions.as_deref(), Some(&*format!("👍 {ME}")));
    assert_eq!(m("m2").quote.as_deref(), Some("Hello"));
    assert!(m("m2").from_me);
    // The file is the one the message's guid names, and its key travels with it.
    let a = m("m3").attachment.as_ref().unwrap();
    assert_eq!(m("m3").kind, MessageKind::Image);
    assert_eq!(a.path.as_deref(), Some("/g/downloads/guid-1"));
    assert_eq!(a.title.as_deref(), Some("cat.jpg"));
    assert!(a.key.is_some());
    assert_eq!(
        s.account.facts[0].value,
        "1 of 1 with a file in the application's folder"
    );
    assert_eq!(m("m4").kind, MessageKind::Call);
    assert_eq!(m("m4").text.as_deref(), Some("call: incoming, 96 s"));
    let place = m("m5").attachment.as_ref().unwrap();
    assert_eq!(m("m5").kind, MessageKind::Location);
    assert_eq!(
        (place.latitude, place.longitude),
        (Some(38.5), Some(-77.25))
    );
    // A room is named by its control message; a conversation of two by the other person.
    let chat = |k: &str| s.chats.iter().find(|c| c.key == k).unwrap();
    assert_eq!(chat("convo-2").name.as_deref(), Some("Test Room"));
    assert_eq!(chat("convo-2").kind, ChatKind::Group);
    assert_eq!(chat("convo-1").name.as_deref(), Some(PEER));
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.contacts[0].name.as_deref(), Some("Pat"));
    // Without the folder's file, the message keeps no link and no key.
    let (none, _) = store(&[]);
    let a = none
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("m3"))
        .unwrap()
        .attachment
        .as_ref()
        .unwrap();
    assert!(a.path.is_none() && a.key.is_none());
}

#[test]
fn a_file_opens_with_its_key_and_only_with_it() {
    let key: Vec<u8> = std::iter::once(0u8).chain(50..82).collect();
    let sealed = seal(b"\xff\xd8\xff picture", &key, 3);
    assert_eq!(open(&sealed, &key).unwrap(), b"\xff\xd8\xff picture");
    let mut other = key.clone();
    other[1] ^= 1;
    assert!(open(&sealed, &other).is_none());
    // Too short, an unknown cipher, a key of another length.
    assert!(open(&sealed[..20], &key).is_none());
    let mut cipher = sealed.clone();
    cipher[0] = 1;
    assert!(open(&cipher, &key).is_none());
    assert!(open(&sealed, &key[..32]).is_none());
}

#[test]
fn the_androids_keys_come_from_its_two_files_and_the_android_id() {
    use md5::{Digest as _, Md5};
    use sha2::Sha256;
    let android_id = "0123456789abcdef";
    // The first stage's key: SHA-256 of the text of UUID.nameUUIDFromBytes(android_id).
    let mut h: [u8; 16] = Md5::digest(android_id.as_bytes()).into();
    h[6] = (h[6] & 0x0f) | 0x30;
    h[8] = (h[8] & 0x3f) | 0x80;
    let t = to_hex(&h);
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &t[..8],
        &t[8..12],
        &t[12..16],
        &t[16..20],
        &t[20..]
    );
    let first = [&[0u8][..], &Sha256::digest(uuid.as_bytes())].concat();
    let kck: Vec<u8> = std::iter::once(0u8).chain(200..=231).collect();
    let local: Vec<u8> = std::iter::once(0u8).chain(1..=32).collect();
    let storage = cat(&[num(1, 1), len(2, &local)]);
    let kcd = seal(&seal(&storage, &kck, 1), &first, 2);
    let keys = android_keys(&kcd, &kck, android_id).unwrap();
    assert_eq!(keys.local, local);
    assert_eq!(android_passphrase(&keys), to_hex(&local));
    assert!(android_keys(&kcd, &kck, "fedcba9876543210").is_none());
    // The android_id: the `setting` whose package is the application's.
    let xml = br#"<settings version="-1"><setting id="1" name="10324" value="a1b2c3d4e5f60718" package="com.wickr.pro" /><setting id="2" name="10325" value="0f1e2d3c4b5a6978" package="com.other" /></settings>"#;
    assert_eq!(
        android_id_of(xml, "com.wickr.pro").as_deref(),
        Some("a1b2c3d4e5f60718")
    );
    assert!(android_id_of(xml, "com.missing").is_none());
    // The package is compared without regard to ASCII case (a folder's name may differ).
    assert_eq!(
        android_id_of(xml, "COM.WICKR.PRO").as_deref(),
        Some("a1b2c3d4e5f60718")
    );
    assert!(android_id_of(b"not xml", "com.wickr.pro").is_none());
    assert!(is_android_database(
        "/Dump/data/data/com.wickr.pro/databases/wickr_db"
    ));
    assert!(!is_android_database(
        "/Dump/data/data/com.other/databases/wickr_db"
    ));
    // The treatment finds the system's settings from the store's place: its data partition.
    let data =
        crate::messenger::android_store_data("/Dump/data/data/com.wickr.pro/databases/wickr_db")
            .expect("an Android store");
    assert_eq!((data.root, data.user), ("/Dump/data", 0));
}

#[test]
fn the_android_store_gives_conversations_people_and_bodies_in_the_clear() {
    let (_, _, keys) = keys();
    let local = keys.local.clone();
    let body = |sender: &str, parts: &[Vec<u8>], at: u64| {
        let mut all = vec![len(1, sender.as_bytes())];
        all.extend_from_slice(parts);
        all.push(num(21, at));
        format!("x'{}'", to_hex(&cat(&all)))
    };
    let text = |t: &str| len(2, &cat(&[len(1, t.as_bytes()), num(8, 2)]));
    let sql = format!(
        "CREATE TABLE Wickr_Account (_id INTEGER PRIMARY KEY, userNameSecure BLOB);
         CREATE TABLE Wickr_User (_id INTEGER PRIMARY KEY, serverIDHash TEXT, UserIDSecure BLOB, userAlias TEXT, customName TEXT);
         CREATE TABLE Wickr_Convo (_id INTEGER PRIMARY KEY, vGroupID TEXT, roomType INTEGER, name TEXT);
         CREATE TABLE Wickr_ConvoUser (serverIDHash TEXT, vGroupID TEXT);
         CREATE TABLE Wickr_Message (_id INTEGER PRIMARY KEY, vGroupID TEXT, messageID TEXT, messagePayload BLOB, timestamp INTEGER, isStarred INTEGER, messageType INTEGER);
         INSERT INTO Wickr_Account VALUES (1, {me});
         INSERT INTO Wickr_User VALUES (1, 'aa', {meid}, '{ME}', NULL), (2, 'bb', {peerid}, '{PEER}', 'Pat');
         INSERT INTO Wickr_Convo VALUES (1, 'G1', 1, ''), (2, 'SR', 0, 'Test Room');
         INSERT INTO Wickr_ConvoUser VALUES ('aa', 'G1'), ('bb', 'G1');
         INSERT INTO Wickr_Message VALUES
           (1, 'G1', 'm1', {m1}, 1700000000, 0, 1000),
           (2, 'G1', 'm2', {m2}, 1700000060, 1, 1000),
           (3, 'SR', 'm3', {m3}, 1700000120, 0, 1000);",
        me = value(&seal(ME.as_bytes(), &local, 3)),
        meid = value(&seal(ME_HASH.as_bytes(), &local, 4)),
        peerid = value(&seal(PEER_HASH.as_bytes(), &local, 5)),
        m1 = body(PEER, &[text("Hi")], 1_700_000_000),
        m2 = body(ME, &[text("Hello"), len(16, &cat(&[len(1, "👍".as_bytes()), len(2, PEER_HASH.as_bytes())]))], 1_700_000_060),
        m3 = body(ME, &[text("In the room")], 1_700_000_120),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&sql).unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let s = read_android(&db, &keys, &[]);
    assert_eq!(s.account.id.as_deref(), Some(ME));
    let chat = |k: &str| s.chats.iter().find(|c| c.key == k).unwrap();
    assert_eq!(chat("G1").name.as_deref(), Some(PEER));
    assert_eq!(chat("G1").kind, ChatKind::Direct);
    assert_eq!(chat("SR").name.as_deref(), Some("Test Room"));
    assert_eq!(chat("SR").kind, ChatKind::Group);
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(m("m1").text.as_deref(), Some("Hi"));
    assert!(!m("m1").from_me);
    assert!(m("m2").from_me && m("m2").starred);
    assert_eq!(m("m2").reactions.as_deref(), Some(&*format!("👍 {PEER}")));
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.contacts[0].name.as_deref(), Some("Pat"));
}

#[test]
fn the_groups_own_bundle_is_tried_first_then_the_known_ones() {
    let names = vec![
        "group.com.wickr.enterprise.plist".to_string(),
        "other.plist".to_string(),
    ];
    assert_eq!(
        bundles(&names),
        vec![
            "com.wickr.enterprise",
            "com.wickr.pro.prod",
            "com.mywickr.wickr"
        ]
    );
    assert_eq!(
        bundles(&[]),
        vec!["com.wickr.pro.prod", "com.mywickr.wickr"]
    );
    // The right bundle opens; another does not.
    let (items, zph, _) = keys();
    let (devid, active) = items.split_at(DEVID_LEN);
    assert!(storage_keys(&zph, devid, active, "com.wickr.enterprise").is_none());
}

#[test]
fn damaged_stores_never_panic() {
    let (items, zph, keys) = keys();
    let (devid, active) = items.split_at(DEVID_LEN);
    for n in 0..zph.len() {
        let mut bad = zph.clone();
        bad[n] = bad[n].wrapping_add(0x55);
        let _ = storage_keys(&bad, devid, active, BUNDLE_ID);
        let _ = storage_keys(&zph[..n], devid, active, BUNDLE_ID);
    }
    for n in 0..devid.len() {
        let _ = system_key(&devid[..n], BUNDLE_ID);
    }
    let sealed = seal(b"payload", &keys.local, 4);
    for n in 0..sealed.len() {
        let _ = open(&sealed[..n], &keys.local);
    }
}

/// Real Hickman iPhone (`FORENSICS_WICKR_DB` = wickrLocal.sqlite, `FORENSICS_CELLEBRITE_KEYCHAIN` = the
/// extraction's keychain).
#[test]
#[ignore]
fn real_wickr_read() {
    use crate::datasource::file_source::FileDataSource;
    let Ok(path) = std::env::var("FORENSICS_WICKR_DB") else {
        return;
    };
    let src = std::sync::Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap());
    let db = Database::open(src, None).unwrap();
    // The items, from a Cellebrite keychain (`FORENSICS_CELLEBRITE_KEYCHAIN`): the treatment's way.
    let Ok(chain) = std::env::var("FORENSICS_CELLEBRITE_KEYCHAIN") else {
        return;
    };
    let bytes = std::fs::read(chain).unwrap();
    let get = |account: &str, len: usize| {
        crate::messenger::ios_keychain::secret(&bytes, BUNDLE_ID, account, Some(len)).unwrap()
    };
    let mut items = get("!devid!", DEVID_LEN);
    items.extend(get("activeAccount", ACTIVE_LEN));
    let keys = keys_of(&db, &items, BUNDLE_ID).unwrap();
    let dir = format!("{}/downloads", group_folder(&path).unwrap());
    let files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| format!("{dir}/{}", e.unwrap().file_name().to_string_lossy()))
        .filter(|p| !p.contains('@'))
        .collect();
    let s = read(&db, &keys, &files);
    println!("account {:?} facts {:?}", s.account.id, s.account.facts);
    for c in &s.chats {
        println!(
            "chat {} {:?} {:?} {:?}",
            c.key, c.name, c.kind, c.last_message
        );
    }
    for m in &s.messages {
        let a = m.attachment.as_ref();
        println!(
            "{:?} me={} {:?} {:?} q={:?} r={:?} file={:?}",
            m.sent,
            m.from_me,
            m.kind,
            m.text,
            m.quote,
            m.reactions,
            a.and_then(|a| a
                .path
                .as_deref()
                .map(|p| p.rsplit('/').next().unwrap().to_string()))
        );
        if let Some(a) = a {
            if let (Some(p), Some(k)) = (&a.path, &a.key) {
                use base64::Engine;
                let key = base64::engine::general_purpose::STANDARD.decode(k).unwrap();
                let bytes = std::fs::read(p).unwrap();
                let plain = open(&bytes, &key).unwrap();
                println!(
                    "   decrypted {} bytes, magic {:02x?}",
                    plain.len(),
                    &plain[..4]
                );
            }
        }
    }
}

/// Real Hickman Pixel: `FORENSICS_WICKR_ANDROID` = the app's `files/` folder, `FORENSICS_SSAID` = the
/// system's `settings_ssaid.xml`.
#[test]
#[ignore]
fn real_wickr_android_read() {
    use crate::datasource::file_source::FileDataSource;
    let (Ok(dir), Ok(ssaid)) = (
        std::env::var("FORENSICS_WICKR_ANDROID"),
        std::env::var("FORENSICS_SSAID"),
    ) else {
        return;
    };
    let package =
        std::env::var("FORENSICS_WICKR_PACKAGE").unwrap_or_else(|_| "com.wickr.pro".into());
    let id = android_id_of(&std::fs::read(ssaid).unwrap(), &package).unwrap();
    println!("android_id {id}");
    let kcd = std::fs::read(format!("{dir}/kcd.wic")).unwrap();
    let kck = std::fs::read(format!("{dir}/kck.wic")).unwrap();
    let keys = android_keys(&kcd, &kck, &id).unwrap();
    let db = format!("{dir}/../databases/wickr_db");
    let src: Arc<dyn crate::datasource::DataSource> =
        Arc::new(FileDataSource::open(std::path::Path::new(&db)).unwrap());
    let wal = FileDataSource::open(std::path::Path::new(&format!("{db}-wal"))).unwrap();
    let db = open_android(src, Some(&wal), &keys).unwrap();
    let enc = format!("{dir}/enc");
    // No `enc/` folder before Wickr 2022's layout (the files are elsewhere).
    let files: Vec<String> = std::fs::read_dir(&enc)
        .map(|d| {
            d.map(|e| format!("{enc}/{}", e.unwrap().file_name().to_string_lossy()))
                .collect()
        })
        .unwrap_or_default();
    let s = read_android(&db, &keys, &files);
    println!("account {:?} {:?}", s.account.id, s.account.facts);
    for c in &s.chats {
        println!(
            "chat {} {:?} {:?} {:?}",
            c.key, c.name, c.kind, c.last_message
        );
    }
    for m in &s.messages {
        println!(
            "{:?} me={} {:?} {:?} q={:?} r={:?} file={:?}",
            m.sent,
            m.from_me,
            m.kind,
            m.text,
            m.quote,
            m.reactions,
            m.attachment
                .as_ref()
                .and_then(|a| a
                    .path
                    .as_deref()
                    .map(|p| p.rsplit('/').next().unwrap().to_string()))
        );
        if let Some(a) = &m.attachment {
            if let (Some(p), Some(k)) = (&a.path, &a.key) {
                use base64::Engine;
                let key = base64::engine::general_purpose::STANDARD.decode(k).unwrap();
                let plain = open(&std::fs::read(p).unwrap(), &key).unwrap();
                println!(
                    "   decrypted {} bytes, magic {:02x?}",
                    plain.len(),
                    &plain[..4]
                );
            }
        }
    }
}

#[test]
fn a_store_of_wickr_me_2020_opens_with_sqlcipher_3_defaults() {
    // The reason the Android store may open: the passphrase is the key's lowercase hexadecimal, and the
    // second scheme is tried (SHA-1, 64 000 rounds, 1 024-byte pages) when the first does not fit.
    let keys = StorageKeys {
        local: std::iter::once(0u8).chain(1..=32).collect(),
        remote: None,
    };
    assert_eq!(android_passphrase(&keys).len(), 66);
    // Not an encrypted database in either scheme: nothing, never a panic.
    let junk: Arc<dyn crate::datasource::DataSource> =
        Arc::new(crate::datasource::memory::BytesSource::new(vec![7u8; 4096]));
    assert!(open_android(junk, None, &keys).is_none());
}
