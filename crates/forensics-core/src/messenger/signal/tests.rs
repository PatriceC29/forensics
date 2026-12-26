use super::*;
use crate::crypto::keychain::safe_storage_key;
use crate::sqlite::Database;

/// A real Mac's Signal (`FORENSICS_SIGNAL_DIR`: a folder with `Signal/` --
/// `config.json`, `sql/db.sqlite` -- and `login.keychain-db`;
/// `FORENSICS_PASSWORDS`: a file, one password per line): opens it and writes
/// the plain database to `FORENSICS_SIGNAL_OUT` to look at its schema.
#[test]
#[ignore]
fn real_signal_store() {
    let (Ok(dir), Ok(pw)) = (
        std::env::var("FORENSICS_SIGNAL_DIR"),
        std::env::var("FORENSICS_PASSWORDS"),
    ) else {
        return;
    };
    let passwords: Vec<String> = std::fs::read_to_string(pw)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    let config = std::fs::read(format!("{dir}/Signal/config.json")).unwrap();
    let keychain = std::fs::read(format!("{dir}/login.keychain-db")).ok();
    let entropy = std::fs::read(format!("{dir}/entropy"))
        .ok()
        .and_then(|b| crate::crypto::keychain::entropy_from_plist(&b));
    let t = std::time::Instant::now();
    let key = database_key(&config, keychain.as_deref(), entropy.as_deref(), &passwords);
    eprintln!(
        "key: {:?} in {:?}",
        key.as_ref().map(|k| k.len()),
        t.elapsed()
    );
    let key = key.unwrap();
    let db: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
            "{dir}/Signal/sql/db.sqlite"
        )))
        .unwrap(),
    );
    let wal = std::fs::read(format!("{dir}/Signal/sql/db.sqlite-wal"))
        .ok()
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    let plain = open(db.clone(), wal.as_deref(), &key).unwrap();
    if let Ok(out) = std::env::var("FORENSICS_SIGNAL_OUT") {
        let cipher = Cipher::open(db.as_ref(), &key).unwrap();
        let src = cipher.source(db);
        std::fs::write(out, src.read_range(0..src.len()).unwrap()).unwrap();
    }
    let t = std::time::Instant::now();
    let store = read(&plain);
    eprintln!(
        "{} chats, {} contacts, {} messages in {:?}; account {:?}",
        store.chats.len(),
        store.contacts.len(),
        store.messages.len(),
        t.elapsed(),
        store
            .account
            .facts
            .iter()
            .map(|f| f.key.as_str())
            .collect::<Vec<_>>()
    );
    let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
    for m in &store.messages {
        *kinds.entry(m.kind.code()).or_default() += 1;
    }
    eprintln!("{kinds:?}");
    let with_states: Vec<_> = store
        .messages
        .iter()
        .filter(|m| m.receipts.is_some())
        .collect();
    eprintln!(
        "{} with delivery states; first: {:?}",
        with_states.len(),
        with_states.first().map(|m| &m.receipts)
    );
    let edited: Vec<_> = store
        .messages
        .iter()
        .filter(|m| m.edits.is_some())
        .collect();
    eprintln!(
        "{} edited messages; first: {:?}",
        edited.len(),
        edited.first().map(|m| (&m.text, &m.edits))
    );
    eprintln!(
        "{} replies, {} with reactions",
        store.messages.iter().filter(|m| m.quote.is_some()).count(),
        store
            .messages
            .iter()
            .filter(|m| m.reactions.is_some())
            .count()
    );
    for m in store
        .messages
        .iter()
        .filter(|m| m.quote.is_some() || m.reactions.is_some())
        .take(3)
    {
        eprintln!("sample: quote {:?} reactions {:?}", m.quote, m.reactions);
    }
    for m in store
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::System)
        .take(4)
    {
        eprintln!("system: {:?}", m.text);
    }
}

const KEYCHAIN_PASSWORD: &str = "tr0ub4dor-test";
const KEY_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn keychain() -> &'static [u8] {
    include_bytes!("../../../testdata/keychain/test.keychain-db")
}

/// `config.json` as Electron writes it: `v10` + the key's hex, AES-128-CBC
/// under the keychain item's key. (The fixture's item is Chrome's.)
fn sealed_config() -> Vec<u8> {
    use aes::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
    let aes = safe_storage_key(
        keychain(),
        "Chrome Safe Storage",
        &[KEYCHAIN_PASSWORD.into()],
        None,
    )
    .unwrap();
    let mut buf = KEY_HEX.as_bytes().to_vec();
    let len = buf.len();
    buf.resize(len + 16, 0);
    let sealed = cbc::Encryptor::<aes::Aes128>::new_from_slices(&aes, &[b' '; 16])
        .unwrap()
        .encrypt_padded::<Pkcs7>(&mut buf, len)
        .unwrap()
        .to_vec();
    let hex: String = b"v10"
        .iter()
        .chain(&sealed)
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(r#"{{"encryptedKey":"{hex}"}}"#).into_bytes()
}

#[test]
fn the_database_key_comes_from_the_keychain_the_password_opens() {
    let config = sealed_config();
    let pw = vec!["not it".to_string(), KEYCHAIN_PASSWORD.to_string()];
    let key = database_key_of(&config, Some(keychain()), None, &pw, "Chrome Safe Storage").unwrap();
    assert_eq!(key.to_vec(), unhex(KEY_HEX).unwrap());

    let none =
        |c: &[u8], k: Option<&[u8]>, p: &[String], s: &str| database_key_of(c, k, None, p, s);
    // The right keychain, no password that opens it: the password is what is missing.
    assert_eq!(
        none(
            &config,
            Some(keychain()),
            &["no".into()],
            "Chrome Safe Storage"
        ),
        Err(Locked::PasswordRequired)
    );
    // No item of that name (Signal is not in this keychain), or no keychain at all.
    assert_eq!(
        none(&config, Some(keychain()), &pw, "Signal Safe Storage"),
        Err(Locked::NoKeychain)
    );
    assert_eq!(none(&config, None, &pw, "x"), Err(Locked::NoKeychain));
    // A key that is not one; a file that is not a config.
    assert_eq!(
        none(br#"{"encryptedKey":"v10zz"}"#, None, &pw, "x"),
        Err(Locked::NoKey)
    );
    assert_eq!(none(b"[]", None, &pw, "x"), Err(Locked::NoKey));
    // An older install keeps the key in the clear.
    let clear = format!(r#"{{"key":"{KEY_HEX}"}}"#);
    assert_eq!(
        database_key(clear.as_bytes(), None, None, &[])
            .unwrap()
            .to_vec(),
        unhex(KEY_HEX).unwrap()
    );
}

#[test]
fn a_store_that_does_not_open_says_why() {
    let s = locked(Locked::PasswordRequired);
    assert!(s.chats.is_empty() && s.messages.is_empty());
    assert_eq!(s.account.app, APP);
    assert_eq!(s.account.facts[0].key, "locked");
    assert_eq!(s.account.facts[0].value, "passwordRequired");
}

#[test]
fn paths_are_told_apart() {
    let db = "/Users/a/Library/Application Support/Signal/sql/db.sqlite";
    assert!(is_database(db));
    assert!(!is_database(
        "/Users/a/Library/Application Support/Signal/sql/db.sqlite-wal"
    ));
    let folder = app_folder(db).unwrap();
    assert_eq!(folder, "/Users/a/Library/Application Support/Signal");
    assert_eq!(home_of(folder), Some("/Users/a"));
}

/// A Signal Desktop database cut down to what the reader reads, with the
/// virtual generated columns the real one has.
fn store() -> (tempfile::TempDir, Database) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE items (id STRING PRIMARY KEY, json TEXT);
         CREATE TABLE conversations (id STRING PRIMARY KEY ASC, json TEXT, active_at INTEGER,
           type STRING, members TEXT, name TEXT, profileName TEXT, profileFamilyName TEXT,
           profileFullName TEXT, e164 TEXT, serviceId TEXT, groupId TEXT);
         CREATE TABLE messages (rowid INTEGER PRIMARY KEY ASC, id STRING UNIQUE, json TEXT,
           sent_at INTEGER, conversationId STRING, type STRING, body TEXT,
           isStory INTEGER GENERATED ALWAYS AS (type IS 'story'),
           sourceServiceId TEXT, source TEXT);
         CREATE TABLE callsHistory (callId TEXT PRIMARY KEY, peerId TEXT, mode TEXT, type TEXT,
           direction TEXT, status TEXT, timestamp INTEGER, endedTimestamp INTEGER);
         INSERT INTO callsHistory VALUES ('call-1', 'c-carole', 'Direct', 'Video', 'Outgoing', 'Accepted', 1700000000000, 1700000058000);
         INSERT INTO callsHistory VALUES ('call-2', 'c-carole', 'Direct', 'Audio', 'Incoming', 'Missed', 1700000040000, NULL);",
    )
    .unwrap();
    let item = |id: &str, value: &str| {
        con.execute(
            "INSERT INTO items VALUES (?1, ?2)",
            [id, &format!(r#"{{"id":"{id}","value":{value}}}"#)],
        )
        .unwrap();
    };
    item("number_id", r#""+33600000001.4""#);
    item("uuid_id", r#""aci-me.4""#);
    item("pni", r#""PNI:pni-me""#);
    item("device_name", r#""MacBook""#);
    item("masterKey", r#""never-read""#);
    let conv = |id: &str, kind: &str, json: &str, active: Option<i64>, name: &str, aci: &str| {
        con.execute(
            "INSERT INTO conversations (id, json, active_at, type, profileFullName, e164, serviceId)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![id, json, active, kind, name, "+3360000000x", aci],
        )
        .unwrap();
    };
    conv(
        "c-me",
        "private",
        r#"{"profileAvatar":{"path":"aa\\me","localKey":"S0VZ","size":10}}"#,
        None,
        "Camille",
        "aci-me",
    );
    conv(
        "c-carole",
        "private",
        r#"{"avatar":{"path":"bb/carole"}}"#,
        Some(1_700_000_000_000),
        "Carole",
        "aci-carole",
    );
    conv("c-bob", "private", "{}", None, "Bob", "aci-bob");
    conv(
        "g-1",
        "group",
        r#"{"name":"Les amis","avatar":{"path":"cc\\group","localKey":"R1JQ","size":7},"membersV2":[{"aci":"aci-me","role":2},{"aci":"aci-bob","role":1}],"addedBy":"aci-carole","unreadCount":3}"#,
        Some(1_700_000_040_000),
        "",
        "",
    );
    let msg = |rowid: i64, id: &str, chat: &str, kind: &str, body: Option<&str>, json: &str| {
        con.execute(
            "INSERT INTO messages (rowid, id, json, sent_at, conversationId, type, body, sourceServiceId)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                rowid, id, json, 1_700_000_000_000i64 + rowid, chat, kind, body,
                (kind == "incoming").then_some("aci-carole")
            ],
        )
        .unwrap();
    };
    msg(
        1,
        "m1",
        "c-carole",
        "incoming",
        Some("bonjour"),
        r#"{"reactions":[{"emoji":"👍","fromId":"c-bob"},{"emoji":"👍","fromId":"c-me"},{"emoji":"❤️","fromId":"c-bob"}]}"#,
    );
    msg(
        2,
        "m2",
        "c-carole",
        "outgoing",
        Some("salut"),
        r#"{"sendStateByConversationId":{"c-carole":{"status":"Read","updatedAt":1700000140000},"c-bob":{"status":"Sent","updatedAt":1700000040000},"c-x":{"status":"Delivered"}},"quote":{"id":1,"authorAci":"aci-carole","text":"bonjour"},"editHistory":[{"body":"salut","timestamp":1700000040000},{"body":"salu","timestamp":1700000000000}]}"#,
    );
    msg(
        3,
        "m3",
        "c-carole",
        "incoming",
        Some("photos"),
        r#"{"attachments":[{"contentType":"image/jpeg","path":"ab/abcd","size":10,"fileName":"a.jpg"},{"contentType":"application/pdf","path":"cd/cdef","size":20}]}"#,
    );
    msg(
        4,
        "m4",
        "g-1",
        "incoming",
        Some("voir"),
        r#"{"preview":[{"url":"https://example.org/","title":"Example"}]}"#,
    );
    msg(
        5,
        "m5",
        "g-1",
        "incoming",
        None,
        r#"{"deletedForEveryone":true}"#,
    );
    msg(
        6,
        "m6",
        "g-1",
        "group-v2-change",
        None,
        r#"{"groupV2Change":{"from":"aci-carole","details":[{"type":"member-add","aci":"aci-bob"}]}}"#,
    );
    msg(
        7,
        "m7",
        "c-carole",
        "call-history",
        None,
        r#"{"callId":"call-1"}"#,
    );
    msg(
        8,
        "m8",
        "c-carole",
        "call-history",
        None,
        r#"{"callId":"call-2"}"#,
    );
    msg(
        9,
        "m9",
        "c-carole",
        "call-history",
        None,
        r#"{"callId":"unknown"}"#,
    );
    drop(con);
    let src = Arc::new(crate::datasource::file_source::FileDataSource::open(&path).unwrap())
        as Arc<dyn DataSource>;
    (dir, Database::open(src, None).unwrap())
}

#[test]
fn avatars_are_the_pictures_of_the_account_the_people_and_the_groups() {
    let (_dir, db) = store();
    let s = read(&db);
    let pics: Vec<(PictureOwner, &str, &PictureSource)> = s
        .pictures
        .iter()
        .map(|p| (p.owner, p.key.as_str(), &p.source))
        .collect();
    let keyed = |path: &str, key: &str, size| PictureSource::Encrypted {
        path: path.into(),
        key: key.into(),
        size: Some(size),
    };
    assert_eq!(
        pics,
        [
            // The account's own: a Windows path, made a volume's.
            (PictureOwner::Account, "", &keyed("aa/me", "S0VZ", 10)),
            // A person's, kept in the clear, under their service id and under
            // the key of their conversation.
            (
                PictureOwner::Contact,
                "aci-carole",
                &PictureSource::Path(vec!["bb/carole".into()])
            ),
            (
                PictureOwner::Chat,
                "c-carole",
                &PictureSource::Path(vec!["bb/carole".into()])
            ),
            (PictureOwner::Chat, "g-1", &keyed("cc/group", "R1JQ", 7)),
        ]
    );
}

#[test]
fn conversations_people_and_messages_are_read() {
    let (_dir, db) = store();
    let s = read(&db);
    assert_eq!(s.account.id.as_deref(), Some("aci-me"));
    let facts: Vec<(&str, &str)> = s
        .account
        .facts
        .iter()
        .map(|f| (f.key.as_str(), f.value.as_str()))
        .collect();
    // The keys of the account stay where they are: only these are taken.
    assert_eq!(
        facts,
        [
            ("phone", "+33600000001"),
            ("serviceId", "aci-me"),
            ("pni", "pni-me"),
            ("deviceName", "MacBook"),
            ("device", "4")
        ]
    );

    // Only the conversations spoken in or opened; a contact never written to is a contact.
    let keys: Vec<&str> = s.chats.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(keys, ["c-carole", "g-1"]);
    let group = &s.chats[1];
    assert_eq!(group.kind, ChatKind::Group);
    assert_eq!(group.name.as_deref(), Some("Les amis"));
    assert_eq!(group.unread, 3);
    assert_eq!(group.creator.as_deref(), Some("Carole"));
    let members: Vec<(&str, bool, Option<&str>)> = group
        .members
        .iter()
        .map(|m| (m.id.as_str(), m.admin, m.name.as_deref()))
        .collect();
    assert_eq!(
        members,
        [
            ("aci-me", true, Some("Camille")),
            ("aci-bob", false, Some("Bob"))
        ]
    );

    // The owner is not their own contact; Bob is in one group, Carole in a chat.
    let people: Vec<(&str, u32)> = s
        .contacts
        .iter()
        .map(|c| (c.id.as_str(), c.chats))
        .collect();
    assert_eq!(people, [("aci-carole", 1), ("aci-bob", 1)]);

    // Nine messages; the second attachment of the third has a row of its own.
    assert_eq!(s.messages.len(), 10);
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    // Who reacted, grouped by emoji; and a reply says whom it answers.
    assert_eq!(
        m("m1").reactions.as_deref(),
        Some("👍 Bob, Camille; ❤️ Bob")
    );
    assert_eq!(m("m1").quote, None);
    assert_eq!(m("m2").quote.as_deref(), Some("Carole: bonjour"));
    assert_eq!(m("m2").reactions, None);
    assert!(!m("m1").from_me);
    assert_eq!(m("m1").sender_name.as_deref(), Some("Carole"));
    assert_eq!(m("m1").text.as_deref(), Some("bonjour"));
    assert!(m("m2").from_me && m("m2").sender.is_none());
    assert_eq!(m("m3").kind, MessageKind::Image);
    assert_eq!(
        m("m3").attachment.as_ref().unwrap().path.as_deref(),
        Some("ab/abcd")
    );
    let second = m("m3#1");
    assert_eq!(second.kind, MessageKind::Document);
    assert_eq!(second.row, 3 + (1 << 40));
    assert!(second.text.is_none());
    assert_eq!(m("m4").kind, MessageKind::Link);
    assert_eq!(
        m("m4").attachment.as_ref().unwrap().url.as_deref(),
        Some("https://example.org/")
    );
    assert_eq!(m("m5").kind, MessageKind::Deleted);
    assert_eq!(m("m6").kind, MessageKind::System);
    assert_eq!(
        m("m6").text.as_deref(),
        Some("group-v2-change: member-add Bob by Carole")
    );
    assert_eq!(m("m1").sent.as_deref(), Some("2023-11-14 22:13:20"));
    // An edited message keeps what it said before, oldest first.
    assert_eq!(
        m("m2").edits.as_deref(),
        Some("2023-11-14 22:13:20 UTC: salu")
    );
    assert_eq!(m("m1").edits, None);
    // Delivery states, the earliest first (one with no time first of all).
    assert_eq!(
        m("m2").receipts.as_deref(),
        Some("c-x: Delivered\nBob: Sent 2023-11-14 22:14:00 UTC\nCarole: Read 2023-11-14 22:15:40 UTC")
    );
    assert_eq!(m("m1").receipts, None);
    // A call is its line in `callsHistory`; one the log lost is only a call.
    assert_eq!(m("m7").kind, MessageKind::Call);
    assert_eq!(
        m("m7").text.as_deref(),
        Some("call: video, outgoing, accepted, 58 s")
    );
    assert!(m("m7").from_me && !m("m8").from_me);
    assert_eq!(
        m("m8").text.as_deref(),
        Some("call: audio, incoming, missed")
    );
    assert_eq!(m("m9").text.as_deref(), Some("call"));
}

#[test]
fn damaged_stores_never_panic() {
    let (dir, _) = store();
    let base = std::fs::read(dir.path().join("db.sqlite")).unwrap();
    let mut seed = 7u32;
    for _ in 0..200 {
        let mut b = base.clone();
        for _ in 0..12 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed as usize >> 4) % b.len();
            b[at] ^= (seed >> 3) as u8 | 1;
        }
        let cut = (seed as usize >> 8) % b.len();
        for bytes in [b.clone(), b[..cut].to_vec()] {
            let src: Arc<dyn DataSource> =
                Arc::new(crate::datasource::memory::BytesSource::new(bytes));
            if let Ok(db) = Database::open(src, None) {
                let _ = read(&db);
            }
        }
    }
    // A file that is not a SQLCipher one.
    let junk: Arc<dyn DataSource> =
        Arc::new(crate::datasource::memory::BytesSource::new(vec![9; 9000]));
    assert!(open(junk, None, &[1; 32]).is_err());
}

/// A real Windows Signal (`FORENSICS_SIGNAL_WIN`: the user's `AppData/Roaming`
/// with `Signal/` -- `config.json`, `Local State`, `sql/db.sqlite` -- and
/// `Microsoft/Protect/<SID>/`): the key opens the database, with the empty
/// password or the lines of `FORENSICS_PASSWORDS`.
#[test]
#[ignore]
fn real_signal_windows_store() {
    let Ok(dir) = std::env::var("FORENSICS_SIGNAL_WIN") else {
        return;
    };
    let passwords: Vec<String> = std::env::var("FORENSICS_PASSWORDS")
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| t.lines().map(String::from).collect())
        .unwrap_or_default();
    let config = std::fs::read(format!("{dir}/Signal/config.json")).unwrap();
    let local_state = std::fs::read(format!("{dir}/Signal/Local State")).unwrap();
    let protect = format!("{dir}/Microsoft/Protect");
    let os_key = windows_os_key(
        &local_state,
        &|guid| {
            std::fs::read_dir(&protect)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| {
                    let sid = e.file_name().to_string_lossy().to_string();
                    Some((sid, std::fs::read(e.path().join(guid)).ok()?))
                })
                .collect()
        },
        &passwords,
    );
    eprintln!("os key: {:?}", os_key.as_ref().map(Vec::len));
    let key = database_key_windows(&config, os_key.as_deref().ok()).unwrap();
    let db = std::fs::read(format!("{dir}/Signal/sql/db.sqlite")).unwrap();
    let db: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(db));
    let store = read(&open(db, None, &key).unwrap());
    eprintln!(
        "{} chats, {} messages, {:?}",
        store.chats.len(),
        store.messages.len(),
        store.account.name
    );
}

#[test]
fn a_windows_key_is_opened_by_the_os_key() {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit};
    let os_key = [7u8; 32];
    let nonce = [3u8; 12];
    let sealed = Aes256Gcm::new_from_slice(&os_key)
        .unwrap()
        .encrypt((&nonce).into(), KEY_HEX.as_bytes())
        .unwrap();
    let hex: String = [b"v10".as_slice(), &nonce, &sealed]
        .concat()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let config = format!(r#"{{"encryptedKey":"{hex}"}}"#);
    let key = database_key_windows(config.as_bytes(), Some(&os_key)).unwrap();
    assert_eq!(key.to_vec(), unhex(KEY_HEX).unwrap());
    // Another key, or none: said apart.
    assert_eq!(
        database_key_windows(config.as_bytes(), Some(&[8u8; 32])),
        Err(Locked::WrongKey)
    );
    assert_eq!(
        database_key_windows(config.as_bytes(), None),
        Err(Locked::NoMasterKey)
    );
    // No `Local State`, or one with no key: no master key to look for.
    assert_eq!(
        windows_os_key(b"{}", &|_| Vec::new(), &[]),
        Err(Locked::NoMasterKey)
    );
    assert_eq!(
        windows_home_of("/Users/Admin/AppData/Roaming/Signal"),
        Some("/Users/Admin")
    );
    assert_eq!(
        windows_home_of("/Users/a/Library/Application Support/Signal"),
        None
    );
}

#[test]
fn a_windows_attachment_path_is_a_volume_path() {
    let att = Att {
        path: Some("f5\\f5000001".into()),
        thumbnail: Some("a1\\a1b2".into()),
        ..Default::default()
    };
    let a = attachment_of(att);
    assert_eq!(a.path.as_deref(), Some("f5/f5000001"));
    assert_eq!(a.thumbnail.as_deref(), Some("a1/a1b2"));
}
