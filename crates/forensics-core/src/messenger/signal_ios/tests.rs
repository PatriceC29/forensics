use super::*;
use crate::datasource::memory::BytesSource;
use plist::{Dictionary, Uid, Value};

fn dict(pairs: Vec<(&str, Value)>) -> Value {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert(k.into(), v);
    }
    Value::Dictionary(d)
}

fn uid(n: u64) -> Value {
    Value::Uid(Uid::new(n))
}

fn binary(v: Value) -> Vec<u8> {
    let mut out = Vec::new();
    v.to_writer_binary(&mut out).unwrap();
    out
}

const PEER: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
const PEER_TEXT: &str = "A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF";

/// `recipientAddressStates` as the application writes it: one address, viewed at a time.
fn states() -> Vec<u8> {
    binary(dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$top", dict(vec![("root", uid(1))])),
        (
            "$objects",
            Value::Array(vec![
                Value::String("$null".into()),
                dict(vec![
                    ("NS.keys", Value::Array(vec![uid(2)])),
                    ("NS.objects", Value::Array(vec![uid(4)])),
                ]),
                dict(vec![
                    ("backingUuid", uid(3)),
                    ("backingPhoneNumber", uid(0)),
                ]),
                dict(vec![("NS.uuidbytes", Value::Data(PEER.to_vec()))]),
                dict(vec![
                    (
                        "statusTimestamp",
                        Value::Integer(1_765_500_566_884i64.into()),
                    ),
                    ("state", Value::Integer(6i64.into())),
                ]),
            ]),
        ),
    ]))
}

/// A `TSQuotedMessage`: who and what.
fn quote() -> Vec<u8> {
    binary(dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$top", dict(vec![("root", uid(1))])),
        (
            "$objects",
            Value::Array(vec![
                Value::String("$null".into()),
                dict(vec![("body", uid(2)), ("authorAddress", uid(3))]),
                Value::String("Is this Alice?".into()),
                dict(vec![
                    ("backingUuid", uid(4)),
                    ("backingPhoneNumber", uid(0)),
                ]),
                dict(vec![("NS.uuidbytes", Value::Data(PEER.to_vec()))]),
            ]),
        ),
    ]))
}

fn store_database(dir: &std::path::Path) -> Vec<u8> {
    let path = dir.join("signal.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE keyvalue (KEY TEXT NOT NULL, collection TEXT NOT NULL, VALUE BLOB NOT NULL);
         CREATE TABLE model_StoryMessage (id INTEGER PRIMARY KEY, uniqueId TEXT, timestamp INTEGER, authorUuid TEXT, direction INTEGER);
         CREATE TABLE StoryMessageAttachmentReference (ownerType INTEGER, ownerRowId INTEGER, attachmentRowId INTEGER, sourceFilename TEXT, sourceUnencryptedByteCount INTEGER);
         CREATE TABLE model_OWSUserProfile (id INTEGER PRIMARY KEY, recipientPhoneNumber TEXT, recipientUUID TEXT, profileName TEXT, familyName TEXT);
         CREATE TABLE model_SignalRecipient (id INTEGER PRIMARY KEY, recipientPhoneNumber TEXT, recipientUUID TEXT);
         CREATE TABLE model_TSThread (id INTEGER PRIMARY KEY, recordType INTEGER, uniqueId TEXT, creationDate DOUBLE, isArchived INTEGER, shouldThreadBeVisible INTEGER, contactPhoneNumber TEXT, contactUUID TEXT, groupModel BLOB, name TEXT);
         CREATE TABLE model_TSInteraction (id INTEGER PRIMARY KEY, recordType INTEGER, uniqueId TEXT, uniqueThreadId TEXT, timestamp INTEGER, authorUUID TEXT, authorPhoneNumber TEXT, body TEXT, storedMessageState INTEGER, read INTEGER, wasRemotelyDeleted INTEGER, customMessage TEXT, messageType INTEGER, recipientAddressStates BLOB, quotedMessage BLOB, linkPreview BLOB);
         CREATE TABLE Attachment (id INTEGER PRIMARY KEY, mimeType TEXT, unencryptedByteCount INTEGER, localRelativeFilePath TEXT, localRelativeFilePathThumbnail TEXT, encryptionKey BLOB, cachedAudioDurationSeconds DOUBLE, cachedVideoDurationSeconds DOUBLE);
         CREATE TABLE MessageAttachmentReference (ownerType INTEGER, ownerRowId INTEGER, attachmentRowId INTEGER, orderInMessage INTEGER, sourceFilename TEXT, sourceUnencryptedByteCount INTEGER);
         CREATE TABLE model_OWSReaction (id INTEGER PRIMARY KEY, emoji TEXT, reactorUUID TEXT, reactorE164 TEXT, uniqueMessageId TEXT);
         CREATE TABLE EditRecord (id INTEGER PRIMARY KEY, latestRevisionId INTEGER, pastRevisionId INTEGER);",
    )
    .unwrap();
    let kv = |k: &str, v: &str| {
        con.execute(
            "INSERT INTO keyvalue VALUES (?1, 'TSStorageUserAccountCollection', ?2)",
            rusqlite::params![k, v.as_bytes()],
        )
        .unwrap();
    };
    kv("TSStorageRegisteredNumberKey", "+15550003333");
    kv(
        "TSStorageRegisteredUUIDKey",
        "11111111-2222-4333-8444-555555555555",
    );
    kv(
        "TSAccountManager_RegisteredPNIKey",
        "66666666-7777-4888-8999-AAAAAAAAAAAA",
    );
    kv("TSAccountManager_DeviceId", "1");
    con.execute_batch(&format!(
        "INSERT INTO model_OWSUserProfile VALUES (1, 'kLocalProfileUniqueId', NULL, 'Alice', 'Martin');
         INSERT INTO model_OWSUserProfile VALUES (2, NULL, '{PEER_TEXT}', 'B', 'Durand');
         INSERT INTO model_SignalRecipient VALUES (1, '+15551230000', '{PEER_TEXT}');
         INSERT INTO model_TSThread VALUES (1, 72, '00000000-0000-0000-0000-000000000000', 0, 0, 0, NULL, NULL, NULL, NULL);
         INSERT INTO model_TSThread VALUES (2, 27, 'thread-a', 785000000.0, 0, 1, NULL, '{PEER_TEXT}', NULL, NULL);
         INSERT INTO model_TSInteraction (id, recordType, uniqueId, uniqueThreadId, timestamp, authorUUID, body, read, wasRemotelyDeleted) VALUES (1, 19, 'm1', 'thread-a', 1765500206567, '{PEER_TEXT}', 'Is this Alice?', 0, 0);
         INSERT INTO model_TSInteraction (id, recordType, uniqueId, uniqueThreadId, timestamp, body, storedMessageState, wasRemotelyDeleted) VALUES (2, 21, 'm2', 'thread-a', 1765500506885, 'Yes!', 4, 0);
         INSERT INTO model_TSInteraction (id, recordType, uniqueId, uniqueThreadId, timestamp, authorUUID, read, wasRemotelyDeleted) VALUES (3, 19, 'm3', 'thread-a', 1765500600000, '{PEER_TEXT}', 1, 0);
         INSERT INTO model_TSInteraction (id, recordType, uniqueId, uniqueThreadId, timestamp, messageType, wasRemotelyDeleted) VALUES (4, 10, 'm4', 'thread-a', 1765500700000, 26, 0);
         INSERT INTO model_TSInteraction (id, recordType, uniqueId, uniqueThreadId, timestamp, authorUUID, body, read, wasRemotelyDeleted) VALUES (5, 19, 'm5', 'thread-a', 1765500800000, '{PEER_TEXT}', 'before the edit', 1, 0);
         INSERT INTO model_TSInteraction (id, recordType, uniqueId, uniqueThreadId, timestamp, authorUUID, body, read, wasRemotelyDeleted) VALUES (6, 19, 'm6', 'thread-a', 1765500810000, '{PEER_TEXT}', 'after the edit', 1, 0);
         INSERT INTO EditRecord VALUES (1, 6, 5);
         INSERT INTO Attachment VALUES (1, 'image/jpeg', 110052, '41/41F297A9', NULL, zeroblob(64), NULL, NULL);
         INSERT INTO Attachment VALUES (2, 'text/x-python-script', 2897, '82/820FC0C6', NULL, zeroblob(64), NULL, NULL);
         INSERT INTO Attachment VALUES (3, 'audio/aac', 5000, 'AA/AAAA', NULL, zeroblob(64), 12.5, NULL);
         INSERT INTO Attachment VALUES (4, 'image/jpeg', 99330, 'F8/F8CC', NULL, zeroblob(64), NULL, NULL);
         INSERT INTO Attachment VALUES (5, 'image/jpeg', 1, 'orphan/ZZ', NULL, zeroblob(64), NULL, NULL);
         INSERT INTO model_StoryMessage VALUES (1, 'story-1', 1765500025671, '00000000-0000-0000-0000-000000000001', 0);
         INSERT INTO model_StoryMessage VALUES (2, 'story-2', 1765500025672, '{PEER_TEXT}', 0);
         INSERT INTO StoryMessageAttachmentReference VALUES (0, 1, 4, NULL, 99330);
         INSERT INTO MessageAttachmentReference VALUES (0, 3, 1, 0, 'photo.jpg', 110052);
         INSERT INTO MessageAttachmentReference VALUES (0, 3, 2, 1, 'data.py', 2897);
         INSERT INTO MessageAttachmentReference VALUES (0, 2, 3, 0, NULL, 5000);
         INSERT INTO model_OWSReaction VALUES (1, '👍', '{PEER_TEXT}', NULL, 'm2');"
    ))
    .unwrap();
    con.execute(
        "UPDATE model_TSInteraction SET recipientAddressStates = ?1 WHERE id = 2",
        rusqlite::params![states()],
    )
    .unwrap();
    con.execute(
        "UPDATE model_TSInteraction SET quotedMessage = ?1 WHERE id = 6",
        rusqlite::params![quote()],
    )
    .unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn store() -> Store {
    let dir = tempfile::tempdir().unwrap();
    let bytes = store_database(dir.path());
    let db = Database::open(Arc::new(BytesSource::new(bytes)), None).unwrap();
    read(&db)
}

#[test]
fn what_the_database_holds_comes_back() {
    let s = store();
    assert_eq!(
        s.account.id.as_deref(),
        Some("11111111-2222-4333-8444-555555555555")
    );
    assert_eq!(s.account.name.as_deref(), Some("Alice Martin"));
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.clone())
    };
    assert_eq!(fact("phone").as_deref(), Some("+15550003333"));
    assert_eq!(
        fact("pni").as_deref(),
        Some("66666666-7777-4888-8999-AAAAAAAAAAAA")
    );
    assert_eq!(fact("device").as_deref(), Some("1"));

    // The story thread is no conversation; the other is named by the profile cache.
    let chat = s.chats.iter().find(|c| c.key == "thread-a").unwrap();
    assert_eq!(
        s.chats
            .iter()
            .filter(|c| c.kind == ChatKind::Direct)
            .count(),
        1
    );
    assert_eq!(chat.name.as_deref(), Some("B Durand"));
    assert_eq!(chat.kind, ChatKind::Direct);
    assert_eq!(chat.created.as_deref(), Some("2025-11-16 15:33:20"));
    assert_eq!(chat.last_message.as_deref(), Some("2025-12-12 00:53:30"));
    // Incoming and not read: message 1 only.
    assert_eq!(chat.unread, 1);
    assert!(s.contacts.iter().any(
        |c| c.name.as_deref() == Some("B Durand") && c.phone.as_deref() == Some("+15551230000")
    ));
}

#[test]
fn messages_are_told_incoming_outgoing_system_and_edited() {
    let s = store();
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    let m1 = by("m1");
    assert!(!m1.from_me);
    assert_eq!(m1.sender_name.as_deref(), Some("B Durand"));
    assert_eq!(m1.text.as_deref(), Some("Is this Alice?"));
    assert_eq!(m1.sent.as_deref(), Some("2025-12-12 00:43:26"));

    let m2 = by("m2");
    assert!(m2.from_me);
    assert_eq!(m2.status, Some(4));
    assert_eq!(
        m2.receipts.as_deref(),
        Some("B Durand: Viewed 2025-12-12 00:49:26 UTC")
    );
    assert_eq!(m2.reactions.as_deref(), Some("👍 B Durand"));

    let m4 = by("m4");
    assert_eq!(m4.kind, MessageKind::System);
    assert_eq!(m4.event, Some(26));

    // An earlier version is shown with the edited message, not as a message of its own.
    assert!(s.messages.iter().all(|m| m.id.as_deref() != Some("m5")));
    let m6 = by("m6");
    assert_eq!(m6.text.as_deref(), Some("after the edit"));
    assert_eq!(
        m6.edits.as_deref(),
        Some("2025-12-12 00:53:20 UTC: before the edit")
    );
    assert_eq!(m6.quote.as_deref(), Some("B Durand: Is this Alice?"));
}

#[test]
fn every_attachment_is_linked_to_its_message_with_its_key() {
    let s = store();
    let of = |id: &str| {
        s.messages
            .iter()
            .filter(|m| m.id.as_deref().is_some_and(|i| i.starts_with(id)))
            .collect::<Vec<_>>()
    };
    // Two files on one message: the first keeps the row, the second has a row of its own.
    let m3 = of("m3");
    assert_eq!(m3.len(), 2);
    assert_eq!(m3[0].kind, MessageKind::Image);
    assert_eq!(m3[1].kind, MessageKind::Document);
    assert_ne!(m3[0].row, m3[1].row);
    let a = m3[0].attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some("41/41F297A9"));
    assert_eq!(a.title.as_deref(), Some("photo.jpg"));
    assert_eq!(a.size, Some(110052));
    // The 64 bytes of the file's own key, base64: what opens the encrypted file.
    let key = base64::engine::general_purpose::STANDARD
        .decode(a.key.as_deref().unwrap())
        .unwrap();
    assert_eq!(key.len(), 64);
    // A voice note: its duration.
    let m2 = of("m2");
    let sound = m2
        .iter()
        .find(|m| m.kind == MessageKind::Audio)
        .and_then(|m| m.attachment.as_ref());
    assert_eq!(sound.and_then(|a| a.duration_s), Some(12));
}

#[test]
fn the_media_of_stories_is_read_and_the_unowned_is_counted() {
    let s = store();
    // The application's own stories are a conversation of the "status" kind, named for it.
    let chat = s
        .chats
        .iter()
        .find(|c| c.key == "story:00000000-0000-0000-0000-000000000001")
        .unwrap();
    assert_eq!(chat.kind, ChatKind::Status);
    assert_eq!(chat.name.as_deref(), Some("Signal"));
    let story = s.messages.iter().find(|m| m.chat == chat.key).unwrap();
    assert_eq!(story.kind, MessageKind::Image);
    let a = story.attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some("F8/F8CC"));
    assert!(a.key.is_some());
    // A story with no file is kept (a text story): the person's story list stays whole.
    assert!(s
        .chats
        .iter()
        .any(|c| c.key == format!("story:{PEER_TEXT}")));
    // Rows never collide with the interactions' own.
    let mut rows: Vec<i64> = s.messages.iter().map(|m| m.row).collect();
    rows.sort();
    rows.dedup();
    assert_eq!(rows.len(), s.messages.len());
    // Five files in the table (1, 2, 3, 4, 5); one of them (5) belongs to nothing.
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "attachments")
        .unwrap();
    assert_eq!(fact.value, "4 of 5 linked to a message or a story");
}

#[test]
fn a_damaged_archive_is_no_receipt_and_no_panic() {
    assert_eq!(receipts_of(b"bplist00garbage", &|s| s.to_string()), None);
    assert_eq!(quote_of(&[0xff; 64], &|s| s.to_string()), None);
    assert_eq!(link_of(&[]), None);
    assert!(group_members(&[1, 2, 3]).is_empty());
    for n in 0..states().len() {
        let b = states();
        let _ = receipts_of(&b[..n], &|s| s.to_string());
    }
}

#[test]
fn only_the_grdb_store_is_signal_on_ios() {
    assert!(is_database(
        "/private/var/mobile/Containers/Shared/AppGroup/32CB/grdb/signal.sqlite"
    ));
    assert!(!is_database(
        "/Users/a/Library/Application Support/Signal/sql/db.sqlite"
    ));
    assert_eq!(
        app_folder("/private/var/mobile/Containers/Shared/AppGroup/32CB/grdb/signal.sqlite"),
        Some("/private/var/mobile/Containers/Shared/AppGroup/32CB")
    );
    assert!(is_app_group(
        "/private/var/mobile/Containers/Shared/AppGroup/32CB"
    ));
    assert!(!is_app_group("/Users/a/Library/Application Support/Signal"));
    assert!(crate::messenger::locate(
        "/private/var/mobile/Containers/Shared/AppGroup/32CB/grdb/signal.sqlite"
    )
    .is_some_and(|l| l.app == APP && l.media_subfolder() == "attachment_files"));
}

/// Damaged stores never panic (random corruption and truncation of every page).
#[test]
fn damaged_stores_never_panic() {
    let dir = tempfile::tempdir().unwrap();
    let original = store_database(dir.path());
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..300 {
        let mut bytes = original.clone();
        for _ in 0..1 + round % 8 {
            let at = (next() as usize) % bytes.len();
            bytes[at] = next() as u8;
        }
        if round % 5 == 0 {
            bytes.truncate((next() as usize) % bytes.len());
        }
        if let Ok(db) = Database::open(Arc::new(BytesSource::new(bytes)), None) {
            let _ = read(&db);
        }
    }
}

/// A real store (`FORENSICS_SIGNAL_IOS_DB`: a `signal.sqlite` with its `-wal`; `FORENSICS_KEYCHAIN`:
/// the phone's keychain, any form `ios_keychain` reads): the tables with their counts, and what
/// the reader makes of the files.
#[test]
#[ignore]
fn real_signal_ios_store() {
    let (Ok(path), Ok(keychain)) = (
        std::env::var("FORENSICS_SIGNAL_IOS_DB"),
        std::env::var("FORENSICS_KEYCHAIN"),
    ) else {
        return;
    };
    let spec = crate::messenger::ios_keychain::key_spec(
        &std::fs::read(keychain).unwrap(),
        "org.whispersystems.signal",
    )
    .expect("no key spec");
    let src: std::sync::Arc<dyn crate::datasource::DataSource> = std::sync::Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
        "{path}-wal"
    )))
    .ok();
    let db = open(
        src,
        wal.as_ref()
            .map(|w| w as &dyn crate::datasource::DataSource),
        &spec,
    )
    .unwrap();
    for o in db.objects().unwrap() {
        if o.kind == "table" {
            let n = crate::messenger::store_rows(&db, &o.name, None).len();
            if n > 0 && (o.name.to_lowercase().contains("attach") || std::env::var("ALL").is_ok()) {
                println!("{} {n}", o.name);
            }
        }
    }
    if let Ok(t) = std::env::var("DUMP") {
        for r in crate::messenger::store_rows(&db, &t, None).iter().take(3) {
            for k in r.columns() {
                let v = format!("{:?}", r.get(k.as_str()));
                println!("  {t}.{k} = {}", v.chars().take(120).collect::<String>());
            }
            println!("  --");
        }
    }
    let s = read(&db);
    println!("{} messages", s.messages.len());
    for m in s.messages.iter().filter(|m| m.attachment.is_some()) {
        println!(
            "{:?} {:?} {:?}",
            m.sent,
            m.kind,
            m.attachment.as_ref().map(|a| (&a.path, &a.thumbnail))
        );
    }
    for f in &s.account.facts {
        println!("  {} = {}", f.key, f.value);
    }
}

/// An archived `NSArray` of strings, as `attachmentIds` holds it.
fn id_list(ids: &[&str]) -> Vec<u8> {
    let mut objects = vec![
        Value::String("$null".into()),
        dict(vec![(
            "NS.objects",
            Value::Array((0..ids.len()).map(|i| uid(2 + i as u64)).collect()),
        )]),
    ];
    objects.extend(ids.iter().map(|i| Value::String((*i).into())));
    binary(dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$top", dict(vec![("root", uid(1))])),
        ("$objects", Value::Array(objects)),
    ]))
}

/// An archived string, as the newer stores' account values are.
fn archived(text: &str) -> Vec<u8> {
    binary(dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$top", dict(vec![("root", uid(1))])),
        (
            "$objects",
            Value::Array(vec![
                Value::String("$null".into()),
                Value::String(text.into()),
            ]),
        ),
    ]))
}

/// Signal 7.x on iOS 17 keeps its files in `model_TSAttachment` (`localRelativeFilePath` under
/// `Attachments/`), the message listing their ids in an archived array, and its account values as
/// archived strings and numbers.
#[test]
fn the_older_attachment_table_and_archived_account_values_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("signal.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE keyvalue (KEY TEXT NOT NULL, collection TEXT NOT NULL, VALUE BLOB NOT NULL);
         CREATE TABLE model_TSThread (id INTEGER PRIMARY KEY, recordType INTEGER, uniqueId TEXT, creationDate DOUBLE, isArchived INTEGER, shouldThreadBeVisible INTEGER, contactPhoneNumber TEXT, contactUUID TEXT, groupModel BLOB, name TEXT);
         CREATE TABLE model_TSInteraction (id INTEGER PRIMARY KEY, recordType INTEGER, uniqueId TEXT, uniqueThreadId TEXT, timestamp INTEGER, authorUUID TEXT, body TEXT, attachmentIds BLOB, wasRemotelyDeleted INTEGER);
         CREATE TABLE model_TSAttachment (id INTEGER PRIMARY KEY, uniqueId TEXT, contentType TEXT, byteCount INTEGER, sourceFilename TEXT, localRelativeFilePath TEXT, albumMessageId TEXT);
         INSERT INTO model_TSThread VALUES (2, 27, 'thread-a', 785000000.0, 0, 1, NULL, 'aaaaaaaa-0000-0000-0000-000000000000', NULL, NULL);
         INSERT INTO model_TSAttachment VALUES (1, 'A1', 'image/jpeg', 110052, 'x', '/677F/photo.jpg', NULL);
         INSERT INTO model_TSAttachment VALUES (2, 'A2', 'image/jpeg', 5, 'y', '/../etc/passwd', NULL);
         INSERT INTO model_TSAttachment VALUES (3, 'A3', 'image/png', 7, 'z', '/album/z.png', 'm3');",
    )
    .unwrap();
    con.execute(
        "INSERT INTO model_TSInteraction VALUES (1, 19, 'm1', 'thread-a', 1690494528645, 'aaaaaaaa-0000-0000-0000-000000000000', 'look', ?1, 0)",
        rusqlite::params![id_list(&["A1", "nope"])],
    )
    .unwrap();
    con.execute(
        "INSERT INTO model_TSInteraction VALUES (2, 21, 'm2', 'thread-a', 1690494528999, NULL, NULL, ?1, 0)",
        rusqlite::params![id_list(&["A2"])],
    )
    .unwrap();
    // No list: the album the attachment names.
    con.execute(
        "INSERT INTO model_TSInteraction VALUES (3, 21, 'm3', 'thread-a', 1690494529999, NULL, NULL, NULL, 0)",
        [],
    )
    .unwrap();
    con.execute(
        "INSERT INTO keyvalue VALUES ('TSStorageRegisteredUUIDKey', 'TSStorageUserAccountCollection', ?1)",
        rusqlite::params![archived("BBBBBBBB-CCCC-4DDD-8EEE-FFFFFFFFFFFF")],
    )
    .unwrap();
    drop(con);
    let db = Database::open(
        std::sync::Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let s = read(&db);
    // An archived string is the string, not the archive's bytes.
    assert_eq!(
        s.account.id.as_deref(),
        Some("BBBBBBBB-CCCC-4DDD-8EEE-FFFFFFFFFFFF")
    );
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(
        by("m1").attachment.as_ref().unwrap().path.as_deref(),
        Some("677F/photo.jpg")
    );
    assert_eq!(by("m1").kind, MessageKind::Image);
    // A path that leaves the folder names nothing.
    assert!(by("m2")
        .attachment
        .as_ref()
        .is_none_or(|a| a.path.is_none()));
    assert_eq!(
        by("m3").attachment.as_ref().unwrap().path.as_deref(),
        Some("album/z.png")
    );
}
