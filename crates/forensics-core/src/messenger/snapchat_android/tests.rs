use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str, blobs: &[(i64, Vec<u8>)]) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    for (id, content) in blobs {
        con.execute(
            "UPDATE Message SET content = ?1 WHERE _id = ?2",
            rusqlite::params![content, id],
        )
        .unwrap();
    }
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

/// A text message's FlatBuffers table as Snapchat 10 writes it: the words are the first field.
fn text_content(words: &str) -> Vec<u8> {
    let mut b: Vec<u8> = Vec::new();
    b.extend(16u32.to_le_bytes());
    // The vtable: size 12, table size 16, four fields (the words are at 12).
    for v in [12u16, 16, 12, 8, 0, 4] {
        b.extend(v.to_le_bytes());
    }
    // The table: the way back to the vtable, then four words.
    b.extend(12i32.to_le_bytes());
    b.extend(12u32.to_le_bytes());
    b.extend(12u32.to_le_bytes());
    // The field at +12 points 12 bytes on, to the string.
    b.extend(12u32.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b.extend((words.len() as u32).to_le_bytes());
    b.extend(words.as_bytes());
    b.push(0);
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    b
}

const STORE: &str = "
CREATE TABLE Friend (_id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, userId TEXT, displayName TEXT);
CREATE TABLE Feed (_id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, specifiedName TEXT, participantsSize INTEGER NOT NULL DEFAULT 1, friendRowId INTEGER, lastInteractionTimestamp INTEGER DEFAULT 0);
CREATE TABLE Message (_id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, feedRowId INTEGER, timestamp INTEGER NOT NULL, senderId INTEGER, type TEXT, content BLOB, preserved INTEGER NOT NULL DEFAULT 0, snapServerStatus TEXT);
INSERT INTO Friend VALUES (1, 'friend_one', 'uid-1', 'Friend One');
INSERT INTO Friend VALUES (2, 'owner_two', 'uid-2', 'Owner Two');
INSERT INTO Friend VALUES (3, 'team', 'uid-3', 'Team');
INSERT INTO Feed VALUES (1, 'friend_one~owner_two', NULL, 2, 1, 1581641986633);
INSERT INTO Feed VALUES (2, 'team~owner_two', NULL, 2, 3, 0);
INSERT INTO Message (_id, key, feedRowId, timestamp, senderId, type) VALUES (1, 'k1', 1, 1581641851062, 1, 'text');
INSERT INTO Message (_id, key, feedRowId, timestamp, senderId, type) VALUES (2, 'k2', 1, 1581641885234, 2, 'text');
INSERT INTO Message (_id, key, feedRowId, timestamp, senderId, type) VALUES (3, 'k3', 1, 1581641986633, 1, 'media_v4');
INSERT INTO Message (_id, key, feedRowId, timestamp, senderId, type, snapServerStatus) VALUES (4, 'k4', 2, 1581703419019, 3, 'snap', 'DELIVERED');
INSERT INTO Message (_id, key, feedRowId, timestamp, senderId, type) VALUES (5, 'k5', 1, 1581641986999, 1, 'text');
";

#[test]
fn the_words_are_found_by_the_tables_own_offsets() {
    assert_eq!(
        first_string(&text_content("Got it. Nice!")).as_deref(),
        Some("Got it. Nice!")
    );
    assert_eq!(first_string(&text_content("é ü")).as_deref(), Some("é ü"));
    assert_eq!(first_string(&[]), None);
    assert_eq!(first_string(&[0xff; 64]), None);
    // A string whose zero is missing, or whose length overruns, is not one.
    let mut b = text_content("abc");
    let n = b.len();
    b.truncate(n - 4);
    assert_eq!(first_string(&b), None);
}

#[test]
fn a_store_is_read_with_its_people_and_snaps() {
    let s = read(&open(
        STORE,
        &[
            (1, text_content("Got it.")),
            (2, text_content("Thanks.")),
            // Not a table at all.
            (5, vec![1, 2, 3]),
        ],
    ));
    assert_eq!(s.account.name.as_deref(), Some("Owner Two"));
    assert_eq!(s.account.id.as_deref(), Some("uid-2"));
    assert_eq!(s.chats.len(), 2);
    assert_eq!(s.chats[0].name.as_deref(), Some("Friend One"));
    assert_eq!(s.messages.len(), 5);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(by("k1").text.as_deref(), Some("Got it."));
    assert!(!by("k1").from_me);
    assert_eq!(by("k1").sender_name.as_deref(), Some("Friend One"));
    assert_eq!(by("k1").sent.as_deref(), Some("2020-02-14 00:57:31"));
    assert!(by("k2").from_me);
    assert_eq!(by("k3").kind, MessageKind::Image);
    assert_eq!(by("k4").text.as_deref(), Some("snap: delivered"));
    assert!(by("k5").text.is_none());
    assert!(s.account.facts[0].value.starts_with("1 texts"));
    assert_eq!(s.contacts.len(), 2);
}

#[test]
fn the_store_is_found_by_path_and_junk_never_panics() {
    assert!(is_database(
        "/x/data/data/com.snapchat.android/databases/main.db"
    ));
    assert!(!is_database(
        "/x/data/data/com.snapchat.android/databases/arroyo.db"
    ));
    assert!(read(&open("CREATE TABLE Message (a);", &[]))
        .messages
        .is_empty());
    assert!(read(&open("CREATE TABLE other (a);", &[])).chats.is_empty());
}

/// A real store (`FORENSICS_SNAPCHAT_ANDROID_DB`: a `main.db`, its `-wal` beside it).
#[test]
#[ignore]
fn real_snapchat_android_store() {
    let Ok(path) = std::env::var("FORENSICS_SNAPCHAT_ANDROID_DB") else {
        return;
    };
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
        "{path}-wal"
    )))
    .ok()
    .map(|w| Arc::new(w) as Arc<dyn crate::datasource::DataSource>);
    let s = read(&Database::open(src, wal).unwrap());
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.chat
        );
    }
}
