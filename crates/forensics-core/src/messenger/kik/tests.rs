use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

/// 2023-12-24 19:28:41 UTC, in Core Data seconds.
const T0: f64 = 725_138_921.101_172;

fn database() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kik.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    // Like the real store: `Z_PK` is the rowid.
    con.execute_batch(
        "CREATE TABLE ZKIKUSER (Z_PK INTEGER PRIMARY KEY, ZJID VARCHAR, ZUSERNAME VARCHAR, ZDISPLAYNAME VARCHAR);
         CREATE TABLE ZKIKCHAT (Z_PK INTEGER PRIMARY KEY, ZUSER INTEGER, ZLASTMESSAGE INTEGER, ZDATEUPDATED TIMESTAMP);
         CREATE TABLE ZKIKMESSAGE (Z_PK INTEGER PRIMARY KEY, ZTYPE INTEGER, ZSTATE INTEGER, ZUSER INTEGER, ZINITIATINGUSER INTEGER, ZTIMESTAMP TIMESTAMP, ZBODY VARCHAR, ZSTANZAID VARCHAR);
         CREATE TABLE ZKIKATTACHMENT (Z_PK INTEGER PRIMARY KEY, ZTYPE INTEGER, ZMESSAGE INTEGER, ZCONTENT BLOB);
         INSERT INTO ZKIKUSER VALUES (1, '@talk.kik.com', NULL, NULL);
         INSERT INTO ZKIKUSER VALUES (2, 'alice_abc@talk.kik.com', 'AliceMartin', 'Alice Martin');
         INSERT INTO ZKIKUSER VALUES (3, 'bob_def@talk.kik.com', 'bobdurand', 'Bob Durand');
         INSERT INTO ZKIKCHAT VALUES (1, 3, 15, 725140209.88);",
    )
    .unwrap();
    let msg = |pk: i64, kind: i64, at: f64, body: Option<&str>| {
        con.execute(
            "INSERT INTO ZKIKMESSAGE (Z_PK, ZTYPE, ZSTATE, ZUSER, ZTIMESTAMP, ZBODY) VALUES (?1, ?2, 94, 3, ?3, ?4)",
            rusqlite::params![pk, kind, at, body],
        )
        .unwrap();
    };
    msg(1, 2, T0, Some("Are you here?"));
    msg(2, 1, T0 + 104.0, Some("I am! This one looks basic."));
    msg(3, 1, T0 + 700.0, None);
    msg(4, 5, T0 + 800.0, Some("You are now chatting"));
    for i in 5..30 {
        msg(
            i,
            2,
            T0 + 1000.0 + i as f64,
            Some(&format!(
                "filler message number {i} with some text to fill the page"
            )),
        );
    }
    msg(
        30,
        1,
        T0 + 2000.0,
        Some("Here is your bad message. Please delete it."),
    );
    con.execute(
        "INSERT INTO ZKIKATTACHMENT VALUES (1, 6, 3, ?1)",
        [b"11111111-2222-4333-8444-555555555555".to_vec()],
    )
    .unwrap();
    // A name that tries to leave the folder is no file.
    con.execute(
        "INSERT INTO ZKIKATTACHMENT VALUES (2, 6, 2, ?1)",
        [b"../../etc/passwd".to_vec()],
    )
    .unwrap();
    // The user deletes the last message: SQLite leaves its cell in the page.
    con.execute("DELETE FROM ZKIKMESSAGE WHERE Z_PK = 30", [])
        .unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn store() -> Store {
    let db = Database::open(Arc::new(BytesSource::new(database())), None).unwrap();
    read(&db)
}

#[test]
fn the_account_the_person_and_the_messages_in_both_directions() {
    let s = store();
    assert_eq!(s.account.name.as_deref(), Some("Alice Martin"));
    assert_eq!(s.account.id.as_deref(), Some("alice_abc@talk.kik.com"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Bob Durand"));
    assert_eq!(s.chats[0].kind, ChatKind::Direct);
    let by = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    let first = by(1);
    assert!(first.from_me);
    assert_eq!(first.text.as_deref(), Some("Are you here?"));
    // 725138921 s after 2001-01-01: 2023-12-24 19:28:41 UTC (14:28 in New York).
    assert_eq!(first.sent.as_deref(), Some("2023-12-24 19:28:41"));
    let second = by(2);
    assert!(!second.from_me);
    assert_eq!(second.sender_name.as_deref(), Some("Bob Durand"));
    assert_eq!(by(4).kind, MessageKind::System);
    assert_eq!(by(4).event, Some(5));
    assert!(s
        .contacts
        .iter()
        .any(|c| c.push_name.as_deref() == Some("bobdurand")));
}

#[test]
fn a_picture_points_at_its_file_and_a_hostile_name_does_not() {
    let s = store();
    let pic = s.messages.iter().find(|m| m.row == 3).unwrap();
    assert_eq!(pic.kind, MessageKind::Image);
    assert_eq!(
        pic.attachment.as_ref().and_then(|a| a.path.as_deref()),
        Some("content_manager/data_cache/11111111-2222-4333-8444-555555555555")
    );
    // `../../etc/passwd` is no file name: the message keeps no attachment.
    assert!(s
        .messages
        .iter()
        .find(|m| m.row == 2)
        .unwrap()
        .attachment
        .is_none());
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "attachments")
        .unwrap();
    assert_eq!(fact.value, "1 of 2 linked to a message");
}

#[test]
fn a_message_the_user_deleted_comes_back_with_its_words() {
    let s = store();
    let gone: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .collect();
    assert_eq!(gone.len(), 1);
    assert_eq!(
        gone[0].text.as_deref(),
        Some("Here is your bad message. Please delete it.")
    );
    assert!(!gone[0].from_me);
    // The row's key was kept or made: never one a live message has.
    assert!(s.messages.iter().filter(|m| m.row == gone[0].row).count() == 1);
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "recoveredDeleted")
        .unwrap();
    assert_eq!(fact.value, "1");
}

#[test]
fn only_the_cores_private_store_is_kiks() {
    let p = "/private/var/mobile/Containers/Shared/AppGroup/800D/cores/private/e9de/kik.sqlite";
    assert!(is_database(p));
    assert!(!is_database("/x/kik.sqlite"));
    assert!(crate::messenger::locate(p).is_some_and(|l| l.app == APP));
    assert!(crate::messenger::Family::Messengers.apps().contains(&APP));
}

#[test]
fn the_files_of_the_application_are_told_apart() {
    let base = "/private/var/mobile/Containers/Shared/AppGroup/800D/cores/private/e9de";
    let category = |p: &str| crate::messenger::file_category(APP, &format!("{base}/{p}"));
    assert_eq!(category("kik.sqlite"), "database");
    assert_eq!(category("kik.sqlite-wal"), "database");
    assert_eq!(category("content_manager/data_cache/369c155a"), "media");
    assert_eq!(category("profpix/thumb_x@talk.kik.com"), "thumbnail");
    assert_eq!(category("attachments/369c155a"), "other");
}

#[test]
fn damaged_stores_never_panic() {
    let original = database();
    let mut seed = 0x0bad_cafe_1234_5678u64;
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

/// A real store (`FORENSICS_KIK_DB`: a `kik.sqlite`, its `-wal` beside it): the counts.
#[test]
#[ignore]
fn real_kik_store() {
    let Ok(path) = std::env::var("FORENSICS_KIK_DB") else {
        return;
    };
    let db: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = std::fs::read(format!("{path}-wal"))
        .ok()
        .map(|w| Arc::new(BytesSource::new(w)) as Arc<dyn crate::datasource::DataSource>);
    let s = read(&Database::open(db, wal).unwrap());
    eprintln!(
        "{} chats, {} messages ({} deleted), {} contacts; {:?} {:?}",
        s.chats.len(),
        s.messages.len(),
        s.messages
            .iter()
            .filter(|m| m.kind == MessageKind::Deleted)
            .count(),
        s.contacts.len(),
        s.account.id,
        s.account.facts
    );
    for m in &s.messages {
        eprintln!("{:?} {:?} {:?} {:?}", m.sent, m.from_me, m.kind, m.text);
    }
}
