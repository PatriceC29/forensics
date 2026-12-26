use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;

const ME: &str = "+10000000001";
const PEER: &str = "+10000000002";

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

fn store(files: &[String]) -> Store {
    let sql = format!(
        "CREATE TABLE Thread (threadKey TEXT, threadType INTEGER, groupName TEXT);
         CREATE TABLE ThreadParticipant (phoneNumberE164 TEXT, threadKey TEXT, threadType INTEGER);
         CREATE TABLE Participant (phoneNumberE164 TEXT, isBlocked INTEGER);
         CREATE TABLE Transcript (threadItemKey TEXT, threadItemType INTEGER, text TEXT, confidence REAL, status INTEGER);
         CREATE TABLE MMSAttachmentInfo (attachmentKey TEXT, mediaType INTEGER, threadItemKey TEXT, threadItemType INTEGER, attachmentInfoStatus INTEGER, attachmentSource INTEGER);
         CREATE TABLE ThreadItem (threadItemKey TEXT, sortID INTEGER, itemType TEXT, messageText TEXT, senderPhoneNumber TEXT, sendingState INTEGER, isDeleted INTEGER, duration REAL, timestamp REAL, threadKey TEXT);
         INSERT INTO Thread VALUES ('t.{PEER}', 1, NULL), ('c.AAA', 1, NULL), ('c.BBB', 1, NULL), ('t.+10000000003', 1, 'Team');
         INSERT INTO ThreadParticipant VALUES ('{PEER}', 'c.AAA', 1), ('{ME}', 'c.AAA', 1), ('{PEER}', 'c.BBB', 1);
         INSERT INTO Participant VALUES ('{PEER}', 0), ('{ME}', 0);
         INSERT INTO Transcript VALUES ('v1', 1, 'Call me back.', 0.9, 0);
         INSERT INTO MMSAttachmentInfo VALUES ('m2-1', 1, 'm2', 1, 0, 1), ('m3-1', 2, 'm3', 1, 0, 1);
         INSERT INTO ThreadItem VALUES
           ('m1', 1, 'SmsOut', 'Hello', '{ME}', 1, 0, 0.0, 1700000000.5, 't.{PEER}'),
           ('m2', 2, 'SmsIn', '', '{PEER}', NULL, 0, 0.0, 1700000060.0, 't.{PEER}'),
           ('m3', 3, 'SmsIn', 'a vcard', '{PEER}', NULL, 0, 0.0, 1700000070.0, 't.{PEER}'),
           ('c1', 4, 'OutgoingCall', NULL, '{ME}', NULL, 0, 115.0, 1700000120.0, 'c.AAA'),
           ('c2', 5, 'MissedCall', NULL, '{PEER}', NULL, 0, 6.0, 1700000180.0, 'c.BBB'),
           ('v1', 6, 'Voicemail', NULL, '{PEER}', NULL, 0, 18.0, 1700000240.0, 'c.BBB'),
           ('g1', 7, 'SmsIn', 'in a group', '+10000000003', NULL, 1, 0.0, 1700000300.0, 't.+10000000003');"
    );
    read(&open(&sql), files)
}

#[test]
fn texts_calls_voicemail_and_groups_are_read() {
    let s = store(&[]);
    assert_eq!(s.account.id.as_deref(), Some(ME));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(m("m1").text.as_deref(), Some("Hello"));
    assert!(m("m1").from_me);
    assert_eq!(m("m1").sent.as_deref(), Some("2023-11-14 22:13:20"));
    assert!(!m("g1").from_me);
    assert_eq!(m("g1").kind, MessageKind::Deleted);
    assert_eq!(m("c1").kind, MessageKind::Call);
    assert_eq!(m("c1").text.as_deref(), Some("call: outgoing, 115 s"));
    assert_eq!(m("c2").text.as_deref(), Some("call: missed, 6 s"));
    assert_eq!(
        m("v1").text.as_deref(),
        Some("voicemail, 18 s\nCall me back.")
    );
    // The call's conversation is the other participant's; a group is named.
    assert_eq!(m("c1").chat, PEER);
    assert_eq!(m("m1").chat, PEER);
    let chat = |k: &str| s.chats.iter().find(|c| c.key == k).unwrap();
    assert_eq!(chat("+10000000003").name.as_deref(), Some("Team"));
    assert_eq!(chat("+10000000003").kind, ChatKind::Group);
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.contacts[0].id, PEER);
}

#[test]
fn a_picture_is_the_cached_file_its_attachment_key_names_and_only_that() {
    let files = vec![
        "/c/Caches/acc/m2-1-large.jpeg".to_string(),
        "/c/Caches/acc/m2-1-original.jpeg".to_string(),
        // The right shape of name, another key: not this message's.
        "/c/Caches/acc/zz-1-original.jpeg".to_string(),
    ];
    let s = store(&files);
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(m("m2").kind, MessageKind::Image);
    assert_eq!(
        m("m2").attachment.as_ref().unwrap().path.as_deref(),
        Some("/c/Caches/acc/m2-1-original.jpeg")
    );
    // A media type that is not an image stays a document; no file, no link.
    assert_eq!(m("m3").kind, MessageKind::Document);
    assert!(m("m3").attachment.as_ref().unwrap().path.is_none());
    assert_eq!(
        s.account.facts[0].value,
        "1 of 2 with a file the application keeps in its cache"
    );
    // Without the large copy only: that one.
    let only_large = store(&["/c/Caches/acc/m2-1-large.jpeg".to_string()]);
    let a = only_large
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("m2"))
        .unwrap();
    assert_eq!(
        a.attachment.as_ref().unwrap().path.as_deref(),
        Some("/c/Caches/acc/m2-1-large.jpeg")
    );
}

#[test]
fn the_stores_paths_are_recognised_and_its_caches_found() {
    let p = "/x/AppGroup/ID/Library/Application Support/116/threadingStore.sqlite";
    assert!(is_database(p));
    assert!(!is_database("/x/threadingStore.sqlite"));
    assert_eq!(
        caches_folder(p).as_deref(),
        Some("/x/AppGroup/ID/Library/Caches/116")
    );
    assert!(caches_folder("threadingStore.sqlite").is_none());
}

#[test]
fn damaged_values_never_panic() {
    // Absurd times and missing columns are skipped, not fatal.
    let sql = "CREATE TABLE ThreadItem (threadItemKey TEXT, itemType TEXT, timestamp REAL, duration REAL, threadKey TEXT, senderPhoneNumber TEXT);
               INSERT INTO ThreadItem VALUES ('a', 'SmsIn', 1e300, -5.0, 't.+1', '+1'), ('b', 'Voicemail', NULL, 1e300, 'c.X', NULL), ('c', 'Weird', 9.0e15, 0.0, NULL, NULL);";
    let s = read(&open(sql), &[]);
    assert_eq!(s.messages.len(), 2);
    assert!(s.messages.iter().all(|m| m.sent.is_none()));
    assert!(read(&open("CREATE TABLE Other (x INTEGER);"), &[])
        .messages
        .is_empty());
}

/// Real Hickman iPhone: `FORENSICS_GVOICE_DB` = threadingStore.sqlite.
#[test]
#[ignore]
fn real_google_voice_ios() {
    use crate::datasource::file_source::FileDataSource;
    let Ok(path) = std::env::var("FORENSICS_GVOICE_DB") else {
        return;
    };
    let db = Database::open(
        Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap()),
        None,
    )
    .unwrap();
    let files: Vec<String> = caches_folder(&path)
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|it| {
            it.filter_map(Result::ok)
                .map(|e| e.path().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    let s = read(&db, &files);
    println!(
        "account {:?} {:?} chats {} contacts {}",
        s.account.id.is_some(),
        s.account.facts,
        s.chats.len(),
        s.contacts.len()
    );
    let mut kinds = std::collections::BTreeMap::new();
    for m in &s.messages {
        *kinds.entry(format!("{:?}", m.kind)).or_insert(0) += 1;
    }
    println!("{} messages {kinds:?}", s.messages.len());
    println!(
        "first {:?} last {:?}",
        s.messages.first().and_then(|m| m.sent.clone()),
        s.messages.last().and_then(|m| m.sent.clone())
    );
    for m in s.messages.iter().filter(|m| m.attachment.is_some()) {
        println!(
            "  {:?} {:?} {:?}",
            m.sent,
            m.kind,
            m.attachment.as_ref().and_then(|a| a.path.as_ref().map(|p| p
                .rsplit('/')
                .next()
                .unwrap()
                .to_string()))
        );
    }
}
