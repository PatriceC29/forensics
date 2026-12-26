use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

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

const SQL: &str = "
CREATE TABLE contacts (serverId TEXT PRIMARY KEY, alias TEXT, type TEXT, info TEXT);
CREATE TABLE messages (id TEXT PRIMARY KEY, chatId TEXT, sender TEXT, receiver TEXT, content TEXT, createDate INTEGER, type TEXT, userTime INTEGER, status TEXT, isEdited INTEGER, metadata TEXT);
INSERT INTO contacts VALUES ('PEER', 'Peer', 'PERSON', NULL), ('ME', 'Owner', 'PERSON', NULL), ('G1', 'The Group', 'GROUP', '{\"members\":[\"ME\",\"PEER\"],\"admin\":\"ME\"}');
INSERT INTO messages VALUES ('m1', 'PEER', 'ME', 'PEER', 'You here?', 1704837027792, 'TEXT', 1704837027423, 'READ', 0, '{}');
INSERT INTO messages VALUES ('m2', 'PEER', 'PEER', 'ME', 'I am.', 1704837111837, 'TEXT', 1704837111412, 'READ', 0, '{}');
INSERT INTO messages VALUES ('m3', 'PEER', 'ME', 'PEER', 'And we can delete.', 1704839213370, 'QUOTE', 1704839213300, 'READ', 0, '{\"quote\":\"x\",\"author\":\"PEER\",\"messageId\":\"m2\"}');
INSERT INTO messages VALUES ('m4', 'PEER', 'PEER', 'ME', '', 1704839400000, 'MEDIA', 1704839399000, 'READ', 0, '{\"mediaFiles\":[{\"id\":\"IMG1\",\"name\":\"a.jpg\",\"mediaType\":\"IMAGE\"}]}');
INSERT INTO messages VALUES ('m5', 'PEER', 'ME', 'PEER', '', 1704839500000, 'MEDIA', 1704839499000, 'READ', 0, '{\"mediaFiles\":[{\"id\":\"IMG2\",\"name\":\"b.jpg\",\"mediaType\":\"IMAGE\"}],\"isContentExpired\":true}');
INSERT INTO messages VALUES ('m6', 'PEER', 'PEER', 'ME', 'Incoming video call', 1704840000000, 'CALL', NULL, 'READ', 0, '{\"isSuccessfull\":true,\"subtext\":\"1 min. 50 sec.\",\"callType\":\"VIDEO\"}');
INSERT INTO messages VALUES ('m7', 'PEER', 'ME', 'PEER', 'Outgoing call', 1704840100000, 'CALL', NULL, 'READ', 0, '{\"isSuccessfull\":false,\"subtext\":\"Canceled\",\"callType\":\"AUDIO\"}');
INSERT INTO messages VALUES ('m8', 'G1', 'PEER', 'ME', 'hello all', 1704850000000, 'TEXT', 1704850000000, 'READ', 1, '{}');
";

#[test]
fn people_groups_quotes_calls_and_the_owner_are_read() {
    let s = read(&open(SQL), &[]);
    assert_eq!(s.account.id.as_deref(), Some("ME"));
    assert_eq!(s.account.name.as_deref(), Some("Owner"));
    assert_eq!(s.contacts.len(), 1);
    let group = s.chats.iter().find(|c| c.key == "G1").unwrap();
    assert_eq!(group.kind, ChatKind::Group);
    assert_eq!(group.members.len(), 2);
    assert!(group
        .members
        .iter()
        .any(|m| m.admin && m.name.as_deref() == Some("Owner")));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(m("m1").from_me && !m("m2").from_me);
    // The sender's clock, not the arrival's.
    assert_eq!(m("m1").sent.as_deref(), Some("2024-01-09 21:50:27"));
    assert_eq!(m("m3").quote.as_deref(), Some("Peer: I am."));
    assert_eq!(m("m6").text.as_deref(), Some("call: video, 1 min. 50 sec."));
    assert_eq!(
        m("m7").text.as_deref(),
        Some("call: audio, Canceled (not answered)")
    );
    assert_eq!(m("m8").edits.as_deref(), Some("edited"));
}

#[test]
fn a_picture_is_the_cache_file_named_by_the_id_in_the_message() {
    let files = vec![
        "/d/Library/Caches/images/IMG1.jpg".to_string(),
        "/d/Library/Caches/images/thumb/IMG1.jpg".to_string(),
        "/d/Library/Caches/images/IMG9.jpg".to_string(),
    ];
    let s = read(&open(SQL), &files);
    let a = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("m4"))
        .unwrap()
        .attachment
        .clone()
        .unwrap();
    assert_eq!(a.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(a.thumbnail.as_deref(), Some(files[1].as_str()));
    assert_eq!(a.title.as_deref(), Some("a.jpg"));
    // A disappearing media left nothing.
    let b = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("m5"))
        .unwrap()
        .attachment
        .clone()
        .unwrap();
    assert!(b.path.is_none());
    assert_eq!(s.account.facts[0].value, "1 of 2 with a file in the cache");
}

#[test]
fn nothing_or_junk_never_panics() {
    assert!(read(&open("CREATE TABLE messages (id TEXT);"), &[])
        .messages
        .is_empty());
}
