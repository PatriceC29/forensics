use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("SkypeTeams.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

const SRC: &str = "https://us-api.asm.skype.com/v1/objects/0-eus-d1-aaa/views/imgo";

fn sql() -> String {
    format!(
        "CREATE TABLE User (mri TEXT, objectId TEXT, displayName TEXT, email TEXT);
         CREATE TABLE ChatConversation (conversationId TEXT, displayName TEXT);
         CREATE TABLE ThreadUser (conversationId TEXT, mri TEXT);
         CREATE TABLE Message (id INTEGER PRIMARY KEY, messageId INTEGER, conversationId TEXT, tenantId TEXT, arrivalTime INTEGER, content TEXT, \"from\" TEXT, messageType TEXT, type TEXT, userDisplayName TEXT, myReaction TEXT, emotionCount TEXT, editTime TEXT, deleteTime INTEGER, isSoftDeleted INTEGER);
         INSERT INTO User VALUES ('8:live:.cid.me', 'T1', 'The Owner', 'o@example.org');
         INSERT INTO User VALUES ('8:live:.cid.peer', 'T2', 'Peer', NULL);
         INSERT INTO ThreadUser VALUES ('19:chat', '8:live:.cid.me'), ('19:chat', '8:live:.cid.peer');
         INSERT INTO Message VALUES (1, 100, '19:chat', 'T1', 1714405996865, '<p>Hey there!&nbsp;</p>', '8:live:.cid.me', 'RichText/Html', 'Message', 'The Owner', NULL, NULL, NULL, 0, 0);
         INSERT INTO Message VALUES (2, 100, '19:chat', 'T1', 1714405996865, '<p>Hey there!&nbsp;</p>', '8:live:.cid.me', 'RichText/Html', 'text', NULL, NULL, NULL, NULL, 0, 0);
         INSERT INTO Message VALUES (3, 200, '19:chat', 'T1', 1714406476043, '<div>Good.</div>', '8:live:.cid.peer', 'Text', 'Message', 'Peer', 'like', '{{\"messageId\":200,\"myEmotion\":\"like\",\"like\":1}}', NULL, 0, 0);
         INSERT INTO Message VALUES (4, 300, '19:chat', 'T1', 1714408028508, '<div><img src=\"{SRC}\" alt=\"Media\"></div>', '8:live:.cid.peer', 'RichText/Html', 'Message', 'Peer', NULL, NULL, NULL, 0, 0);
         INSERT INTO Message VALUES (5, 400, '19:chat', 'T1', 1714583953319, '', '8:live:.cid.me', 'RichText/Html', 'Message', 'The Owner', NULL, NULL, NULL, 1714583953319, 0);
         INSERT INTO Message VALUES (6, 500, '19:chat', 'T1', 1714405995913, '<addmember/>', '19:chat', 'ThreadActivity/AddMember', 'Message', NULL, NULL, NULL, NULL, 0, 0);
         INSERT INTO Message VALUES (7, 600, '19:calls', 'T1', 1714409772398, '<div>Call Logs for Call 96ec</div>', '8:live:.cid.me', 'Text', 'Message', NULL, NULL, NULL, NULL, 0, 0);"
    )
}

#[test]
fn a_chat_is_read_once_per_message_with_its_reaction_notice_call_and_deletion() {
    let s = read(&open(&sql()), &[]);
    assert_eq!(s.account.name.as_deref(), Some("The Owner"));
    assert_eq!(s.account.id.as_deref(), Some("8:live:.cid.me"));
    // The sent message is stored twice and shown once.
    assert_eq!(s.messages.len(), 6);
    let m = |id: i64| {
        s.messages
            .iter()
            .find(|m| m.id == Some(id.to_string()))
            .unwrap()
    };
    assert!(m(100).from_me);
    assert_eq!(m(100).text.as_deref(), Some("Hey there!"));
    assert_eq!(m(100).sent.as_deref(), Some("2024-04-29 15:53:16"));
    assert_eq!(m(200).reactions.as_deref(), Some("👍 me"));
    assert_eq!(m(200).sender_name.as_deref(), Some("Peer"));
    assert_eq!(m(400).kind, MessageKind::Deleted);
    assert!(m(400)
        .receipts
        .as_deref()
        .unwrap()
        .starts_with("Deleted 2024-05-01"));
    assert_eq!(m(500).kind, MessageKind::System);
    assert_eq!(m(600).kind, MessageKind::Call);
    // The people but the owner; a two-person chat is direct.
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(
        s.chats.iter().find(|c| c.key == "19:chat").unwrap().kind,
        ChatKind::Direct
    );
}

#[test]
fn a_picture_is_the_body_of_the_http_cache_entry_of_its_address() {
    let file = format!(
        "/c/cache/{}.1",
        crate::messenger::skype::http_cache_name(SRC)
    );
    let other = format!(
        "/c/cache/{}.0",
        crate::messenger::skype::http_cache_name(SRC)
    );
    let s = read(&open(&sql()), &[file.clone(), other]);
    let a = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("300"))
        .unwrap();
    assert_eq!(a.kind, MessageKind::Image);
    assert_eq!(
        a.attachment.as_ref().unwrap().path.as_deref(),
        Some(file.as_str())
    );
    assert_eq!(
        s.account.facts[0].value,
        "1 of 1 with a file in the HTTP cache"
    );
    let s = read(&open(&sql()), &[]);
    assert!(s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("300"))
        .unwrap()
        .attachment
        .as_ref()
        .unwrap()
        .path
        .is_none());
}

#[test]
fn nothing_or_junk_never_panics() {
    assert!(read(&open("CREATE TABLE Message (id INTEGER);"), &[])
        .messages
        .is_empty());
}
