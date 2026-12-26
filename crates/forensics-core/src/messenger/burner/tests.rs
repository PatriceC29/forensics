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

const MESSAGES: &str = "
CREATE TABLE DbConversation (id TEXT NOT NULL, burnerId TEXT NOT NULL, isGroup INTEGER NOT NULL, PRIMARY KEY (id, burnerId));
CREATE TABLE DbMessage (id TEXT PRIMARY KEY, burnerId TEXT, contactId TEXT, dateCreated INTEGER, direction TEXT, type TEXT, state TEXT, isRead INTEGER, mediaUrl TEXT, text TEXT);
INSERT INTO DbConversation VALUES ('+15550001', 'B1', 0);
INSERT INTO DbMessage VALUES ('a', 'B1', '+15550001', 1720378367249, 'Outbound', 'Text', NULL, 1, NULL, 'What is up?');
INSERT INTO DbMessage VALUES ('b', 'B1', '+15550001', 1720378461109, 'Inbound', 'Text', NULL, 1, NULL, 'Not too much.');
INSERT INTO DbMessage VALUES ('c', 'B1', '+15550001', 1720379724339, 'Outbound', 'Text', NULL, 1, 'https://example.org/mms/one.png', NULL);
INSERT INTO DbMessage VALUES ('d', 'B1', '+15550001', 1720380260673, 'Inbound', 'Text', NULL, 1, 'https://example.org/mms/two.jpg', NULL);
INSERT INTO DbMessage VALUES ('e', 'B1', '+15550001', 1720380621604, 'Outbound', 'Voice', 'CallCompleted', 1, NULL, NULL);
";

const BOOK: &str = "
CREATE TABLE ContactEntity (value TEXT, burnerIds TEXT, contactName TEXT, id TEXT, phoneNumber TEXT);
CREATE TABLE BurnerEntity (value TEXT, id TEXT, phoneNumber TEXT);
INSERT INTO ContactEntity VALUES ('{\"blocked\":false}', ',B1,', 'Some One', 'c1', '+15550001');
INSERT INTO BurnerEntity VALUES ('{}', 'B1', '+15550009');
";

#[test]
fn a_conversation_is_read_with_its_pictures_and_calls() {
    let cache = vec![
        format!(
            "/c/{}",
            crate::messenger::glide::cache_name("https://example.org/mms/one.png")
        ),
        "/c/0000.0".to_string(),
    ];
    let s = read(&open(MESSAGES), Some(&open(BOOK)), &cache);
    assert_eq!(s.account.id.as_deref(), Some("+15550009"));
    assert_eq!(s.chats[0].name.as_deref(), Some("Some One"));
    assert_eq!(s.messages.len(), 5);
    assert!(s.messages[0].from_me);
    assert_eq!(s.messages[0].sent.as_deref(), Some("2024-07-07 18:52:47"));
    assert_eq!(s.messages[1].sender_name.as_deref(), Some("Some One"));
    let a = s.messages[2].attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some(cache[0].as_str()));
    assert_eq!(a.title.as_deref(), Some("one.png"));
    // The file of the second picture is not in the cache: its address stays, no path.
    let b = s.messages[3].attachment.as_ref().unwrap();
    assert!(b.path.is_none() && b.url.is_some());
    assert_eq!(s.messages[4].kind, MessageKind::Call);
    assert_eq!(s.messages[4].text.as_deref(), Some("call: callcompleted"));
    assert_eq!(
        s.account.facts[0].value,
        "1 of 2 with a file in the image cache"
    );
}

#[test]
fn no_address_book_and_junk_never_panic() {
    let s = read(&open(MESSAGES), None, &[]);
    assert_eq!(s.chats[0].name, None);
    assert!(s.account.id.is_none());
    assert!(read(&open("CREATE TABLE DbMessage (id TEXT);"), None, &[])
        .messages
        .is_empty());
}
