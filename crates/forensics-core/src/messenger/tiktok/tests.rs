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

const IM: &str = "
CREATE TABLE msg (msg_uuid TEXT PRIMARY KEY, msg_server_id BIGINT, conversation_id TEXT, type INTEGER, deleted INTEGER, created_time INTEGER, sender BIGINT, content TEXT);
CREATE TABLE msg_property_new (msg_uuid TEXT, conversation_id TEXT, key TEXT, idempotent_id TEXT, sender INTEGER, deleted INTEGER);
CREATE TABLE conversation_list (conversation_id TEXT PRIMARY KEY, unread_count INTEGER);
INSERT INTO conversation_list VALUES ('0:1:222:111', 0);
INSERT INTO msg VALUES ('u1', 9001, '0:1:222:111', 7, 0, 1722101926029, 111, '{\"text\":\"Were you having a party?\",\"aweType\":700}');
INSERT INTO msg VALUES ('u2', 9002, '0:1:222:111', 7, 0, 1722102019216, 222, '{\"text\":\"Maybe.\"}');
INSERT INTO msg VALUES ('u3', 9003, '0:1:222:111', 7, 1, 1722103098776, 222, '{\"text\":\"Returning the favor.\"}');
INSERT INTO msg VALUES ('u4', 9004, '0:1:222:111', 15, 0, 1722011676729, 222, 'placeholder');
INSERT INTO msg_property_new VALUES ('u2', '0:1:222:111', 'e:❤️', '111', 111, 0);
INSERT INTO msg_property_new VALUES ('u2', '0:1:222:111', 'e:love', '111', 111, 0);
";

const CONTACTS: &str = "
CREATE TABLE IM_USER_BASE_INFO (UID INTEGER NOT NULL, NICK_NAME TEXT, UNIQUE_ID TEXT, PRIMARY KEY(UID));
INSERT INTO IM_USER_BASE_INFO VALUES ('111', 'Owner Nick', 'owner_user');
INSERT INTO IM_USER_BASE_INFO VALUES ('222', 'Peer Nick', 'peer_user');
INSERT INTO IM_USER_BASE_INFO VALUES ('333', 'Never Spoke', 'x');
";

#[test]
fn the_account_is_in_the_file_name_and_the_rows_are_read() {
    assert_eq!(
        account_of("/d/com.zhiliaoapp.musically/databases/7300000000000000723_im.db"),
        Some("7300000000000000723")
    );
    assert_eq!(account_of("/d/databases/abc_im.db"), None);
    assert!(is_database("/x/com.zhiliaoapp.musically/databases/1_im.db"));
    assert!(!is_database(
        "/x/com.zhiliaoapp.musically/databases/db_im_contact"
    ));
    let s = read(&open(IM), Some("111"), Some(&open(CONTACTS)));
    assert_eq!(s.account.name.as_deref(), Some("Owner Nick"));
    assert_eq!(s.chats[0].name.as_deref(), Some("Peer Nick"));
    assert_eq!(s.messages.len(), 4);
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(m("9001").from_me);
    assert_eq!(m("9001").sent.as_deref(), Some("2024-07-27 17:38:46"));
    assert_eq!(m("9002").sender_name.as_deref(), Some("Peer Nick"));
    // The emoji, not its name, said once; the owner's own.
    assert_eq!(m("9002").reactions.as_deref(), Some("❤️ me"));
    // A deleted message keeps its words; a placeholder is named, not read.
    assert_eq!(m("9003").kind, MessageKind::Deleted);
    assert_eq!(m("9003").text.as_deref(), Some("Returning the favor."));
    assert_eq!(m("9004").kind, MessageKind::Other(15));
    // Only the people who spoke are contacts.
    assert_eq!(s.contacts.len(), 1);
}

#[test]
fn a_store_without_its_people_or_with_junk_never_panics() {
    let s = read(&open(IM), None, None);
    assert!(s.account.name.is_none());
    assert_eq!(s.messages.len(), 4);
    assert!(read(&open("CREATE TABLE msg (x TEXT);"), None, None)
        .messages
        .is_empty());
}

const IOS: &str = "
CREATE TABLE TIMMessageORM (identifier TEXT PRIMARY KEY, serverMessageID INTEGER, belongingConversationIdentifier TEXT, sender INTEGER, serverCreatedAt REAL, content TEXT, type INTEGER, deleted INTEGER);
CREATE TABLE TIMMessageNewPropertyORM (belongingMessageID TEXT, propertyKey TEXT, sender INTEGER, needDelete INTEGER);
CREATE TABLE TIMConversationORM (identifier TEXT PRIMARY KEY, unreadCount INTEGER);
INSERT INTO TIMConversationORM VALUES ('0:1:111:222', 0);
INSERT INTO TIMMessageORM VALUES ('A', 9001, '0:1:111:222', 111, 1704904709.162, '{\"aweType\":0,\"text\":\"What is up?\"}', 7, 0);
INSERT INTO TIMMessageORM VALUES ('B', 9002, '0:1:111:222', 222, 1704904764.072, '{\"text\":\"Not much.\"}', 7, 0);
INSERT INTO TIMMessageORM VALUES ('C', 9003, '0:1:111:222', 222, 1704922655.258, '{\"text\":\"Here is your terrible message.\"}', 7, 1);
INSERT INTO TIMMessageNewPropertyORM VALUES ('A', 'e:love', 222, 0);
INSERT INTO TIMMessageNewPropertyORM VALUES ('A', 'e:❤️', 222, 0);
";

#[test]
fn an_iphones_store_is_the_same_conversation_in_other_columns() {
    assert!(is_ios_database(
        "/c/Library/Application Support/ChatFiles/111/db.sqlite"
    ));
    assert!(!is_ios_database(
        "/c/Library/Application Support/fts/111/db.sqlite"
    ));
    assert_eq!(
        ios_account_of("/c/Library/Application Support/ChatFiles/111/db.sqlite"),
        Some("111")
    );
    let s = read_ios(&open(IOS), Some("111"));
    assert_eq!(s.account.id.as_deref(), Some("111"));
    assert_eq!(s.messages.len(), 3);
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    // The server's time is in seconds, with a fraction.
    assert_eq!(m("9001").sent.as_deref(), Some("2024-01-10 16:38:29"));
    assert!(m("9001").from_me && !m("9002").from_me);
    assert_eq!(m("9001").reactions.as_deref(), Some("❤️ 222"));
    // A deleted message keeps its words here too.
    assert_eq!(m("9003").kind, MessageKind::Deleted);
    assert_eq!(
        m("9003").text.as_deref(),
        Some("Here is your terrible message.")
    );
    assert!(
        read_ios(&open("CREATE TABLE TIMMessageORM (identifier TEXT);"), None)
            .messages
            .is_empty()
    );
}

/// A real Android store (`FORENSICS_TIKTOK_DB`: a `<id>_im.db`; `FORENSICS_TIKTOK_CONTACTS`: the
/// `db_im_xx` folder's `db_im_contact`, optional).
#[test]
#[ignore]
fn real_tiktok_android_store() {
    let Ok(path) = std::env::var("FORENSICS_TIKTOK_DB") else {
        return;
    };
    let open_file = |p: &str| {
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(p))
            .ok()
            .and_then(|f| Database::open(std::sync::Arc::new(f), None).ok())
    };
    let db = open_file(&path).unwrap();
    let contacts = std::env::var("FORENSICS_TIKTOK_CONTACTS")
        .ok()
        .and_then(|p| open_file(&p));
    let account = std::path::Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix("_im.db"))
        .map(str::to_string);
    let s = read(&db, account.as_deref(), contacts.as_ref());
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?} {}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (&a.path, &a.url)),
            m.chat
        );
    }
}
