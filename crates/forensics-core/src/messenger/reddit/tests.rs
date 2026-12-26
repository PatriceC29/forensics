use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("matrix_session_x");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

fn sql() -> String {
    "CREATE TABLE event (roomId TEXT, eventId TEXT, type TEXT, content TEXT, stateKey TEXT, originServerTs INTEGER, sender TEXT, redacts TEXT, isEdit INTEGER);
     CREATE TABLE room_summary (roomId TEXT, displayName TEXT, name TEXT, isDirect INTEGER, directUserId TEXT, lastActivityTime INTEGER);
     CREATE TABLE users (userId TEXT, displayName TEXT);
     INSERT INTO users VALUES ('@a:r.com', 'Peer'), ('@b:r.com', 'Owner');
     INSERT INTO room_summary VALUES ('!r', 'Peer', NULL, 1, '@a:r.com', 1714255898817);
     INSERT INTO event VALUES ('!r', '$t', 'com.reddit.chat.type', '{\"participants\":[\"@a:r.com\",\"@b:r.com\"],\"type\":\"direct\"}', NULL, 1714254569000, '@a:r.com', NULL, 0);
     INSERT INTO event VALUES ('!r', '$1', 'm.room.message', '{\"body\":\"What is up?\",\"msgtype\":\"m.text\"}', NULL, 1714254574000, '@a:r.com', NULL, 0);
     INSERT INTO event VALUES ('!r', '$2', 'm.room.message', '{\"body\":\"Not much.\",\"msgtype\":\"m.text\"}', NULL, 1714254617000, '@b:r.com', NULL, 0);
     INSERT INTO event VALUES ('!r', '$3', 'm.room.message', '{\"body\":\"Yep.\",\"msgtype\":\"m.text\",\"m.relates_to\":{\"event_id\":\"$2\",\"rel_type\":\"m.thread\"}}', NULL, 1714254970000, '@a:r.com', NULL, 0);
     INSERT INTO event VALUES ('!r', '$4', 'm.room.message', '{\"body\":\"image_x.jpeg\",\"msgtype\":\"m.image\",\"url\":\"mxc://r.com/abc\",\"info\":{\"size\":103872.0,\"mimetype\":\"image/jpeg\"}}', NULL, 1714255448000, '@b:r.com', NULL, 0);
     INSERT INTO event VALUES ('!r', '$5', 'm.reaction', '{\"m.relates_to\":{\"event_id\":\"$2\",\"key\":\"laugh.gif\",\"rel_type\":\"m.annotation\"}}', NULL, 1714255960000, '@a:r.com', NULL, 0);
     INSERT INTO event VALUES ('!r', '$6', 'm.room.message', '{}', NULL, 1714255996000, '@a:r.com', NULL, 0);
     INSERT INTO event VALUES ('!r', '$7', 'm.room.redaction', '{}', NULL, 1714256185000, '@a:r.com', '$6', 0);"
        .to_string()
}

#[test]
fn a_room_is_read_with_threads_images_reactions_and_removed_messages() {
    let s = read(&open(&sql()));
    assert_eq!(s.account.id.as_deref(), Some("@b:r.com"));
    assert_eq!(s.account.name.as_deref(), Some("Owner"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Peer"));
    assert_eq!(s.messages.len(), 5);
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(!m("$1").from_me && m("$2").from_me);
    assert_eq!(m("$1").sent.as_deref(), Some("2024-04-27 21:49:34"));
    assert_eq!(m("$1").sender_name.as_deref(), Some("Peer"));
    assert_eq!(m("$3").quote.as_deref(), Some("Not much."));
    assert_eq!(m("$2").reactions.as_deref(), Some("laugh.gif Peer"));
    let a = m("$4").attachment.as_ref().unwrap();
    assert_eq!(m("$4").kind, MessageKind::Image);
    assert_eq!(
        (a.url.as_deref(), a.size),
        (Some("mxc://r.com/abc"), Some(103872))
    );
    // A removed message keeps its row and says when it went.
    assert_eq!(m("$6").kind, MessageKind::Deleted);
    assert_eq!(
        m("$6").receipts.as_deref(),
        Some("Removed 2024-04-27 22:16:25 UTC")
    );
}

#[test]
fn junk_never_panics() {
    assert!(read(&open("CREATE TABLE event (roomId TEXT);"))
        .messages
        .is_empty());
    assert!(is_database(
        "/x/com.reddit.frontpage/databases/matrix_session_ab12"
    ));
    assert!(!is_database(
        "/x/com.reddit.frontpage/databases/matrix_session_ab12-wal"
    ));
}
