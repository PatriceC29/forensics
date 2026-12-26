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

const ME: &str = "u62c2a4b78c559523ed523eb8";
const PEER: &str = "u65c6317b25a81e382b4f1852";

fn sql() -> String {
    let image = r#"["{\"type\":\"image\",\"title\":\"pic.jpeg\",\"image_url\":\"https://cdn.example/i/1.jpeg\",\"file_size\":76778,\"mime_type\":\"image/jpeg\"}"]"#;
    format!(
        "CREATE TABLE users (id TEXT, extra_data TEXT);
         CREATE TABLE channels (cid TEXT, last_message_at INTEGER);
         CREATE TABLE members (channel_cid TEXT, user_id TEXT);
         CREATE TABLE reactions (message_id TEXT, type TEXT, user_id TEXT);
         CREATE TABLE messages (id TEXT, message_text TEXT, attachments TEXT, type TEXT, parent_id TEXT, quoted_message_id TEXT, created_at INTEGER, deleted_at INTEGER, user_id TEXT, channel_cid TEXT);
         INSERT INTO users VALUES ('{ME}', '{{\"nickname\":\"owner\",\"username\":\"owner_u\",\"image\":\"https://media.example/a.jpg\"}}');
         INSERT INTO users VALUES ('{PEER}', '{{\"nickname\":\"peer\",\"username\":\"peer_u\",\"image\":\"https://media.example/b.jpg\"}}');
         INSERT INTO channels VALUES ('messaging:!members-x', 1707659899);
         INSERT INTO members VALUES ('messaging:!members-x', '{ME}'), ('messaging:!members-x', '{PEER}');
         INSERT INTO messages VALUES ('m1', 'Hi there. Welcome!', '[]', 'regular', NULL, NULL, 1707489218, NULL, '{ME}', 'messaging:!members-x');
         INSERT INTO messages VALUES ('m2', 'Thanks for finding me.', '[]', 'regular', NULL, NULL, 1707489277, NULL, '{PEER}', 'messaging:!members-x');
         INSERT INTO messages VALUES ('m3', 'Agreed.', '[]', 'regular', NULL, 'm1', 1707490771, NULL, '{PEER}', 'messaging:!members-x');
         INSERT INTO messages VALUES ('m4', '', '{image}', 'regular', NULL, NULL, 1707492019, NULL, '{PEER}', 'messaging:!members-x');
         INSERT INTO messages VALUES ('m5', 'This message was deleted.', '[]', 'deleted', NULL, NULL, 1707660127, 1707660201, '{PEER}', 'messaging:!members-x');
         INSERT INTO reactions VALUES ('m2', '1140', '{ME}');",
        image = image.replace('\'', "''"),
    )
}

#[test]
fn the_account_is_in_the_file_name_and_the_conversation_is_read() {
    assert!(is_database(&format!("/c/Documents/db_{ME}.sqlite")));
    assert!(!is_database("/c/Documents/db_short.sqlite"));
    assert!(!is_database(&format!("/c/Library/db_{ME}.sqlite")));
    assert_eq!(
        account_of(&format!("/c/Documents/db_{ME}.sqlite")),
        Some(ME)
    );
    assert_eq!(container_of("/c/Documents/x"), Some("/c"));
    let s = read(&open(&sql()), Some(ME), &[]);
    assert_eq!(s.account.name.as_deref(), Some("owner"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("peer"));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(m("m1").from_me && !m("m2").from_me);
    assert_eq!(m("m1").sent.as_deref(), Some("2024-02-09 14:33:38"));
    assert_eq!(m("m2").reactions.as_deref(), Some("reaction 1140 me"));
    assert_eq!(m("m3").quote.as_deref(), Some("me: Hi there. Welcome!"));
    assert_eq!(m("m4").kind, MessageKind::Image);
    let a = m("m4").attachment.as_ref().unwrap();
    assert_eq!(
        (a.title.as_deref(), a.size),
        (Some("pic.jpeg"), Some(76778))
    );
    assert_eq!(a.url.as_deref(), Some("https://cdn.example/i/1.jpeg"));
    assert!(a.path.is_none());
    assert_eq!(m("m5").kind, MessageKind::Deleted);
    assert_eq!(
        m("m5").receipts.as_deref(),
        Some("Deleted 2024-02-11 14:03:21 UTC")
    );
    assert_eq!(s.contacts.len(), 1);
}

#[test]
fn a_persons_picture_is_the_cached_file_of_the_address_they_show() {
    let images = vec![
        (
            "https://media.example/b.jpg".to_string(),
            "/c/Library/Caches/libCachedImageData/x.jpg".to_string(),
        ),
        (
            "https://media.example/other.jpg".to_string(),
            "/c/y.jpg".to_string(),
        ),
    ];
    let s = read(&open(&sql()), Some(ME), &images);
    assert_eq!(s.pictures.len(), 1);
    assert_eq!(s.pictures[0].key, PEER);
    assert!(matches!(&s.pictures[0].source, PictureSource::Path(p) if p[0].ends_with("x.jpg")));
    assert!(read(&open("CREATE TABLE messages (id TEXT);"), None, &[])
        .messages
        .is_empty());
}
