use std::sync::Arc;

use super::*;

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("messaging_core.sqlite3");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    Database::open(
        Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(path).unwrap(),
        )),
        None,
    )
    .unwrap()
}

const STORE: &str = r#"
CREATE TABLE users (users__user_id TEXT, users__display_name TEXT);
CREATE TABLE threads (threads__id TEXT);
CREATE TABLE messages (messages__id TEXT, messages__thread_id TEXT, messages__user_id TEXT, messages__user_type TEXT,
  messages__type TEXT, messages__content TEXT, messages__trasnlated_content TEXT,
  messages__created_at INTEGER, messages__updated_at INTEGER, messages__fetched_at INTEGER);
INSERT INTO users VALUES ('100000002', 'Moi'), ('777', 'Hôte');
INSERT INTO threads VALUES ('T1');
INSERT INTO messages VALUES ('m1', 'T1', '777', 'host', 'text', '{"body":"Bienvenue"}', '{"body":"Welcome"}',
  1700000000000, 0, 0);
INSERT INTO messages VALUES ('m2', 'T1', '100000002', 'guest', 'multipart',
  '{"sub_messages":[{"content":{"body":"Merci"}}]}', NULL, 1700000060, 0, 0);
INSERT INTO messages VALUES ('m3', 'T1', '777', 'host', 'image', '{"url":"x"}', NULL, 1700000120000, 0, 0);
"#;

#[test]
fn the_account_is_in_the_file_name() {
    assert_eq!(
        account_of("/x/Library/Application Support/user_100000002_guest_messaging_core.sqlite3"),
        Some(("100000002".into(), true))
    );
    assert_eq!(
        account_of("/x/user_100000001_messaging_core.sqlite3"),
        Some(("100000001".into(), false))
    );
    assert_eq!(account_of("/x/messaging_core.sqlite3"), None);
    assert_eq!(account_of("/x/user_ab_messaging_core.sqlite3"), None);
    assert!(is_database(
        "/private/var/mobile/Containers/Data/Application/com.airbnb.app/Library/Application Support/user_1_messaging_core.sqlite3"
    ));
    assert!(!is_database("/x/user_1_messaging_core.sqlite3"));
}

#[test]
fn reads_the_messages_of_a_thread() {
    let s = read(
        &database(STORE),
        "/a/com.airbnb.app/user_100000002_guest_messaging_core.sqlite3",
    );
    assert_eq!(s.account.id.as_deref(), Some("100000002"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Hôte"));
    assert_eq!(s.messages.len(), 3);
    let m = &s.messages[0];
    assert!(!m.from_me);
    assert_eq!(m.sender_name.as_deref(), Some("Hôte"));
    assert_eq!(m.text.as_deref(), Some("Bienvenue\n[Welcome]"));
    assert_eq!(m.sent.as_deref(), Some("2023-11-14 22:13:20"));
    // Seconds and milliseconds are both told.
    let reply = &s.messages[1];
    assert!(reply.from_me);
    assert_eq!(reply.text.as_deref(), Some("Merci"));
    assert_eq!(reply.sent.as_deref(), Some("2023-11-14 22:14:20"));
    // A message without words is still listed.
    assert_eq!(s.messages[2].text, None);
    assert_eq!(s.chats[0].last_message, s.messages[2].sent);
}

#[test]
fn a_store_without_the_tables_gives_nothing() {
    let s = read(
        &database("CREATE TABLE x (a)"),
        "/a/user_1_messaging_core.sqlite3",
    );
    assert!(s.messages.is_empty() && s.chats.is_empty());
}

#[test]
fn a_full_extractions_container_is_recognised_too() {
    assert!(is_database(
        "/private/var/mobile/Containers/Data/Application/1F2E3D4C-0000-0000-0000-000000000000/Library/Application Support/user_9_guest_messaging_core.sqlite3"
    ));
    assert!(!is_database(
        "/private/var/mobile/Containers/Data/Application/1F2E/Documents/user_9_messaging_core.sqlite3"
    ));
}

#[test]
fn damaged_stores_never_panic() {
    let good = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.sqlite3");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(STORE).unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    };
    for cut in (0..good.len()).step_by(131) {
        let mut bytes = good[..cut].to_vec();
        if let Some(b) = bytes.get_mut(cut / 2) {
            *b ^= 0x5A;
        }
        let r = std::panic::catch_unwind(|| {
            if let Ok(db) = Database::open(
                Arc::new(crate::datasource::memory::BytesSource::new(bytes)),
                None,
            ) {
                let _ = read(&db, "/a/com.airbnb.app/user_1_messaging_core.sqlite3");
            }
        });
        assert!(r.is_ok(), "cut at {cut}");
    }
}
