use std::sync::Arc;

use super::*;

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fb-msys.db");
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

const STORE: &str = "
CREATE TABLE _user_info (facebook_user_id TEXT);
CREATE TABLE contacts (id TEXT, name TEXT);
CREATE TABLE fb_transport_contacts (client_contact_pk INTEGER, server_contact_id TEXT);
CREATE TABLE threads (thread_key TEXT, thread_name TEXT, last_activity_timestamp_ms INTEGER);
CREATE TABLE thread_participant_detail (thread_key TEXT, contact_id TEXT, name TEXT);
CREATE TABLE client_messages (pk INTEGER PRIMARY KEY, thread_pk INTEGER, display_ts_ms INTEGER,
  sender_contact_pk INTEGER, text TEXT, message_content_type INTEGER);
CREATE TABLE client_attachments (message_pk INTEGER, filename TEXT, filesize INTEGER);
CREATE TABLE secure_messages (thread_key TEXT, timestamp_ms INTEGER, sender_id TEXT, text TEXT);
INSERT INTO _user_info VALUES ('100');
INSERT INTO contacts VALUES ('100', 'Moi'), ('200', 'Ada');
INSERT INTO fb_transport_contacts VALUES (1, '100'), (2, '200');
INSERT INTO threads VALUES ('7', NULL, 1700000100000);
INSERT INTO thread_participant_detail VALUES ('7', '100', 'Moi'), ('7', '200', 'Ada');
INSERT INTO client_messages VALUES (1, 7, 1700000000000, 2, 'Salut', 0);
INSERT INTO client_messages VALUES (2, 7, 1700000060000, 1, NULL, 2);
INSERT INTO client_attachments VALUES (2, 'photo.jpg', 4096);
INSERT INTO secure_messages VALUES ('S1', 1700000200000, '200', 'Secret');
";

#[test]
fn recognises_the_mailbox_files() {
    assert!(is_database(
        "/a/group.com.facebook.Messenger/lightspeed-userDatabases/100.db"
    ));
    assert!(is_database(
        "/a/com.facebook.Facebook/Documents/cask/100/FBMessagingMailboxCaskStore/1/fb-msys-100.db"
    ));
    assert!(!is_database("/a/lightspeed-userDatabases/100.db-wal"));
    // An encrypted mailbox is its own kind, never opened as SQLite.
    let enc = "/a/lightspeed-userDatabases/100000000000077.db.enc";
    assert!(!is_database(enc) && is_encrypted(enc));
    assert!(!is_encrypted(
        "/a/lightspeed-userDatabases/crypto_db_1.db.enc"
    ));
    let store = locked(enc);
    assert_eq!(store.account.id.as_deref(), Some("100000000000077"));
    assert!(store
        .account
        .facts
        .iter()
        .any(|f| f.key == "locked" && f.value == "messengerEncrypted"));
    // The application's other bases beside the mailbox.
    for other in [
        "crypto_db_100",
        "search_db_100",
        "reverb_db_100",
        "encrypted_backups_db_100",
    ] {
        assert!(!is_database(&format!(
            "/a/lightspeed-userDatabases/{other}.db"
        )));
    }
    assert!(!is_database("/a/Documents/other.db"));
}

#[test]
fn reads_conversations_and_messages() {
    let s = read(&database(STORE));
    assert_eq!(s.account.id.as_deref(), Some("100"));
    assert_eq!(s.contacts.len(), 2);
    let chat = s.chats.iter().find(|c| c.key == "7").unwrap();
    // Named by the other person.
    assert_eq!(chat.name.as_deref(), Some("Ada"));
    assert_eq!(s.messages.len(), 3);
    let hello = &s.messages[0];
    assert!(!hello.from_me);
    assert_eq!(hello.sender_name.as_deref(), Some("Ada"));
    assert_eq!(hello.text.as_deref(), Some("Salut"));
    assert_eq!(hello.sent.as_deref(), Some("2023-11-14 22:13:20"));
    let photo = &s.messages[1];
    assert!(photo.from_me);
    assert_eq!(photo.kind, MessageKind::Image);
    assert_eq!(photo.attachment.as_ref().unwrap().size, Some(4096));
    // The newest message of the conversation is not older than its thread's.
    assert_eq!(chat.last_message.as_deref(), Some("2023-11-14 22:15:00"));
}

#[test]
fn encrypted_conversations_are_read_too() {
    let s = read(&database(STORE));
    let secret = s.messages.iter().find(|m| m.chat == "S1").unwrap();
    assert_eq!(secret.text.as_deref(), Some("Secret"));
    assert_eq!(secret.sender_name.as_deref(), Some("Ada"));
    assert!(s.chats.iter().any(|c| c.key == "S1"));
}

#[test]
fn a_store_without_the_tables_gives_nothing() {
    let s = read(&database("CREATE TABLE x (a)"));
    assert!(s.messages.is_empty() && s.chats.is_empty());
}

#[test]
fn an_attachment_is_told_by_its_file() {
    assert_eq!(file_kind(Some("a.JPG"), None), MessageKind::Image);
    assert_eq!(
        file_kind(Some("report.pdf"), Some(2)),
        MessageKind::Document
    );
    assert_eq!(file_kind(Some("voice.m4a"), None), MessageKind::Audio);
    assert_eq!(file_kind(Some("clip.mp4"), None), MessageKind::Video);
    assert_eq!(file_kind(None, Some(2)), MessageKind::Image);
    // A dot in a picture's title is not an extension that wins over its type.
    assert_eq!(
        file_kind(Some("Photo 05.10.2024"), Some(2)),
        MessageKind::Image
    );
    assert_eq!(
        file_kind(Some("audioclip-1700000000000-3000.mp4"), None),
        MessageKind::Audio
    );
}

#[test]
fn each_copy_of_the_mailbox_says_whose_it_is() {
    let db = database(STORE);
    let copy = read_at(
        &db,
        "/a/com.facebook.Facebook/Documents/cask/100/FBMessagingMailboxCaskStore/1/fb-msys-100.db",
    );
    assert_eq!(copy.account.facts[0].value, "Facebook application's copy");
    let own = read_at(
        &db,
        "/a/group.com.facebook.Messenger/lightspeed-userDatabases/100.db",
    );
    assert_eq!(own.account.facts[0].value, "Messenger");
}

#[test]
fn damaged_mailboxes_never_panic() {
    let good = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.db");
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
                let _ = read(&db);
            }
        });
        assert!(r.is_ok(), "cut at {cut}");
    }
}

#[test]
fn the_newer_mailbox_keeps_its_messages_in_messages_attachments_and_participants() {
    let s = read(&database(
        "
CREATE TABLE _user_info (facebook_user_id TEXT);
CREATE TABLE contacts (id TEXT, name TEXT);
CREATE TABLE threads (thread_key TEXT, thread_name TEXT, last_activity_timestamp_ms INTEGER);
CREATE TABLE participants (thread_key TEXT, contact_id TEXT, is_admin INTEGER);
CREATE TABLE client_messages (pk INTEGER PRIMARY KEY, thread_pk INTEGER, display_ts_ms INTEGER,
  sender_contact_pk INTEGER, text TEXT, message_content_type INTEGER);
CREATE TABLE messages (thread_key TEXT, timestamp_ms INTEGER, message_id TEXT, text TEXT, sender_id TEXT,
  sticker_id TEXT, is_admin_message INTEGER, is_unsent INTEGER, reply_snippet TEXT, is_forwarded INTEGER);
CREATE TABLE attachments (thread_key TEXT, message_id TEXT, filename TEXT, filesize INTEGER, title_text TEXT,
  preview_url TEXT, playable_url TEXT, playable_url_mime_type TEXT, playable_duration_ms INTEGER);
INSERT INTO _user_info VALUES ('100');
INSERT INTO contacts VALUES ('100', 'Moi'), ('200', 'Ada');
INSERT INTO threads VALUES ('200', NULL, 1700000300000);
INSERT INTO participants VALUES ('200', '100', 0), ('200', '200', 1);
INSERT INTO messages VALUES ('200', 1700000100000, 'mid.2', 'Réponse', '100', NULL, 0, 0, 'Salut', 1);
INSERT INTO messages VALUES ('200', 1700000000000, 'mid.1', 'Salut', '200', NULL, 0, 0, NULL, 0);
INSERT INTO messages VALUES ('200', 1700000200000, 'mid.3', NULL, '200', NULL, 0, 0, NULL, 0);
INSERT INTO messages VALUES ('200', 1700000250000, 'mid.4', 'retiré', '200', NULL, 0, 1, NULL, 0);
INSERT INTO attachments VALUES ('200', 'mid.3', NULL, 0, NULL, 'https://x/p.jpg', 'https://x/v.mp4', 'video/mp4', 5000);
",
    ));
    assert_eq!(s.chats.len(), 1);
    let chat = &s.chats[0];
    assert_eq!(chat.name.as_deref(), Some("Ada"));
    assert!(chat.members.iter().any(|m| m.id == "200" && m.admin));
    assert_eq!(s.messages.len(), 4);
    // Oldest first, whatever the table's order.
    assert_eq!(s.messages[0].text.as_deref(), Some("Salut"));
    assert!(!s.messages[0].from_me);
    assert!(s.messages[1].from_me);
    assert_eq!(s.messages[1].quote.as_deref(), Some("Salut"));
    assert_eq!(s.messages[1].forwarded, Some(1));
    assert_eq!(s.messages[2].kind, MessageKind::Video);
    let a = s.messages[2].attachment.as_ref().unwrap();
    assert_eq!(a.duration_s, Some(5));
    assert_eq!(a.url.as_deref(), Some("https://x/v.mp4"));
    assert_eq!(s.messages[3].kind, MessageKind::Deleted);
    // One row number per message, none shared.
    let rows: std::collections::HashSet<_> = s.messages.iter().map(|m| m.row).collect();
    assert_eq!(rows.len(), 4);
}

#[test]
fn reactions_are_read_from_the_three_tables() {
    let s = read(&database(
        "
CREATE TABLE _user_info (facebook_user_id TEXT);
CREATE TABLE contacts (id TEXT, name TEXT);
CREATE TABLE fb_transport_contacts (client_contact_pk INTEGER, server_contact_id TEXT);
CREATE TABLE client_messages (pk INTEGER PRIMARY KEY, thread_pk INTEGER, display_ts_ms INTEGER,
  sender_contact_pk INTEGER, text TEXT, message_content_type INTEGER);
CREATE TABLE client_reactions (message_pk INTEGER, reactor_contact_pk INTEGER, reaction TEXT, authoritative_reaction TEXT);
CREATE TABLE messages (thread_key TEXT, timestamp_ms INTEGER, message_id TEXT, text TEXT, sender_id TEXT);
CREATE TABLE reactions (thread_key TEXT, message_id TEXT, actor_id TEXT, reaction TEXT);
CREATE TABLE secure_messages (thread_key TEXT, timestamp_ms INTEGER, message_id TEXT, sender_id TEXT, text TEXT);
CREATE TABLE secure_reactions (thread_key TEXT, message_id TEXT, actor_id TEXT, reaction TEXT);
INSERT INTO _user_info VALUES ('100');
INSERT INTO contacts VALUES ('100', 'Moi'), ('200', 'Ada');
INSERT INTO fb_transport_contacts VALUES (1, '100'), (2, '200');
INSERT INTO client_messages VALUES (1, 7, 1700000000000, 2, 'Ancien', 0);
INSERT INTO client_reactions VALUES (1, 1, '👍', '👍'), (1, 2, NULL, '👍');
INSERT INTO messages VALUES ('9', 1700000100000, 'mid.1', 'Récent', '200');
INSERT INTO reactions VALUES ('9', 'mid.1', '100', '❤️'), ('9', 'mid.1', '200', '😂'), ('8', 'mid.1', '100', '🔥');
INSERT INTO secure_messages VALUES ('S1', 1700000200000, 'mid.s', '200', 'Secret');
INSERT INTO secure_reactions VALUES ('S1', 'mid.s', '100', '👍');
",
    ));
    let by = |text: &str| {
        s.messages
            .iter()
            .find(|m| m.text.as_deref() == Some(text))
            .unwrap()
    };
    assert_eq!(by("Ancien").reactions.as_deref(), Some("👍 Moi, Ada"));
    // A reaction belongs to its own conversation's message.
    assert_eq!(by("Récent").reactions.as_deref(), Some("❤️ Moi; 😂 Ada"));
    assert_eq!(by("Secret").reactions.as_deref(), Some("👍 Moi"));
}

/// An iPhone's Messenger keeps the pictures it shows in `lightspeed-TAMStorage`: the mailbox's
/// `client_attachment_store_keys` names the file (`att.<hash>` the picture, `prev.<hash>` its
/// preview) of each content token.
#[test]
fn the_pictures_an_iphone_kept_are_found_by_their_content_tokens() {
    let db = database(
        "CREATE TABLE _user_info (facebook_user_id TEXT);
         CREATE TABLE client_messages (pk INTEGER PRIMARY KEY, thread_pk INTEGER, display_ts_ms INTEGER, sender_contact_pk INTEGER, text TEXT, message_content_type INTEGER);
         CREATE TABLE client_attachments (pk INTEGER, message_pk INTEGER, mime_type TEXT, filename TEXT, filesize INTEGER, content_token TEXT, preview_content_token TEXT);
         CREATE TABLE client_attachment_store_keys (attachment_pk INTEGER, content_token TEXT, persisted_path TEXT);
         INSERT INTO client_messages VALUES (1, 7, 1700000000000, 1, NULL, 2), (2, 7, 1700000060000, 1, NULL, 2), (3, 7, 1700000120000, 1, NULL, 2);
         INSERT INTO client_attachments VALUES (1, 1, 'image/jpeg', NULL, 100, 'A', 'B');
         INSERT INTO client_attachments VALUES (2, 2, 'image/jpeg', NULL, 100, 'C', 'D');
         INSERT INTO client_attachments VALUES (3, 3, 'image/jpeg', NULL, 100, 'E', 'F');
         INSERT INTO client_attachment_store_keys VALUES (1, 'A', 'media_bank/AdvancedCrypto/1/persistent/att.x.jpg');
         INSERT INTO client_attachment_store_keys VALUES (1, 'B', 'media_bank/AdvancedCrypto/1/persistent/prev.x.jpg');
         INSERT INTO client_attachment_store_keys VALUES (2, 'D', 'media_bank/AdvancedCrypto/1/persistent/prev.y.jpg');
         INSERT INTO client_attachment_store_keys VALUES (3, 'F', '../../etc/passwd');",
    );
    let folder = tam_storage(
        "/p/Shared/AppGroup/U/Library/Application Support/lightspeed-userDatabases/1.db",
    )
    .unwrap();
    assert_eq!(
        folder,
        "/p/Shared/AppGroup/U/Library/Application Support/lightspeed-TAMStorage"
    );
    let s = read_in(&db, Some(&folder));
    let by = |pk: i64| s.messages.iter().find(|m| m.row == pk).unwrap();
    let a = by(1).attachment.as_ref().unwrap();
    assert_eq!(by(1).kind, MessageKind::Image);
    assert_eq!(
        a.path.as_deref(),
        Some(format!("{folder}/media_bank/AdvancedCrypto/1/persistent/att.x.jpg").as_str())
    );
    assert_eq!(
        a.thumbnail.as_deref(),
        Some(format!("{folder}/media_bank/AdvancedCrypto/1/persistent/prev.x.jpg").as_str())
    );
    // Only the preview was kept: it is the picture the application has.
    let b = by(2).attachment.as_ref().unwrap();
    assert_eq!(
        b.path.as_deref(),
        Some(format!("{folder}/media_bank/AdvancedCrypto/1/persistent/prev.y.jpg").as_str())
    );
    assert!(b.thumbnail.is_none());
    assert_eq!(
        tam_storage("/Dump/data/data/com.facebook.orca/databases/msys_database_1").as_deref(),
        Some("/Dump/data/data/com.facebook.orca/files/bankAndEcho")
    );
    assert!(is_database(
        "/Dump/data/data/com.facebook.orca/databases/msys_database_100000000000321"
    ));
    assert!(!is_database(
        "/Dump/data/data/com.facebook.orca/databases/msys_database_100000000000321-wal"
    ));
    // A path that leaves the folder names nothing.
    assert!(by(3).attachment.as_ref().unwrap().path.is_none());
    // Without the folder (an Android store, a bare file) no file is claimed.
    let bare = read_in(&db, None);
    assert!(bare
        .messages
        .iter()
        .all(|m| m.attachment.as_ref().is_none_or(|a| a.path.is_none())));
}
