use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

const OWNER: &str = "120000003";
const PARTNER: &str = "90000001";
const GROUP: &str = "70000004";
const PIC: &str = "https://i.groupme.com/675x600.jpeg.0123456789abcdef0123456789abcdef";
const SENT: &str = "https://i.groupme.com/828x631.jpeg.fedcba9876543210fedcba9876543210";

fn database() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("groupme.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&format!(
        "CREATE TABLE groups (_id INTEGER PRIMARY KEY, group_id TEXT, name TEXT, creator_user_id TEXT, created_at INTEGER, is_hidden INTEGER, unread_count INTEGER);
         CREATE TABLE members (_id INTEGER PRIMARY KEY, group_id TEXT, user_id TEXT, nickname TEXT, user_real_name TEXT, role TEXT, state TEXT);
         CREATE TABLE relationships (_id INTEGER PRIMARY KEY, user_id TEXT, name TEXT, phone_number TEXT);
         CREATE TABLE chats (_id INTEGER PRIMARY KEY, user_id TEXT, read_receipt_message_id TEXT, read_receipt_timestamp INTEGER);
         CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id TEXT, message_id TEXT, created_at INTEGER, user_id TEXT, name TEXT, message_text TEXT, is_system INTEGER, favorited_by TEXT, photo_url TEXT, photo_uri TEXT, video_url TEXT, location_lat TEXT, location_lng TEXT, location_name TEXT, hidden INTEGER, reply_id TEXT, deleted_at INTEGER, system_event_type TEXT);
         INSERT INTO groups VALUES (1, '{GROUP}', 'Forensic Group', '90000002', 1635689977, 0, 0);
         INSERT INTO members VALUES (1, '{GROUP}', '90000002', 'Bob Durand', 'Bob Durand', 'admin,owner', NULL);
         INSERT INTO members VALUES (2, '{GROUP}', '{OWNER}', 'Chloe Petit', 'Chloe Petit', 'user', NULL);
         INSERT INTO relationships VALUES (1, '{PARTNER}', 'Alice Martin', '+1 555');
         INSERT INTO chats VALUES (1, '{PARTNER}', 'm2', 1709051700);
         INSERT INTO messages (_id, conversation_id, message_id, created_at, user_id, name, message_text, is_system, favorited_by) VALUES
           (1, '{PARTNER}', 'm1', 1709051642, '{OWNER}', 'Chloe Petit', 'Sup?!', 0, NULL),
           (2, '{PARTNER}', 'm2', 1709051700, '{PARTNER}', 'Alice Martin', 'What''s up?!', 0, '{OWNER}'),
           (3, '{GROUP}', 'g1', 1709051800, '90000002', 'Bob Durand', 'Hello group', 0, NULL),
           (4, '{GROUP}', 'g2', 1709051900, 'system', 'GroupMe', 'Bob Durand started a call', 1, NULL),
           (5, '{GROUP}', 'g3', 1709052000, '{OWNER}', 'Chloe Petit', 'This message was deleted', 0, NULL);
         UPDATE messages SET system_event_type = 'group.call.started' WHERE _id = 4;
         UPDATE messages SET deleted_at = 1709052100 WHERE _id = 5;
         INSERT INTO messages (_id, conversation_id, message_id, created_at, user_id, name, photo_url, photo_uri, reply_id) VALUES
           (6, '{PARTNER}', 'm3', 1709052200, '{PARTNER}', 'Alice Martin', '{PIC}', NULL, NULL),
           (7, '{PARTNER}', 'm4', 1709052300, '{OWNER}', 'Chloe Petit', '{SENT}', 'content://media/picker/0/x/1', 'm1');
         INSERT INTO messages (_id, conversation_id, message_id, created_at, user_id, name, location_lat, location_lng, location_name) VALUES
           (8, '{PARTNER}', 'm5', 1709052400, '{OWNER}', 'Chloe Petit', '47.2183715', '-1.5536215', 'Current location');"
    ))
    .unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn cache() -> Vec<String> {
    // The cache has the picture under its bare address and the sent one under `.large`.
    vec![
        format!("/c/{}0", java_hash(PIC)),
        format!("/c/{}0", java_hash(&format!("{SENT}.large"))),
        "/c/journal".to_string(),
    ]
}

fn store() -> Store {
    read(
        &Database::open(Arc::new(BytesSource::new(database())), None).unwrap(),
        &cache(),
    )
}

#[test]
fn the_cache_names_a_file_by_javas_hash_of_its_address() {
    assert_eq!(java_hash("hello"), 99_162_322);
    assert_eq!(java_hash(""), 0);
    // Java's own `hashCode` of an address of this form (the rule was checked on a public image's cache).
    assert_eq!(java_hash(PIC), 967_022_241);
    assert!(is_database(
        "/Dump/data/data/com.groupme.android/databases/groupme.db"
    ));
    assert!(!is_database(
        "/Dump/data/data/com.other/databases/groupme.db"
    ));
}

#[test]
fn the_owner_is_the_one_who_talks_in_every_direct_conversation() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some(OWNER));
    assert_eq!(s.account.name.as_deref(), Some("Chloe Petit"));
    let direct = s
        .chats
        .iter()
        .find(|c| c.key == format!("user-{PARTNER}"))
        .unwrap();
    assert_eq!(direct.kind, ChatKind::Direct);
    assert_eq!(direct.name.as_deref(), Some("Alice Martin"));
    let group = s
        .chats
        .iter()
        .find(|c| c.key == format!("group-{GROUP}"))
        .unwrap();
    assert_eq!(group.kind, ChatKind::Group);
    assert!(group.members.iter().any(|m| m.id == "90000002" && m.admin));
    assert!(s.contacts.iter().all(|c| c.id != OWNER));
}

#[test]
fn pictures_are_linked_to_their_files_deleted_messages_and_notices_kept() {
    let s = store();
    let by = |pk: i64| s.messages.iter().find(|m| m.row == pk).unwrap();
    // Received, in the cache under the bare address; the file is a path of the volume.
    let a = by(6).attachment.as_ref().unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some(format!("/c/{}0", java_hash(PIC)).as_str())
    );
    assert_eq!(a.url.as_deref(), Some(PIC));
    // Sent: what the conversation showed (`.large`) comes before the phone's own file.
    let b = by(7).attachment.as_ref().unwrap();
    assert_eq!(
        b.path.as_deref(),
        Some(format!("/c/{}0", java_hash(&format!("{SENT}.large"))).as_str())
    );
    assert_eq!(by(7).quote.as_deref(), Some("Chloe Petit: Sup?!"));
    assert_eq!(by(5).kind, MessageKind::Deleted);
    assert_eq!(by(5).text, None);
    assert_eq!(by(4).kind, MessageKind::Call);
    assert!(by(1).from_me && !by(2).from_me);
    assert_eq!(by(2).reactions.as_deref(), Some("❤️ Chloe Petit"));
    assert!(by(1).receipts.is_none());
    assert_eq!(by(8).kind, MessageKind::Location);
    assert_eq!(
        by(8).attachment.as_ref().unwrap().latitude,
        Some(47.2183715)
    );
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.clone())
    };
    assert_eq!(
        fact("attachments").as_deref(),
        Some("2 pictures, 2 found in the application's image cache")
    );
}

#[test]
fn a_read_mark_lands_on_the_message_it_names() {
    let mut s = store();
    // The chat says the partner read `m2`, which the partner wrote: a mark for what the owner sent only.
    assert!(s.messages.iter().all(|m| m.receipts.is_none()));
    s.messages.clear();
    let db = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("groupme.db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(&format!(
            "CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id TEXT, message_id TEXT, created_at INTEGER, user_id TEXT, name TEXT, message_text TEXT, is_system INTEGER);
             CREATE TABLE chats (_id INTEGER PRIMARY KEY, user_id TEXT, read_receipt_message_id TEXT, read_receipt_timestamp INTEGER);
             INSERT INTO chats VALUES (1, '{PARTNER}', 'm1', 1709051700);
             INSERT INTO messages VALUES (1, '{PARTNER}', 'm1', 1709051642, '{OWNER}', 'Liz', 'Hi', 0);
             INSERT INTO messages VALUES (2, '{PARTNER}', 'm2', 1709051660, '{PARTNER}', 'Pal', 'Yo', 0);"
        ))
        .unwrap();
        drop(con);
        Database::open(
            Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
            None,
        )
        .unwrap()
    };
    let s = read(&db, &[]);
    let sent = s.messages.iter().find(|m| m.row == 1).unwrap();
    assert!(sent.from_me);
    assert!(sent
        .receipts
        .as_deref()
        .unwrap()
        .starts_with("Pal: Read 2024-02-27 16:35:00"));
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
            let _ = read(&db, &cache());
        }
    }
}

/// A real store (`FORENSICS_GROUPME_ANDROID_DB`: a `groupme.db`; `FORENSICS_GROUPME_CACHE`: the
/// folder of the image cache): the counts, and the files each picture is linked to.
#[test]
#[ignore]
fn real_groupme_android_store() {
    let Ok(path) = std::env::var("FORENSICS_GROUPME_ANDROID_DB") else {
        return;
    };
    let db: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let cache: Vec<String> = std::env::var("FORENSICS_GROUPME_CACHE")
        .ok()
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let s = read(&Database::open(db, None).unwrap(), &cache);
    println!(
        "account {:?} {:?}: chats {} contacts {} messages {}",
        s.account.id,
        s.account.name,
        s.chats.len(),
        s.contacts.len(),
        s.messages.len()
    );
    for f in &s.account.facts {
        println!("  {} = {}", f.key, f.value);
    }
    for m in &s.messages {
        if let Some(a) = &m.attachment {
            println!(
                "{} {:?} {:?} file {:?} thumb {:?}",
                m.row,
                m.sent,
                m.kind,
                a.path
                    .as_deref()
                    .map(|p| p.rsplit('/').next().unwrap_or("")),
                a.thumbnail
                    .as_deref()
                    .map(|p| p.rsplit('/').next().unwrap_or(""))
            );
        }
    }
}
