use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;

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

const SCHEMA: &str = "CREATE TABLE messagesTable (_id INTEGER PRIMARY KEY AUTOINCREMENT, body VARCHAR, partner_jid VARCHAR, was_me INT, read_state INT, uid VARCHAR, timestamp LONG, sys_msg VARCHAR, stat_msg VARCHAR, stat_user_jid VARCHAR, content_id VARCHAR, app_id VARCHAR, friend_attr_id INT);
    CREATE TABLE KikFriendAttributionTableName (_id INTEGER PRIMARY KEY AUTOINCREMENT, referrer_jid VARCHAR, body VARCHAR);
    CREATE TABLE KIKContentTable (_id INTEGER PRIMARY KEY AUTOINCREMENT, content_id VARCHAR, content_type INT, content_name VARCHAR, content_string VARCHAR);
    CREATE TABLE KIKcontactsTable (_id INTEGER PRIMARY KEY AUTOINCREMENT, jid VARCHAR, display_name VARCHAR, local_name VARCHAR, user_name VARCHAR, in_roster INT, is_group INT);";

fn store(files: &[String]) -> Store {
    let sql = format!(
        "{SCHEMA}
         INSERT INTO KIKcontactsTable (jid, display_name, user_name, in_roster, is_group) VALUES
           ('me_abc@talk.kik.com', 'Me', 'me', 0, 0), ('pal_xyz@talk.kik.com', 'A Pal', 'pal', 1, 0),
           ('g1_xyz@groups.kik.com', 'The group', NULL, 0, 1);
         INSERT INTO KIKContentTable (content_id, content_type, content_name, content_string) VALUES
           ('c1', 2, 'file-name', 'photo.jpg'), ('c1', 2, 'file-size', '56703'), ('c1', 2, 'layout', 'photo'),
           ('c1', 2, 'file-url', 'https://example.org/c1'), ('c2', 2, 'file-name', 'two.jpg');
         INSERT INTO messagesTable (body, partner_jid, was_me, read_state, uid, timestamp, content_id, app_id, sys_msg, stat_user_jid) VALUES
           ('Hello', 'pal_xyz@talk.kik.com', 1, 500, 'u1', 1713874631000, NULL, NULL, NULL, NULL),
           ('Hi back', 'pal_xyz@talk.kik.com', 0, 500, 'u2', 1713874700000, NULL, NULL, NULL, NULL),
           (NULL, 'pal_xyz@talk.kik.com', 0, 500, 'u3', 1713874800000, 'c1', 'com.kik.ext.gallery', NULL, NULL),
           (NULL, 'pal_xyz@talk.kik.com', 1, 500, 'u4', 1713874900000, 'c2', 'com.kik.ext.gallery', NULL, NULL),
           ('in the group', 'g1_xyz@groups.kik.com', 0, 500, 'u5', 1713875000000, NULL, NULL, NULL, 'pal_xyz@talk.kik.com'),
           (NULL, 'g1_xyz@groups.kik.com', 0, 0, 'u6', 1713875100000, NULL, NULL, 'Pal joined', NULL);
         INSERT INTO KikFriendAttributionTableName (referrer_jid, body) VALUES ('pal_xyz@talk.kik.com', 'You started chatting with A Pal');
         INSERT INTO messagesTable (body, partner_jid, was_me, uid, timestamp, friend_attr_id) VALUES ('', 'pal_xyz@talk.kik.com', 0, 'u0', 1713874500000, 1);"
    );
    read(
        &open(&sql),
        (Some("me_abc@talk.kik.com".into()), Some("me".into())),
        files,
    )
}

#[test]
fn texts_pictures_groups_and_notices_are_read() {
    let s = store(&["/app/files/staging/large/c1.jpg".to_string()]);
    assert_eq!(s.account.id.as_deref(), Some("me_abc@talk.kik.com"));
    assert_eq!(s.account.name.as_deref(), Some("me"));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(m("u1").from_me);
    assert_eq!(m("u1").text.as_deref(), Some("Hello"));
    assert_eq!(m("u1").sent.as_deref(), Some("2024-04-23 12:17:11"));
    assert_eq!(m("u2").sender_name.as_deref(), Some("A Pal"));
    // A picture: the content's own properties, the file the application staged -- found by its identifier.
    assert_eq!(m("u3").kind, MessageKind::Image);
    let a = m("u3").attachment.as_ref().unwrap();
    assert_eq!(
        (a.title.as_deref(), a.size),
        (Some("photo.jpg"), Some(56703))
    );
    assert_eq!(a.path.as_deref(), Some("/app/files/staging/large/c1.jpg"));
    assert_eq!(a.url.as_deref(), Some("https://example.org/c1"));
    assert!(m("u4").attachment.as_ref().unwrap().path.is_none());
    assert_eq!(
        s.account.facts[1].value,
        "1 of 2 with a file the application staged"
    );
    // A group is named and its sender is the one the row names; a notice is a system message.
    let chat = |k: &str| s.chats.iter().find(|c| c.key == k).unwrap();
    assert_eq!(chat("g1_xyz@groups.kik.com").kind, ChatKind::Group);
    assert_eq!(
        chat("g1_xyz@groups.kik.com").name.as_deref(),
        Some("The group")
    );
    assert_eq!(m("u5").sender.as_deref(), Some("pal_xyz@talk.kik.com"));
    assert_eq!(m("u6").kind, MessageKind::System);
    assert_eq!(m("u6").text.as_deref(), Some("Pal joined"));
    // The message with no words of its own that opens a conversation says how it began.
    assert_eq!(m("u0").kind, MessageKind::System);
    assert_eq!(
        m("u0").text.as_deref(),
        Some("You started chatting with A Pal")
    );
    // The account itself is not one of its contacts.
    assert!(s.contacts.iter().all(|c| c.id != "me_abc@talk.kik.com"));
    assert_eq!(s.contacts.len(), 2);
}

#[test]
fn the_account_comes_from_the_preferences_and_the_stores_paths_are_known() {
    let prefs = r#"<map><string name="CredentialData.jid">me_abc@talk.kik.com/null</string>
        <string name="user_profile_username">me</string><string name="other">x</string></map>"#;
    assert_eq!(
        owner_of(prefs),
        (Some("me_abc@talk.kik.com".into()), Some("me".into()))
    );
    assert_eq!(owner_of("<map/>"), (None, None));
    let p = "/Dump/data/data/kik.android/databases/664bed2e.kikDatabase.db";
    assert!(is_database(p));
    assert!(!is_database(
        "/Dump/data/data/kik.android/databases/664bed2e.kikImageDatabase.db"
    ));
    assert_eq!(
        preferences_path(p).as_deref(),
        Some("/Dump/data/data/kik.android/shared_prefs/664bed2e.KikPreferences.xml")
    );
}

#[test]
fn damaged_stores_never_panic() {
    // No table at all, a message without a conversation, absurd times.
    assert!(read(&open("CREATE TABLE x (a INT);"), (None, None), &[])
        .messages
        .is_empty());
    let sql = format!(
        "{SCHEMA}
         INSERT INTO messagesTable (body, partner_jid, was_me, uid, timestamp) VALUES
           ('no partner', NULL, 1, 'a', 5), ('huge time', 'p@talk.kik.com', 0, 'b', 9223372036854775807),
           ('negative', 'p@talk.kik.com', 7, 'c', -4);"
    );
    let s = read(&open(&sql), (None, None), &[]);
    assert_eq!(s.messages.len(), 2);
}

/// Real Hickman Pixel: `FORENSICS_KIK_ANDROID_DB` = `<uuid>.kikDatabase.db`.
#[test]
#[ignore]
fn real_kik_android() {
    use crate::datasource::file_source::FileDataSource;
    let Ok(path) = std::env::var("FORENSICS_KIK_ANDROID_DB") else {
        return;
    };
    let wal = FileDataSource::open(std::path::Path::new(&format!("{path}-wal"))).ok();
    let db = Database::open(
        Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap()),
        wal.map(|w| Arc::new(w) as Arc<dyn crate::datasource::DataSource>),
    )
    .unwrap();
    let owner = preferences_path(&path)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| owner_of(&t))
        .unwrap_or_default();
    let s = read(&db, owner, &[]);
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for c in &s.chats {
        println!("chat {} {:?} {:?}", c.key, c.name, c.kind);
    }
    for m in &s.messages {
        println!(
            "{:?} me={} {:?} {:?} {:?}",
            m.sent,
            m.from_me,
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (&a.title, a.size))
        );
    }
}
