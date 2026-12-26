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

const STORE: &str = "
CREATE TABLE messages (_id integer primary key autoincrement, message_id integer unique, contact_value text not null, contact_type integer, contact_name text not null, message_direction integer, message_type integer, message_text text not null, read boolean, date numeric not null, state integer default 0, attach text default '', message_source integer default 0, all_emoji boolean);
CREATE TABLE contacts (_id integer primary key autoincrement, global_id numeric not null unique, contact_value text not null, contact_name text, contact_type numeric not null, avatar_initials text, avatar_color text);
INSERT INTO messages VALUES (1, 11, '+15550001', 2, '+1(555) 000-1', 1, 1, 'Hello there', 1, 1581192046000, 0, '', 0, 0);
INSERT INTO messages VALUES (2, 12, '+15550001', 2, '+1(555) 000-1', 2, 1, 'Hi back', 1, 1581192087000, 0, '', 0, 0);
INSERT INTO messages VALUES (3, 13, '+15550001', 2, '+1(555) 000-1', 2, 102, '0', 1, 1581192341146, 2, '', 0, 0);
INSERT INTO messages VALUES (4, 14, '+15550001', 2, '', 2, 201, '', 1, 1581192341155, 2, '', 0, 0);
INSERT INTO messages VALUES (5, 15, '+15550001', 2, '+1(555) 000-1', 2, 2, 'https://media.example.org/?h=abc', 1, 1581192625000, 0, '/storage/emulated/0/Pictures/Sent/IMG_1.jpg', 0, 0);
INSERT INTO messages VALUES (6, 16, '+15550001', 2, '+1(555) 000-1', 1, 2, 'https://media.example.org/?h=def', 1, 1581192556000, 0, '/storage/emulated/0/TextNow/TextNow Images/image-1.jpg', 0, 0);
INSERT INTO messages VALUES (7, 17, '+15550001', 2, '+1(555) 000-1', 1, 1, 'Missed call from +15550001', 1, 1581192502000, 0, '', 0, 0);
INSERT INTO contacts VALUES (1, 100, '+15550001', 'Some One', 2, 'SO', '#fff');
INSERT INTO contacts VALUES (2, 101, '+15550002', '555-000-2', 2, '', '#fff');
INSERT INTO contacts VALUES (3, 102, 'support@example.org', '', 3, '', '#fff');
";

const PREFS: &str = r#"<map><string name="userinfo_phone">5550009</string>
<string name="userinfo_username">someone</string><string name="userinfo_email">someone@example.org</string></map>"#;

#[test]
fn a_conversation_is_read_with_its_pictures_and_calls() {
    let s = read(&open(STORE), owner_of(PREFS));
    assert_eq!(s.account.id.as_deref(), Some("5550009"));
    assert_eq!(s.account.name.as_deref(), Some("someone"));
    assert_eq!(s.account.facts[0].value, "someone@example.org");
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Some One"));
    assert_eq!(s.messages.len(), 7);
    // In time order: the received text, the sent one, the call, its companion record, the missed call...
    let kinds: Vec<_> = s.messages.iter().map(|m| m.kind).collect();
    assert_eq!(kinds[0], MessageKind::Text);
    assert_eq!(s.messages[0].sent.as_deref(), Some("2020-02-08 20:00:46"));
    assert_eq!(s.messages[0].sender_name.as_deref(), Some("Some One"));
    assert!(s.messages[1].from_me);
    let call = s.messages.iter().find(|m| m.event == Some(102)).unwrap();
    assert_eq!(call.kind, MessageKind::Call);
    assert_eq!(call.text.as_deref(), Some("call: outgoing"));
    let other = s.messages.iter().find(|m| m.event == Some(201)).unwrap();
    assert_eq!(other.kind, MessageKind::System);
    assert_eq!(other.text.as_deref(), Some("type 201"));
    let missed = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("17"))
        .unwrap();
    assert_eq!(missed.text.as_deref(), Some("Missed call from +15550001"));
    let sent = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("15"))
        .unwrap();
    assert_eq!(sent.kind, MessageKind::Image);
    assert!(sent.text.is_none());
    let a = sent.attachment.as_ref().unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some("/storage/emulated/0/Pictures/Sent/IMG_1.jpg")
    );
    assert_eq!(a.title.as_deref(), Some("IMG_1.jpg"));
    assert_eq!(a.url.as_deref(), Some("https://media.example.org/?h=abc"));
    assert_eq!(
        s.account.facts[1].value,
        "2 of 2 with a file path the application keeps"
    );
}

#[test]
fn a_name_that_is_the_number_is_not_a_name() {
    assert!(is_the_number("555-000-2", "+15550002"));
    assert!(is_the_number("+1(555) 000-2", "+15550002"));
    assert!(!is_the_number("Some One", "+15550002"));
    let s = read(&open(STORE), Default::default());
    let c = s.contacts.iter().find(|c| c.id == "+15550002").unwrap();
    assert!(c.name.is_none() && c.phone.as_deref() == Some("+15550002"));
    let e = s
        .contacts
        .iter()
        .find(|c| c.id.starts_with("support"))
        .unwrap();
    assert!(e.phone.is_none());
}

#[test]
fn the_store_and_its_preferences_are_found_by_path() {
    let p = "/x/data/data/com.enflick.android.TextNow/databases/textnow_data.db";
    assert!(is_database(p));
    assert!(!is_database(
        "/x/com.enflick.android.TextNow/databases/ads.db"
    ));
    assert_eq!(
        preferences_path(p).as_deref(),
        Some("/x/data/data/com.enflick.android.TextNow/shared_prefs/com.enflick.android.TextNow_preferences.xml")
    );
}

#[test]
fn junk_never_panics() {
    assert!(read(
        &open("CREATE TABLE messages (_id integer);"),
        Default::default()
    )
    .messages
    .is_empty());
    assert!(read(&open("CREATE TABLE other (a);"), Default::default())
        .chats
        .is_empty());
}

/// A real store (`FORENSICS_TEXTNOW_DB`: a `textnow_data.db`, its `-wal` beside it and the preferences
/// under `../shared_prefs/`): every message.
#[test]
#[ignore]
fn real_textnow_store() {
    let Ok(path) = std::env::var("FORENSICS_TEXTNOW_DB") else {
        return;
    };
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
        "{path}-wal"
    )))
    .ok()
    .map(|w| Arc::new(w) as Arc<dyn crate::datasource::DataSource>);
    let owner = preferences_path(&path)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|p| owner_of(&p))
        .unwrap_or_default();
    let s = read(&Database::open(src, wal).unwrap(), owner);
    println!(
        "account {:?} {:?} {:?}: chats {} contacts {} messages {}",
        s.account.id,
        s.account.name,
        s.account.facts,
        s.chats.len(),
        s.contacts.len(),
        s.messages.len()
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (&a.path, &a.title))
        );
    }
}

#[test]
fn preferences_are_read_by_name() {
    let p = r#"<map><long name="n" value="12"/><string name="a">x &amp; y</string><string name="e" /><string name="z"></string></map>"#;
    assert_eq!(crate::messenger::pref_value(p, "n").as_deref(), Some("12"));
    assert_eq!(
        crate::messenger::pref_value(p, "a").as_deref(),
        Some("x & y")
    );
    assert_eq!(crate::messenger::pref_value(p, "e"), None);
    assert_eq!(crate::messenger::pref_value(p, "z"), None);
    assert_eq!(crate::messenger::pref_value(p, "missing"), None);
}
