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

const STORE: &str = r#"
CREATE TABLE marvin_stories (_id INTEGER PRIMARY KEY AUTOINCREMENT, story_id TEXT UNIQUE ON CONFLICT FAIL, story_date_created TEXT, story_date_updated TEXT, story_type TEXT, story_feed_types_blob TEXT, story_note TEXT, auth_story_shared INTEGER, story_audience TEXT, story_likes_blob TEXT, story_blob TEXT);
CREATE TABLE comments (_id INTEGER PRIMARY KEY AUTOINCREMENT, comment_id TEXT UNIQUE ON CONFLICT FAIL, comment_message TEXT, created_time INTEGER, comment_story_owner TEXT, comment_mentions TEXT, comment_user_blob TEXT);
CREATE TABLE table_person (_id INTEGER PRIMARY KEY AUTOINCREMENT, fullname TEXT, username TEXT, phones_list TEXT, emails_list TEXT, address_book_id INTEGER);
INSERT INTO marvin_stories VALUES (1, 's1', NULL, NULL, 'payment', '', 'x', 0, 'friends', '', '{"actor":{"username":"Other-One","display_name":"Other One"},"amount":"5.0","date_created":"2020-02-14T01:49:46","note":"For the thing.","status":"settled","target":{"type":"user","user":{"username":"Me-Here","display_name":"Me Here"}},"action":"pay"}');
INSERT INTO marvin_stories VALUES (2, 's2', NULL, NULL, 'payment', '', 'x', 0, 'private', '', '{"actor":{"username":"Me-Here","display_name":"Me Here"},"amount":"3.25","date_created":"2019-11-04T20:01:07","note":"","status":"settled","target":{"type":"user","user":{"username":"Other-One","display_name":"Other One"}},"action":"charge"}');
INSERT INTO comments VALUES (1, 'c1', 'Thank you. ', '2020-02-14T01:50:48.276000', 's1', '[]', '{"username":"Me-Here","display_name":"Me Here"}');
INSERT INTO comments VALUES (2, 'c2', 'No kidding!', '2019-11-06T00:55:04.240000', 's2', '[]', '{"username":"Other-One","display_name":"Other One"}');
INSERT INTO comments VALUES (3, 'c3', 'orphan', '2019-11-06T00:55:04.240000', 'unknown', '[]', '{}');
INSERT INTO table_person VALUES (1, 'Other One', 'Other-One', NULL, NULL, 0);
INSERT INTO table_person VALUES (2, 'Phone Only', NULL, '5550001', NULL, 9);
"#;

const PREFS: &str = r#"<map><string name="username">Me-Here</string>
<string name="full_name">Me Here</string><string name="user_email">me@example.org</string></map>"#;

#[test]
fn payments_and_their_comments_are_read_as_one_conversation() {
    let s = read(&open(STORE), owner_of(PREFS));
    assert_eq!(s.account.id.as_deref(), Some("Me-Here"));
    assert_eq!(s.account.name.as_deref(), Some("Me Here"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].key, "Other-One");
    assert_eq!(s.chats[0].name.as_deref(), Some("Other One"));
    // The orphan comment names no story: it is not shown.
    assert_eq!(s.messages.len(), 4);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(!by("s1").from_me);
    assert_eq!(by("s1").sent.as_deref(), Some("2020-02-14 01:49:46"));
    assert_eq!(
        by("s1").text.as_deref(),
        Some("received payment $5.00 (settled, friends)\nFor the thing.")
    );
    assert!(by("s2").from_me);
    assert_eq!(
        by("s2").text.as_deref(),
        Some("requested $3.25 (settled, private)")
    );
    assert!(by("c1").from_me);
    assert_eq!(by("c1").text.as_deref(), Some("Thank you."));
    assert_eq!(by("c1").sent.as_deref(), Some("2020-02-14 01:50:48"));
    assert!(!by("c2").from_me);
    assert_eq!(by("c2").sender_name.as_deref(), Some("Other One"));
    assert_eq!(s.contacts.len(), 2);
    assert!(s
        .contacts
        .iter()
        .any(|c| c.id == "5550001" && c.address_book));
}

#[test]
fn the_store_is_found_by_path_and_junk_never_panics() {
    let p = "/x/data/data/com.venmo/databases/venmo.sqlite";
    assert!(is_database(p));
    assert!(!is_database("/x/com.venmo/databases/tracking"));
    assert_eq!(
        preferences_path(p).as_deref(),
        Some("/x/data/data/com.venmo/shared_prefs/Venmo.xml")
    );
    assert_eq!(
        utc_of("2020-02-14T01:49:46.000Z").as_deref(),
        Some("2020-02-14 01:49:46")
    );
    assert_eq!(utc_of("nonsense, really nonsense"), None);
    assert_eq!(utc_of("x"), None);
    assert!(read(
        &open("CREATE TABLE marvin_stories (a);"),
        Default::default()
    )
    .messages
    .is_empty());
    assert!(read(
        &open("CREATE TABLE marvin_stories (_id INTEGER PRIMARY KEY, story_blob TEXT); INSERT INTO marvin_stories VALUES (1, '[1,2');"),
        Default::default()
    )
    .messages
    .is_empty());
}

/// A real store (`FORENSICS_VENMO_DB`: a `venmo.sqlite`, the preferences under `../shared_prefs/`).
#[test]
#[ignore]
fn real_venmo_store() {
    let Ok(path) = std::env::var("FORENSICS_VENMO_DB") else {
        return;
    };
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let owner = preferences_path(&path)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|p| owner_of(&p))
        .unwrap_or_default();
    let s = read(&Database::open(src, None).unwrap(), owner);
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.chat,
            m.text
        );
    }
}
