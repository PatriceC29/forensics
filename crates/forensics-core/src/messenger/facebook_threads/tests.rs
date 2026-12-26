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

const OWNER: &str = r#"{"user_key":"FACEBOOK:200","name":"Owner Name"}"#;
const FRIEND: &str = r#"{"user_key":"FACEBOOK:100","name":"Friend Name"}"#;

fn store() -> Database {
    let att = r#"[{"fbid":"555","mime_type":"image/jpeg","filename":"image-555","file_size":1234,"urls":"{\"FULL_SCREEN\":\"{\\\"width\\\":4,\\\"src\\\":\\\"https://example.org/a.jpg\\\"}\"}"}]"#;
    let att2 = att.replace("555", "666");
    let shares = r#"[{"name":"Some Town","description":"Sharing for 60 minutes.","href":"https://l.facebook.com/l.php?u=https%3A%2F%2Fmaps.google.com%2Fmaps%3Fq%3D35.5%252C-78.25%26hl%3Den&h=x"}]"#;
    let call = r#"{"event":"one_on_one_call_ended","video":true,"call_duration":70}"#;
    let sql = format!(
        "CREATE TABLE messages (_id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, msg_id TEXT, thread_key TEXT, text TEXT, sender TEXT, timestamp_ms INTEGER, attachments TEXT, shares TEXT, msg_type INTEGER, generic_admin_message_extensible_data TEXT);
         CREATE TABLE thread_users (_id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, user_key TEXT, name TEXT, username TEXT);
         INSERT INTO thread_users VALUES (1, 'FACEBOOK:200', 'Owner Name', 'owner');
         INSERT INTO thread_users VALUES (2, 'FACEBOOK:100', 'Friend Name', NULL);
         INSERT INTO messages VALUES (1, 'T', 'ONE_TO_ONE:100:200', NULL, NULL, 0, NULL, NULL, -1, NULL);
         INSERT INTO messages VALUES (2, 'm1', 'ONE_TO_ONE:100:200', 'Hi there!', '{OWNER}', 1580583347000, NULL, NULL, 0, NULL);
         INSERT INTO messages VALUES (3, 'm2', 'ONE_TO_ONE:100:200', 'Hello', '{FRIEND}', 1580583424000, NULL, NULL, 0, NULL);
         INSERT INTO messages VALUES (4, 'm3', 'ONE_TO_ONE:100:200', 'You can now call each other', '{FRIEND}', 1580583425000, NULL, NULL, 8, NULL);
         INSERT INTO messages VALUES (5, 'm4', 'ONE_TO_ONE:100:200', NULL, '{FRIEND}', 1580583800000, '{att}', NULL, 0, NULL);
         INSERT INTO messages VALUES (6, 'm5', 'ONE_TO_ONE:100:200', NULL, '{OWNER}', 1580583900000, '{att2}', NULL, 0, NULL);
         INSERT INTO messages VALUES (7, 'm6', 'ONE_TO_ONE:100:200', NULL, '{OWNER}', 1580584000000, NULL, NULL, 9, '{call}');
         INSERT INTO messages VALUES (8, 'm7', 'ONE_TO_ONE:100:200', NULL, '{OWNER}', 1581271803000, NULL, '{shares}', 0, NULL);",
        shares = shares.replace('\'', "''"),
        att = att.replace('\'', "''"),
        att2 = att2.replace('\'', "''"),
        call = call.replace('\'', "''"),
    );
    open(&sql)
}

#[test]
fn a_conversation_is_read_with_pictures_calls_and_a_live_location() {
    let files = vec![
        "/m/Pictures/Messenger/received_555.jpeg".to_string(),
        "/m/Pictures/Messenger/received_999.jpeg".to_string(),
    ];
    let s = read(&store(), Some("200"), &files);
    assert_eq!(s.account.id.as_deref(), Some("200"));
    assert_eq!(s.account.name.as_deref(), Some("Owner Name"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Friend Name"));
    // The placeholder row is not a message.
    assert_eq!(s.messages.len(), 7);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(by("m1").from_me);
    assert_eq!(by("m1").sent.as_deref(), Some("2020-02-01 18:55:47"));
    assert!(!by("m2").from_me);
    assert_eq!(by("m2").sender_name.as_deref(), Some("Friend Name"));
    assert_eq!(by("m3").kind, MessageKind::System);
    let pic = by("m4").attachment.as_ref().unwrap();
    assert_eq!(by("m4").kind, MessageKind::Image);
    assert_eq!(pic.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(pic.url.as_deref(), Some("https://example.org/a.jpg"));
    assert_eq!(pic.size, Some(1234));
    // A picture whose file is not saved keeps its address, no path.
    assert!(by("m5").attachment.as_ref().unwrap().path.is_none());
    assert_eq!(by("m6").kind, MessageKind::Call);
    assert_eq!(by("m6").text.as_deref(), Some("call: video, 70 s"));
    assert_eq!(by("m7").kind, MessageKind::Location);
    assert_eq!(by("m7").text.as_deref(), Some("Sharing for 60 minutes."));
    let place = by("m7").attachment.as_ref().unwrap();
    assert_eq!(
        (place.latitude, place.longitude),
        (Some(35.5), Some(-78.25))
    );
    assert_eq!(
        s.account.facts[0].value,
        "1 of 2 with a file in Pictures/Messenger"
    );
    assert_eq!(s.contacts.len(), 1);
}

#[test]
fn the_account_is_named_by_the_other_databases() {
    let names: Vec<String> = ["a", "omnistore_100000000000654_v01.db", "x"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(owner_of(&names).as_deref(), Some("100000000000654"));
    let calls = vec!["call_logs_db_12345".to_string()];
    assert_eq!(owner_of(&calls).as_deref(), Some("12345"));
    assert_eq!(owner_of(&["contacts_db2".to_string()]), None);
    assert_eq!(owner_of(&["call_logs_db_12".to_string()]), None);
}

#[test]
fn the_store_is_found_by_path_and_junk_never_panics() {
    assert!(is_database(
        "/x/data/data/com.facebook.orca/databases/threads_db2"
    ));
    assert!(!is_database(
        "/x/data/data/com.facebook.orca/databases/msys_database_1"
    ));
    assert_eq!(map_point("https://x/?q=1"), None);
    assert_eq!(map_point("maps?q=95,0"), None);
    assert!(read(&open("CREATE TABLE messages (a);"), None, &[])
        .messages
        .is_empty());
    assert!(read(&open("CREATE TABLE other (a);"), None, &[])
        .chats
        .is_empty());
}

/// A real store (`FORENSICS_FBTHREADS_DB`: a `threads_db2`; `FORENSICS_FBTHREADS_FILES`: one path per line).
#[test]
#[ignore]
fn real_facebook_threads_store() {
    let Ok(path) = std::env::var("FORENSICS_FBTHREADS_DB") else {
        return;
    };
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let files: Vec<String> = std::env::var("FORENSICS_FBTHREADS_FILES")
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| t.lines().map(str::to_string).collect())
        .unwrap_or_default();
    let names: Vec<String> = std::path::Path::new(&path)
        .parent()
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|d| {
            d.filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
                .collect()
        })
        .unwrap_or_default();
    let s = read(
        &Database::open(src, None).unwrap(),
        owner_of(&names).as_deref(),
        &files,
    );
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment
                .as_ref()
                .map(|a| (&a.path, a.latitude, a.longitude))
        );
    }
}
