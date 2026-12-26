use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("direct.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

const SCHEMA: &str = "
CREATE TABLE messages(_id integer primary key autoincrement, user_id text, server_item_id text, client_item_id text, thread_id text, recipient_ids text, timestamp integer not null, message_type text not null, text text, message text not null);
CREATE TABLE threads(_id integer primary key autoincrement, user_id text, thread_id text, recipient_ids text, last_activity_time integer, is_permitted integer, thread_info text not null);
";

fn insert(id: i64, kind: &str, us: i64, body: &str) -> String {
    format!(
        "INSERT INTO messages (_id, user_id, thread_id, timestamp, message_type, message) VALUES ({id}, '111', 'T1', {us}, '{kind}', '{}');",
        body.replace('\'', "''")
    )
}

/// 2024-04-22 16:31:39 UTC.
const T0: i64 = 1_713_803_499_000_000;

fn store() -> Store {
    let info = r#"{"thread_title":"Ada","is_group":false,"inviter":{"pk":"111","username":"owner","full_name":"The Owner"},"recipients":[{"pk":"222","username":"ada_x","full_name":"Ada X"}]}"#;
    let sql = format!(
        "{SCHEMA} INSERT INTO threads (user_id, thread_id, last_activity_time, thread_info) VALUES ('111', 'T1', {t0}, '{info}');
         {a} {b} {c} {d} {e} {f}",
        t0 = T0 + 1_000_000,
        a = insert(1, "text", T0, r#"{"item_type":"text","item_id":"i1","user_id":"222","is_sent_by_viewer":false,"text":"I'll give it a go."}"#),
        b = insert(2, "text", T0 + 60_000_000, r#"{"item_type":"text","user_id":"111","is_sent_by_viewer":true,"text":"Video call time."}"#),
        c = insert(3, "video_call_event", T0 + 120_000_000, r#"{"item_type":"video_call_event","user_id":"111","is_sent_by_viewer":true,"video_call_event":{"action":"video_call_started","description":"You started a video chat"}}"#),
        d = insert(4, "link", T0 + 180_000_000, r#"{"item_type":"link","user_id":"222","link":{"text":"look","link_context":{"link_url":"https://example.org/x"}}}"#),
        e = insert(5, "action_log", T0 + 240_000_000, r#"{"item_type":"action_log","user_id":"222","action_log":{"description":"Ada X unsent a message"}}"#),
        f = insert(6, "reel_share", T0 + 300_000_000, r#"{"item_type":"reel_share","user_id":"222"}"#),
    );
    read(&open(&sql), &[])
}

#[test]
fn a_conversation_is_read_with_its_people_texts_calls_links_and_notices() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some("111"));
    assert_eq!(s.account.name.as_deref(), Some("The Owner"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Ada"));
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.contacts[0].push_name.as_deref(), Some("ada_x"));
    let m = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    // The microseconds are the sender's clock, in UTC.
    assert_eq!(m(1).sent.as_deref(), Some("2024-04-22 16:31:39"));
    assert!(!m(1).from_me);
    assert_eq!(m(1).sender_name.as_deref(), Some("Ada X"));
    assert_eq!(m(1).text.as_deref(), Some("I'll give it a go."));
    assert!(m(2).from_me && m(2).sender.is_none());
    assert_eq!(m(3).kind, MessageKind::Call);
    assert_eq!(m(3).text.as_deref(), Some("You started a video chat"));
    assert_eq!(m(4).kind, MessageKind::Link);
    assert_eq!(m(4).text.as_deref(), Some("look\nhttps://example.org/x"));
    assert_eq!(m(5).kind, MessageKind::System);
    assert_eq!(m(5).text.as_deref(), Some("Ada X unsent a message"));
    // A kind this does not decode is named, not dropped.
    assert_eq!(m(6).text.as_deref(), Some("[reel_share]"));
    assert_eq!(
        s.chats[0].last_message.as_deref(),
        Some("2024-04-22 16:36:39")
    );
}

#[test]
fn a_store_without_threads_or_with_junk_never_panics() {
    let s = read(
        &open(&format!(
            "{SCHEMA} {}",
            insert(1, "text", 5, "not json at all")
        )),
        &[],
    );
    assert!(s.messages.is_empty());
    let s = read(
        &open(&format!(
            "{SCHEMA} {}",
            insert(1, "text", i64::MAX, r#"{"item_type":"text","text":"x"}"#)
        )),
        &[],
    );
    assert_eq!(s.messages.len(), 1);
    assert!(s.chats.len() == 1 && s.chats[0].name.is_none());
}

/// A real store (`FORENSICS_INSTAGRAM_DB`: a `direct.db`, its `-wal` beside it): every message.
#[test]
#[ignore]
fn real_instagram_store() {
    let Ok(path) = std::env::var("FORENSICS_INSTAGRAM_DB") else {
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
    let dir = std::path::Path::new(&path)
        .parent()
        .and_then(|d| d.parent())
        .map(|d| d.join("cache/images"));
    let cache: Vec<String> = dir
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|d| {
            d.filter_map(|e| Some(e.ok()?.path().to_string_lossy().into_owned()))
                .collect()
        })
        .unwrap_or_default();
    let s = read(&Database::open(src, wal).unwrap(), &cache);
    println!("{:?}", s.account.facts);
    println!(
        "account {:?} {:?}: chats {} messages {}",
        s.account.id,
        s.account.name,
        s.chats.len(),
        s.messages.len()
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
                .map(|a| (&a.path, a.url.as_ref().map(|u| u.len())))
        );
    }
}

#[test]
fn a_picture_is_linked_by_the_hash_of_its_cache_key() {
    // `full_size_` + `QUJDRA==.2`: Java's `hashCode` of it, in hexadecimal.
    let url = "https://cdn.example.org/v/a_n.jpg?_nc_ht=x&ig_cache_key=QUJDRA%3D%3D.2&ig_cache_prefix=full_size_";
    assert_eq!(cache_name(url).as_deref(), Some("1370f13f.clean"));
    // Without the prefix, the key alone.
    let thumb = "https://cdn.example.org/v/s360/a_n.jpg?ig_cache_key=QUJDRA%3D%3D.2";
    assert_eq!(cache_name(thumb).as_deref(), Some("29d25bf1.clean"));
    assert_eq!(cache_name("https://cdn.example.org/a.jpg"), None);
    let body = format!(
        r#"{{"item_type":"media","user_id":"222","media":{{"image_versions2":{{"candidates":[{{"url":"{url}"}},{{"url":"{thumb}"}}]}}}}}}"#
    );
    let sql = format!(
        "{SCHEMA} INSERT INTO threads (user_id, thread_id, last_activity_time, thread_info) VALUES ('111', 'T1', {T0}, '{{}}'); {}",
        insert(1, "media", T0, &body)
    );
    let files = vec![
        "/app/cache/images/1370f13f.clean".to_string(),
        "/app/cache/images/0.clean".to_string(),
    ];
    let s = read(&open(&sql), &files);
    let a = s.messages[0].attachment.as_ref().unwrap();
    assert_eq!(s.messages[0].kind, MessageKind::Image);
    assert_eq!(a.path.as_deref(), Some("/app/cache/images/1370f13f.clean"));
    assert_eq!(a.url.as_deref(), Some(url));
    assert_eq!(
        s.account.facts[0].value,
        "1 of 1 with a file in the image cache"
    );
    // The file is not in the cache: the address stays, no path.
    let s = read(&open(&sql), &[]);
    assert!(s.messages[0].attachment.as_ref().unwrap().path.is_none());
}
