use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("org_T1");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

const URL: &str = "https://files.slack.com/files-pri/T1-F1/pic.jpg";

fn sql() -> String {
    let file = format!(
        r#"{{"text":"","files":[{{"id":"F1","name":"pic.jpg","mimetype":"image/jpeg","size":123,"url_private":"{URL}"}}]}}"#
    );
    format!(
        "CREATE TABLE users (id TEXT, name TEXT, profile_display_name TEXT, profile_real_name TEXT);
         CREATE TABLE userRole (user_id TEXT);
         CREATE TABLE conversation (conversation_id TEXT, name_or_user TEXT, type TEXT, is_open INTEGER);
         CREATE TABLE messages (_id INTEGER PRIMARY KEY, ts TEXT, channel_id TEXT, subtype TEXT, thread_ts TEXT, user_id TEXT, message_json TEXT);
         INSERT INTO users VALUES ('UME', 'me', '', 'The Owner'), ('UPEER', 'peer', '', 'Peer');
         INSERT INTO userRole VALUES ('UME');
         INSERT INTO conversation VALUES ('D1', 'UPEER', 'DM', 1), ('C1', 'general', 'PUBLIC', 1);
         INSERT INTO messages VALUES (1, '1714585296.093829', 'D1', NULL, NULL, 'UME', '{{\"text\":\"Hi there. :grinning:\",\"reactions\":[{{\"name\":\"+1\",\"users\":[\"UPEER\"],\"count\":1}}]}}');
         INSERT INTO messages VALUES (2, '1714585399.687469', 'D1', NULL, '1714585399.687469', 'UPEER', '{{\"text\":\"Hey. <@UME> tips?\"}}');
         INSERT INTO messages VALUES (3, '1714585500.000100', 'D1', NULL, '1714585399.687469', 'UME', '{{\"text\":\"Yes.\"}}');
         INSERT INTO messages VALUES (4, '1714595345.420069', 'D1', NULL, NULL, 'UME', '{file}');
         INSERT INTO messages VALUES (5, '1714584962.517619', 'C1', 'CHANNEL_JOIN', NULL, 'UME', '{{\"text\":\"<@UME> has joined the channel\"}}');
         INSERT INTO messages VALUES (6, '1714656608.009609', 'D1', 'HUDDLE_THREAD', NULL, 'USLACKBOT', '{{\"text\":\"\"}}');"
    )
}

#[test]
fn a_workspace_is_read_with_replies_reactions_notices_and_huddles() {
    assert_eq!(workspace_of("/x/databases/org_T02"), Some("org_T02"));
    assert!(is_database("/x/com.Slack/databases/org_T02"));
    assert!(!is_database("/x/com.Slack/databases/org_T02-wal"));
    let s = read(&open(&sql()), &[]);
    assert_eq!(s.account.name.as_deref(), Some("The Owner"));
    let direct = s.chats.iter().find(|c| c.key == "D1").unwrap();
    assert_eq!(direct.name.as_deref(), Some("Peer"));
    assert_eq!(direct.kind, ChatKind::Direct);
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(m("1714585296.093829").from_me);
    assert_eq!(
        m("1714585296.093829").sent.as_deref(),
        Some("2024-05-01 17:41:36")
    );
    assert_eq!(
        m("1714585296.093829").reactions.as_deref(),
        Some(":+1: Peer")
    );
    // A mention is a name; a reply carries the message the thread starts with.
    assert_eq!(
        m("1714585399.687469").text.as_deref(),
        Some("Hey. @The Owner tips?")
    );
    assert_eq!(
        m("1714585500.000100").quote.as_deref(),
        Some("Hey. @The Owner tips?")
    );
    assert_eq!(m("1714584962.517619").kind, MessageKind::System);
    assert_eq!(m("1714656608.009609").kind, MessageKind::Call);
    assert_eq!(s.contacts.len(), 1);
}

#[test]
fn a_picture_is_the_cache_file_named_by_the_hash_of_its_address() {
    let file = format!(
        "/c/cache/slack_image_cache/org_T1/{:x}.1",
        Sha256::digest(URL.as_bytes())
    );
    let s = read(&open(&sql()), &[file.clone(), "/c/x/journal".into()]);
    let m = s
        .messages
        .iter()
        .find(|m| m.kind == MessageKind::Image)
        .unwrap();
    let a = m.attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some(file.as_str()));
    assert_eq!((a.title.as_deref(), a.size), (Some("pic.jpg"), Some(123)));
    let s = read(&open(&sql()), &[]);
    assert!(s
        .messages
        .iter()
        .find(|m| m.kind == MessageKind::Image)
        .unwrap()
        .attachment
        .as_ref()
        .unwrap()
        .path
        .is_none());
}

#[test]
fn nothing_or_junk_never_panics() {
    assert!(read(&open("CREATE TABLE messages (ts TEXT);"), &[])
        .messages
        .is_empty());
    assert_eq!(when("not a time"), None);
}
