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
CREATE TABLE ZMANAGEDEVENTBASE (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZCHAT INTEGER, ZMESSAGEEXPIRATION INTEGER, ZCREATEDAT TIMESTAMP, ZCHATID VARCHAR, ZEVENTID VARCHAR, ZTYPE VARCHAR, ZACCOUNTID VARCHAR, ZACCOUNTID1 VARCHAR, ZCONTENT VARCHAR, ZMESSAGEID VARCHAR);
CREATE TABLE ZMANAGEDCHAT (Z_PK INTEGER PRIMARY KEY, ZISHIDDEN INTEGER, ZCREATEDAT TIMESTAMP, ZLASTACTIVITYDATE TIMESTAMP, ZOTHERACCOUNTID VARCHAR, ZOWNEDBYACCOUNTID VARCHAR, ZSERVERID VARCHAR, ZTYPE VARCHAR);
CREATE TABLE ZMANAGEDACCOUNT (Z_PK INTEGER PRIMARY KEY, ZACCT VARCHAR, ZDISPLAYNAME VARCHAR, ZSERVERID VARCHAR);
CREATE TABLE ZMANAGEDATTACHMENT (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZATTACHMENTID VARCHAR, ZTYPE VARCHAR, ZURL VARCHAR, ZREMOTEURL VARCHAR);
CREATE TABLE ZMANAGEDREACTION (Z_PK INTEGER PRIMARY KEY, ZCOUNT INTEGER, ZISME INTEGER, ZMESSAGE INTEGER, ZNAME VARCHAR);
INSERT INTO ZMANAGEDACCOUNT VALUES (1, 'official', 'Official', '900'), (2, 'friend_x', 'Friend X', '200');
INSERT INTO ZMANAGEDCHAT VALUES (1, 0, 700000000, 726000000, '200', '100', '239', NULL), (2, 0, 700000000, NULL, '900', '100', '555', 'channel');
INSERT INTO ZMANAGEDEVENTBASE VALUES (1, 5, 1, NULL, 700000000, '239', '1', 'chatCreated', NULL, NULL, NULL, NULL);
INSERT INTO ZMANAGEDEVENTBASE VALUES (2, 10, 1, NULL, 726000000.5, '239', '2', 'message', NULL, '100', '<p>Hello &amp; welcome. </p>', 'M1');
INSERT INTO ZMANAGEDEVENTBASE VALUES (3, 10, 1, NULL, 726000060, '239', '3', 'message', NULL, '200', '<p>Line one<br>Line two&nbsp;!</p>', 'M2');
INSERT INTO ZMANAGEDEVENTBASE VALUES (4, 10, 1, NULL, 726000120, '239', '4', 'message', NULL, '100', '<p></p>', 'M3');
INSERT INTO ZMANAGEDEVENTBASE VALUES (5, 6, 1, 7776000, 726000130, '239', '5', 'messageExpirationChanged', NULL, NULL, NULL, NULL);
INSERT INTO ZMANAGEDATTACHMENT VALUES (1, 4, 'A1', 'image', 'https://example.org/a.jpeg', NULL);
INSERT INTO ZMANAGEDREACTION VALUES (1, 1, 0, 2, '👍');
";

#[test]
fn a_conversation_is_read_with_its_pictures_reactions_and_events() {
    let files = vec!["/g/chat/v1/100/attachments/239/A1.jpeg".to_string()];
    let s = read(&open(STORE), Some("100"), &files);
    assert_eq!(s.account.id.as_deref(), Some("100"));
    assert_eq!(s.chats.len(), 2);
    assert_eq!(s.chats[0].name.as_deref(), Some("Friend X"));
    assert_eq!(s.chats[1].kind, ChatKind::Channel);
    assert_eq!(s.messages.len(), 5);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    // 726000000.5 s after 2001.
    assert_eq!(by("M1").sent.as_deref(), Some("2024-01-03 18:40:00"));
    assert_eq!(by("M1").text.as_deref(), Some("Hello & welcome."));
    assert!(by("M1").from_me);
    assert!(!by("M2").from_me);
    assert_eq!(by("M2").text.as_deref(), Some("Line one\nLine two !"));
    assert_eq!(by("M2").sender_name.as_deref(), Some("Friend X"));
    assert_eq!(by("M1").reactions.as_deref(), Some("👍 Friend X"));
    let pic = by("M3").attachment.as_ref().unwrap();
    assert_eq!(by("M3").kind, MessageKind::Image);
    assert!(by("M3").text.is_none());
    assert_eq!(pic.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(pic.url.as_deref(), Some("https://example.org/a.jpeg"));
    assert_eq!(
        s.account.facts[0].value,
        "1 of 1 with a file beside the store"
    );
    let notes: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::System)
        .collect();
    assert_eq!(notes.len(), 2);
    assert!(notes
        .iter()
        .any(|m| m.text.as_deref() == Some("messages expire after 7776000 s")));
}

#[test]
fn html_is_text_and_the_store_is_found_by_path() {
    assert_eq!(html_text("<p>a &lt;b&gt;</p><p>c</p>"), "a <b>\nc");
    assert_eq!(html_text("plain"), "plain");
    assert_eq!(
        html_text("<head><style>.x { color: red }</style></head><p>Hi</p>"),
        "Hi"
    );
    assert_eq!(html_text("<STYLE type=x>a</STYLE>b<script>c</script>"), "b");
    assert_eq!(html_text("<p>open"), "open");
    assert_eq!(html_text("a < b"), "a");
    let p = "/x/AppGroup/UUID/chat/v1/107/ChatModel.sqlite";
    assert!(is_database(p));
    assert!(!is_database("/x/AppGroup/UUID/other/ChatModel.sqlite"));
    assert_eq!(account_of(p), Some("107"));
    assert_eq!(folder_of(p), Some("/x/AppGroup/UUID/chat/v1/107"));
}

#[test]
fn junk_never_panics() {
    assert!(
        read(&open("CREATE TABLE ZMANAGEDEVENTBASE (a);"), None, &[])
            .messages
            .is_empty()
    );
    assert!(read(&open("CREATE TABLE other (a);"), None, &[])
        .chats
        .is_empty());
}

/// A real store (`FORENSICS_TRUTH_DB`: a `ChatModel.sqlite`, its `-wal` beside it).
#[test]
#[ignore]
fn real_truth_social_store() {
    let Ok(path) = std::env::var("FORENSICS_TRUTH_DB") else {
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
    let base = std::path::Path::new(&path)
        .parent()
        .unwrap()
        .join("attachments");
    let mut files: Vec<String> = Vec::new();
    for chat in std::fs::read_dir(&base).into_iter().flatten().flatten() {
        for f in std::fs::read_dir(chat.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            files.push(f.path().to_string_lossy().into_owned());
        }
    }
    let s = read(
        &Database::open(src, wal).unwrap(),
        account_of(&path),
        &files,
    );
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.reactions,
            m.attachment.as_ref().map(|a| &a.path)
        );
    }
}
