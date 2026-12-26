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
CREATE TABLE messages (_id INTEGER PRIMARY KEY AUTOINCREMENT,view_type INTEGER NOT NULL,buid TEXT NOT NULL,alias TEXT,icon TEXT,author TEXT,author_alias TEXT,author_icon TEXT,imdata TEXT,last_message TEXT,timestamp INTEGER,message_index INTEGER,message_type INTEGER NOT NULL,message_state INTEGER NOT NULL,message_read INTEGER NOT NULL);
CREATE TABLE calls_only (_id INTEGER PRIMARY KEY AUTOINCREMENT,chat_type TEXT NOT NULL,call_type TEXT NOT NULL,buid TEXT NOT NULL,name TEXT NOT NULL,imdata TEXT,icon TEXT, last_message TEXT,timestamp INTEGER NOT NULL);
CREATE TABLE friends (_id INTEGER PRIMARY KEY AUTOINCREMENT,buid TEXT NOT NULL,gid TEXT,_alias_sl TEXT NOT NULL,display TEXT NOT NULL,name TEXT NOT NULL);
INSERT INTO messages VALUES (1, 0, 'B1', '', '', '', '', '', '{"type":"just_joined"}', 'is now on imo!', 1580418322516000000, 1, 1, 1, 1);
INSERT INTO messages VALUES (2, 0, 'B1', '', '', '', '', '', '{"msg_id":"abc"}', 'Hello there', 1580584622789000000, NULL, 0, 3, 1);
INSERT INTO messages VALUES (3, 0, 'B1', '', '', '', '', '', '', 'Hi back', 1580584687359000000, 7, 1, 1, 1);
INSERT INTO messages VALUES (4, 1, 'B1', '', '', '', '', '', '{"local_path":"/data/user/0/com.imo.android.imous/cache/IMG_1.webp","original_path":"/storage/emulated/0/Download/a.jpg","objects":[{"filename":"x.webp"}]}', 'sent photo', 1580585013665000000, NULL, 0, 3, 1);
INSERT INTO messages VALUES (5, 1, 'B1', '', '', '', '', '', '{"original_path":"/storage/emulated/0/Download/b.jpg"}', 'sent photo', 1580584905286000000, 8, 1, 1, 1);
INSERT INTO calls_only VALUES (1, 'outgoing_audio_call', 'audio', 'B1', 'Some One', '[]', '', '', 1580585111302000000);
INSERT INTO calls_only VALUES (2, 'incoming_video_call', 'video', 'B1', 'Some One', '[]', '', '', 1580585226246000000);
INSERT INTO friends VALUES (1, 'B1', '', 'some one', 'Display', 'Some One');
INSERT INTO friends VALUES (2, 'ME', '', 'me', 'Me', 'Me Myself');
"#;

const ACCOUNT: &str = "CREATE TABLE account (_id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT NOT NULL,name TEXT NOT NULL,iat TEXT NOT NULL); INSERT INTO account VALUES (1, 'ME', 'Me Myself', 'x');";

#[test]
fn messages_photos_and_calls_are_read() {
    let s = read(&open(STORE), Some(&open(ACCOUNT)));
    assert_eq!(s.account.id.as_deref(), Some("ME"));
    assert_eq!(s.account.name.as_deref(), Some("Me Myself"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Some One"));
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.messages.len(), 7);
    assert_eq!(s.messages[0].kind, MessageKind::System);
    assert_eq!(s.messages[0].text.as_deref(), Some("is now on imo!"));
    let hello = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("abc"))
        .unwrap();
    assert!(hello.from_me);
    assert_eq!(hello.sent.as_deref(), Some("2020-02-01 19:17:02"));
    let back = s
        .messages
        .iter()
        .find(|m| m.text.as_deref() == Some("Hi back"))
        .unwrap();
    assert!(!back.from_me);
    assert_eq!(back.sender_name.as_deref(), Some("Some One"));
    // The application's own copy first, else where the file came from.
    let local = s.messages.iter().find(|m| m.row == 4).unwrap();
    assert_eq!(local.kind, MessageKind::Image);
    assert!(local.text.is_none());
    let a = local.attachment.as_ref().unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some("/data/user/0/com.imo.android.imous/cache/IMG_1.webp")
    );
    assert_eq!(a.title.as_deref(), Some("x.webp"));
    let orig = s.messages.iter().find(|m| m.row == 5).unwrap();
    assert_eq!(
        orig.attachment.as_ref().unwrap().path.as_deref(),
        Some("/storage/emulated/0/Download/b.jpg")
    );
    let calls: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Call)
        .collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].text.as_deref(), Some("call: audio, outgoing"));
    assert!(calls[0].from_me && !calls[1].from_me);
}

#[test]
fn the_store_is_found_by_path_and_junk_never_panics() {
    assert!(is_database(
        "/x/data/data/com.imo.android.imous/databases/imofriends.db"
    ));
    assert!(is_database(
        "/x/data/data/com.imo.android.imoim/databases/imofriends.db"
    ));
    assert!(!is_database(
        "/x/com.imo.android.imoim/databases/accountdb.db"
    ));
    assert!(read(&open("CREATE TABLE messages (a);"), None)
        .messages
        .is_empty());
    assert!(read(&open("CREATE TABLE other (a);"), None)
        .chats
        .is_empty());
}

/// A real store (`FORENSICS_IMO_ANDROID_DB`: an `imofriends.db`, `accountdb.db` beside it).
#[test]
#[ignore]
fn real_imo_android_store() {
    let Ok(path) = std::env::var("FORENSICS_IMO_ANDROID_DB") else {
        return;
    };
    let open_file = |p: &str| {
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(p))
            .ok()
            .and_then(|f| Database::open(Arc::new(f), None).ok())
    };
    let db = open_file(&path).unwrap();
    let account = open_file(&path.replace("imofriends.db", "accountdb.db"));
    let s = read(&db, account.as_ref());
    println!("account {:?} {:?}", s.account.id, s.account.name);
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
