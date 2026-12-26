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
CREATE TABLE skoutMessagesTable(messageID INTEGER NOT NULL,timestamp INTEGER,fromUserID INTEGER NOT NULL,toUserID INTEGER NOT NULL,chatId INTEGER NOT NULL, type TEXT,message TEXT,addedFrom INTEGER,chatRequest INTEGER DEFAULT 0, pictureUrl TEXT, giftUrl TEXT, messageOrdered INTEGER DEFAULT 0, mediaSource TEXT, mediaWidth INTEGER DEFAULT 0, mediaHeight INTEGER DEFAULT 0, mediaFileSize INTEGER DEFAULT 0, PRIMARY KEY (messageID));
CREATE TABLE skoutUsersTable(userId INTEGER NOT NULL,userName STRING,picUrl STRING,userLastMessageId INTEGER,lastMessageTimestamp INTEGER DEFAULT 0,PRIMARY KEY (userId));
INSERT INTO skoutMessagesTable VALUES (10, 1580588725517, 900, 700, 700, 'NORMAL', 'Hi!', 0, 0, NULL, NULL, 1, NULL, 0, 0, 0);
INSERT INTO skoutMessagesTable VALUES (11, 1580588785782, 700, 900, 700, 'NORMAL', 'Hello', 4, 0, NULL, NULL, 1, NULL, 0, 0, 0);
INSERT INTO skoutMessagesTable VALUES (12, 1580589140402, 900, 700, 700, 'PICTURE', '%%TEMP%% src=\"http://images.example.org/a1_2015\"', 0, 0, 'http://images.example.org/a1_2015', NULL, 1, NULL, 0, 0, 0);
INSERT INTO skoutMessagesTable VALUES (13, 1580588582000, 800, 900, 800, 'AUTOINTRO', 'Somebody just joined', 1, 0, NULL, NULL, 0, NULL, 0, 0, 0);
INSERT INTO skoutUsersTable VALUES (700, 'Josh', 'http://images.example.org/default', 12, 1580589140402);
INSERT INTO skoutUsersTable VALUES (800, 'Somebody', 'http://images.example.org/default', 13, 1580588582000);
";

const PREFS: &str = r#"<map>
    <long name="USERID" value="900" />
    <string name="username">Some Name</string>
</map>"#;

#[test]
fn a_conversation_is_read_with_its_pictures() {
    assert_eq!(
        owner_of(PREFS),
        (Some("900".to_string()), Some("Some Name".to_string()))
    );
    let s = read(&open(STORE), owner_of(PREFS));
    assert_eq!(s.account.id.as_deref(), Some("900"));
    assert_eq!(s.account.name.as_deref(), Some("Some Name"));
    assert_eq!(s.chats.len(), 2);
    assert_eq!(s.messages.len(), 4);
    let hi = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("10"))
        .unwrap();
    assert!(hi.from_me);
    assert_eq!(hi.sent.as_deref(), Some("2020-02-01 20:25:25"));
    let back = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("11"))
        .unwrap();
    assert!(!back.from_me);
    assert_eq!(back.sender_name.as_deref(), Some("Josh"));
    let pic = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("12"))
        .unwrap();
    assert_eq!(pic.kind, MessageKind::Image);
    assert!(pic.text.is_none());
    let a = pic.attachment.as_ref().unwrap();
    assert_eq!(a.url.as_deref(), Some("http://images.example.org/a1_2015"));
    assert!(a.path.is_none());
    let intro = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("13"))
        .unwrap();
    assert_eq!(intro.kind, MessageKind::System);
    assert!(!intro.from_me);
    assert_eq!(s.contacts.len(), 2);
}

#[test]
fn the_store_is_found_by_path_and_junk_never_panics() {
    let p = "/x/data/data/com.skout.android/databases/skoutDatabase";
    assert!(is_database(p));
    assert!(!is_database("/x/com.skout.android/databases/skout.db"));
    assert_eq!(
        preferences_path(p).as_deref(),
        Some("/x/data/data/com.skout.android/shared_prefs/USERIDPREFS.xml")
    );
    assert_eq!(owner_of("<map/>"), (None, None));
    assert!(read(
        &open("CREATE TABLE skoutMessagesTable (a);"),
        Default::default()
    )
    .messages
    .is_empty());
}

/// A real store (`FORENSICS_SKOUT_DB`: a `skoutDatabase`, the preferences under `../shared_prefs/`).
#[test]
#[ignore]
fn real_skout_store() {
    let Ok(path) = std::env::var("FORENSICS_SKOUT_DB") else {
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
            "{:?} {} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| &a.url)
        );
    }
}
