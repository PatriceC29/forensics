use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str, blobs: &[(i64, Vec<u8>)]) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    for (msgid, data) in blobs {
        con.execute(
            "UPDATE history SET data = ?1 WHERE msgid = ?2",
            rusqlite::params![data, msgid],
        )
        .unwrap();
    }
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

const STORE: &str = "
CREATE TABLE history(idx int not null, chatid int64 not null, msgid int64 not null, userid int64, keyid int not null, type tinyint, updated smallint, ts int, is_encrypted tinyint, data blob, backrefid int64 not null);
CREATE TABLE chats(chatid int64 unique primary key, peer int64 default -1, title text, ts_created int64 not null default 0, archived tinyint default 0);
CREATE TABLE chat_peers(chatid int64, userid int64, priv tinyint);
CREATE TABLE contacts(userid int64 PRIMARY KEY, email text, visibility int, since int64 not null default 0);
CREATE TABLE userattrs(userid int64, type int, data blob);
CREATE TABLE chat_reactions(chatid int64 not null, msgid int64 not null, userid int64 not null, reaction text);
CREATE TABLE vars(name text, value blob);
INSERT INTO vars VALUES ('my_handle', CAST('100' AS BLOB)), ('my_email', CAST('me@example.org' AS BLOB));
INSERT INTO userattrs VALUES (100, 1, CAST('Some' AS BLOB)), (100, 2, CAST('One' AS BLOB)), (200, 1, CAST('Other' AS BLOB));
INSERT INTO contacts VALUES (200, 'other@example.org', 1, 0);
INSERT INTO chats VALUES (11, 200, NULL, 1704700000, 0), (22, -1, char(0) || 'A Group', 1704710000, 0);
INSERT INTO chat_peers VALUES (22, 200, 2);
INSERT INTO history VALUES (0, 11, 1, 100, 0, 1, 0, 1704732981, 0, NULL, 0);
INSERT INTO history VALUES (1, 11, 2, 200, 0, 1, 0, 1704733024, 0, NULL, 0);
INSERT INTO history VALUES (2, 11, 3, 100, 0, 101, 0, 1704733590, 0, NULL, 0);
INSERT INTO history VALUES (3, 11, 4, 100, 0, 6, 0, 1704733860, 0, NULL, 0);
INSERT INTO history VALUES (4, 11, 5, 200, 0, 6, 0, 1704734000, 0, NULL, 0);
INSERT INTO history VALUES (5, 11, 6, 100, 0, 1, 84, 1704737043, 0, NULL, 0);
INSERT INTO history VALUES (0, 22, 7, 200, 0, 104, 0, 1705937413, 0, NULL, 0);
INSERT INTO history VALUES (1, 22, 8, 100, 0, 7, 0, 1705937500, 0, NULL, 0);
INSERT INTO chat_reactions VALUES (11, 2, 100, '👍');
";

fn blobs() -> Vec<(i64, Vec<u8>)> {
    let mut att = vec![0u8, 0x10];
    att.extend(br#"[{"h":"AbCd1234","k":[1,2],"t":0,"name":"IMG_1.jpg","s":2803,"fa":"1:0*x"}]"#);
    let mut call = vec![0xC2u8, 0xD2, 0xAE, 0x49, 0x15, 0x0D, 0x23, 0x1D];
    call.extend(100u32.to_le_bytes());
    call.extend([1, 2, 0, 0]);
    let mut failed = vec![0u8; 8];
    failed.extend(0u32.to_le_bytes());
    failed.extend([3, 1]);
    let mut place = vec![0u8, 0x13, 1];
    place.extend(br#"{"textMessage":"https://maps.example.org/?q=47.21,-1.55","extra":[{"lng":"-1.553621","la":"47.218371","img":"/9j/4A==\r\n"}]}"#);
    vec![
        (1, b"This is going to be a long one.".to_vec()),
        (2, "Ye. It\u{2019}s basically two apps.".as_bytes().to_vec()),
        (3, att),
        (4, call),
        (5, failed),
        (7, place),
    ]
}

#[test]
fn messages_files_calls_places_and_deletions_are_read() {
    let files = vec![
        "/g/Library/Caches/originalV3/AbCd1234/IMG_1.jpg".to_string(),
        "/g/Library/Caches/thumbnailsV3/AbCd1234".to_string(),
        "/g/Library/Caches/thumbnailsV3/Other999".to_string(),
    ];
    let s = read(&open(STORE, &blobs()), &files);
    assert_eq!(s.account.id.as_deref(), Some("100"));
    assert_eq!(s.account.name.as_deref(), Some("Some One"));
    assert_eq!(s.chats.len(), 2);
    assert_eq!(s.chats[0].name.as_deref(), Some("Other"));
    assert_eq!(s.chats[1].kind, ChatKind::Group);
    assert_eq!(s.chats[1].name.as_deref(), Some("A Group"));
    assert_eq!(s.chats[1].members.len(), 1);
    assert_eq!(s.messages.len(), 8);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(by("1").from_me);
    assert_eq!(by("1").sent.as_deref(), Some("2024-01-08 16:56:21"));
    assert_eq!(
        by("1").text.as_deref(),
        Some("This is going to be a long one.")
    );
    assert!(!by("2").from_me);
    assert_eq!(by("2").sender_name.as_deref(), Some("Other"));
    assert_eq!(by("2").reactions.as_deref(), Some("👍 me"));
    let a = by("3").attachment.as_ref().unwrap();
    assert_eq!(by("3").kind, MessageKind::Image);
    assert_eq!(a.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(a.thumbnail.as_deref(), Some(files[1].as_str()));
    assert_eq!(a.title.as_deref(), Some("IMG_1.jpg"));
    assert_eq!(a.size, Some(2803));
    assert_eq!(by("4").text.as_deref(), Some("call ended, 100 s"));
    assert_eq!(by("5").text.as_deref(), Some("call failed"));
    assert_eq!(by("6").kind, MessageKind::Deleted);
    assert!(by("6").text.is_none());
    let p = by("7").attachment.as_ref().unwrap();
    assert_eq!(by("7").kind, MessageKind::Location);
    assert_eq!(
        (p.latitude, p.longitude),
        (Some(47.218371), Some(-1.553621))
    );
    assert_eq!(
        p.thumbnail_data.as_deref(),
        Some(&[0xffu8, 0xd8, 0xff, 0xe0][..])
    );
    assert_eq!(by("8").text.as_deref(), Some("call started"));
    assert!(s
        .account
        .facts
        .iter()
        .any(|f| f.value == "1 of 1 with a file in the application's cache"));
}

#[test]
fn the_store_is_found_by_path_and_junk_never_panics() {
    assert!(is_database(
        "/x/Containers/Data/Application/U/Library/Application Support/karere-AbC.db"
    ));
    assert!(is_database(
        "/x/data/data/mega.privacy.android.app/databases/karere-AbC.db"
    ));
    assert!(!is_database(
        "/x/Containers/Shared/AppGroup/U/Library/Caches/NSE/karere-AbC.db"
    ));
    assert!(!is_database(
        "/x/Library/Application Support/karere-AbC.db-wal"
    ));
    assert_eq!(
        app_groups("/x/Containers/Data/Application/U/Library/Application Support/karere-AbC.db")
            .as_deref(),
        Some("/x/Containers/Shared/AppGroup")
    );
    let bad = vec![
        (3, vec![0u8, 0x10, b'[']),
        (4, vec![1, 2]),
        (7, vec![0, 0x13, 1, b'{']),
    ];
    let s = read(&open(STORE, &bad), &[]);
    assert_eq!(s.messages.len(), 8);
    assert!(read(&open("CREATE TABLE history (a);", &[]), &[])
        .messages
        .is_empty());
}

/// A real store (`FORENSICS_MEGA_DB`: a `karere-*.db`, its `-wal` beside it; `FORENSICS_MEGA_CACHE`: the
/// app group's `Library/Caches`, optional).
#[test]
#[ignore]
fn real_mega_store() {
    let Ok(path) = std::env::var("FORENSICS_MEGA_DB") else {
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
    let mut files = Vec::new();
    if let Ok(cache) = std::env::var("FORENSICS_MEGA_CACHE") {
        for kind in ["originalV3", "previewsV3", "thumbnailsV3"] {
            for e in std::fs::read_dir(format!("{cache}/{kind}"))
                .into_iter()
                .flatten()
                .flatten()
            {
                if e.path().is_dir() {
                    for f in std::fs::read_dir(e.path()).into_iter().flatten().flatten() {
                        files.push(f.path().to_string_lossy().into_owned());
                    }
                } else {
                    files.push(e.path().to_string_lossy().into_owned());
                }
            }
        }
    }
    let s = read(&Database::open(src, wal).unwrap(), &files);
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for c in &s.chats {
        println!(
            "chat {} {:?} {:?} {}",
            c.key,
            c.name,
            c.kind,
            c.members.len()
        );
    }
    for m in s
        .messages
        .iter()
        .filter(|m| m.sent.as_deref() > Some("2024"))
    {
        println!(
            "{:?} {} {:?} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.reactions,
            m.attachment.as_ref().map(|a| (
                a.path
                    .as_deref()
                    .map(|p| p.rsplit('/').next().unwrap_or_default()),
                a.latitude
            ))
        );
    }
}
