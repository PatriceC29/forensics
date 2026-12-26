use super::*;
use crate::datasource::memory::BytesSource;
use plist::{Dictionary, Uid, Value as P};
use std::sync::Arc;

fn dict(pairs: Vec<(&str, P)>) -> P {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert(k.into(), v);
    }
    P::Dictionary(d)
}

/// An `NSKeyedArchiver` dictionary `{type, replyTo: {message}}` or `{type}`.
fn imdata(kind: &str, reply: Option<&str>) -> Vec<u8> {
    // 0 $null, 1 root, 2 "type", 3 kind, [4 "replyTo", 5 dict, 6 "message", 7 words]
    let mut objects = vec![P::String("$null".into())];
    let root = match reply {
        None => dict(vec![
            ("NS.keys", P::Array(vec![P::Uid(Uid::new(2))])),
            ("NS.objects", P::Array(vec![P::Uid(Uid::new(3))])),
        ]),
        Some(_) => dict(vec![
            (
                "NS.keys",
                P::Array(vec![P::Uid(Uid::new(2)), P::Uid(Uid::new(4))]),
            ),
            (
                "NS.objects",
                P::Array(vec![P::Uid(Uid::new(3)), P::Uid(Uid::new(5))]),
            ),
        ]),
    };
    objects.push(root);
    objects.push(P::String("type".into()));
    objects.push(P::String(kind.into()));
    if let Some(words) = reply {
        objects.push(P::String("replyTo".into()));
        objects.push(dict(vec![
            ("NS.keys", P::Array(vec![P::Uid(Uid::new(6))])),
            ("NS.objects", P::Array(vec![P::Uid(Uid::new(7))])),
        ]));
        objects.push(P::String("message".into()));
        objects.push(P::String(words.into()));
    }
    let doc = dict(vec![
        ("$archiver", P::String("NSKeyedArchiver".into())),
        ("$top", dict(vec![("root", P::Uid(Uid::new(1)))])),
        ("$objects", P::Array(objects)),
    ]);
    let mut out = Vec::new();
    doc.to_writer_binary(&mut out).unwrap();
    out
}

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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn store(files: &[String]) -> Store {
    let sql = format!(
        "CREATE TABLE ZIMOKEYVAL (Z_PK INTEGER PRIMARY KEY, ZLONG_VAL INTEGER, ZKEY VARCHAR, ZSTRING_VAL VARCHAR);
         CREATE TABLE ZIMOCONTACT (Z_PK INTEGER PRIMARY KEY, ZBUID VARCHAR, ZALIAS VARCHAR, ZDISPLAY VARCHAR, ZPHONE VARCHAR);
         CREATE TABLE ZIMOMEDIALOCALINFO (Z_PK INTEGER PRIMARY KEY, ZCHATMSG INTEGER, ZMEDIAID VARCHAR);
         CREATE TABLE ZIMOCHATMSG (Z_PK INTEGER PRIMARY KEY, ZISSENT INTEGER, ZSTATE INTEGER, ZTS INTEGER, ZTYPE INTEGER, ZALIAS VARCHAR, ZBUID VARCHAR, ZTEXT VARCHAR, ZIMDATA BLOB);
         INSERT INTO ZIMOKEYVAL VALUES (1, 0, 'imo_account_uid', '111'), (2, 0, 'imo_account_alias', 'Owner');
         INSERT INTO ZIMOCONTACT VALUES (1, '222', 'Peer alias', 'Peer Name', '+1 555');
         INSERT INTO ZIMOMEDIALOCALINFO VALUES (1, 4, '.40MEDIA');
         INSERT INTO ZIMOCHATMSG VALUES (1, 1, 3, 1703771830512000000, 0, NULL, '222', 'I finally got imo to log in!', NULL);
         INSERT INTO ZIMOCHATMSG VALUES (2, 0, 4, 1703771887695000000, 15, 'Peer alias', '222', 'Yes. Sooo exciting.', x'{reply}');
         INSERT INTO ZIMOCHATMSG VALUES (3, 0, 4, 1703778402293000000, 12, 'Peer alias', '222', 'This message was deleted', x'{deleted}');
         INSERT INTO ZIMOCHATMSG VALUES (4, 0, 4, 1713800672635000000, 1, 'Peer alias', '222', 'uploaded photo: https://cdn.example/o/x', NULL);",
        reply = hex(&imdata("reply", Some("I know, right?!"))),
        deleted = hex(&imdata("__deleted_im", None)),
    );
    read(&open(&sql), files)
}

#[test]
fn a_conversation_is_read_with_its_reply_deleted_message_and_photo() {
    assert!(is_database("/c/Documents/IMODb2.sqlite"));
    assert_eq!(container_of("/c/Documents/IMODb2.sqlite"), Some("/c"));
    let s = store(&[]);
    assert_eq!(s.account.id.as_deref(), Some("111"));
    assert_eq!(s.account.name.as_deref(), Some("Owner"));
    assert_eq!(s.chats[0].name.as_deref(), Some("Peer Name"));
    // The nanoseconds are Unix, not Cocoa.
    assert_eq!(s.messages[0].sent.as_deref(), Some("2023-12-28 13:57:10"));
    assert!(s.messages[0].from_me && !s.messages[1].from_me);
    assert_eq!(
        s.messages[1].quote.as_deref(),
        Some("Peer Name: I know, right?!")
    );
    assert_eq!(s.messages[2].kind, MessageKind::Deleted);
    let photo = s.messages[3].attachment.as_ref().unwrap();
    assert_eq!(photo.url.as_deref(), Some("https://cdn.example/o/x"));
    assert!(photo.path.is_none());
}

#[test]
fn a_photo_is_the_cache_file_named_by_its_media_id() {
    let files = vec![
        "/c/Library/Caches/videos/.40MEDIA.webp".to_string(),
        "/c/Library/Caches/videos/.other.webp".to_string(),
    ];
    let s = store(&files);
    let photo = s.messages[3].attachment.as_ref().unwrap();
    assert_eq!(photo.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(s.account.facts[0].value, "1 of 1 with a file in the cache");
    assert!(read(
        &open("CREATE TABLE ZIMOCHATMSG (Z_PK INTEGER PRIMARY KEY);"),
        &[]
    )
    .messages
    .is_empty());
}
