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

const SCHEMA: &str = "
CREATE TABLE chat_history (id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT, type INTEGER, chat_id TEXT, from_mid TEXT, content TEXT, created_time TEXT, delivered_time TEXT, status INTEGER, location_name TEXT, location_address TEXT, location_latitude INTEGER, location_longitude INTEGER, attachement_image_size INTEGER, attachement_type INTEGER, parameter TEXT);
CREATE TABLE chat (chat_id TEXT PRIMARY KEY, chat_name TEXT, is_archived INTEGER, last_created_time TEXT);
CREATE TABLE groups (id TEXT PRIMARY KEY, name TEXT);
CREATE TABLE reactions (server_message_id INTEGER NOT NULL, member_id TEXT NOT NULL, chat_id TEXT NOT NULL, reaction_time_millis INTEGER NOT NULL, reaction_type TEXT NOT NULL);
INSERT INTO chat VALUES ('uSELF', NULL, 0, '1713881059091');
INSERT INTO chat VALUES ('uPEER', 'Peer', 0, '1713884000000');
INSERT INTO chat_history (id, type, chat_id, created_time, status, attachement_type, parameter) VALUES (1, 33, 'uSELF', '1713881059091', 3, 0, 'app_version_code\t1');
INSERT INTO chat_history (id, server_id, type, chat_id, from_mid, content, created_time, attachement_type) VALUES (2, 's2', 1, 'uPEER', 'uPEER', 'What''s up?', '1713881546000', 0);
INSERT INTO chat_history (id, server_id, type, chat_id, from_mid, content, created_time, delivered_time, attachement_type) VALUES (3, 's3', 1, 'uPEER', '', 'Not much.', '1713882792000', '1713882794000', 0);
INSERT INTO chat_history (id, server_id, type, chat_id, from_mid, content, created_time, attachement_type, parameter) VALUES (4, 's4', 1, 'uPEER', 'uPEER', 'Oh really?', '1713882884000', 0, 'e2eeVersion\t2\tmessage_relation_server_message_id\ts3\tmessage_relation_type_code\treply');
INSERT INTO chat_history (id, server_id, type, chat_id, from_mid, created_time, attachement_type, attachement_image_size) VALUES (5, 's5', 1, 'uPEER', '', '1713882990000', 1, 37427);
INSERT INTO chat_history (id, server_id, type, chat_id, from_mid, created_time, attachement_type) VALUES (6, 's6', 1, 'uPEER', 'uPEER', '1713883000000', 1);
INSERT INTO chat_history (id, server_id, type, chat_id, from_mid, content, created_time, attachement_type, parameter) VALUES (7, 's7', 4, 'uPEER', '', 'Call History : 96000 millisecs, Result: 16', '1713884690000', 6, 'CAUSE\t16\tVERSION\tM\tTYPE\tA\tRESULT\tNORMAL\tDURATION\t96000');
INSERT INTO chat_history (id, server_id, type, chat_id, from_mid, content, created_time, attachement_type, parameter) VALUES (8, 's8', 4, 'uPEER', 'uPEER', NULL, '1713884800000', 6, 'TYPE\tV\tRESULT\tNORMAL\tDURATION\t112000');
INSERT INTO chat_history (id, server_id, type, chat_id, from_mid, created_time, attachement_type, location_address, location_latitude, location_longitude) VALUES (9, 's9', 1, 'uPEER', 'uPEER', '1722002743000', 15, '1 Main St', 47218371, -1553621);
INSERT INTO reactions VALUES ('s3', 'uPEER', 'uPEER', 1713884071468, 'nice');
";

const CONTACTS: &str = "
CREATE TABLE contacts (mid TEXT NOT NULL, profile_name TEXT NOT NULL, overridden_name TEXT);
INSERT INTO contacts VALUES ('uSELF', 'The Owner', NULL);
INSERT INTO contacts VALUES ('uPEER', 'peer profile', 'Peer Given');
";

fn store(files: &[String]) -> Store {
    read_android(&open(SCHEMA), Some(&open(CONTACTS)), files)
}

#[test]
fn a_conversation_is_read_with_replies_thumbs_calls_and_places() {
    let s = store(&[]);
    // The conversation of the application's own events is the owner's, not one to show.
    assert_eq!(s.account.id.as_deref(), Some("uSELF"));
    assert_eq!(s.account.name.as_deref(), Some("The Owner"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Peer"));
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.contacts[0].name.as_deref(), Some("Peer Given"));
    // The event is no message.
    assert_eq!(s.messages.len(), 8);
    let m = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    assert!(!m(2).from_me);
    assert_eq!(m(2).sender_name.as_deref(), Some("Peer Given"));
    assert_eq!(m(2).sent.as_deref(), Some("2024-04-23 14:12:26"));
    assert!(m(3).from_me);
    assert_eq!(
        m(3).receipts.as_deref(),
        Some("Delivered 2024-04-23 14:33:14 UTC")
    );
    assert_eq!(m(3).reactions.as_deref(), Some("nice Peer Given"));
    assert_eq!(m(4).quote.as_deref(), Some("me: Not much."));
    assert_eq!(m(7).kind, MessageKind::Call);
    assert_eq!(m(7).text.as_deref(), Some("call: audio, 96 s"));
    assert!(m(7).from_me);
    assert_eq!(m(8).text.as_deref(), Some("call: video, 112 s"));
    assert!(!m(8).from_me);
    let a = m(9).attachment.as_ref().unwrap();
    assert_eq!(
        (a.latitude, a.longitude),
        (Some(47.218371), Some(-1.553621))
    );
    assert_eq!(m(9).kind, MessageKind::Location);
}

#[test]
fn a_picture_is_linked_by_the_row_id_the_store_gives_and_never_otherwise() {
    let dir = "/m/Android/data/jp.naver.line.android/files/chats/uPEER/messages";
    let files = vec![
        format!("{dir}/5"),
        format!("{dir}/5.thumb"),
        // Another conversation's file of the same number.
        "/m/Android/data/jp.naver.line.android/files/chats/uOTHER/messages/6".to_string(),
    ];
    let s = store(&files);
    let sent = s.messages.iter().find(|m| m.row == 5).unwrap();
    let a = sent.attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(a.thumbnail.as_deref(), Some(files[1].as_str()));
    assert_eq!(a.size, Some(37427));
    let received = s.messages.iter().find(|m| m.row == 6).unwrap();
    assert!(received.attachment.as_ref().unwrap().path.is_none());
    assert_eq!(
        s.account
            .facts
            .iter()
            .find(|f| f.key == "attachments")
            .unwrap()
            .value,
        "1 of 2 with a file in the volume"
    );
}

#[test]
fn stores_with_nothing_or_junk_never_panic() {
    let s = read_android(&open("CREATE TABLE chat_history (id INTEGER);"), None, &[]);
    assert!(s.messages.is_empty());
    let s = read_android(
        &open("CREATE TABLE chat_history (id INTEGER PRIMARY KEY, chat_id TEXT, created_time TEXT, attachement_type INTEGER, parameter TEXT); INSERT INTO chat_history VALUES (1, 'c1', 'zz', 99, '\t\t\t');"),
        None,
        &[],
    );
    assert_eq!(s.messages.len(), 1);
    assert_eq!(s.messages[0].kind, MessageKind::Other(99));
}

// ---- iOS -----------------------------------------------------------------------------------

use plist::{Dictionary, Uid, Value};

fn dict(pairs: Vec<(&str, Value)>) -> Value {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert(k.into(), v);
    }
    Value::Dictionary(d)
}

/// A `ZCONTENTMETADATA`: an `NSDictionary` of strings, archived.
fn metadata(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut objects = vec![Value::String("$null".into())];
    let (mut keys, mut vals) = (Vec::new(), Vec::new());
    for (k, v) in pairs {
        keys.push(Value::Uid(Uid::new(objects.len() as u64 + 1)));
        objects.push(Value::String((*k).into()));
        vals.push(Value::Uid(Uid::new(objects.len() as u64 + 1)));
        objects.push(Value::String((*v).into()));
    }
    // Object 1 is the dictionary; the strings come after it.
    objects.insert(
        1,
        dict(vec![
            ("NS.keys", Value::Array(keys)),
            ("NS.objects", Value::Array(vals)),
        ]),
    );
    let doc = dict(vec![
        ("$archiver", Value::String("NSKeyedArchiver".into())),
        ("$top", dict(vec![("root", Value::Uid(Uid::new(1)))])),
        ("$objects", Value::Array(objects)),
    ]);
    let mut out = Vec::new();
    doc.to_writer_binary(&mut out).unwrap();
    out
}

fn ios() -> Database {
    let con = |sql: &str| open_with(sql);
    let call = metadata(&[("TYPE", "V"), ("DURATION", "112000"), ("RESULT", "NORMAL")]);
    let reply = metadata(&[("replyOriginalMessageId", "900")]);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    con(&format!(
        "CREATE TABLE ZUSER (Z_PK INTEGER PRIMARY KEY, ZMID VARCHAR, ZNAME VARCHAR, ZCUSTOMNAME VARCHAR, ZADDRESSBOOKNAME VARCHAR);
         CREATE TABLE ZGROUP (Z_PK INTEGER PRIMARY KEY, ZID VARCHAR, ZNAME VARCHAR);
         CREATE TABLE ZCHAT (Z_PK INTEGER PRIMARY KEY, ZTYPE INTEGER, ZUNREAD INTEGER, ZMID VARCHAR);
         CREATE TABLE ZMESSAGE (Z_PK INTEGER PRIMARY KEY, ZCONTENTTYPE INTEGER, ZTIMESTAMP INTEGER, ZCHAT INTEGER, ZSENDER INTEGER, ZLATITUDE FLOAT, ZLONGITUDE FLOAT, ZID VARCHAR, ZTEXT VARCHAR, ZCONTENTMETADATA BLOB, ZTHUMBNAIL BLOB);
         INSERT INTO ZUSER VALUES (1, 'uOWNER', 'Owner Name', NULL, NULL), (2, 'uPEER', 'peer profile', 'Peer Given', NULL);
         INSERT INTO ZCHAT VALUES (1, 100, 0, 'uOWNER'), (2, 0, 1, 'uPEER');
         INSERT INTO ZMESSAGE (Z_PK, ZCONTENTTYPE, ZTIMESTAMP, ZCHAT, ZSENDER, ZID, ZTEXT) VALUES (1, 0, 1703447747382, 2, 2, '900', 'How is the football?');
         INSERT INTO ZMESSAGE (Z_PK, ZCONTENTTYPE, ZTIMESTAMP, ZCHAT, ZSENDER, ZID, ZTEXT, ZCONTENTMETADATA) VALUES (2, 0, 1703447921665, 2, NULL, '901', 'Guilty.', x'{reply}');
         INSERT INTO ZMESSAGE (Z_PK, ZCONTENTTYPE, ZTIMESTAMP, ZCHAT, ZSENDER, ZID, ZTEXT, ZTHUMBNAIL) VALUES (3, 1, 1703451813449, 2, NULL, '902', 'You sent a photo.', x'ffd8ffe0');
         INSERT INTO ZMESSAGE (Z_PK, ZCONTENTTYPE, ZTIMESTAMP, ZCHAT, ZSENDER, ZID) VALUES (4, 1, 1703451942862, 2, 2, '903');
         INSERT INTO ZMESSAGE (Z_PK, ZCONTENTTYPE, ZTIMESTAMP, ZCHAT, ZSENDER, ZID, ZCONTENTMETADATA) VALUES (5, 6, 1703453589800, 2, 2, '904', x'{call}');
         INSERT INTO ZMESSAGE (Z_PK, ZCONTENTTYPE, ZTIMESTAMP, ZCHAT, ZSENDER, ZLATITUDE, ZLONGITUDE, ZID, ZTEXT) VALUES (6, 100, 1705946035043, 2, NULL, 35.59, -78.8, '905', char(9) || '1 Main St');",
        reply = hex(&reply),
        call = hex(&call),
    ))
}

fn open_with(sql: &str) -> Database {
    open(sql)
}

#[test]
fn an_iphones_conversation_is_read_with_its_reply_call_and_place() {
    assert!(is_ios_database(
        "/a/AppGroup/X/Library/Application Support/PrivateStore/P_uOWNER/Messages/Line.sqlite"
    ));
    assert_eq!(
        ios_account("/a/Application Support/PrivateStore/P_uOWNER/Messages/Line.sqlite"),
        Some("uOWNER")
    );
    let s = read_ios(&ios(), Some("uOWNER"), &[]);
    assert_eq!(s.account.name.as_deref(), Some("Owner Name"));
    assert_eq!(s.contacts.len(), 1);
    let peer = s.chats.iter().find(|c| c.key == "uPEER").unwrap();
    assert_eq!(peer.name.as_deref(), Some("Peer Given"));
    let own = s.chats.iter().find(|c| c.key == "uOWNER").unwrap();
    assert_eq!(own.name.as_deref(), Some("Owner Name"));
    let m = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    assert!(!m(1).from_me && m(2).from_me);
    assert_eq!(m(1).sent.as_deref(), Some("2023-12-24 19:55:47"));
    assert_eq!(
        m(2).quote.as_deref(),
        Some("Peer Given: How is the football?")
    );
    assert_eq!(m(5).kind, MessageKind::Call);
    assert_eq!(m(5).text.as_deref(), Some("call: video, 112 s"));
    let place = m(6).attachment.as_ref().unwrap();
    assert_eq!(
        (place.latitude, place.longitude),
        (Some(35.59), Some(-78.8))
    );
    assert_eq!(place.title.as_deref(), Some("1 Main St"));
    assert_eq!(
        m(3).attachment.as_ref().unwrap().thumbnail_data.as_deref(),
        Some(&[0xff, 0xd8, 0xff, 0xe0][..])
    );
}

#[test]
fn an_iphones_picture_is_linked_by_the_chat_and_the_message_id() {
    let files = vec![
        "/g/PrivateStore/P_uOWNER/Message Thumbnails/uPEER/902.thumb".to_string(),
        "/d/PrivateStore/P_uOWNER/Message Attachments/uPEER/902.jpg".to_string(),
        // The same id in another conversation is another file.
        "/d/PrivateStore/P_uOWNER/Message Attachments/uOTHER/903.jpg".to_string(),
    ];
    let s = read_ios(&ios(), Some("uOWNER"), &files);
    let a = s
        .messages
        .iter()
        .find(|m| m.row == 3)
        .unwrap()
        .attachment
        .clone()
        .unwrap();
    assert_eq!(a.path.as_deref(), Some(files[1].as_str()));
    assert_eq!(a.thumbnail.as_deref(), Some(files[0].as_str()));
    let b = s
        .messages
        .iter()
        .find(|m| m.row == 4)
        .unwrap()
        .attachment
        .clone()
        .unwrap();
    assert!(b.path.is_none() && b.thumbnail.is_none());
}

/// A real Android store (`FORENSICS_LINE_ANDROID_DB`: a `naver_line`; `FORENSICS_LINE_CONTACTS`: the
/// `contact` store, optional; `FORENSICS_LINE_FILES`: one path per line, optional).
#[test]
#[ignore]
fn real_line_android_store() {
    let Ok(path) = std::env::var("FORENSICS_LINE_ANDROID_DB") else {
        return;
    };
    let open_file = |p: &str| {
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(p))
            .ok()
            .and_then(|f| Database::open(std::sync::Arc::new(f), None).ok())
    };
    let db = open_file(&path).unwrap();
    let contacts = std::env::var("FORENSICS_LINE_CONTACTS")
        .ok()
        .and_then(|p| open_file(&p));
    let files: Vec<String> = std::env::var("FORENSICS_LINE_FILES")
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| t.lines().map(str::to_string).collect())
        .unwrap_or_default();
    let s = read_android(&db, contacts.as_ref(), &files);
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?} {}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (&a.path, &a.title)),
            m.chat
        );
    }
}
