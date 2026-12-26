use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn bytes(sql: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn open(sql: &str) -> Database {
    Database::open(Arc::new(BytesSource::new(bytes(sql))), None).unwrap()
}

/// 2024-01-03 21:11:12 UTC, in Core Data seconds.
const T0: f64 = 726_009_072.0;

fn ios() -> Database {
    open(&ios_sql())
}

fn ios_sql() -> String {
    format!(
        "CREATE TABLE ZMEMBER (Z_PK INTEGER PRIMARY KEY, ZMEMBERID TEXT, ZNAME TEXT, ZDISPLAYFULLNAME TEXT);
         CREATE TABLE ZPHONENUMBER (Z_PK INTEGER PRIMARY KEY, ZMEMBER INTEGER, ZPHONE TEXT);
         CREATE TABLE ZCONVERSATION (Z_PK INTEGER PRIMARY KEY, ZINTERLOCUTOR INTEGER, ZGROUPID TEXT, ZNAME TEXT, ZUNREADCOUNT INTEGER);
         CREATE TABLE ZATTACHMENT (Z_PK INTEGER PRIMARY KEY, ZTYPE TEXT, ZFILENAME TEXT, ZNAME TEXT, ZFILESIZE INTEGER);
         CREATE TABLE ZVIBERLOCATION (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZLATITUDE REAL, ZLONGITUDE REAL, ZADDRESS TEXT);
         CREATE TABLE ZVIBERMESSAGE (Z_PK INTEGER PRIMARY KEY, ZCONVERSATION INTEGER, ZSTATE TEXT, ZSYSTEMTYPE TEXT, ZDATE REAL, ZPHONENUMINDEX INTEGER, ZATTACHMENT INTEGER, ZLOCATION INTEGER, ZCALLTYPE TEXT, ZTEXT TEXT, ZSEQ INTEGER, ZMETADATA BLOB, ZCLIENTMETADATA BLOB);
         INSERT INTO ZMEMBER VALUES (1, 'abc', 'Bob D', 'Bob Durand');
         INSERT INTO ZMEMBER VALUES (2, 'Viber', NULL, NULL);
         INSERT INTO ZPHONENUMBER VALUES (1, 1, '+15551230000');
         INSERT INTO ZCONVERSATION VALUES (1, 1, NULL, NULL, 0);
         INSERT INTO ZATTACHMENT VALUES (1, 'picture', NULL, '1704466684524144.jpg', 92726);
         INSERT INTO ZVIBERLOCATION VALUES (1, 6, 47.2183715, -1.5536215, '12 rue des Essais');
         INSERT INTO ZVIBERMESSAGE (Z_PK, ZCONVERSATION, ZSTATE, ZDATE, ZTEXT) VALUES (1, 1, 'send', {t0}, 'Happy New Year!');
         INSERT INTO ZVIBERMESSAGE (Z_PK, ZCONVERSATION, ZSTATE, ZDATE, ZPHONENUMINDEX, ZTEXT) VALUES (2, 1, 'received', {t1}, 1, 'Hello?');
         INSERT INTO ZVIBERMESSAGE (Z_PK, ZCONVERSATION, ZSTATE, ZDATE, ZATTACHMENT, ZCLIENTMETADATA) VALUES (3, 1, 'delivered', {t2}, 1, '{{\"Reactions1on1OnMessageMetadata\":{{\"interlocutorReaction\":{{\"type\":1}}}}}}');
         INSERT INTO ZVIBERMESSAGE (Z_PK, ZCONVERSATION, ZSTATE, ZSYSTEMTYPE, ZDATE, ZCALLTYPE) VALUES (4, 1, 'send', 'systemCallLog', {t3}, 'outgoing_viber_with_video');
         INSERT INTO ZVIBERMESSAGE (Z_PK, ZCONVERSATION, ZSTATE, ZSYSTEMTYPE, ZDATE, ZPHONENUMINDEX, ZLOCATION) VALUES (6, 1, 'received', 'customLocation', {t4}, 1, 1);
         INSERT INTO ZVIBERMESSAGE (Z_PK, ZCONVERSATION, ZSTATE, ZDATE, ZPHONENUMINDEX, ZTEXT, ZMETADATA) VALUES (7, 1, 'received', {t5}, 1, '(purple_heart)', '{{\"quote\":{{\"name\":\"Alice Martin\",\"text\":\"Happy New Year!\"}}}}');
         INSERT INTO ZVIBERMESSAGE (Z_PK, ZCONVERSATION, ZSTATE, ZSYSTEMTYPE, ZDATE, ZTEXT) VALUES (8, 1, 'received', 'formatted', {t6}, '[{{\"Type\":\"img\"}},{{\"Type\":\"txt\",\"Text\":\"Catch daily tips\"}},{{\"Type\":\"btn\",\"Caption\":\"Go\"}}]');",
        t0 = T0,
        t1 = T0 + 60.0,
        t2 = T0 + 120.0,
        t3 = T0 + 180.0,
        t4 = T0 + 240.0,
        t5 = T0 + 300.0,
        t6 = T0 + 360.0
    )
}

#[test]
fn an_iphones_conversation_is_read_with_its_pictures_places_calls_and_likes() {
    let files = IosFiles {
        full: vec!["/d/Documents/Attachments/1704466684524144.jpg".into()],
        previews: vec![
            "/g/com.viber/AttachmentsPreview/1704466684524144.jpg".into(),
            "/g/com.viber/AttachmentsPreview/other.jpg".into(),
        ],
    };
    let s = read_ios(&ios(), &files);
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Bob Durand"));
    let by = |pk: i64| s.messages.iter().find(|m| m.row == pk).unwrap();
    assert!(by(1).from_me && !by(2).from_me);
    assert_eq!(by(2).sender_name.as_deref(), Some("Bob Durand"));
    assert_eq!(by(1).sent.as_deref(), Some("2024-01-03 21:11:12"));
    // The picture, its full file and its preview; the interlocutor's like.
    let a = by(3).attachment.as_ref().unwrap();
    assert_eq!(by(3).kind, MessageKind::Image);
    assert_eq!(
        a.path.as_deref(),
        Some("/d/Documents/Attachments/1704466684524144.jpg")
    );
    assert_eq!(
        a.thumbnail.as_deref(),
        Some("/g/com.viber/AttachmentsPreview/1704466684524144.jpg")
    );
    assert_eq!(by(3).reactions.as_deref(), Some("❤️ Bob Durand"));
    assert_eq!(by(4).kind, MessageKind::Call);
    assert_eq!(by(4).text.as_deref(), Some("outgoing video call"));
    let place = by(6).attachment.as_ref().unwrap();
    assert_eq!(by(6).kind, MessageKind::Location);
    assert_eq!(place.title.as_deref(), Some("12 rue des Essais"));
    assert_eq!(place.latitude, Some(47.2183715));
    assert_eq!(
        by(7).quote.as_deref(),
        Some("Alice Martin: Happy New Year!")
    );
    assert_eq!(by(8).text.as_deref(), Some("Catch daily tips"));
    // Without the data container only the preview is there, and is the picture.
    let only = read_ios(
        &ios(),
        &IosFiles {
            full: vec![],
            previews: files.previews.clone(),
        },
    );
    let a = only
        .messages
        .iter()
        .find(|m| m.row == 3)
        .unwrap()
        .attachment
        .clone()
        .unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some("/g/com.viber/AttachmentsPreview/1704466684524144.jpg")
    );
    assert!(a.thumbnail.is_none());
}

fn android() -> Database {
    open(ANDROID_SQL)
}

const ANDROID_SQL: &str =
        "CREATE TABLE participants_info (_id INTEGER PRIMARY KEY, member_id TEXT, number TEXT, contact_name TEXT, viber_name TEXT, display_name TEXT);
         CREATE TABLE participants (_id INTEGER PRIMARY KEY, conversation_id INTEGER, participant_info_id INTEGER);
         CREATE TABLE conversations (_id INTEGER PRIMARY KEY, conversation_type INTEGER, name TEXT, unread_events_count INTEGER);
         CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id INTEGER, participant_id INTEGER, msg_date INTEGER, send_type INTEGER, body TEXT, token INTEGER, extra_uri TEXT, extra_mime INTEGER, extra_duration INTEGER, location_lat INTEGER, location_lng INTEGER, likes_count INTEGER, my_reaction INTEGER, msg_info TEXT, deleted INTEGER);
         INSERT INTO participants_info VALUES (1, 'CHLOE=', '+15550001111', NULL, 'Chloe Petit', 'Chloe Petit');
         INSERT INTO participants_info VALUES (3, 'ALICE=', '+15550002222', NULL, NULL, 'Alice Martin');
         INSERT INTO participants VALUES (3, 2, 1);
         INSERT INTO participants VALUES (4, 2, 3);
         INSERT INTO conversations VALUES (2, 0, NULL, 0);
         INSERT INTO messages VALUES (1, 2, 3, 1716382827000, 1, 'Are you there?', 100, NULL, 0, 0, 0, 0, 0, 0, '{}', 0);
         INSERT INTO messages VALUES (2, 2, 4, 1716382820000, 0, 'Hey there!', 101, NULL, 0, 0, 0, 0, 1, 1, '{}', 0);
         INSERT INTO messages VALUES (3, 2, 4, 1716382900000, 0, 'outgoing_call', 102, NULL, 1002, 102, 0, 0, 0, 0, '{}', 0);
         INSERT INTO messages VALUES (4, 2, 3, 1716383000000, 1, 'content://com.viber.voip.provider.internal_files/message/local/thumb/d3cdf4378047e1035cc096222c6a45b0', 103, 'content://com.viber.voip.provider.internal_files/message/image/Y29udGVudDovL21lZGlhL2V4dGVybmFsL2ltYWdlcy9tZWRpYS8xMDAwMDAwMDAx?duplicate=true', 1, 0, 0, 0, 0, 0, '{\"fileInfo\":{\"FileName\":\"x.jpg\"}}', 0);
         INSERT INTO messages VALUES (5, 2, 4, 1716383100000, 0, '(purple_heart)', 104, NULL, 0, 0, 0, 0, 0, 0, '{\"quote\":{\"text\":\"Are you there?\",\"name\":\"Chloe Petit\"}}', 0);
         INSERT INTO messages VALUES (6, 2, 3, 1722006047000, 1, NULL, 105, NULL, 5, 0, 472183710, -15536210, 0, 0, '{}', 0);
         INSERT INTO messages VALUES (7, 2, 4, 1716383200000, 0, 'gone', 106, NULL, 0, 0, 0, 0, 0, 0, '{}', 1);";

#[test]
fn an_android_picture_is_the_file_named_by_the_md5_of_its_address() {
    // Invented addresses, their MD5 made with another tool.
    assert_eq!(
        android_name("content://com.viber.voip.provider.internal_files/message/local/thumb/d3cdf4378047e1035cc096222c6a45b0").as_deref(),
        Some("IMG-0c26d910d02792860844a3a7459a8ac7-V.jpg")
    );
    assert_eq!(
        android_name("content://com.viber.voip.provider.internal_files/message/image/Y29udGVudDovL21lZGlhL2V4dGVybmFsL2ltYWdlcy9tZWRpYS8xMDAwMDAwMDAx?duplicate=true").as_deref(),
        Some("IMG-b2819cf5436449f7d481032223934967-V.jpg")
    );
    assert!(android_name("").is_none());
    let files = vec![
        "/s/files/.image/IMG-b2819cf5436449f7d481032223934967-V.jpg".to_string(),
        "/s/files/.thumbnails/IMG-0c26d910d02792860844a3a7459a8ac7-V.jpg".to_string(),
    ];
    let s = read_android(&android(), &files);
    assert_eq!(s.account.name.as_deref(), Some("Chloe Petit"));
    assert_eq!(s.chats[0].name.as_deref(), Some("Alice Martin"));
    let by = |pk: i64| s.messages.iter().find(|m| m.row == pk).unwrap();
    assert!(by(1).from_me && !by(2).from_me);
    let a = by(4).attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(a.thumbnail.as_deref(), Some(files[1].as_str()));
    assert_eq!(by(3).kind, MessageKind::Call);
    assert_eq!(by(3).text.as_deref(), Some("outgoing audio call (1:42)"));
    assert_eq!(by(6).kind, MessageKind::Location);
    assert_eq!(by(6).attachment.as_ref().unwrap().latitude, Some(47.218371));
    assert_eq!(by(5).quote.as_deref(), Some("Chloe Petit: Are you there?"));
    assert_eq!(by(2).reactions.as_deref(), Some("❤️ Chloe Petit"));
    assert_eq!(by(7).kind, MessageKind::Deleted);
    // Without the cache the picture keeps no file.
    let bare = read_android(&android(), &[]);
    assert!(bare
        .messages
        .iter()
        .find(|m| m.row == 4)
        .unwrap()
        .attachment
        .as_ref()
        .unwrap()
        .path
        .is_none());
}

#[test]
fn only_vibers_stores_are_recognized() {
    assert!(is_ios_database(
        "/p/Shared/AppGroup/U/com.viber/database/Contacts.data"
    ));
    assert!(!is_ios_database(
        "/p/Shared/AppGroup/U/com.other/database/Contacts.data"
    ));
    assert!(is_android_database(
        "/Dump/data/data/com.viber.voip/databases/viber_messages"
    ));
    assert!(!is_android_database(
        "/Dump/data/data/com.viber.voip/databases/viber_messages-wal"
    ));
}

#[test]
fn damaged_stores_never_panic() {
    for original in [ios_bytes(), android_bytes()] {
        let mut seed = 0x0bad_cafe_1234_5678u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..200 {
            let mut bytes = original.clone();
            for _ in 0..1 + round % 8 {
                let at = (next() as usize) % bytes.len();
                bytes[at] = next() as u8;
            }
            if round % 5 == 0 {
                bytes.truncate((next() as usize) % bytes.len());
            }
            if let Ok(db) = Database::open(Arc::new(BytesSource::new(bytes)), None) {
                let _ = read_ios(&db, &IosFiles::default());
                let _ = read_android(&db, &[]);
            }
        }
    }
}

fn ios_bytes() -> Vec<u8> {
    bytes(&ios_sql())
}

fn android_bytes() -> Vec<u8> {
    bytes(ANDROID_SQL)
}

/// A real Android store (`FORENSICS_VIBER_ANDROID_DB`: a `viber_messages`; `FORENSICS_VIBER_FILES`, one
/// path of a file of the pictures' folder per line, optional).
#[test]
#[ignore]
fn real_viber_android_store() {
    let Ok(path) = std::env::var("FORENSICS_VIBER_ANDROID_DB") else {
        return;
    };
    let src: std::sync::Arc<dyn crate::datasource::DataSource> = std::sync::Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let files: Vec<String> = std::env::var("FORENSICS_VIBER_FILES")
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| t.lines().map(str::to_string).collect())
        .unwrap_or_default();
    let s = read_android(&Database::open(src, None).unwrap(), &files);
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

#[test]
fn a_miniature_named_in_the_message_is_taken_as_it_is() {
    // Viber 12 (2020): the address already ends with `IMG-<md5>-V.jpg`; newer ones are hashed.
    let named = "file:///storage/emulated/0/Android/data/com.viber.voip/files/.thumbnails/IMG-d63d12a7fc6ad79a3b6116d9054eb217-V.jpg";
    assert_eq!(
        android_name(named).as_deref(),
        Some("IMG-d63d12a7fc6ad79a3b6116d9054eb217-V.jpg")
    );
    // Not 32 hexadecimal digits: hashed like any other segment.
    let other = android_name("https://example.org/IMG-xyz-V.jpg").unwrap();
    assert_ne!(other, "IMG-xyz-V.jpg");
    assert_eq!(other.len(), "IMG-".len() + 32 + "-V.jpg".len());
}
