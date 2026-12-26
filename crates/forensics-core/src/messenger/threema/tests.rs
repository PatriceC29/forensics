use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

/// 2023-07-27 18:33:19 UTC, in Core Data seconds.
const T0: f64 = 712_175_599.559_659;

fn database() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ThreemaData.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE ZCONTACT (Z_PK INTEGER PRIMARY KEY, ZFIRSTNAME VARCHAR, ZLASTNAME VARCHAR, ZIDENTITY VARCHAR, ZPUBLICNICKNAME VARCHAR, ZVERIFIEDMOBILENO VARCHAR);
         CREATE TABLE ZCONVERSATION (Z_PK INTEGER PRIMARY KEY, ZCONTACT INTEGER, ZGROUPNAME VARCHAR, ZGROUPID BLOB, ZLASTUPDATE TIMESTAMP, ZUNREADMESSAGECOUNT INTEGER);
         CREATE TABLE ZMESSAGE (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZISOWN INTEGER, ZCONVERSATION INTEGER, ZSENDER INTEGER, ZDATE TIMESTAMP, ZDELIVERYDATE TIMESTAMP, ZREADDATE TIMESTAMP, ZDELETEDAT TIMESTAMP, ZID BLOB, ZQUOTEDMESSAGEID BLOB, ZTEXT VARCHAR, ZCAPTION VARCHAR, ZFILENAME VARCHAR, ZMIMETYPE VARCHAR, ZFILESIZE INTEGER, ZDATA INTEGER, ZTHUMBNAIL INTEGER, ZIMAGE INTEGER, ZTHUMBNAIL1 INTEGER, ZVIDEO INTEGER, ZTHUMBNAIL2 INTEGER, ZAUDIO INTEGER, ZDURATION FLOAT, ZLATITUDE FLOAT, ZLONGITUDE FLOAT, ZPOINAME VARCHAR, ZPOIADDRESS VARCHAR, ZTYPE1 INTEGER, ZARG BLOB);
         CREATE TABLE ZFILEDATA (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZDATA BLOB);
         CREATE TABLE ZIMAGEDATA (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZDATA BLOB, ZHEIGHT INTEGER, ZWIDTH INTEGER);
         CREATE TABLE ZVIDEODATA (Z_PK INTEGER PRIMARY KEY, ZDATA BLOB);
         CREATE TABLE ZAUDIODATA (Z_PK INTEGER PRIMARY KEY, ZDATA BLOB);
         INSERT INTO ZCONTACT VALUES (1, 'Bob', 'Durand', 'DX8X8X4S', 'Bob D', '+15551230000');
         INSERT INTO ZCONVERSATION VALUES (1, 1, NULL, NULL, 712177800.0, 2);",
    )
    .unwrap();
    let text = |pk: i64, own: i64, at: f64, words: &str, id: &[u8], quoted: Option<&[u8]>| {
        con.execute(
            "INSERT INTO ZMESSAGE (Z_PK, Z_ENT, ZISOWN, ZCONVERSATION, ZDATE, ZDELIVERYDATE, ZREADDATE, ZID, ZQUOTEDMESSAGEID, ZTEXT) VALUES (?1, 21, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![pk, own, at, at + 11.5, at + 14.5, id, quoted, words],
        )
        .unwrap();
    };
    text(
        1,
        1,
        T0,
        "Are you here yet?",
        b"\x01\x01\x01\x01\x01\x01\x01\x01",
        None,
    );
    text(
        2,
        0,
        T0 + 68.0,
        "I am. Took me a minute to flip over.",
        b"\x02\x02\x02\x02\x02\x02\x02\x02",
        None,
    );
    text(
        3,
        1,
        T0 + 120.0,
        "Quoting you",
        b"\x03\x03\x03\x03\x03\x03\x03\x03",
        Some(b"\x02\x02\x02\x02\x02\x02\x02\x02"),
    );
    // A call, with its length and who started it.
    con.execute(
        "INSERT INTO ZMESSAGE (Z_PK, Z_ENT, ZISOWN, ZCONVERSATION, ZDATE, ZTYPE1, ZARG) VALUES (4, 20, 0, 1, ?1, 11, ?2)",
        rusqlite::params![T0 + 200.0, br#"{"CallTime":"01:45","CallInitiator":true,"DateString":"14:50"}"#.to_vec()],
    )
    .unwrap();
    // A picture sent as a file: its file is an external binary (`02` and a name), its thumbnail inline.
    let mut external = vec![2u8];
    external.extend_from_slice(b"11111111-2222-4333-8444-555555555555");
    // Like the real value: the name ends with a NUL.
    external.push(0);
    con.execute("INSERT INTO ZFILEDATA VALUES (1, 5, ?1)", [external])
        .unwrap();
    // The second picture's file is inline (`01` and the bytes), with no thumbnail.
    let mut inline = vec![1u8];
    inline.extend_from_slice(&[0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);
    con.execute("INSERT INTO ZFILEDATA VALUES (2, 6, ?1)", [inline])
        .unwrap();
    let mut thumb = vec![1u8];
    thumb.extend_from_slice(&[0xff, 0xd8, 0xff, 0xe0, 9, 9]);
    con.execute(
        "INSERT INTO ZIMAGEDATA VALUES (1, NULL, ?1, 100, 100)",
        [thumb],
    )
    .unwrap();
    // A name that tries to leave the folder.
    let mut hostile = vec![2u8];
    hostile.extend_from_slice(b"../../secret");
    con.execute("INSERT INTO ZFILEDATA VALUES (3, 8, ?1)", [hostile])
        .unwrap();
    let file = |pk: i64, at: f64, name: &str, data: i64, thumb: Option<i64>| {
        con.execute(
            "INSERT INTO ZMESSAGE (Z_PK, Z_ENT, ZISOWN, ZCONVERSATION, ZDATE, ZFILENAME, ZMIMETYPE, ZFILESIZE, ZDATA, ZTHUMBNAIL, ZCAPTION) VALUES (?1, 17, 0, 1, ?2, ?3, 'image/jpeg', 307189, ?4, ?5, 'a caption')",
            rusqlite::params![pk, at, name, data, thumb],
        )
        .unwrap();
    };
    file(5, T0 + 300.0, "image-1.jpeg", 1, Some(1));
    file(6, T0 + 310.0, "image-2.jpeg", 2, None);
    file(8, T0 + 330.0, "evil.jpeg", 3, None);
    con.execute(
        "INSERT INTO ZMESSAGE (Z_PK, Z_ENT, ZISOWN, ZCONVERSATION, ZDATE, ZLATITUDE, ZLONGITUDE, ZPOIADDRESS) VALUES (7, 19, 0, 1, ?1, 47.21, -1.5, '12 rue des Essais')",
        [T0 + 320.0],
    )
    .unwrap();
    // The user deletes a message: SQLite leaves its cell in the page.
    for i in 20..40 {
        text(
            i,
            1,
            T0 + 1000.0 + i as f64,
            &format!("filler message {i} with enough words to take some room"),
            &[i as u8; 8],
            None,
        );
    }
    text(
        50,
        0,
        T0 + 2000.0,
        "Here is your dirty message. Delete it.",
        b"\x50\x50\x50\x50\x50\x50\x50\x50",
        None,
    );
    con.execute("DELETE FROM ZMESSAGE WHERE Z_PK = 50", [])
        .unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn store() -> Store {
    read(&Database::open(Arc::new(BytesSource::new(database())), None).unwrap())
}

#[test]
fn the_conversation_the_person_and_what_was_said() {
    let s = store();
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Bob Durand"));
    assert_eq!(s.chats[0].key, "DX8X8X4S");
    assert_eq!(s.chats[0].unread, 2);
    let by = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    let first = by(1);
    assert!(first.from_me);
    // 712175599 s after 2001-01-01.
    assert_eq!(first.sent.as_deref(), Some("2023-07-27 18:33:19"));
    // Delivered 11.5 s later, read 14.5 s later: what the other person's app told.
    assert_eq!(
        first.receipts.as_deref(),
        Some("Bob Durand: Delivered 2023-07-27 18:33:31 UTC\nBob Durand: Read 2023-07-27 18:33:34 UTC")
    );
    let second = by(2);
    assert!(!second.from_me);
    assert_eq!(second.sender_name.as_deref(), Some("Bob Durand"));
    assert_eq!(second.receipts, None);
    // A reply quotes the message it names by its identifier.
    assert_eq!(
        by(3).quote.as_deref(),
        Some("Bob Durand: I am. Took me a minute to flip over.")
    );
    assert!(s
        .contacts
        .iter()
        .any(|c| c.phone.as_deref() == Some("+15551230000")));
}

#[test]
fn calls_and_locations() {
    let s = store();
    let call = s.messages.iter().find(|m| m.row == 4).unwrap();
    assert_eq!(call.kind, MessageKind::Call);
    assert_eq!(call.text.as_deref(), Some("call: 01:45"));
    assert!(call.from_me);
    let place = s.messages.iter().find(|m| m.row == 7).unwrap();
    assert_eq!(place.kind, MessageKind::Location);
    let a = place.attachment.as_ref().unwrap();
    assert_eq!((a.latitude, a.longitude), (Some(47.21), Some(-1.5)));
    assert_eq!(a.title.as_deref(), Some("12 rue des Essais"));
}

#[test]
fn media_inside_the_store_and_beside_it_are_both_found() {
    let s = store();
    let by = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    // An external file: its path under the store's folder, and the thumbnail the store keeps.
    let ext = by(5);
    assert_eq!(ext.kind, MessageKind::Image);
    assert_eq!(ext.text.as_deref(), Some("a caption"));
    let a = ext.attachment.as_ref().unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some(".ThreemaData_SUPPORT/_EXTERNAL_DATA/11111111-2222-4333-8444-555555555555")
    );
    assert_eq!(
        a.thumbnail_data.as_deref(),
        Some(&[0xff, 0xd8, 0xff, 0xe0, 9, 9][..])
    );
    // An inline file: the bytes are the picture.
    let inline = by(6).attachment.as_ref().unwrap();
    assert_eq!(inline.path, None);
    assert_eq!(
        inline.thumbnail_data.as_deref(),
        Some(&[0xff, 0xd8, 0xff, 0xe0, 1, 2, 3][..])
    );
    // A name that leaves the folder is no file: the message has no picture, and it is counted.
    let evil = by(8).attachment.as_ref().unwrap();
    assert!(evil.path.is_none() && evil.thumbnail_data.is_none());
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "attachments")
        .unwrap();
    assert_eq!(fact.value, "2 of 3 with a file or a picture in the store");
}

#[test]
fn a_deleted_message_comes_back_with_its_words() {
    let s = store();
    let gone: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .collect();
    assert_eq!(gone.len(), 1);
    assert_eq!(
        gone[0].text.as_deref(),
        Some("Here is your dirty message. Delete it.")
    );
}

#[test]
fn external_binaries_are_told_apart_and_bounded() {
    assert!(matches!(external_binary(&[1, 7, 8]), Some(Data::Inline(b)) if *b == [7, 8]));
    assert!(matches!(external_binary(b"\x02abc-123"), Some(Data::External(n)) if n == "abc-123"));
    assert!(external_binary(b"\x02../x").is_none());
    assert!(matches!(external_binary(b"\x02abc-123\0"), Some(Data::External(n)) if n == "abc-123"));
    assert!(external_binary(b"\x02").is_none());
    assert!(external_binary(&[1]).is_none());
    assert!(external_binary(&[]).is_none());
    assert!(external_binary(&[9, 1, 2]).is_none());
}

#[test]
fn only_the_threema_store_and_its_files_are_threemas() {
    let p = "/private/var/mobile/Containers/Shared/AppGroup/05F1/ThreemaData.sqlite";
    assert!(is_database(p));
    assert!(!is_database("/x/other.sqlite"));
    assert!(crate::messenger::locate(p).is_some_and(|l| l.app == APP));
    let base = "/private/var/mobile/Containers/Shared/AppGroup/05F1";
    let category = |f: &str| crate::messenger::file_category(APP, &format!("{base}/{f}"));
    assert_eq!(category("ThreemaData.sqlite-wal"), "database");
    assert_eq!(
        category(".ThreemaData_SUPPORT/_EXTERNAL_DATA/C101"),
        "media"
    );
}

#[test]
fn damaged_stores_never_panic() {
    let original = database();
    let mut seed = 0x7a7a_1357_9bdf_0246u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..300 {
        let mut bytes = original.clone();
        for _ in 0..1 + round % 8 {
            let at = (next() as usize) % bytes.len();
            bytes[at] = next() as u8;
        }
        if round % 5 == 0 {
            bytes.truncate((next() as usize) % bytes.len());
        }
        if let Ok(db) = Database::open(Arc::new(BytesSource::new(bytes)), None) {
            let _ = read(&db);
        }
    }
}

/// A real store (`FORENSICS_THREEMA_DB`: `ThreemaData.sqlite`, its `-wal` beside it).
#[test]
#[ignore]
fn real_threema_store() {
    let Ok(path) = std::env::var("FORENSICS_THREEMA_DB") else {
        return;
    };
    let db: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = std::fs::read(format!("{path}-wal"))
        .ok()
        .map(|w| Arc::new(BytesSource::new(w)) as Arc<dyn crate::datasource::DataSource>);
    let s = read(&Database::open(db, wal).unwrap());
    eprintln!(
        "{} chats, {} messages ({} deleted), {} contacts; {:?}",
        s.chats.len(),
        s.messages.len(),
        s.messages
            .iter()
            .filter(|m| m.kind == MessageKind::Deleted)
            .count(),
        s.contacts.len(),
        s.account.facts
    );
    for m in &s.messages {
        eprintln!(
            "{:?} {} {:?} {:?} {:?}",
            m.sent,
            m.from_me,
            m.kind,
            m.text,
            m.attachment
                .as_ref()
                .map(|a| (a.path.clone(), a.thumbnail_data.as_ref().map(|t| t.len())))
        );
    }
}
