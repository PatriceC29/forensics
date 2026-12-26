use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Messaging.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

/// 2026-01-01 00:00:00 UTC, in seconds since 2001.
const T0: i64 = 788_918_400;

fn store() -> Store {
    let db = open(&format!(
        "CREATE TABLE ZCHATCIRCLE (Z_PK INTEGER PRIMARY KEY, ZCREATEDAT TIMESTAMP, ZCIRCLEID VARCHAR, ZNAME VARCHAR);
         CREATE TABLE ZCHATMEMBER (Z_PK INTEGER PRIMARY KEY, ZISADMIN INTEGER, ZISLOGGEDINUSER INTEGER, ZCIRCLE INTEGER, ZEMAIL VARCHAR, ZFIRSTNAME VARCHAR, ZLASTNAME VARCHAR, ZMEMBERID VARCHAR, ZPHONE VARCHAR);
         CREATE TABLE Z_2MESSAGETHREADS (Z_2PARTICIPANTS INTEGER, Z_7MESSAGETHREADS INTEGER);
         CREATE TABLE ZCHATMESSAGETHREAD (Z_PK INTEGER PRIMARY KEY, ZISLOCALLYDELETED INTEGER, ZCIRCLE INTEGER, ZTHREADID VARCHAR);
         CREATE TABLE ZCHATMESSAGE (Z_PK INTEGER PRIMARY KEY, ZISLIKED INTEGER, ZISLOCALLYDELETED INTEGER, ZSENTSTATUSASINTEGER INTEGER, ZLOCATION INTEGER, ZPHOTO INTEGER, ZSENDER INTEGER, ZTHREAD INTEGER, ZDATE TIMESTAMP, ZMESSAGEID VARCHAR, ZMESSAGETEXT VARCHAR);
         CREATE TABLE ZCHATMESSAGEPHOTO (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZHEIGHT FLOAT, ZWIDTH FLOAT, ZREMOTEURL VARCHAR);
         CREATE TABLE ZCHATMESSAGELOCATION (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZLATITUDE FLOAT, ZLONGITUDE FLOAT, ZADDRESS1 VARCHAR, ZNAME VARCHAR);
         INSERT INTO ZCHATCIRCLE VALUES (1, {T0}, 'C-1', 'Les voisins');
         INSERT INTO ZCHATMEMBER VALUES (1, 1, 1, 1, 'me@example.org', 'Ada', 'Lovelace', 'M-ME', '+33600000001');
         INSERT INTO ZCHATMEMBER VALUES (2, 0, 0, 1, 'bob@example.org', 'Bob', 'Martin', 'M-BOB', '+33600000002');
         INSERT INTO ZCHATMESSAGETHREAD VALUES (1, 0, 1, 'TH-1');
         INSERT INTO Z_2MESSAGETHREADS VALUES (1, 1), (2, 1);
         INSERT INTO ZCHATMESSAGE VALUES (1, 0, 0, 2, NULL, NULL, 1, 1, {a}, 'm1', 'Tu es là ?');
         INSERT INTO ZCHATMESSAGE VALUES (2, 0, 0, 2, NULL, 1, 2, 1, {b}, 'm2', 'Bob sent a photo. Update app to view photo.');
         INSERT INTO ZCHATMESSAGEPHOTO VALUES (1, 2, 600, 800, 'https://cdn.example.org/m/abc.jpg');
         INSERT INTO ZCHATMESSAGE VALUES (3, 0, 1, 2, NULL, NULL, 2, 1, {c}, 'm3', 'À effacer.');
         INSERT INTO ZCHATMESSAGE VALUES (4, 0, 0, 2, 1, NULL, 1, 1, {d}, 'm4', NULL);
         INSERT INTO ZCHATMESSAGELOCATION VALUES (1, 4, 48.85, 2.35, '1 rue Exemple', 'Le parc');",
        a = T0 + 60,
        b = T0 + 120,
        c = T0 + 180,
        d = T0 + 240,
    ));
    assert!(is_store(&db));
    read(&db, &[])
}

#[test]
fn a_circles_conversation_is_read_with_its_people_pictures_places_and_deletions() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some("M-ME"));
    assert_eq!(s.account.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Les voisins"));
    assert_eq!(s.chats[0].members.len(), 2);
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.contacts[0].phone.as_deref(), Some("+33600000002"));
    let m = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    assert!(m(1).from_me);
    assert_eq!(m(1).sent.as_deref(), Some("2026-01-01 00:01:00"));
    assert_eq!(m(1).text.as_deref(), Some("Tu es là ?"));
    assert_eq!(m(2).sender.as_deref(), Some("M-BOB"));
    assert_eq!(m(2).sender_name.as_deref(), Some("Bob Martin"));
    assert_eq!(m(2).kind, MessageKind::Image);
    // The placeholder is not the user's words.
    assert_eq!(m(2).text.as_deref(), Some("800 x 600 (kept on the server)"));
    assert_eq!(
        m(2).attachment.as_ref().unwrap().url.as_deref(),
        Some("https://cdn.example.org/m/abc.jpg")
    );
    // Deleted on the phone: still there, words and all.
    assert_eq!(m(3).kind, MessageKind::Deleted);
    assert_eq!(m(3).text.as_deref(), Some("À effacer."));
    assert_eq!(m(4).kind, MessageKind::Location);
    let place = m(4).attachment.as_ref().unwrap();
    assert_eq!((place.latitude, place.longitude), (Some(48.85), Some(2.35)));
    assert_eq!(place.title.as_deref(), Some("Le parc, 1 rue Exemple"));
    assert_eq!(
        s.chats[0].last_message.as_deref(),
        Some("2026-01-01 00:04:00")
    );
}

#[test]
fn another_applications_messaging_store_is_not_taken_for_life360s() {
    let db = open("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);");
    assert!(!is_store(&db));
    assert!(read(&db, &[]).messages.is_empty());
    assert!(is_database(
        "/x/Containers/Data/Application/U/Library/Application Support/Messaging.sqlite"
    ));
    assert!(!is_database("/x/Library/Messaging.sqlite"));
}

/// A real store (`FORENSICS_LIFE360_DB`, its `-wal` beside it): every message.
#[test]
#[ignore]
fn real_life360_store() {
    let Ok(path) = std::env::var("FORENSICS_LIFE360_DB") else {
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
    // The HTTP cache (`FORENSICS_LIFE360_CACHE`, its `-wal` beside it), for the check-ins.
    let places = std::env::var("FORENSICS_LIFE360_CACHE")
        .ok()
        .map(|c| {
            let open = |p: &str| {
                crate::datasource::file_source::FileDataSource::open(std::path::Path::new(p))
                    .ok()
                    .map(|w| Arc::new(w) as Arc<dyn crate::datasource::DataSource>)
            };
            let db = Database::open(open(&c).unwrap(), open(&format!("{c}-wal"))).unwrap();
            let entries = super::super::clubhouse::entries(&db, "", &is_checkin_url, &|_| None);
            let bodies: Vec<&[u8]> = entries
                .iter()
                .filter(|e| is_checkin_url(&e.url))
                .filter_map(|e| e.body.as_deref())
                .collect();
            checkins(&bodies)
        })
        .unwrap_or_default();
    let s = read(&Database::open(src, wal).unwrap(), &places);
    println!(
        "{:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for c in &s.chats {
        println!("chat {} {:?} {:?}", c.key, c.name, c.members.len());
    }
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment.as_ref().and_then(|a| a.url.clone())
        );
    }
}

#[test]
fn check_ins_of_the_http_cache_are_places_sent_to_the_circles_conversation() {
    // `allplaces` and `checkin` replies: the same place once; the object id gives the time.
    let all = br#"{"places":[{"id":"P1","source":"f","source_id":"venue1:6955c500aaaaaaaaaaaaaaaa","owner_id":"M-BOB","name":"Le parc","latitude":48.85,"longitude":2.35,"address":"1 rue Exemple","circle_id":"C-1"},
        {"id":"P2","source_id":"venue2:6955c564bbbbbbbbbbbbbbbb","owner_id":"M-ME","name":"La gare","latitude":48.8,"longitude":2.3,"address":"2 place Exemple","circle_id":"C-1"}]}"#;
    let one = br#"{"id":"P2","source_id":"venue2:6955c564bbbbbbbbbbbbbbbb","owner_id":"M-ME","name":"La gare","circle_id":"C-1"}"#;
    let places = checkins(&[&all[..], &one[..], b"not json"]);
    assert_eq!(places.len(), 2);
    assert_eq!(places[0].time.as_deref(), Some("2026-01-01 00:51:12"));
    assert!(is_checkin_url(
        "https://api.life360.com/v3/circles/C-1/allplaces"
    ));
    assert!(is_checkin_url(
        "https://api.life360.com/v3/circles/C-1/checkin"
    ));
    assert!(!is_checkin_url(
        "https://api.life360.com/v3/circles/C-1/members"
    ));
    let db = open("CREATE TABLE ZCHATCIRCLE (Z_PK INTEGER PRIMARY KEY, ZCREATEDAT TIMESTAMP, ZCIRCLEID VARCHAR, ZNAME VARCHAR);
         CREATE TABLE ZCHATMEMBER (Z_PK INTEGER PRIMARY KEY, ZISADMIN INTEGER, ZISLOGGEDINUSER INTEGER, ZCIRCLE INTEGER, ZEMAIL VARCHAR, ZFIRSTNAME VARCHAR, ZLASTNAME VARCHAR, ZMEMBERID VARCHAR, ZPHONE VARCHAR);
         CREATE TABLE ZCHATMESSAGE (Z_PK INTEGER PRIMARY KEY, ZTHREAD INTEGER);
         INSERT INTO ZCHATCIRCLE VALUES (1, 0, 'C-1', 'Les voisins');
         INSERT INTO ZCHATMEMBER VALUES (1, 1, 1, 1, NULL, 'Ada', NULL, 'M-ME', NULL);
         INSERT INTO ZCHATMEMBER VALUES (2, 0, 0, 1, NULL, 'Bob', NULL, 'M-BOB', NULL);");
    let s = read(&db, &places);
    // No thread in the store: the circle gets a conversation of its own.
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Les voisins"));
    assert_eq!(s.messages.len(), 2);
    let bob = &s.messages[0];
    assert_eq!(bob.kind, MessageKind::Location);
    assert!(!bob.from_me);
    assert_eq!(bob.sender_name.as_deref(), Some("Bob"));
    assert_eq!(
        bob.text.as_deref(),
        Some("Checked in: Le parc, 1 rue Exemple")
    );
    assert!(s.messages[1].from_me);
}
