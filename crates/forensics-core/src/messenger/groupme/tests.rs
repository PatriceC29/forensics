use super::*;
use crate::datasource::memory::BytesSource;
use plist::{Dictionary, Uid, Value};
use std::sync::Arc;

const OWNER: &str = "90000001";
const PARTNER: &str = "90000002";
const OTHER: &str = "120000003";
/// 2022-11-15 01:05:04 UTC, in Core Data seconds.
const T0: f64 = 690_167_104.0;

/// An archived `NSSet` of strings, as `ZFAVORITEDBY` holds it.
fn set_of(ids: &[&str]) -> Vec<u8> {
    let mut root = Dictionary::new();
    root.insert(
        "NS.objects".into(),
        Value::Array(
            (0..ids.len())
                .map(|i| Value::Uid(Uid::new(2 + i as u64)))
                .collect(),
        ),
    );
    let mut objects = vec![Value::String("$null".into()), Value::Dictionary(root)];
    objects.extend(ids.iter().map(|i| Value::String((*i).into())));
    let mut top = Dictionary::new();
    top.insert("root".into(), Value::Uid(Uid::new(1)));
    let mut d = Dictionary::new();
    d.insert("$archiver".into(), Value::String("NSKeyedArchiver".into()));
    d.insert("$top".into(), Value::Dictionary(top));
    d.insert("$objects".into(), Value::Array(objects));
    let mut out = Vec::new();
    Value::Dictionary(d).to_writer_binary(&mut out).unwrap();
    out
}

fn database() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("GroupMe.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&format!(
        "CREATE TABLE ZGMCHAT (Z_PK INTEGER PRIMARY KEY, ZCHATID VARCHAR, ZCHATTYPE VARCHAR, ZNAME VARCHAR, ZCREATORID VARCHAR, ZCREATEDAT TIMESTAMP, ZLASTMESSAGEDATE TIMESTAMP, ZUNREADCOUNT INTEGER, ZHIDDEN INTEGER, ZLASTREADIDBYOTHERUSER VARCHAR, ZLASTREADTIMEBYOTHERUSER TIMESTAMP);
         CREATE TABLE ZGMMEMBER (Z_PK INTEGER PRIMARY KEY, ZGROUP INTEGER, ZCREATOR INTEGER, ZGLOBALUSERID VARCHAR, ZNAME VARCHAR, ZSTATE VARCHAR);
         CREATE TABLE ZGMRELATIONSHIP (Z_PK INTEGER PRIMARY KEY, ZUSERID VARCHAR, ZNAME VARCHAR, ZPHONENUMBER VARCHAR);
         CREATE TABLE ZGMMESSAGE (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZUSER INTEGER, ZGROUP INTEGER, ZUSERID VARCHAR, ZNAME VARCHAR, ZCREATEDAT TIMESTAMP, ZREFERENCEID VARCHAR, ZCHATTEXT VARCHAR, ZSYSTEM INTEGER, ZHIDDEN INTEGER, ZFAVORITE INTEGER, ZTYPINGNOTIFICATION INTEGER, ZSYSTEMEVENT BLOB, ZMESSAGEDELETIONSTATUS BLOB, ZFAVORITEDBY BLOB);
         CREATE TABLE ZGMATTACHMENT (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZTYPE VARCHAR, ZURL VARCHAR, ZLAT FLOAT, ZLNG FLOAT, ZVENUENAME VARCHAR, ZREPLYID VARCHAR, ZBASEREPLYID VARCHAR, ZFILENAME VARCHAR, ZFILESIZE VARCHAR);
         INSERT INTO ZGMCHAT VALUES (1, '{PARTNER}', 'direct_message', 'Bob Durand', NULL, NULL, NULL, 0, 0, 'message101', {t1});
         INSERT INTO ZGMCHAT VALUES (2, '{OTHER}', 'direct_message', 'Chloe Petit', NULL, NULL, NULL, 1, 0, NULL, NULL);
         INSERT INTO ZGMCHAT VALUES (3, '70000004', 'group', 'Forensic Group', '{PARTNER}', {t0}, NULL, 0, 0, NULL, NULL);
         INSERT INTO ZGMMEMBER VALUES (1, 3, 2, '{PARTNER}', 'Bob Durand', 'active');
         INSERT INTO ZGMMEMBER VALUES (2, 3, 0, '{OWNER}', 'Alice Martin', 'active');
         INSERT INTO ZGMRELATIONSHIP VALUES (1, '555', 'Viv', '+15550001111');",
        t0 = T0,
        t1 = T0 + 400.0
    ))
    .unwrap();
    let msg = |pk: i64,
               ent: i64,
               user: Option<i64>,
               group: Option<i64>,
               from: &str,
               name: &str,
               at: f64,
               reference: &str,
               words: Option<&str>| {
        con.execute(
            "INSERT INTO ZGMMESSAGE (Z_PK, Z_ENT, ZUSER, ZGROUP, ZUSERID, ZNAME, ZCREATEDAT, ZREFERENCEID, ZCHATTEXT, ZSYSTEM, ZHIDDEN) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0)",
            rusqlite::params![pk, ent, user, group, from, name, at, reference, words],
        )
        .unwrap();
    };
    msg(
        1,
        15,
        Some(1),
        None,
        PARTNER,
        "Bob Durand",
        T0,
        "message100",
        Some("I'm here."),
    );
    msg(
        2,
        15,
        Some(1),
        None,
        OWNER,
        "Alice Martin",
        T0 + 60.0,
        "message101",
        Some("Same."),
    );
    msg(
        3,
        15,
        Some(1),
        None,
        OWNER,
        "Alice Martin",
        T0 + 120.0,
        "line102",
        None,
    );
    msg(
        4,
        15,
        Some(1),
        None,
        PARTNER,
        "Bob Durand",
        T0 + 180.0,
        "message103",
        Some("Yep!"),
    );
    msg(
        5,
        15,
        Some(1),
        None,
        OWNER,
        "GroupMe",
        T0 + 240.0,
        "message104",
        Some("This message has been deleted"),
    );
    msg(
        6,
        15,
        Some(1),
        None,
        PARTNER,
        "Bob Durand",
        T0 + 300.0,
        "message105",
        Some("Two places"),
    );
    msg(
        7,
        15,
        Some(2),
        None,
        OWNER,
        "Alice Martin",
        T0 + 360.0,
        "message106",
        Some("Hi Chloe"),
    );
    msg(
        8,
        15,
        Some(2),
        None,
        OTHER,
        "Chloe Petit",
        9_999_999_999.0,
        "message107",
        Some("..."),
    );
    msg(
        9,
        16,
        None,
        Some(3),
        "system",
        "GroupMe",
        T0 + 420.0,
        "message108",
        Some("Bob Durand has started a call"),
    );
    con.execute_batch(
        "UPDATE ZGMMESSAGE SET ZTYPINGNOTIFICATION = 1 WHERE Z_PK = 8;
         UPDATE ZGMMESSAGE SET ZSYSTEM = 1 WHERE Z_PK = 9;
         UPDATE ZGMMESSAGE SET ZMESSAGEDELETIONSTATUS = x'01' WHERE Z_PK = 5;
         UPDATE ZGMMESSAGE SET ZHIDDEN = 1 WHERE Z_PK = 4;
         INSERT INTO ZGMATTACHMENT (Z_PK, ZMESSAGE, ZTYPE, ZURL) VALUES (1, 3, 'image', 'https://i.groupme.com/946x750.jpeg.933e649a');
         INSERT INTO ZGMATTACHMENT (Z_PK, ZMESSAGE, ZTYPE, ZREPLYID) VALUES (2, 4, 'reply', '100');
         INSERT INTO ZGMATTACHMENT (Z_PK, ZMESSAGE, ZTYPE, ZLAT, ZLNG, ZVENUENAME) VALUES (3, 6, 'location', 47.218371, -1.553621, '12 rue des Essais');
         INSERT INTO ZGMATTACHMENT (Z_PK, ZMESSAGE, ZTYPE, ZLAT, ZLNG, ZVENUENAME) VALUES (4, 6, 'location', 35.6, -78.8, 'Second place');",
    )
    .unwrap();
    con.execute(
        "UPDATE ZGMMESSAGE SET ZSYSTEMEVENT = ?1 WHERE Z_PK = 9",
        rusqlite::params![b"xx group.call.started yy".to_vec()],
    )
    .unwrap();
    con.execute(
        "UPDATE ZGMMESSAGE SET ZFAVORITEDBY = ?1 WHERE Z_PK = 2",
        rusqlite::params![set_of(&[PARTNER])],
    )
    .unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn store() -> Store {
    read(&Database::open(Arc::new(BytesSource::new(database())), None).unwrap())
}

#[test]
fn the_owner_is_who_talks_in_every_direct_chat_and_conversations_are_named() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some(OWNER));
    assert_eq!(s.account.name.as_deref(), Some("Alice Martin"));
    let direct = s
        .chats
        .iter()
        .find(|c| c.key == format!("user-{PARTNER}"))
        .unwrap();
    assert_eq!(direct.kind, ChatKind::Direct);
    assert_eq!(direct.name.as_deref(), Some("Bob Durand"));
    let group = s.chats.iter().find(|c| c.key == "group-70000004").unwrap();
    assert_eq!(group.kind, ChatKind::Group);
    assert_eq!(group.creator.as_deref(), Some(PARTNER));
    assert_eq!(group.created.as_deref(), Some("2022-11-15 01:05:04"));
    assert_eq!(group.members.len(), 2);
    assert!(group.members.iter().any(|m| m.id == PARTNER && m.admin));
    assert!(s
        .contacts
        .iter()
        .any(|c| c.id == "555" && c.phone.is_some()));
    assert!(s.contacts.iter().all(|c| c.id != OWNER));
}

#[test]
fn directions_kinds_notices_and_the_typing_mark() {
    let s = store();
    let by = |pk: i64| s.messages.iter().find(|m| m.row == pk);
    assert!(by(1).is_some_and(|m| !m.from_me && m.sender.as_deref() == Some(PARTNER)));
    assert!(by(2).is_some_and(|m| m.from_me));
    // A transient "..." is not a message.
    assert!(by(8).is_none());
    // A notice of the group, about a call.
    let call = by(9).unwrap();
    assert_eq!(call.kind, MessageKind::Call);
    assert!(!call.from_me && call.sender.is_none());
    assert_eq!(call.sent.as_deref(), Some("2022-11-15 01:12:04"));
    // Deleted for both sides: the application's placeholder is not what was said.
    let gone = by(5).unwrap();
    assert_eq!(gone.kind, MessageKind::Deleted);
    assert_eq!(gone.text, None);
    assert!(gone.from_me);
}

#[test]
fn a_picture_a_place_a_reply_a_like_and_a_read_mark() {
    let s = store();
    let by = |pk: i64| s.messages.iter().find(|m| m.row == pk).unwrap();
    // The store names the picture's address and nothing else: no file, never fetched.
    let pic = by(3);
    assert_eq!(pic.kind, MessageKind::Image);
    let a = pic.attachment.as_ref().unwrap();
    assert_eq!(
        a.url.as_deref(),
        Some("https://i.groupme.com/946x750.jpeg.933e649a")
    );
    assert!(a.path.is_none());
    // The reply names the message it answers by its number.
    assert_eq!(by(4).quote.as_deref(), Some("Bob Durand: I'm here."));
    // Two places in one message: the first is the attachment, the second is kept in the text.
    let place = by(6);
    assert_eq!(place.kind, MessageKind::Location);
    assert_eq!(
        place.attachment.as_ref().unwrap().title.as_deref(),
        Some("12 rue des Essais")
    );
    assert!(place.text.as_deref().unwrap().contains("Second place"));
    // Who liked it.
    assert_eq!(by(2).reactions.as_deref(), Some("❤️ Bob Durand"));
    // The last message the other person read, from the chat.
    assert!(by(2)
        .receipts
        .as_deref()
        .unwrap()
        .starts_with("Bob Durand: Read 2022-11-15 01:11:44"));
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.clone())
    };
    assert_eq!(
        fact("attachments").as_deref(),
        Some("1 pictures, 0 files on the device (the store names addresses only)")
    );
    assert_eq!(fact("hiddenMessages").as_deref(), Some("1"));
}

#[test]
fn only_the_store_in_application_support_is_groupmes() {
    assert!(is_database(
        "/a/Containers/Data/Application/X/Library/Application Support/GroupMe.sqlite"
    ));
    assert!(!is_database(
        "/a/Containers/Data/Application/X/Documents/GroupMe.sqlite"
    ));
    assert_eq!(number_of("message166847430402939844"), "166847430402939844");
    assert_eq!(number_of("line166847424586197970"), "166847424586197970");
}

#[test]
fn damaged_stores_never_panic() {
    let original = database();
    let mut seed = 0x0bad_cafe_1234_5678u64;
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
    // A damaged archive is no likes, never a panic.
    let set = set_of(&[PARTNER]);
    for n in 0..set.len() {
        let _ = strings_of(&set[..n]);
    }
}

/// A real store (`FORENSICS_GROUPME_DB`: a `GroupMe.sqlite`, its `-wal` beside it): the counts.
#[test]
#[ignore]
fn real_groupme_store() {
    let Ok(path) = std::env::var("FORENSICS_GROUPME_DB") else {
        return;
    };
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = std::fs::read(format!("{path}-wal"))
        .ok()
        .map(|w| Arc::new(BytesSource::new(w)) as Arc<dyn crate::datasource::DataSource>);
    let db = Database::open(src, wal).unwrap();
    let s = read(&db);
    println!(
        "account {:?} {:?}: chats {} contacts {} messages {}",
        s.account.id,
        s.account.name,
        s.chats.len(),
        s.contacts.len(),
        s.messages.len()
    );
    for f in &s.account.facts {
        println!("  {} = {}", f.key, f.value);
    }
    for m in s.messages.iter().filter(|m| {
        m.kind == MessageKind::Deleted
            || m.quote.is_some()
            || m.reactions.is_some()
            || m.receipts.is_some()
            || m.kind == MessageKind::Call
    }) {
        println!(
            "{} {:?} {:?} {:?} quote {:?} likes {:?} read {:?}",
            m.row, m.sent, m.kind, m.text, m.quote, m.reactions, m.receipts
        );
    }
}
