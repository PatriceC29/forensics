use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

const OWNER: &str = "11111111-2222-4333-8444-555555555555";
const PEER: &str = "66666666-7777-4888-8999-aaaaaaaaaaaa";
const CONV: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const NONCE_PIC: &str = "bbbbbbbb-0000-4000-8000-000000000002";

fn raw(uuid: &str) -> String {
    format!("x'{}'", uuid.replace('-', ""))
}

fn len(field: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![field << 3 | 2, body.len() as u8];
    out.extend(body);
    out
}

/// A `GenericMessage`: `{1: id, 2: {1: words}}`.
fn generic(words: &str) -> String {
    let mut m = len(1, b"id");
    m.extend(len(2, &len(1, words.as_bytes())));
    format!(
        "x'{}'",
        m.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// A `GenericMessage` holding a place: `{1: id, 13: {1: longitude, 2: latitude, 3: name}}`.
fn located(lon: f32, lat: f32, name: &str) -> String {
    let mut inner = vec![0x0d];
    inner.extend(lon.to_le_bytes());
    inner.push(0x15);
    inner.extend(lat.to_le_bytes());
    inner.extend(len(3, name.as_bytes()));
    let mut m = len(1, b"id");
    m.extend(len(13, &inner));
    format!(
        "x'{}'",
        m.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.wiredatabase");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

fn sql() -> String {
    format!(
        "CREATE TABLE ZUSER (Z_PK INTEGER PRIMARY KEY, ZNAME VARCHAR, ZHANDLE VARCHAR, ZPHONENUMBER VARCHAR, ZREMOTEIDENTIFIER_DATA BLOB);
         CREATE TABLE ZCONVERSATION (Z_PK INTEGER PRIMARY KEY, ZCONVERSATIONTYPE INTEGER, ZUSERDEFINEDNAME VARCHAR, ZREMOTEIDENTIFIER_DATA BLOB);
         CREATE TABLE ZMESSAGE (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZSENDER INTEGER, ZVISIBLEINCONVERSATION INTEGER, ZSERVERTIMESTAMP TIMESTAMP, ZQUOTE INTEGER, ZNONCE_DATA BLOB, ZISEXPIRED INTEGER, ZSYSTEMMESSAGETYPE INTEGER, ZDURATION FLOAT, ZTEXT VARCHAR);
         CREATE TABLE ZGENERICMESSAGEDATA (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZDATA BLOB);
         CREATE TABLE ZREACTION (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZUNICODEVALUE VARCHAR);
         CREATE TABLE Z_20USERS (Z_20REACTIONS INTEGER, Z_24USERS INTEGER);
         INSERT INTO ZUSER VALUES (1, 'Owner', 'owner', NULL, {o}), (2, 'Peer', 'peer', NULL, {p});
         INSERT INTO ZCONVERSATION VALUES (1, 2, NULL, {c}), (2, 1, NULL, x'cccccccc000040008000000000000009');
         INSERT INTO ZMESSAGE VALUES (1, 12, 2, 1, 725000000.0, NULL, NULL, 0, NULL, NULL, NULL);
         INSERT INTO ZMESSAGE VALUES (2, 12, 1, 1, 725000060.0, 1, NULL, 0, NULL, NULL, NULL);
         INSERT INTO ZMESSAGE VALUES (3, 11, 2, 1, 725000120.0, NULL, {n}, 0, NULL, NULL, NULL);
         INSERT INTO ZMESSAGE VALUES (4, 15, 2, 1, 725000180.0, NULL, NULL, 0, 18, 94.7, NULL);
         INSERT INTO ZMESSAGE VALUES (5, 12, 1, 2, 725000240.0, NULL, NULL, 0, NULL, NULL, NULL);
         INSERT INTO ZMESSAGE VALUES (6, 12, 2, 1, 725000300.0, NULL, NULL, 0, NULL, NULL, NULL);
         INSERT INTO ZGENERICMESSAGEDATA VALUES (1, 1, {g1}), (2, 2, {g2}), (3, 5, {g3}), (4, 6, {g4});
         INSERT INTO ZREACTION VALUES (1, 2, '👍');
         INSERT INTO Z_20USERS VALUES (1, 2);",
        o = raw(OWNER),
        p = raw(PEER),
        c = raw(CONV),
        n = raw(NONCE_PIC),
        g1 = generic("I'm here!"),
        g2 = generic("Agreed."),
        g3 = generic("sync noise"),
        g4 = located(-78.5, 35.5, "Silver Lake, KS"),
    )
}

#[test]
fn texts_quotes_reactions_calls_and_the_self_conversation_are_read() {
    assert_eq!(
        account_of("/g/AccountData/ABC/store/store.wiredatabase"),
        Some("ABC")
    );
    assert!(is_database("/g/AccountData/ABC/store/store.wiredatabase"));
    assert_eq!(
        cache_folder("/g/AccountData/abc/store/store.wiredatabase").as_deref(),
        Some("/g/Library/Caches/wire-account-ABC")
    );
    let s = read(&open(&sql()), Some(OWNER), &[]);
    assert_eq!(s.account.name.as_deref(), Some("Owner"));
    assert_eq!(s.account.id.as_deref(), Some(OWNER));
    // The self conversation's messages are the application's own state: not read.
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Peer"));
    assert_eq!(s.messages.len(), 5);
    let m = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    assert_eq!(m(1).text.as_deref(), Some("I'm here!"));
    assert!(!m(1).from_me && m(2).from_me);
    assert_eq!(m(1).sent.as_deref(), Some("2023-12-23 04:53:20"));
    assert_eq!(m(2).quote.as_deref(), Some("Peer: I'm here!"));
    assert_eq!(m(2).reactions.as_deref(), Some("👍 Peer"));
    assert_eq!(m(4).kind, MessageKind::Call);
    assert_eq!(m(4).text.as_deref(), Some("call: 95 s"));
    let place = m(6).attachment.as_ref().unwrap();
    assert_eq!(m(6).kind, MessageKind::Location);
    assert_eq!((place.latitude, place.longitude), (Some(35.5), Some(-78.5)));
    assert_eq!(place.title.as_deref(), Some("Silver Lake, KS"));
    assert_eq!(s.contacts.len(), 1);
}

#[test]
fn a_picture_is_the_cache_file_named_by_the_hash_of_message_sender_and_conversation() {
    let key = format!(
        "{:x}",
        Sha256::digest(format!("{NONCE_PIC}_{PEER}_{CONV}_medium").as_bytes())
    );
    let files = vec![format!("/c/{key}"), format!("/c/{}", "0".repeat(64))];
    let s = read(&open(&sql()), Some(OWNER), &files);
    let a = s
        .messages
        .iter()
        .find(|m| m.row == 3)
        .unwrap()
        .attachment
        .clone()
        .unwrap();
    assert_eq!(a.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(s.account.facts[0].value, "1 of 1 with a file in the cache");
    let none = read(&open(&sql()), Some(OWNER), &[]);
    assert!(none
        .messages
        .iter()
        .find(|m| m.row == 3)
        .unwrap()
        .attachment
        .as_ref()
        .unwrap()
        .path
        .is_none());
}

#[test]
fn nothing_or_junk_never_panics() {
    assert!(read(
        &open("CREATE TABLE ZMESSAGE (Z_PK INTEGER PRIMARY KEY);"),
        None,
        &[]
    )
    .messages
    .is_empty());
    assert_eq!(words(&[0xff; 9]), None);
}
