use super::*;
use crate::datasource::memory::BytesSource;
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app_v3.db");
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
CREATE TABLE CHAT_THREAD (id TEXT PRIMARY KEY, name TEXT, chatType TEXT, unread INTEGER, lastMessageAt INTEGER);
CREATE TABLE CHAT_THREAD_PARTICIPANT (id TEXT, chatThreadId TEXT, name TEXT, handle TEXT, avatar TEXT, isOwner INTEGER, isAdmin INTEGER);
CREATE TABLE CHAT_MESSAGE (id TEXT PRIMARY KEY, threadId TEXT, ownerId TEXT, ownerName TEXT, ownerAvatar TEXT, ownerHandle TEXT, currentUserMessage INTEGER, deleted INTEGER, createdAt INTEGER, editedAt INTEGER, textPlain TEXT, eventType TEXT, callWithVideo INTEGER, callDuration INTEGER, attachmentType TEXT, attachmentUrl TEXT, attachmentName TEXT, documentName TEXT, replyId TEXT, replyText TEXT, replyAuthorId TEXT, replyAuthorName TEXT);
CREATE TABLE EMOJI_CHAT_MESSAGE (position INTEGER, key TEXT, count INTEGER, userReacted INTEGER, chatMessageId TEXT);
INSERT INTO CHAT_THREAD VALUES ('T1', 'Peer', 'USERCHAT', 0, 1714246040);
INSERT INTO CHAT_THREAD_PARTICIPANT VALUES ('P', 'T1', 'Peer', 'peerhandle', '/api/v2/photo/profile/{imageSize}/P?x=1', 0, 0);
INSERT INTO CHAT_MESSAGE (id, threadId, ownerId, ownerName, ownerAvatar, ownerHandle, currentUserMessage, deleted, createdAt, textPlain) VALUES ('m1', 'T1', 'ME', 'Owner', '/api/v2/photo/profile/{imageSize}/ME?x=2', 'ownerhandle', 1, 0, 1714245725, 'You there?');
INSERT INTO CHAT_MESSAGE (id, threadId, ownerId, ownerName, currentUserMessage, deleted, createdAt, textPlain, replyId, replyText, replyAuthorId, replyAuthorName) VALUES ('m2', 'T1', 'P', 'Peer', 0, 0, 1714245951, 'I am.', 'm1', 'You there?', 'ME', 'Owner');
INSERT INTO CHAT_MESSAGE (id, threadId, ownerId, ownerName, currentUserMessage, deleted, createdAt, textPlain) VALUES ('m3', 'T1', 'ME', 'Owner', 1, 0, 1714246040, 'Good.');
INSERT INTO CHAT_MESSAGE (id, threadId, ownerId, ownerName, currentUserMessage, deleted, createdAt, attachmentType, attachmentUrl, attachmentName) VALUES ('m4', 'T1', 'P', 'Peer', 0, 0, 1714252631, 'PHOTO', '/api/v2/photo/TOKEN/{imageSize}/image', 'image.jpg');
INSERT INTO CHAT_MESSAGE (id, threadId, ownerId, ownerName, currentUserMessage, deleted, createdAt, attachmentType, attachmentUrl) VALUES ('m5', 'T1', 'ME', 'Owner', 1, 0, 1714252951, 'PHOTO', '/api/v2/photo/OTHER/{imageSize}/image');
INSERT INTO CHAT_MESSAGE (id, threadId, ownerId, ownerName, currentUserMessage, deleted, createdAt, textPlain) VALUES ('m6', 'T1', 'P', 'Peer', 0, 0, 1722002962, 'https://www.openstreetmap.org/?mlat=47.2183&mlon=-1.5536&zoom=17&meweLocationType=picked');
INSERT INTO CHAT_MESSAGE (id, threadId, ownerId, ownerName, currentUserMessage, deleted, createdAt, eventType, callWithVideo, callDuration) VALUES ('m7', 'T1', 'ME', 'Owner', 1, 0, 1722003000, 'ENDED', 1, 92);
INSERT INTO EMOJI_CHAT_MESSAGE VALUES (0, 'orange_heart', 1, 0, 'm3');
";

fn hashed(url: &str) -> String {
    format!(
        "/c/cache/image_manager_disk_cache/{:x}.0",
        Sha256::digest(url.as_bytes())
    )
}

#[test]
fn a_conversation_is_read_with_its_reply_reaction_call_and_place() {
    let s = read(&open(SCHEMA), &[]);
    assert_eq!(s.account.id.as_deref(), Some("ME"));
    assert_eq!(s.account.name.as_deref(), Some("Owner"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.contacts[0].push_name.as_deref(), Some("peerhandle"));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(m("m1").from_me && !m("m2").from_me);
    assert_eq!(m("m1").sent.as_deref(), Some("2024-04-27 19:22:05"));
    assert_eq!(m("m2").quote.as_deref(), Some("me: You there?"));
    assert_eq!(m("m3").reactions.as_deref(), Some("🧡 Peer"));
    assert_eq!(m("m6").kind, MessageKind::Location);
    let a = m("m6").attachment.as_ref().unwrap();
    assert_eq!((a.latitude, a.longitude), (Some(47.2183), Some(-1.5536)));
    assert_eq!(m("m7").kind, MessageKind::Call);
    assert_eq!(m("m7").text.as_deref(), Some("call: video, 92 s, ended"));
}

#[test]
fn a_picture_is_linked_by_the_hash_of_the_address_the_application_loaded() {
    // The 800 pixel version is preferred; the thumbnail stands when it is all there is.
    let big = hashed("https://img.mewe.com/api/v2/photo/TOKEN/800x800/image");
    let small = hashed("https://img.mewe.com/api/v2/photo/OTHER/400x400/image");
    let avatar = hashed("https://img.mewe.com/api/v2/photo/profile/150x150/P?x=1");
    let files = vec![
        big.clone(),
        small.clone(),
        avatar.clone(),
        hashed("https://img.mewe.com/api/v2/photo/TOKEN/1x1/image"),
    ];
    let s = read(&open(SCHEMA), &files);
    let path = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
            .attachment
            .as_ref()
            .unwrap()
            .path
            .clone()
    };
    assert_eq!(path("m4"), Some(big));
    assert_eq!(path("m5"), Some(small));
    assert_eq!(
        s.account
            .facts
            .iter()
            .find(|f| f.key == "attachments")
            .unwrap()
            .value,
        "2 of 2 with a file in the image cache"
    );
    // The contact's picture; the owner's is not in the cache.
    assert_eq!(s.pictures.len(), 1);
    assert_eq!(s.pictures[0].key, "P");
    // No file: said, not guessed.
    let s = read(&open(SCHEMA), &[]);
    assert!(s.pictures.is_empty());
    assert_eq!(
        s.account
            .facts
            .iter()
            .find(|f| f.key == "attachments")
            .unwrap()
            .value,
        "0 of 2 with a file in the image cache"
    );
}

#[test]
fn a_store_with_nothing_or_junk_never_panics() {
    assert!(read(&open("CREATE TABLE CHAT_MESSAGE (id TEXT);"), &[])
        .messages
        .is_empty());
    assert_eq!(place("no link here"), None);
    assert_eq!(place("https://x/?mlat=999&mlon=1"), None);
}

const IOS: &str = "
CREATE TABLE ZUSER (Z_PK INTEGER PRIMARY KEY, ZUSERID VARCHAR, ZNAME VARCHAR, ZHANDLE VARCHAR, ZCURRENTUSER INTEGER);
CREATE TABLE ZCHATATTACHMENT (Z_PK INTEGER PRIMARY KEY, ZCHATMESSAGE INTEGER, ZATYPE VARCHAR, ZFILENAME VARCHAR, ZURL VARCHAR);
CREATE TABLE ZCHATMESSAGE (Z_PK INTEGER PRIMARY KEY, ZCALLDURATION INTEGER, ZCALLHASVIDEO INTEGER, ZDELETEDBYSENDER INTEGER, ZISSENDEROWNER INTEGER, ZREPLYTARGET INTEGER, ZDATE REAL, ZEDITEDDATE REAL, ZMESSAGEID VARCHAR, ZREPLYMESSAGEID VARCHAR, ZSENDER VARCHAR, ZTEXT VARCHAR, ZTHREADID VARCHAR);
INSERT INTO ZUSER VALUES (1, 'ME', 'Owner', 'owner', 1), (2, 'PEER', 'Peer', 'peer', NULL);
INSERT INTO ZCHATMESSAGE (Z_PK, ZISSENDEROWNER, ZDATE, ZMESSAGEID, ZSENDER, ZTEXT, ZTHREADID) VALUES (1, 1, 725147494, 'a', 'ME', 'Merry Christmas Eve!', 'T1');
INSERT INTO ZCHATMESSAGE (Z_PK, ZISSENDEROWNER, ZDATE, ZMESSAGEID, ZSENDER, ZTEXT, ZTHREADID) VALUES (2, 0, 725147624, 'b', 'PEER', 'Thanks. Same to you.', 'T1');
INSERT INTO ZCHATMESSAGE (Z_PK, ZDATE, ZMESSAGEID, ZSENDER, ZTEXT, ZTHREADID, ZREPLYMESSAGEID) VALUES (3, 725147722, 'c', NULL, 'Thanks. Same to you.', 'T1', 'b');
INSERT INTO ZCHATMESSAGE (Z_PK, ZISSENDEROWNER, ZREPLYTARGET, ZDATE, ZMESSAGEID, ZSENDER, ZTEXT, ZTHREADID) VALUES (4, 1, 3, 725147722, 'c', 'ME', 'You know it.', 'T1');
INSERT INTO ZCHATMESSAGE (Z_PK, ZISSENDEROWNER, ZDATE, ZMESSAGEID, ZSENDER, ZTEXT, ZTHREADID) VALUES (5, 0, 725148082, 'd', 'PEER', NULL, 'T1');
INSERT INTO ZCHATATTACHMENT VALUES (1, 5, 'photo', 'image.jpg', '/api/v2/photo/T/{imageSize}/image');
INSERT INTO ZCHATMESSAGE (Z_PK, ZISSENDEROWNER, ZDATE, ZMESSAGEID, ZSENDER, ZTEXT, ZTHREADID) VALUES (6, 0, 735938525, 'e', 'PEER', 'https://www.openstreetmap.org/?mlat=35.66&mlon=-78.9&zoom=17', 'T1');
INSERT INTO ZCHATMESSAGE (Z_PK, ZISSENDEROWNER, ZCALLDURATION, ZCALLHASVIDEO, ZDATE, ZMESSAGEID, ZSENDER, ZTHREADID) VALUES (7, 1, 95, 1, 735939000, 'f', 'ME', 'T1');
";

#[test]
fn an_iphones_store_is_read_with_its_quote_stub_picture_place_and_call() {
    assert!(is_ios_database("/c/Documents/sgrouplesdb.sqlite"));
    assert_eq!(container_of("/c/Documents/sgrouplesdb.sqlite"), Some("/c"));
    let s = read_ios(&open(IOS));
    assert_eq!(s.account.name.as_deref(), Some("Owner"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Peer"));
    // The copy the answer points to is the quote, not a message: 6 messages of 7 rows.
    assert_eq!(s.messages.len(), 6);
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(m("a").sent.as_deref(), Some("2023-12-24 21:51:34"));
    assert!(m("a").from_me && !m("b").from_me);
    assert_eq!(m("c").quote.as_deref(), Some("Peer: Thanks. Same to you."));
    assert_eq!(m("d").kind, MessageKind::Image);
    assert_eq!(
        m("d").attachment.as_ref().unwrap().title.as_deref(),
        Some("image.jpg")
    );
    assert_eq!(m("e").kind, MessageKind::Location);
    assert_eq!(m("f").text.as_deref(), Some("call: video, 95 s"));
    assert!(read_ios(&open(
        "CREATE TABLE ZCHATMESSAGE (Z_PK INTEGER PRIMARY KEY);"
    ))
    .messages
    .is_empty());
}

#[test]
fn the_store_of_either_version_is_found_by_path() {
    assert!(is_database("/x/data/data/com.mewe/databases/app_v3.db"));
    assert!(is_database("/x/data/data/com.mewe/databases/app_database"));
    assert!(!is_database("/x/data/data/com.mewe/databases/emoji.db"));
}

/// A real store (`FORENSICS_MEWE_DB`: `app_v3.db` or `app_database`; `FORENSICS_MEWE_CACHE`: the folder
/// of the image cache, optional).
#[test]
#[ignore]
fn real_mewe_store() {
    let Ok(path) = std::env::var("FORENSICS_MEWE_DB") else {
        return;
    };
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let cache: Vec<String> = std::env::var("FORENSICS_MEWE_CACHE")
        .ok()
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|d| {
            d.filter_map(|e| Some(e.ok()?.path().to_string_lossy().into_owned()))
                .collect()
        })
        .unwrap_or_default();
    let s = read(&Database::open(src, None).unwrap(), &cache);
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
            m.attachment.as_ref().map(|a| (&a.path, &a.url))
        );
    }
}
