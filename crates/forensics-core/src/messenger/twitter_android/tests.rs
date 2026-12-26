use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;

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

/// The serialization's pieces, as the application writes them.
fn long(n: i64) -> Vec<u8> {
    let mut v = vec![0x1D];
    v.extend(n.to_be_bytes());
    v
}

fn ascii(s: &str) -> Vec<u8> {
    let mut v = vec![0x6A, s.len() as u8];
    v.extend(s.as_bytes());
    v
}

fn utf8(s: &str) -> Vec<u8> {
    // `0x42`, the number of UTF-16 units (as Java counts), the characters.
    let mut v = vec![0x42, s.encode_utf16().count() as u8];
    v.extend(s.as_bytes());
    v
}

/// A message: a header with its id and a request id, its words, the closing fields.
fn message(entry: i64, words: Option<Vec<u8>>, reply_to: Option<i64>) -> Vec<u8> {
    let mut v = vec![0x4A, 0x05];
    v.extend(long(entry));
    v.push(0x38);
    v.extend(ascii("1720297655568"));
    v.extend([0x30, 0x30]);
    if let Some(w) = words {
        v.extend([0x4A, 0x03]);
        v.extend(w);
    }
    v.extend([0x4D, 0x08, 0x01, 0x58]);
    if let Some(to) = reply_to {
        v.extend([0x4A, 0x04]);
        v.extend(long(to));
        v.extend(ascii("quoted"));
    }
    v.push(0x58);
    v
}

fn picture(entry: i64) -> Vec<u8> {
    let mut v = vec![0x4A, 0x05];
    v.extend(long(entry));
    v.extend([0x49, 0x11, 0x49]);
    v.extend(ascii("https://t.co/AbCdEf"));
    v.extend(ascii("https://ton.twitter.com/1.1/ton/data/dm/1/2/abc.jpg"));
    v.extend([0x4A, 0x03]);
    v.extend(ascii(" https://t.co/AbCdEf"));
    v.push(0x58);
    v
}

fn reaction(emoji: &str) -> Vec<u8> {
    let mut v = vec![0x4A, 0x02];
    v.extend(ascii("like"));
    v.extend(long(5));
    v.extend(ascii("0AF0AF0A-0000-0000-0000-000000000000"));
    v.extend(utf8(emoji));
    v.push(0x58);
    v
}

fn call(how: &str, media: &str, outgoing: bool, start: i64, end: i64) -> Vec<u8> {
    let mut v = vec![0x49];
    v.extend(ascii(how));
    v.extend(ascii(media));
    v.push(if outgoing { b'1' } else { b'0' });
    v.extend(long(start));
    v.extend(long(end));
    v.push(0x58);
    v
}

const ME: i64 = 1_000;
const PAL: i64 = 2_000;
const CONV: &str = "2000-1000";

fn store() -> Store {
    let con_sql = "CREATE TABLE users (_id INTEGER PRIMARY KEY, user_id INTEGER, username TEXT, name TEXT);
        CREATE TABLE conversations (_id INTEGER PRIMARY KEY, conversation_id TEXT, title TEXT, type INTEGER);
        CREATE TABLE conversation_participants (_id INTEGER PRIMARY KEY, conversation_id TEXT, user_id INTEGER);
        CREATE TABLE conversation_entries (_id INTEGER PRIMARY KEY, entry_id INTEGER, conversation_id TEXT, user_id INTEGER, created INTEGER, entry_type INTEGER, data BLOB, linked_entry_id INTEGER);
        INSERT INTO users (user_id, username, name) VALUES (1000, 'me', 'Me Myself'), (2000, 'pal', 'A Pal');
        INSERT INTO conversations (conversation_id, title, type) VALUES ('2000-1000', NULL, 0);";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(con_sql).unwrap();
    let put = |entry: i64, user: i64, t: i64, kind: i64, data: Vec<u8>, linked: Option<i64>| {
        con.execute(
            "INSERT INTO conversation_entries (entry_id, conversation_id, user_id, created, entry_type, data, linked_entry_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![entry, CONV, user, t, kind, data, linked],
        )
        .unwrap();
    };
    put(
        11,
        ME,
        1_720_297_652_000,
        0,
        message(11, Some(ascii("What's up?!")), None),
        None,
    );
    put(
        12,
        PAL,
        1_720_364_201_000,
        0,
        message(12, Some(utf8("Not much. How’s the 😀?")), None),
        None,
    );
    put(
        13,
        ME,
        1_720_364_345_000,
        0,
        message(13, Some(ascii("About the same.")), Some(12)),
        None,
    );
    put(14, PAL, 1_720_364_400_000, 25, reaction("❤️"), Some(13));
    put(15, ME, 1_720_364_500_000, 0, picture(15), None);
    put(
        16,
        -1,
        1_720_375_388_000,
        34,
        call(
            "HUNG_UP",
            "AUDIO_ONLY",
            true,
            1_720_375_282_000,
            1_720_375_387_900,
        ),
        None,
    );
    put(
        17,
        -1,
        1_720_376_070_000,
        34,
        call(
            "MISSED",
            "AUDIO_AND_VIDEO",
            false,
            1_720_376_000_000,
            1_720_376_000_000,
        ),
        None,
    );
    put(18, PAL, 1_720_376_100_000, 7, vec![1, 2, 3], None);
    put(19, PAL, 1_720_376_200_000, 0, vec![0x4A, 0x05, 0x1D], None);
    drop(con);
    read(
        &Database::open(
            Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
            None,
        )
        .unwrap(),
        Some(ME),
    )
}

#[test]
fn messages_replies_reactions_pictures_and_calls_are_read() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some("1000"));
    assert_eq!(s.account.name.as_deref(), Some("Me Myself"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("A Pal"));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(m("11").text.as_deref(), Some("What's up?!"));
    assert!(m("11").from_me);
    assert_eq!(m("11").sent.as_deref(), Some("2024-07-06 20:27:32"));
    // The string counted in characters: an apostrophe and an emoji in it.
    assert_eq!(m("12").text.as_deref(), Some("Not much. How’s the 😀?"));
    assert_eq!(m("12").sender_name.as_deref(), Some("A Pal"));
    // A reply carries the quoted entry's id; a reaction is on the message its row links.
    assert_eq!(m("13").quote.as_deref(), Some("Not much. How’s the 😀?"));
    assert_eq!(m("13").reactions.as_deref(), Some("❤️ A Pal"));
    // A picture: the service's address; its short link is not words.
    assert_eq!(m("15").kind, MessageKind::Image);
    assert!(m("15").text.is_none());
    let a = m("15").attachment.as_ref().unwrap();
    assert_eq!(a.title.as_deref(), Some("abc.jpg"));
    assert!(a
        .url
        .as_deref()
        .unwrap()
        .starts_with("https://ton.twitter.com/"));
    // Calls: audio or video, the direction, the seconds between the two times.
    assert_eq!(m("16").kind, MessageKind::Call);
    assert_eq!(
        m("16").text.as_deref(),
        Some("call: audio, outgoing, 105 s")
    );
    assert!(m("16").from_me);
    assert_eq!(
        m("17").text.as_deref(),
        Some("call: video, incoming, 0 s (missed)")
    );
    // A kind not known and a cut entry are left out, not guessed.
    assert!(s.messages.iter().all(|m| m.id.as_deref() != Some("18")));
    assert_eq!(m("19").text, None);
    assert_eq!(s.contacts.len(), 1);
}

#[test]
fn the_account_is_the_files_name_and_the_logged_out_store_has_none() {
    assert_eq!(
        account_of("/x/com.twitter.android/databases/1800000000000000064-66.db"),
        Some(1800000000000000064)
    );
    assert_eq!(account_of("/x/com.twitter.android/databases/0-66.db"), None);
    assert!(is_database("/x/com.twitter.android/databases/12-66.db"));
    assert!(!is_database("/x/com.twitter.android/databases/0-66.db"));
    assert!(!is_database("/x/com.other/databases/12-66.db"));
    // The 8.29 of 2020 names its store `-60.db`; `-dm.db` and the like are not an account's store.
    assert_eq!(
        account_of("/x/com.twitter.android/databases/1068-60.db"),
        Some(1068)
    );
    assert_eq!(
        account_of("/x/com.twitter.android/databases/1068-dm.db"),
        None
    );
    assert_eq!(
        account_of("/x/com.twitter.android/databases/1068-.db"),
        None
    );
}

#[test]
fn damaged_entries_never_panic() {
    let good = message(1, Some(utf8("héllo 😀 there")), Some(5));
    for n in 0..good.len() {
        let mut bad = good.clone();
        bad[n] = bad[n].wrapping_add(0x55);
        for b in [&bad[..], &good[..n]] {
            let _ = parse_message(b);
            let _ = parse_reaction(b);
            let _ = parse_call(b);
        }
    }
    let r = reaction("❤️");
    let c = call("HUNG_UP", "AUDIO_ONLY", true, 1, 2);
    for n in 0..r.len().max(c.len()) {
        let _ = parse_reaction(&r[..n.min(r.len())]);
        let _ = parse_call(&c[..n.min(c.len())]);
    }
    assert!(read(&open("CREATE TABLE x (a INT);"), None)
        .messages
        .is_empty());
}

/// Real Hickman Pixel: `FORENSICS_X_ANDROID_DB` = `<id>-66.db` (its `-wal` beside it).
#[test]
#[ignore]
fn real_x_android() {
    use crate::datasource::file_source::FileDataSource;
    let Ok(path) = std::env::var("FORENSICS_X_ANDROID_DB") else {
        return;
    };
    let wal = FileDataSource::open(std::path::Path::new(&format!("{path}-wal"))).ok();
    let db = Database::open(
        Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap()),
        wal.map(|w| Arc::new(w) as Arc<dyn crate::datasource::DataSource>),
    )
    .unwrap();
    let s = read(&db, account_of(&path));
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for c in &s.chats {
        println!("chat {} {:?} {:?}", c.key, c.name, c.kind);
    }
    for m in &s.messages {
        println!(
            "{:?} me={} {:?} {:?} q={:?} r={:?} {:?}",
            m.sent,
            m.from_me,
            m.kind,
            m.text,
            m.quote,
            m.reactions,
            m.attachment.as_ref().and_then(|a| a.url.clone())
        );
    }
}
