use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

/// A real store (`FORENSICS_TELEGRAM_ANDROID_DB`: a `cache4.db`, its `-wal` beside it): every message.
#[test]
#[ignore]
fn real_telegram_android_store() {
    let Ok(path) = std::env::var("FORENSICS_TELEGRAM_ANDROID_DB") else {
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
    let s = read(&Database::open(src, wal).unwrap());
    println!(
        "account {:?} {:?}: chats {} contacts {} messages {}",
        s.account.id,
        s.account.name,
        s.chats.len(),
        s.contacts.len(),
        s.messages.len()
    );
    for c in &s.chats {
        println!("chat {} {:?} {:?}", c.key, c.name, c.kind);
    }
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} q={:?} r={:?} att={:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.quote,
            m.reactions,
            m.attachment.as_ref().map(|a| (&a.path, a.latitude))
        );
    }
}

/// A TL writer: just enough for the messages of the tests.
#[derive(Default)]
struct W(Vec<u8>);

impl W {
    fn u32(mut self, v: u32) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }
    fn i64(mut self, v: i64) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }
    fn f64(mut self, v: f64) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }
    fn string(mut self, s: &str) -> Self {
        let b = s.as_bytes();
        let header = if b.len() < 254 {
            self.0.push(b.len() as u8);
            1
        } else {
            self.0.push(254);
            self.0.extend(&(b.len() as u32).to_le_bytes()[..3]);
            4
        };
        self.0.extend(b);
        let pad = (4 - (b.len() + header) % 4) % 4;
        self.0.extend(std::iter::repeat_n(0u8, pad));
        self
    }
    fn peer_user(self, id: i64) -> Self {
        self.u32(PEER_USER).i64(id)
    }
    fn done(self) -> Vec<u8> {
        self.0
    }
}

const OWNER: i64 = 6800000001;
const FRIEND: i64 = 5700000002;
/// 2024-01-31 16:00:06 UTC.
const T0: u32 = 1_706_716_806;

fn text_message(id: u32, from: i64, date: u32, words: &str, flags: u32) -> W {
    W::default()
        .u32(MESSAGE)
        .u32(flags | 0x100)
        .u32(id)
        .peer_user(from)
        .peer_user(FRIEND)
        .u32(date)
        .string(words)
}

fn user(id: i64, first: &str, last: &str) -> Vec<u8> {
    W::default()
        .u32(USER)
        .u32(0x1 | 0x2 | 0x4 | 0x10)
        .u32(0x10)
        .i64(id)
        .i64(77)
        .string(first)
        .string(last)
        .string("15550002222")
        .done()
}

fn store_bytes() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache4.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE users (uid INTEGER PRIMARY KEY, name TEXT, status INTEGER, data BLOB);
         CREATE TABLE dialogs (did INTEGER PRIMARY KEY, date INTEGER, last_mid INTEGER, unread_count INTEGER);
         CREATE TABLE messages_v2 (mid INTEGER, uid INTEGER, read_state INTEGER, send_state INTEGER, date INTEGER, data BLOB, out INTEGER);
         INSERT INTO dialogs VALUES (5700000002, 0, 0, 0);",
    )
    .unwrap();
    let put_user = |id: i64, first: &str, last: &str| {
        con.execute(
            "INSERT INTO users VALUES (?1, '', 0, ?2)",
            rusqlite::params![id, user(id, first, last)],
        )
        .unwrap();
    };
    put_user(OWNER, "Chloe", "Petit");
    put_user(FRIEND, "Alice", "Martin");
    let put = |mid: i64, out: i64, date: u32, data: Vec<u8>| {
        con.execute(
            "INSERT INTO messages_v2 VALUES (?1, ?2, 0, 0, ?3, ?4, ?5)",
            rusqlite::params![mid, FRIEND, date, data, out],
        )
        .unwrap();
    };
    put(
        1,
        0,
        T0,
        text_message(1, FRIEND, T0, "Hi there. I moved.", 0).done(),
    );
    put(
        2,
        1,
        T0 + 60,
        text_message(2, OWNER, T0 + 60, "What's up?", 0x2).done(),
    );
    // A reply to message 1 (its `messageReplyHeader`: flags 0x10, the id).
    let reply = W::default()
        .u32(MESSAGE)
        .u32(0x100 | 0x8)
        .u32(3)
        .peer_user(OWNER)
        .peer_user(FRIEND)
        .u32(REPLY_HEADER)
        .u32(0x10)
        .u32(1)
        .u32(T0 + 120)
        .string("Nice, thanks.")
        .done();
    put(3, 1, T0 + 120, reply);
    // A photo sent from a file of the phone.
    let mut photo = W::default()
        .u32(MESSAGE)
        .u32(0x100 | 0x200)
        .u32(4)
        .peer_user(OWNER)
        .peer_user(FRIEND)
        .u32(T0 + 180)
        .string("")
        .u32(MEDIA_PHOTO)
        .done();
    photo.extend(
        W::default()
            .string("/storage/emulated/0/Android/data/org.telegram.messenger/cache/a.jpg")
            .done(),
    );
    put(4, 1, T0 + 180, photo);
    // A live location.
    let geo = W::default()
        .u32(MESSAGE)
        .u32(0x100 | 0x200)
        .u32(5)
        .peer_user(FRIEND)
        .peer_user(FRIEND)
        .u32(T0 + 240)
        .string("")
        .u32(MEDIA_GEO_LIVE)
        .u32(1)
        .u32(GEO_POINT)
        .u32(0)
        .f64(-77.25)
        .f64(38.75)
        .i64(1)
        .done();
    put(5, 0, T0 + 240, geo);
    // An audio call of 1:36, and a missed one.
    let call = |id: u32, flags: u32, reason: u32, duration: Option<u32>| {
        let mut w = W::default()
            .u32(MESSAGE_SERVICE)
            .u32(0x100)
            .u32(id)
            .peer_user(OWNER)
            .peer_user(FRIEND)
            .u32(T0 + 300)
            .u32(ACTION_PHONE_CALL)
            .u32(flags)
            .i64(9)
            .u32(reason);
        if let Some(d) = duration {
            w = w.u32(d);
        }
        w.done()
    };
    put(6, 1, T0 + 300, call(6, 0x3, 0x57ad_c690, Some(96)));
    put(7, 0, T0 + 360, call(7, 0x1 | 0x4, 0x85e4_2301, None));
    // A message of a layer not followed, and a truncated one.
    put(8, 0, T0 + 400, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    put(
        9,
        0,
        T0 + 410,
        text_message(9, FRIEND, T0 + 410, "cut", 0).done()[..14].to_vec(),
    );
    drop(con);
    std::fs::read(&path).unwrap()
}

fn store() -> Store {
    read(&Database::open(Arc::new(BytesSource::new(store_bytes())), None).unwrap())
}

#[test]
fn tl_strings_are_padded_to_four() {
    let mut t = Tl::new(&[3, b'a', b'b', b'c', 0, 0, 0, 0]);
    assert_eq!(t.string().as_deref(), Some("abc"));
    let mut t = Tl::new(&[2, b'a', b'b', 0]);
    assert_eq!(t.string().as_deref(), Some("ab"));
    assert!(Tl::new(&[9, 1, 2]).string().is_none());
    assert!(Tl::new(&[]).u32().is_none());
}

#[test]
fn a_conversation_comes_back_with_its_replies_calls_places_and_files() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some("6800000001"));
    assert_eq!(s.account.name.as_deref(), Some("Chloe Petit"));
    assert_eq!(s.chats[0].name.as_deref(), Some("Alice Martin"));
    let by = |mid: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(mid))
            .unwrap()
    };
    assert!(!by("1").from_me && by("2").from_me);
    assert_eq!(by("1").sent.as_deref(), Some("2024-01-31 16:00:06"));
    assert_eq!(
        by("3").quote.as_deref(),
        Some("Alice Martin: Hi there. I moved.")
    );
    let photo = by("4");
    assert_eq!(photo.kind, MessageKind::Image);
    assert_eq!(
        photo.attachment.as_ref().unwrap().path.as_deref(),
        Some("/storage/emulated/0/Android/data/org.telegram.messenger/cache/a.jpg")
    );
    let place = by("5").attachment.as_ref().unwrap();
    assert_eq!(by("5").kind, MessageKind::Location);
    assert_eq!(
        (place.latitude, place.longitude),
        (Some(38.75), Some(-77.25))
    );
    assert_eq!(by("6").text.as_deref(), Some("outgoing audio call (1:36)"));
    assert_eq!(by("7").text.as_deref(), Some("missed video call"));
    // Neither the unknown layer nor the truncated message ends the store.
    assert!(s.messages.iter().all(|m| m.id.as_deref() != Some("8")));
    assert!(s.account.facts.iter().any(|f| f.key == "unreadable"));
    assert!(is_database(
        "/Dump/data/data/org.telegram.messenger/files/cache4.db"
    ));
    assert!(is_database(
        "/d/org.telegram.messenger.web/files/account1/cache4.db"
    ));
    assert!(!is_database("/d/org.other/files/cache4.db"));
}

#[test]
fn damaged_stores_and_messages_never_panic() {
    let original = store_bytes();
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
    // Every prefix and every corruption of a message is a value or nothing.
    let msg = text_message(1, FRIEND, T0, "Hello there, this is long enough", 0x2).done();
    for n in 0..msg.len() {
        let _ = parse(&msg[..n]);
        let mut bad = msg.clone();
        bad[n] = bad[n].wrapping_add(0x55);
        let _ = parse(&bad);
    }
}

/// A forwarded message: its header (`messageFwdHeader`) is read past when it is the one this knows, and
/// the words and the date follow; another header leaves only what is certain (the forward flag).
#[test]
fn a_forwarded_message_keeps_its_words_only_when_its_header_is_followed() {
    let forwarded =
        |id: u32, header: W, date: u32| header_message(id, date, header, "as forwarded");
    fn header_message(id: u32, date: u32, header: W, words: &str) -> Vec<u8> {
        let mut m = W::default()
            .u32(MESSAGE)
            .u32(0x100 | 0x4)
            .u32(id)
            .peer_user(FRIEND)
            .peer_user(FRIEND)
            .done();
        m.extend(header.done());
        m.extend(W::default().u32(date).string(words).done());
        m
    }
    // A known header: `from_id` and its date.
    let known = W::default()
        .u32(FWD_HEADER)
        .u32(0x1)
        .peer_user(777)
        .u32(T0 - 5000);
    let unknown = W::default().u32(0xdead_beef).u32(0).u32(T0);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache4.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE users (uid INTEGER PRIMARY KEY, name TEXT, status INTEGER, data BLOB);
         CREATE TABLE dialogs (did INTEGER PRIMARY KEY, date INTEGER, last_mid INTEGER, unread_count INTEGER);
         CREATE TABLE messages_v2 (mid INTEGER, uid INTEGER, read_state INTEGER, send_state INTEGER, date INTEGER, data BLOB, out INTEGER);",
    )
    .unwrap();
    for (mid, data) in [
        (1i64, forwarded(1, known, T0)),
        (2, forwarded(2, unknown, T0)),
    ] {
        con.execute(
            "INSERT INTO messages_v2 VALUES (?1, ?2, 0, 0, ?3, ?4, 0)",
            rusqlite::params![mid, FRIEND, T0, data],
        )
        .unwrap();
    }
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let s = read(&db);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(by("1").text.as_deref(), Some("as forwarded"));
    assert_eq!(by("1").forwarded, Some(1));
    // A header of another layer: the forward flag stays, no words are guessed.
    assert_eq!(by("2").forwarded, Some(1));
    assert_eq!(by("2").text, None);
}

/// A `chat` or `channel` of the layers Telegram's own client reads: how each begins, then the title.
#[test]
fn groups_and_channels_of_every_layer_give_their_title_and_kind() {
    // current chat: flags, 64-bit id
    let chat = W::default()
        .u32(0x41cb_f256)
        .u32(0)
        .i64(1234)
        .string("Family")
        .done();
    assert_eq!(
        parse_chat(&chat),
        Some((
            -1234,
            GroupInfo {
                title: "Family".into(),
                kind: ChatKind::Group
            }
        ))
    );
    // layer 131 chat: 32-bit id (two writes of 32 bits through u32)
    let old = W::default()
        .u32(0x3bda_1bde)
        .u32(0)
        .u32(77)
        .string("Old group")
        .done();
    assert_eq!(
        parse_chat(&old).map(|(id, g)| (id, g.title)),
        Some((-77, "Old group".into()))
    );
    // a supergroup (bit 8) with an access hash (bit 13), layer 165 and later: flags, flags2, id, hash
    let mega = W::default()
        .u32(0x94f5_92db)
        .u32((1 << 8) | (1 << 13))
        .u32(0)
        .i64(4_000_000_001)
        .i64(99)
        .string("A supergroup")
        .done();
    assert_eq!(
        parse_chat(&mega),
        Some((
            -4_000_000_001,
            GroupInfo {
                title: "A supergroup".into(),
                kind: ChatKind::Group
            }
        ))
    );
    // a broadcast channel (bit 5), no hash: the title follows the id at once
    let broadcast = W::default()
        .u32(0x7ad1_5240)
        .u32(1 << 5)
        .u32(0)
        .i64(55)
        .string("News")
        .done();
    assert_eq!(
        parse_chat(&broadcast),
        Some((
            -55,
            GroupInfo {
                title: "News".into(),
                kind: ChatKind::Channel
            }
        ))
    );
    // layer 147: no flags2
    let l147 = W::default()
        .u32(0x8261_ac61)
        .u32((1 << 5) | (1 << 13))
        .i64(8)
        .i64(1)
        .string("Layer 147")
        .done();
    assert_eq!(
        parse_chat(&l147).map(|(id, g)| (id, g.title, g.kind)),
        Some((-8, "Layer 147".into(), ChatKind::Channel))
    );
    // layer 131: 32-bit id, hash by flag
    let l131 = W::default()
        .u32(0xd31a_961e)
        .u32(1 << 13)
        .u32(9)
        .i64(1)
        .string("Layer 131")
        .done();
    assert_eq!(
        parse_chat(&l131).map(|(id, g)| (id, g.title)),
        Some((-9, "Layer 131".into()))
    );
    // forbidden forms: a channel's id and hash, then the title; a chat's id then the title
    let forbidden = W::default()
        .u32(0x17d4_93d5)
        .u32(0)
        .i64(5)
        .i64(6)
        .string("Gone channel")
        .done();
    assert_eq!(
        parse_chat(&forbidden).map(|(id, g)| (id, g.title)),
        Some((-5, "Gone channel".into()))
    );
    let chat_forbidden = W::default()
        .u32(0x6592_a1a7)
        .i64(3)
        .string("Gone group")
        .done();
    assert_eq!(
        parse_chat(&chat_forbidden).map(|(_, g)| g.title),
        Some("Gone group".into())
    );
    // not a chat, and nothing it can be cut into reads past the end
    assert!(parse_chat(&[1, 2, 3, 4]).is_none());
    assert!(parse_chat(&W::default().u32(USER).done()).is_none());
    for n in 0..mega.len() {
        let _ = parse_chat(&mega[..n]);
    }
}

#[test]
fn a_dialog_of_a_group_is_named_by_the_stores_chats() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache4.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE users (uid INTEGER PRIMARY KEY, name TEXT, status INTEGER, data BLOB);
         CREATE TABLE chats (uid INTEGER PRIMARY KEY, name TEXT, data BLOB);
         CREATE TABLE dialogs (did INTEGER PRIMARY KEY, date INTEGER, last_mid INTEGER, unread_count INTEGER);
         CREATE TABLE messages_v2 (mid INTEGER, uid INTEGER, read_state INTEGER, send_state INTEGER, date INTEGER, data BLOB, out INTEGER);
         INSERT INTO dialogs VALUES (-1234, 0, 0, 0), (-55, 0, 0, 0);",
    )
    .unwrap();
    con.execute(
        "INSERT INTO chats VALUES (1234, 'family', ?1)",
        rusqlite::params![W::default()
            .u32(0x41cb_f256)
            .u32(0)
            .i64(1234)
            .string("Family")
            .done()],
    )
    .unwrap();
    con.execute(
        "INSERT INTO chats VALUES (55, 'news', ?1)",
        rusqlite::params![W::default()
            .u32(0x7ad1_5240)
            .u32(1 << 5)
            .u32(0)
            .i64(55)
            .string("News")
            .done()],
    )
    .unwrap();
    // A message of a group the store has no `chats` row for: a group, unnamed.
    let msg = W::default()
        .u32(MESSAGE)
        .u32(0x100)
        .u32(1)
        .peer_user(FRIEND)
        .u32(PEER_CHAT)
        .i64(999)
        .u32(T0)
        .string("hello all")
        .done();
    con.execute(
        "INSERT INTO messages_v2 VALUES (1, -999, 0, 0, ?1, ?2, 0)",
        rusqlite::params![T0, msg],
    )
    .unwrap();
    drop(con);
    let s = read(
        &Database::open(
            Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
            None,
        )
        .unwrap(),
    );
    let chat = |k: &str| s.chats.iter().find(|c| c.key == k).unwrap();
    assert_eq!(chat("dialog--1234").name.as_deref(), Some("Family"));
    assert_eq!(chat("dialog--1234").kind, ChatKind::Group);
    assert_eq!(chat("dialog--55").name.as_deref(), Some("News"));
    assert_eq!(chat("dialog--55").kind, ChatKind::Channel);
    assert_eq!(chat("dialog--999").kind, ChatKind::Group);
    assert!(chat("dialog--999").name.is_none());
}

/// The store of Telegram 5.14 (2020): the table is `messages`, ids are 32 bits, users are `user#938458c1`.
#[test]
fn a_store_of_the_2020_layers_is_read() {
    let peer = |id: u32| W::default().u32(OLD_PEER_USER).u32(id);
    let join = |a: W, b: W| W(a.0.into_iter().chain(b.0).collect());
    let message = |id: u32, from: u32, flags: u32, date: u32, words: &str| {
        join(
            join(
                W::default()
                    .u32(OLD_MESSAGE)
                    .u32(flags | 0x100)
                    .u32(id)
                    .u32(from),
                peer(222),
            ),
            W::default().u32(date).string(words),
        )
        .u32(MEDIA_EMPTY)
        .done()
    };
    // A message with a media of an older layer: `flags` 0x200.
    let with_media = |flags: u32| message(1, 111, flags | 0x200, T0, "hello");
    let service = join(
        W::default()
            .u32(OLD_MESSAGE_SERVICE)
            .u32(0x102)
            .u32(3)
            .u32(111),
        peer(222),
    )
    .u32(T0 + 30)
    .u32(ACTION_PHONE_CALL)
    .u32(0x2)
    .i64(9)
    .u32(75)
    .done();
    let user = |id: u32, first: &str| {
        W::default()
            .u32(OLD_USER)
            .u32(0x1 | 0x2)
            .u32(id)
            .i64(7)
            .string(first)
            .done()
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache4.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE users (uid INTEGER PRIMARY KEY, name TEXT, status INTEGER, data BLOB);
         CREATE TABLE dialogs (did INTEGER PRIMARY KEY, date INTEGER, last_mid INTEGER, unread_count INTEGER);
         CREATE TABLE messages (mid INTEGER PRIMARY KEY, uid INTEGER, read_state INTEGER, send_state INTEGER, date INTEGER, data BLOB, out INTEGER);
         INSERT INTO dialogs VALUES (222, 0, 0, 0);",
    )
    .unwrap();
    for (id, name) in [(111u32, "Owner"), (222, "Friend")] {
        con.execute(
            "INSERT INTO users VALUES (?1, '', 0, ?2)",
            rusqlite::params![id, user(id, name)],
        )
        .unwrap();
    }
    for (mid, out, date, data) in [
        (1i64, 1i64, T0, with_media(0x2)),
        (2, 0, T0 + 10, message(2, 222, 0, T0 + 10, "back")),
        (3, 1, T0 + 30, service),
    ] {
        con.execute(
            "INSERT INTO messages (mid, uid, read_state, send_state, date, data, out) VALUES (?1, 222, 0, 0, ?2, ?3, ?4)",
            rusqlite::params![mid, date, data, out],
        )
        .unwrap();
    }
    drop(con);
    let s = read(
        &Database::open(
            Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
            None,
        )
        .unwrap(),
    );
    assert_eq!(s.account.id.as_deref(), Some("111"));
    assert_eq!(s.chats[0].name.as_deref(), Some("Friend"));
    assert_eq!(s.messages.len(), 3);
    assert_eq!(s.messages[0].text.as_deref(), Some("hello"));
    assert!(s.messages[0].from_me);
    assert_eq!(s.messages[1].text.as_deref(), Some("back"));
    assert!(!s.messages[1].from_me);
    assert_eq!(s.messages[2].kind, MessageKind::Call);
    assert!(s.messages[2]
        .text
        .as_deref()
        .is_some_and(|t| t.contains("audio call")));
}
