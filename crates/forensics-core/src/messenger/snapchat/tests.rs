use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

const OWN: &str = "11111111-2222-4333-8444-555555555555";
const OTHER: &str = "66666666-7777-4888-8999-aaaaaaaaaaaa";
const CONV: &str = "bbbbbbbb-cccc-5ddd-8eee-ffffffffffff";

// -- a protocol buffer writer for the tests --
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}
fn v(n: u64, value: u64) -> Vec<u8> {
    let mut o = Vec::new();
    put_varint(&mut o, n << 3);
    put_varint(&mut o, value);
    o
}
fn len(n: u64, d: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    put_varint(&mut o, (n << 3) | 2);
    put_varint(&mut o, d.len() as u64);
    o.extend_from_slice(d);
    o
}
fn cat(parts: Vec<Vec<u8>>) -> Vec<u8> {
    parts.concat()
}

/// [`content`] with its own number (the first field).
fn content_numbered(n: u64, words: Option<&str>, media: Option<&str>) -> Vec<u8> {
    let mut c = content(false, words, media);
    // The number is the first field of the buffer: a varint after its key (`08`).
    assert_eq!(c[0], 0x08);
    c[1] = n as u8;
    c
}

/// A message of the owner (`mine`) or of the other person, with words (a text) or a media id.
fn content(mine: bool, words: Option<&str>, media: Option<&str>) -> Vec<u8> {
    let who = if mine {
        len(1, &uuid_bytes(OWN).unwrap())
    } else {
        len(1, &v(1, 1_980_711_124))
    };
    let body = match (words, media) {
        (Some(w), _) => cat(vec![v(2, 1), len(4, &len(2, &len(1, w.as_bytes())))]),
        (None, m) => cat(vec![
            v(2, 2),
            len(
                5,
                &len(1, &len(3, &len(2, &len(2, m.unwrap_or("").as_bytes())))),
            ),
        ]),
    };
    cat(vec![v(1, 7), len(2, &who), len(4, &body), v(7, 99)])
}

fn database() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("arroyo.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&format!(
        "CREATE TABLE user_conversation (user_id TEXT, client_conversation_id TEXT, conversation_type INTEGER);
         CREATE TABLE conversation (client_conversation_id TEXT, creation_timestamp INTEGER);
         CREATE TABLE conversation_message (client_conversation_id TEXT, client_message_id INTEGER, creation_timestamp INTEGER, read_timestamp INTEGER, message_content BLOB, is_saved INTEGER);
         INSERT INTO user_conversation VALUES ('{OWN}', '{CONV}', 0);
         INSERT INTO user_conversation VALUES ('{OTHER}', '{CONV}', 0);
         INSERT INTO user_conversation VALUES ('{OWN}', 'other-conversation', 0);
         INSERT INTO conversation VALUES ('{CONV}', 1722112000000);",
    ))
    .unwrap();
    let msg = |id: i64, at: i64, c: Vec<u8>, saved: i64| {
        con.execute(
            "INSERT INTO conversation_message VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![CONV, id, at, at + 60_000, c, saved],
        )
        .unwrap();
    };
    msg(
        245,
        1_722_112_806_713,
        content(true, Some("What’s up?! 😀"), None),
        0,
    );
    msg(
        246,
        1_722_112_907_230,
        content(
            false,
            Some("Not much. Trying to wrap these things up."),
            None,
        ),
        0,
    );
    msg(
        252,
        1_722_114_582_129,
        content(false, None, Some("AbCdEfGh1jKlMn0pQ2stu")),
        1,
    );
    // A deleted message the application keeps as a tombstone (kind 6), and a snap (no kind).
    msg(
        260,
        1_722_115_000_000,
        cat(vec![
            v(1, 7),
            len(2, &len(1, &uuid_bytes(OWN).unwrap())),
            len(4, &cat(vec![v(2, 6), v(7, 1)])),
            v(7, 99),
        ]),
        0,
    );
    msg(
        261,
        1_722_115_100_000,
        cat(vec![v(1, 8), len(4, &cat(vec![v(7, 3)])), v(7, 99)]),
        0,
    );
    for i in 300..330 {
        msg(
            i,
            1_722_120_000_000 + i,
            content(
                true,
                Some(&format!(
                    "filler message {i} with enough words to take some room"
                )),
                None,
            ),
            0,
        );
    }
    msg(
        400,
        1_722_130_000_000,
        content(
            false,
            Some("Here is my bad message to you. I will delete it."),
            None,
        ),
        0,
    );
    con.execute(
        "DELETE FROM conversation_message WHERE client_message_id = 315",
        [],
    )
    .unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn store() -> Store {
    read(&Database::open(Arc::new(BytesSource::new(database())), None).unwrap())
}

#[test]
fn the_account_is_the_user_every_conversation_has() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some(OWN));
    let chat = s.chats.iter().find(|c| c.key == CONV).unwrap();
    // The application keeps no name here: the other person's user id stands.
    assert_eq!(chat.name.as_deref(), Some(OTHER));
    assert_eq!(chat.kind, ChatKind::Direct);
    assert_eq!(chat.created.as_deref(), Some("2024-07-27 20:26:40"));
}

#[test]
fn texts_and_media_in_both_directions() {
    let s = store();
    let by = |id: i64| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(&format!("{CONV}:{id}")))
            .unwrap()
    };
    let first = by(245);
    assert!(first.from_me);
    assert_eq!(first.text.as_deref(), Some("What’s up?! 😀"));
    assert_eq!(first.sent.as_deref(), Some("2024-07-27 20:40:06"));
    let second = by(246);
    assert!(!second.from_me);
    assert_eq!(second.sender.as_deref(), Some(OTHER));
    // A media message: listed, its media named, saved in the chat, no file linked.
    let media = by(252);
    assert_eq!(media.kind, MessageKind::Image);
    assert!(media.starred);
    assert_eq!(
        media.attachment.as_ref().and_then(|a| a.title.as_deref()),
        Some("AbCdEfGh1jKlMn0pQ2stu")
    );
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "attachments")
        .unwrap();
    assert_eq!(fact.value, "2 media messages, 0 named by the cache's index");
    // A tombstone is a deleted message, not a picture; a snap is listed as media.
    assert_eq!(by(260).kind, MessageKind::Deleted);
    assert_eq!(by(261).kind, MessageKind::Image);
}

#[test]
fn a_deleted_message_comes_back_with_its_words() {
    let s = store();
    let gone: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted && m.text.is_some())
        .collect();
    // (The tombstone, kind 6, is a deleted message too, with no words: not counted here.)
    assert_eq!(gone.len(), 1);
    assert!(gone[0]
        .text
        .as_deref()
        .is_some_and(|t| t.starts_with("filler message 315")));
}

#[test]
fn a_protocol_buffer_is_read_and_bounded() {
    let m = cat(vec![v(1, 300), len(2, &len(1, b"hi"))]);
    assert_eq!(varint_at(&m, &[1]), Some(300));
    assert_eq!(bytes_at(&m, &[2, 1]), Some(&b"hi"[..]));
    assert_eq!(at(&m, &[3]), None);
    // A length past the end, a field 0, a bad wire type, a runaway varint: no message.
    assert!(fields(&[0x12, 0x09, 1]).is_none());
    assert!(fields(&[0x00, 0x01]).is_none());
    assert!(fields(&[0x0b]).is_none());
    assert!(
        fields(&[0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_none()
    );
    // Every prefix and flipped byte of a real-shaped message: never a panic.
    let c = content(true, Some("hello"), None);
    for n in 0..c.len() {
        let _ = fields(&c[..n]);
        let mut d = c.clone();
        d[n] ^= 0xff;
        let _ = media_id(&d, 0);
        let _ = bytes_at(&d, &[4, 4, 2, 1]);
    }
}

#[test]
fn only_the_arroyo_store_of_a_user_is_snapchats() {
    let p = "/private/var/mobile/Containers/Data/Application/CC35/Documents/user_scoped/7eab/arroyo/arroyo.db";
    assert!(is_database(p));
    assert!(!is_database("/x/arroyo.db"));
    assert!(crate::messenger::locate(p).is_some_and(|l| l.app == APP));
    let category = |f: &str| crate::messenger::file_category(APP, &format!("/x/{f}"));
    assert_eq!(
        category("user_scoped/7eab/arroyo/arroyo.db-wal"),
        "database"
    );
    assert_eq!(
        category("Documents/com.snap.file_manager_3_SCContent_65/aaa"),
        "media"
    );
}

#[test]
fn damaged_stores_never_panic() {
    let original = database();
    let mut seed = 0x5eed_f00d_cafe_1234u64;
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

/// A real store (`FORENSICS_SNAPCHAT_DB`: an `arroyo.db`, its `-wal` beside it).
#[test]
#[ignore]
fn real_snapchat_store() {
    let Ok(path) = std::env::var("FORENSICS_SNAPCHAT_DB") else {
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
        "{} chats, {} messages ({} deleted); {:?}",
        s.chats.len(),
        s.messages.len(),
        s.messages
            .iter()
            .filter(|m| m.kind == MessageKind::Deleted)
            .count(),
        s.account.facts
    );
    for m in &s.messages {
        eprintln!("{:?} {} {:?} {:?}", m.sent, m.from_me, m.kind, m.text);
    }
}

/// The application's cache index: files named by the message's number in its conversation
/// (received) or by the UUID a picture was sent under; the user's folder, or the shared one.
fn cache_index() -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache_controller.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&format!(
        "CREATE TABLE CACHE_FILE_CLAIM (USER_ID TEXT, CACHE_KEY TEXT, MEDIA_CONTEXT_TYPE INTEGER, EXTERNAL_KEY TEXT);
         INSERT INTO CACHE_FILE_CLAIM VALUES ('{OWN}', '1111aaaa2222bbbb', 3, '1:{CONV}:7:0:0');
         INSERT INTO CACHE_FILE_CLAIM VALUES ('{OWN}', '3333cccc4444dddd', 3, '12121212-3434-4565-8787-909090909090');
         INSERT INTO CACHE_FILE_CLAIM VALUES ('', '0123456789abcdef', 2, 'https://example.invalid/x');
         INSERT INTO CACHE_FILE_CLAIM VALUES ('{OWN}', '../../etc/passwd', 3, 'bad-file-name');
         INSERT INTO CACHE_FILE_CLAIM VALUES ('../x', 'abcdef0123456789', 3, 'bad-user');"
    ))
    .unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

#[test]
fn a_picture_is_linked_to_its_file_by_the_applications_own_index() {
    // Message 252 is number 7 (its first field), 255 was sent under a UUID.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("arroyo.db");
    std::fs::write(&path, database()).unwrap();
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute(
        "UPDATE conversation_message SET message_content = ?1 WHERE client_message_id = 252",
        [content_numbered(7, None, Some("AbCdEfGh1jKlMn0pQ2stu"))],
    )
    .unwrap();
    con.execute(
        "ALTER TABLE conversation_message ADD COLUMN local_message_references BLOB",
        [],
    )
    .unwrap();
    con.execute(
        "UPDATE conversation_message SET local_message_references = ?1 WHERE client_message_id = 261",
        [b"\x0a\x2412121212-3434-4565-8787-909090909090".to_vec()],
    )
    .unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let s = read_with_cache(&db, Some(&cache_index()));
    let by = |id: i64| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(&format!("{CONV}:{id}")))
            .unwrap()
    };
    let path_of = |id: i64| by(id).attachment.as_ref().and_then(|a| a.path.clone());
    assert_eq!(
        path_of(252).as_deref(),
        Some(format!("com.snap.file_manager_3_SCContent_{OWN}/1111aaaa2222bbbb").as_str())
    );
    assert_eq!(
        path_of(261).as_deref(),
        Some(format!("com.snap.file_manager_3_SCContent_{OWN}/3333cccc4444dddd").as_str())
    );
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "attachments")
        .unwrap();
    assert_eq!(fact.value, "2 media messages, 2 named by the cache's index");
    // A claim whose file name or user could leave the folder names nothing.
    let index = cache_index_map();
    assert!(!index.contains_key("bad-file-name") && !index.contains_key("bad-user"));
    // The shared folder for a claim with no user.
    assert_eq!(
        index.get("https://example.invalid/x").map(String::as_str),
        Some("com.snap.file_manager_4_SCContent_/0123456789abcdef")
    );
    assert_eq!(
        reference_keys(b"xx 12121212-3434-4565-8787-909090909090 yy"),
        vec!["12121212-3434-4565-8787-909090909090"]
    );
    assert_eq!(
        reference_keys(b"\x01ALICEMARTIN~2BEA2001-1111-2222-3333-444455556666\x02"),
        vec![
            "2BEA2001-1111-2222-3333-444455556666",
            "ALICEMARTIN~2BEA2001-1111-2222-3333-444455556666"
        ]
    );
    assert!(reference_keys(b"no uuid here, nor a short 1234-5678").is_empty());
    assert_eq!(
        documents_of("/a/Documents/user_scoped/7e/arroyo/arroyo.db"),
        Some("/a/Documents")
    );
}

fn cache_index_map() -> HashMap<String, String> {
    super::cache_index(Some(&cache_index()))
}

/// A FlatBuffers table with two strings in slots 1 and 2 (slot 0 absent).
fn flat_person(user: &str, shown: &str) -> Vec<u8> {
    let mut b = vec![0u8; 4]; // root offset, patched below
                              // vtable: size 10, table size 12, slot0 = 0, slot1 = 4, slot2 = 8
    let vtable = b.len();
    for x in [10u16, 12, 0, 4, 8] {
        b.extend(x.to_le_bytes());
    }
    b.extend([0, 0]); // padding to 4
    let root = b.len();
    b.extend(i32::try_from(root - vtable).unwrap().to_le_bytes());
    b.extend([0u8; 8]); // two string offsets, patched below
    for (slot_at, s) in [(root + 4, user), (root + 8, shown)] {
        let string = b.len();
        b.extend(u32::try_from(s.len()).unwrap().to_le_bytes());
        b.extend(s.as_bytes());
        b.push(0);
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
        let rel = u32::try_from(string - slot_at).unwrap();
        b[slot_at..slot_at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    b[0..4].copy_from_slice(&u32::try_from(root).unwrap().to_le_bytes());
    b
}

#[test]
fn the_names_come_from_the_applications_flat_buffers_and_never_overrun() {
    let rec = flat_person("chloepetit", "Chloe Petit");
    assert_eq!(flat_string(&rec, 1).as_deref(), Some("chloepetit"));
    assert_eq!(flat_string(&rec, 2).as_deref(), Some("Chloe Petit"));
    assert_eq!(flat_string(&rec, 0), None);
    assert_eq!(flat_string(&rec, 9), None);
    // Every truncation and every corrupted byte is a None or a string, never a panic.
    for n in 0..rec.len() {
        let _ = flat_string(&rec[..n], 1);
        let mut bad = rec.clone();
        bad[n] = bad[n].wrapping_add(0x7f);
        let _ = flat_string(&bad, 2);
    }
}

#[test]
fn the_people_name_the_chat_the_account_and_the_contacts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.docobjects");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("CREATE TABLE snapchatter (userId TEXT, p BLOB);")
        .unwrap();
    for (id, user, shown) in [
        (OWN, "alicemartin", "Alice Martin"),
        (OTHER, "chloepetit", "Chloe Petit"),
    ] {
        con.execute(
            "INSERT INTO snapchatter VALUES (?1, ?2)",
            rusqlite::params![id, flat_person(user, shown)],
        )
        .unwrap();
    }
    drop(con);
    let people = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let db = Database::open(Arc::new(BytesSource::new(database())), None).unwrap();
    let s = read_with(
        &db,
        Companions {
            cache: None,
            people: Some(&people),
            ..Default::default()
        },
    );
    assert_eq!(s.account.name.as_deref(), Some("Alice Martin"));
    let chat = s.chats.iter().find(|c| c.key == CONV).unwrap();
    assert_eq!(chat.name.as_deref(), Some("Chloe Petit"));
    let c = s.contacts.iter().find(|c| c.id == OTHER).unwrap();
    assert_eq!(c.name.as_deref(), Some("Chloe Petit"));
    assert_eq!(c.push_name.as_deref(), Some("chloepetit"));
    assert!(s.contacts.iter().all(|c| c.id != OWN));
}

/// The Memories are a conversation of the owner's own: a message for each saved snap (its
/// `snap-media-<id>` file, or the low resolution one) and one for its overlay; their key is the
/// memory's, their size the cache file's.
#[test]
fn the_memories_are_a_conversation_with_their_files_keys_and_places() {
    use crate::messenger::snapchat_memories::Memory;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache_controller.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&format!(
        "CREATE TABLE CACHE_FILE_CLAIM (USER_ID TEXT, CACHE_KEY TEXT, MEDIA_CONTEXT_TYPE INTEGER, EXTERNAL_KEY TEXT, CREATION_TIMESTAMP_MILLIS INTEGER);
         INSERT INTO CACHE_FILE_CLAIM VALUES ('{OWN}', 'aaaa1111', 19, 'snap-media-AAAAAAAA-0000-0000-0000-000000000001', 1705754409394);
         INSERT INTO CACHE_FILE_CLAIM VALUES ('{OWN}', 'aaaa2222', 19, 'snap-overlay-AAAAAAAA-0000-0000-0000-000000000001', 1705754409398);
         INSERT INTO CACHE_FILE_CLAIM VALUES ('', 'bbbb3333', 26, 'snap-rendered-lowres-bbbbbbbb-0000-0000-0000-000000000002', 1705351750490);"
    ))
    .unwrap();
    drop(con);
    let cache = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let memories = vec![
        Memory {
            id: "aaaaaaaa-0000-0000-0000-000000000001".into(),
            key: [vec![1u8; 32], vec![2u8; 16]].concat(),
            latitude: Some(47.21),
            longitude: Some(-1.55),
        },
        Memory {
            id: "bbbbbbbb-0000-0000-0000-000000000002".into(),
            key: vec![9u8; 48],
            latitude: None,
            longitude: None,
        },
        // A memory the cache does not name.
        Memory {
            id: "cccccccc-0000-0000-0000-000000000003".into(),
            key: vec![7u8; 48],
            latitude: None,
            longitude: None,
        },
    ];
    let mut sizes = HashMap::new();
    sizes.insert(
        format!("com.snap.file_manager_3_SCContent_{OWN}/aaaa1111"),
        552_736u64,
    );
    sizes.insert(
        format!("com.snap.file_manager_3_SCContent_{OWN}/aaaa2222"),
        24_288u64,
    );
    let db = Database::open(Arc::new(BytesSource::new(database())), None).unwrap();
    let s = read_with(
        &db,
        Companions {
            cache: Some(&cache),
            memories: &memories,
            sizes: Some(&sizes),
            ..Default::default()
        },
    );
    let chat = s.chats.iter().find(|c| c.key == "memories").unwrap();
    assert_eq!(chat.name.as_deref(), Some("Memories"));
    let mine: Vec<&Message> = s.messages.iter().filter(|m| m.chat == "memories").collect();
    // Two for the first (the picture and its overlay), one for the second (low resolution only), one for the
    // third (a memory with no file in the cache is still listed).
    assert_eq!(mine.len(), 4);
    assert!(mine[3].attachment.as_ref().unwrap().path.is_none());
    let a = mine[0].attachment.as_ref().unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some(format!("com.snap.file_manager_3_SCContent_{OWN}/aaaa1111").as_str())
    );
    assert_eq!(a.size, Some(552_736));
    assert_eq!((a.latitude, a.longitude), (Some(47.21), Some(-1.55)));
    assert!(a.key.is_some());
    assert!(mine[0]
        .text
        .as_deref()
        .unwrap()
        .contains("cached 2024-01-20"));
    assert_eq!(
        mine[1].text.as_deref(),
        Some("Memory overlay (caption, drawings)")
    );
    // The second memory's file is named but its size is not known: no key is offered for it.
    let b = mine[2].attachment.as_ref().unwrap();
    assert_eq!(
        b.path.as_deref(),
        Some("com.snap.file_manager_4_SCContent_/bbbb3333")
    );
    assert!(b.key.is_none());
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "memories")
        .unwrap();
    assert!(fact.value.starts_with("3 saved snaps, 2"));
}
