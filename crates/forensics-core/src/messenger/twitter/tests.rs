use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

const ME: &str = "1990000000000000768";
const THEM: &str = "1990000000000001088";
const CONV: &str = "1990000000000000768:1990000000000001088";

// -- a CBOR writer for the tests: what the application writes, definite and indefinite --
fn text(s: &str) -> Vec<u8> {
    let mut out = if s.len() < 24 {
        vec![0x60 | s.len() as u8]
    } else {
        vec![0x78, s.len() as u8]
    };
    out.extend_from_slice(s.as_bytes());
    out
}

/// An indefinite-length map (`BF … FF`), as the application writes its objects.
fn map(pairs: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    let mut out = vec![0xbf];
    for (k, v) in pairs {
        out.extend(text(k));
        out.extend(v);
    }
    out.push(0xff);
    out
}

/// `[class name, map]`, the way every `contents` starts (a two-element array).
fn contents(class: &str, body: Vec<u8>) -> Vec<u8> {
    let mut out = vec![0x9f];
    out.extend(text(class));
    out.extend(body);
    out.push(0xff);
    out
}

fn message(words: &str, extra: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    let mut pairs = vec![
        ("text", text(words)),
        ("conversationKeyVersion", text("1765498998514")),
    ];
    pairs.extend(extra);
    contents("com.x.models.dm.DmEntryContents.Message", map(pairs))
}

fn user(id: &str, screen: &str, name: &str) -> Vec<u8> {
    contents(
        "x",
        map(vec![(
            "user",
            map(vec![
                ("screenName", text(screen)),
                ("name", text(name)),
                ("createdAt", text("2025-12-10T18:41:51.142Z")),
                ("id", map(vec![("userId", text(id))])),
            ]),
        )]),
    )
}

fn database() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a-dmv2.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE dm_user (id INTEGER PRIMARY KEY, contents BLOB, fetched_at_timestamp INTEGER);
         CREATE TABLE dm_conversation (conversation_id TEXT, last_read_sequence_number INTEGER, last_recipient_read_sequence_number INTEGER, custom_title TEXT, deleted INTEGER);
         CREATE TABLE dm_group_participant (conversation_id TEXT, user_id TEXT, is_admin INTEGER, is_current_member INTEGER);
         CREATE TABLE dm_entry (entry_id TEXT, conversation_id TEXT, sequence_number INTEGER, timestamp INTEGER, entry_type TEXT, contents BLOB, sender_id INTEGER, message_status TEXT, plain_text TEXT, has_attachment INTEGER);
         CREATE TABLE dm_raw_message_events (sequence_number INTEGER, bytes BLOB);",
    )
    .unwrap();
    let ins_user = |id: &str, c: Vec<u8>| {
        con.execute(
            "INSERT INTO dm_user VALUES (?1, ?2, 0)",
            rusqlite::params![id, c],
        )
        .unwrap();
    };
    ins_user(ME, user(ME, "alice2002", "Alice Martin"));
    ins_user(THEM, user(THEM, "bobdurand613", "Bob Durand"));
    con.execute(
        "INSERT INTO dm_conversation VALUES (?1, 20, 12, NULL, 0)",
        [CONV],
    )
    .unwrap();
    let entry = |id: &str,
                 seq: i64,
                 at: i64,
                 kind: &str,
                 c: Vec<u8>,
                 sender: &str,
                 plain: &str,
                 attached: i64| {
        con.execute(
            "INSERT INTO dm_entry VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'Sent', ?8, ?9)",
            rusqlite::params![
                id,
                CONV,
                seq,
                at,
                kind,
                c,
                sender.parse::<i64>().unwrap(),
                plain,
                attached
            ],
        )
        .unwrap();
    };
    // `plain_text` is lower-cased by the application: the text of `contents` wins.
    entry(
        "e1",
        10,
        1765498998686,
        "message",
        message("You work for ISS?", vec![]),
        THEM,
        "you work for iss?",
        0,
    );
    entry(
        "e2",
        12,
        1765499479004,
        "message",
        message("Oh I do!", vec![]),
        ME,
        "oh i do!",
        0,
    );
    entry(
        "e3",
        15,
        1765499524440,
        "message",
        message(
            "See this",
            vec![(
                "media",
                map(vec![("url", text("https://ton.twitter.com/dm/1/img.jpg"))]),
            )],
        ),
        ME,
        "see this",
        1,
    );
    entry(
        "e4",
        21,
        1765499600000,
        "message",
        message("what file?", vec![]),
        THEM,
        "what file?",
        1,
    );
    entry(
        "e5",
        22,
        1765499700000,
        "conversation_name_update",
        contents("n", map(vec![("name", text("Plans"))])),
        THEM,
        "",
        0,
    );
    con.execute("INSERT INTO dm_raw_message_events VALUES (1, x'00')", [])
        .unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn store() -> Store {
    let db = Database::open(Arc::new(BytesSource::new(database())), None).unwrap();
    read(&db, Some(ME))
}

#[test]
fn the_account_the_conversation_and_the_people() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some(ME));
    assert_eq!(s.account.name.as_deref(), Some("Alice Martin"));
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.clone())
    };
    assert_eq!(fact("username").as_deref(), Some("alice2002"));
    assert_eq!(fact("created").as_deref(), Some("2025-12-10T18:41:51.142Z"));
    assert_eq!(fact("unprocessedEvents").as_deref(), Some("1"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].kind, ChatKind::Direct);
    assert_eq!(
        s.chats[0].name.as_deref(),
        Some("Bob Durand (@bobdurand613)")
    );
    // Their events past the owner's read mark (20): e4 (21) and the notice (22).
    assert_eq!(s.chats[0].unread, 2);
    assert!(s
        .contacts
        .iter()
        .any(|c| c.push_name.as_deref() == Some("bobdurand613")));
}

#[test]
fn messages_keep_their_case_their_direction_and_how_far_they_were_read() {
    let s = store();
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    let m1 = by("e1");
    assert!(!m1.from_me);
    assert_eq!(m1.text.as_deref(), Some("You work for ISS?"));
    assert_eq!(m1.sender_name.as_deref(), Some("Bob Durand"));
    assert_eq!(m1.sent.as_deref(), Some("2025-12-12 00:23:18"));
    let m2 = by("e2");
    assert!(m2.from_me);
    // Sequence 12 is at or before the other side's read mark (12): read.
    assert_eq!(m2.receipts.as_deref(), Some("Bob Durand: Read"));
    // Sequence 15 is past it.
    assert_eq!(by("e3").receipts, None);
    assert_eq!(by("e5").kind, MessageKind::System);
    assert_eq!(by("e5").text.as_deref(), Some("conversation_name_update"));
}

#[test]
fn a_file_is_an_attachment_with_its_address_or_said_to_have_none() {
    let s = store();
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    let e3 = by("e3");
    assert_eq!(e3.kind, MessageKind::Image);
    assert_eq!(
        e3.attachment.as_ref().and_then(|a| a.url.as_deref()),
        Some("https://ton.twitter.com/dm/1/img.jpg")
    );
    // The store says there is a file and names none: kept as a document, not dropped.
    let e4 = by("e4");
    assert_eq!(e4.kind, MessageKind::Document);
    assert!(e4.attachment.is_some());
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "attachments")
        .unwrap();
    assert_eq!(fact.value, "2 messages with a file, 1 with its address");
}

#[test]
fn cbor_reads_what_it_should_and_nothing_else() {
    assert_eq!(
        cbor::decode(&[0xa1, 0x61, b'a', 0x01]),
        Some(serde_json::json!({"a": 1}))
    );
    assert_eq!(
        cbor::decode(&[0x9f, 0x01, 0x20, 0xf5, 0xf6, 0xff]),
        Some(serde_json::json!([1, -1, true, null]))
    );
    assert_eq!(
        cbor::decode(&[0x5f, 0x41, 0xab, 0x41, 0xcd, 0xff]),
        Some(serde_json::json!("abcd"))
    );
    // A tag wraps its value; a half float reads.
    assert_eq!(
        cbor::decode(&[0xc1, 0x18, 0x2a]),
        Some(serde_json::json!(42))
    );
    assert_eq!(
        cbor::decode(&[0xf9, 0x3c, 0x00]),
        Some(serde_json::json!(1.0))
    );
    // A length the bytes cannot hold, cut input, a break with no start, nesting too deep: None.
    assert_eq!(
        cbor::decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]),
        None
    );
    assert_eq!(cbor::decode(&[0x78, 0x40, b'a']), None);
    assert_eq!(cbor::decode(&[0xff]), None);
    assert_eq!(cbor::decode(&[0x81; 200]), None);
    assert_eq!(cbor::decode(&[]), None);
}

#[test]
fn only_the_dm_store_in_the_apps_folder_is_x() {
    let p = "/private/var/mobile/Containers/Shared/AppGroup/7071/com.atebits.tweetie.databases/v1/1990000000000000768/1990000000000000768-dmv2.db";
    assert!(is_database(p));
    assert_eq!(user_of(p), Some("1990000000000000768"));
    assert!(!is_database("/x/other-dmv2.db"));
    assert_eq!(user_of("/x/abc-dmv2.db"), None);
    assert!(crate::messenger::locate(p).is_some_and(|l| l.app == APP));
    assert!(crate::messenger::Family::Messengers.apps().contains(&APP));
}

#[test]
fn damaged_stores_and_contents_never_panic() {
    let original = database();
    let mut seed = 0x1234_5678_9abc_def1u64;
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
            let _ = read(&db, Some(ME));
        }
    }
    // Every prefix and a flipped byte of a real contents value.
    let c = message("hello", vec![]);
    for n in 0..c.len() {
        let _ = cbor::decode(&c[..n]);
        let mut d = c.clone();
        d[n] ^= 0xff;
        let _ = cbor::decode(&d);
    }
}

/// A real store (`FORENSICS_X_DB`: a `<id>-dmv2.db` with its `-wal` beside it).
#[test]
#[ignore]
fn real_x_store() {
    let Ok(path) = std::env::var("FORENSICS_X_DB") else {
        return;
    };
    let db: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = std::fs::read(format!("{path}-wal"))
        .ok()
        .map(|w| Arc::new(BytesSource::new(w)) as Arc<dyn crate::datasource::DataSource>);
    let db = Database::open(db, wal).unwrap();
    let s = read(&db, user_of(&path));
    for r in crate::sqlite::rows::table_rows_keyed(&db, "dm_user", Some("id")) {
        let v = body_of(&r);
        eprintln!(
            "dm_user id={:?} contents={:?} decoded={}",
            crate::sqlite::rows::text(&r, "id"),
            crate::sqlite::rows::blob(&r, "contents").map(|b| b.len()),
            v.is_some()
        );
    }
    eprintln!(
        "{} chats, {} messages, {} contacts; account {:?} {:?}",
        s.chats.len(),
        s.messages.len(),
        s.contacts.len(),
        s.account.id,
        s.account.name
    );
}
