use super::*;
use postbox::{Object, Value as Postbox};
use std::sync::Arc;

use crate::datasource::DataSource;

/// A real Mac's Telegram (`FORENSICS_TELEGRAM_DIR`: the folder holding
/// `db_sqlite`, `db_sqlite-wal`): counts.
#[test]
#[ignore]
fn real_telegram_store() {
    let Ok(dir) = std::env::var("FORENSICS_TELEGRAM_DIR") else {
        return;
    };
    let src = |name: &str| -> Option<Arc<dyn DataSource>> {
        Some(Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
                "{dir}/{name}"
            )))
            .ok()?,
        ))
    };
    let db = Database::open(src("db_sqlite").unwrap(), src("db_sqlite-wal")).unwrap();
    let t = std::time::Instant::now();
    let store = read(&db);
    let quoted: Vec<_> = store
        .messages
        .iter()
        .filter(|m| m.quote.is_some())
        .collect();
    for m in store.messages.iter().take(3) {
        eprintln!("first messages: {:?} {:?} {:?}", m.sent, m.from_me, m.text);
    }
    // Words to look for (`FORENSICS_TELEGRAM_FIND`, comma separated): what was said, when.
    for word in std::env::var("FORENSICS_TELEGRAM_FIND")
        .unwrap_or_default()
        .split(',')
        .filter(|w| !w.is_empty())
    {
        for m in store.messages.iter().filter(|m| {
            m.text
                .as_deref()
                .is_some_and(|t| t.to_lowercase().contains(word))
        }) {
            eprintln!("found {word}: {:?} {:?} {:?}", m.sent, m.from_me, m.text);
        }
    }
    // `FORENSICS_TELEGRAM_MEDIA`: the files the messages name, and whether `postbox/media` has them.
    if std::env::var("FORENSICS_TELEGRAM_MEDIA").is_ok() {
        let media = std::path::Path::new(&dir).join("../media");
        let (mut named, mut there) = (0, 0);
        for m in &store.messages {
            if let Some(path) = m.attachment.as_ref().and_then(|a| a.path.as_deref()) {
                named += 1;
                let exists = media.join(path).exists();
                there += usize::from(exists);
                if named <= 12 || path.starts_with("map-") {
                    eprintln!("media {:?} {:?} {path} exists {exists}", m.sent, m.kind);
                }
            }
        }
        eprintln!("{named} files named, {there} present");
    }
    // `FORENSICS_TELEGRAM_SINCE`: every message from that date on (`2024-01-01`).
    if let Ok(since) = std::env::var("FORENSICS_TELEGRAM_SINCE") {
        for m in store
            .messages
            .iter()
            .filter(|m| m.sent.as_deref() >= Some(since.as_str()))
        {
            eprintln!(
                "dump {:?} {} {:?} {:?} q={:?} r={:?} fwd={:?}",
                m.sent,
                if m.from_me { "me" } else { "them" },
                m.kind,
                m.text,
                m.quote,
                m.reactions,
                m.forwarded
            );
        }
    }
    eprintln!("{} replies resolved", quoted.len());
    for m in quoted.iter().take(8) {
        eprintln!("{:?} -> {:?}", m.text, m.quote);
    }
    eprintln!(
        "{} chats, {} contacts, {} messages in {:?}; account {:?} {:?}",
        store.chats.len(),
        store.contacts.len(),
        store.messages.len(),
        t.elapsed(),
        store.account.id,
        store.account.name
    );
    let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
    for m in &store.messages {
        *kinds.entry(m.kind.code()).or_default() += 1;
    }
    eprintln!("{kinds:?}");
    for c in store.chats.iter().filter(|c| c.kind != ChatKind::Direct) {
        eprintln!(
            "chat {} {:?} {:?} members {:?}",
            c.key,
            c.kind,
            c.name,
            c.members
                .iter()
                .map(|m| (m.name.clone(), m.active))
                .collect::<Vec<_>>()
        );
    }
    for m in store.messages.iter().take(6) {
        eprintln!(
            "msg {:?} from_me {} {:?} {:?} text {:?} att {:?}",
            m.sent,
            m.from_me,
            m.sender_name,
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (&a.path, &a.title))
        );
    }
}

// --- a Postbox built here ------------------------------------------------------

fn key(out: &mut Vec<u8>, k: &str, t: u8) {
    out.push(k.len() as u8);
    out.extend_from_slice(k.as_bytes());
    out.push(t);
}

fn object(kind: i32, body: &[u8]) -> Vec<u8> {
    let mut o = kind.to_le_bytes().to_vec();
    o.extend_from_slice(&(body.len() as i32).to_le_bytes());
    o.extend_from_slice(body);
    o
}

fn string(out: &mut Vec<u8>, k: &str, v: &str) {
    key(out, k, 4);
    out.extend_from_slice(&(v.len() as i32).to_le_bytes());
    out.extend_from_slice(v.as_bytes());
}

fn int32(out: &mut Vec<u8>, k: &str, v: i32) {
    key(out, k, 0);
    out.extend_from_slice(&v.to_le_bytes());
}

fn int64(out: &mut Vec<u8>, k: &str, v: i64) {
    key(out, k, 1);
    out.extend_from_slice(&v.to_le_bytes());
}

/// A list of objects under `k`, each given as its type name and body.
fn objects(out: &mut Vec<u8>, k: &str, list: &[(&str, Vec<u8>)]) {
    key(out, k, 8);
    out.extend_from_slice(&(list.len() as i32).to_le_bytes());
    for (kind, body) in list {
        out.extend_from_slice(&object(type_hash(kind), body));
    }
}

/// What a group's cached data holds of one participant: the kind (0 member,
/// 1 creator, 2 administrator) and the user.
fn participant(kind: i32, id: i64) -> (&'static str, Vec<u8>) {
    let mut b = Vec::new();
    int32(&mut b, "v", kind);
    int64(&mut b, "i", id);
    ("GroupParticipant", b)
}

fn root(kind: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    key(&mut out, "_", 5);
    out.extend_from_slice(&object(type_hash(kind), body));
    out
}

fn user(first: &str, last: &str, username: &str, phone: &str) -> Vec<u8> {
    let mut b = Vec::new();
    string(&mut b, "fn", first);
    string(&mut b, "ln", last);
    string(&mut b, "un", username);
    string(&mut b, "p", phone);
    root("TelegramUser", &b)
}

/// A message record: flags (4 = incoming), author, text, embedded media.
fn message(flags: u32, author: Option<i64>, text: &str, media: &[Vec<u8>]) -> Vec<u8> {
    message_with(flags, author, text, &[], media)
}

/// [`message`] with attributes.
fn message_with(
    flags: u32,
    author: Option<i64>,
    text: &str,
    attributes: &[Vec<u8>],
    media: &[Vec<u8>],
) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(&[0; 8]);
    v.push(0); // data flags
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.push(0); // no forward info
    match author {
        Some(a) => {
            v.push(1);
            v.extend_from_slice(&a.to_le_bytes());
        }
        None => v.push(0),
    }
    v.extend_from_slice(&(text.len() as i32).to_le_bytes());
    v.extend_from_slice(text.as_bytes());
    v.extend_from_slice(&(attributes.len() as i32).to_le_bytes());
    for a in attributes {
        v.extend_from_slice(&(a.len() as i32).to_le_bytes());
        v.extend_from_slice(a);
    }
    v.extend_from_slice(&(media.len() as i32).to_le_bytes());
    for m in media {
        v.extend_from_slice(&(m.len() as i32).to_le_bytes());
        v.extend_from_slice(m);
    }
    v.extend_from_slice(&0i32.to_le_bytes()); // referenced media
    v
}

fn index(peer: i64, ts: i32, ns: i32, id: i32) -> Vec<u8> {
    let mut k = peer.to_be_bytes().to_vec();
    k.extend_from_slice(&ts.to_be_bytes());
    k.extend_from_slice(&ns.to_be_bytes());
    k.extend_from_slice(&id.to_be_bytes());
    k
}

fn postbox() -> (tempfile::TempDir, Database) {
    postbox_with(Vec::new())
}

/// The store of [`postbox`] with `more` messages.
fn postbox_with(more: Vec<(Vec<u8>, Vec<u8>)>) -> (tempfile::TempDir, Database) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db_sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE t2 (key INTEGER PRIMARY KEY, value BLOB);
         CREATE TABLE t6 (key BLOB, value BLOB);
         CREATE TABLE t18 (key BLOB, value BLOB);
         CREATE TABLE t7 (key BLOB, value BLOB);",
    )
    .unwrap();
    let group = (1i64 << 32) | 5;
    let mut title = Vec::new();
    string(&mut title, "t", "Les amis");
    for (id, value) in [
        (100i64, user("Ada", "Lovelace", "ada", "+33600000001")),
        (200, user("Bob", "", "", "")),
        (group, root("TelegramGroup", &title)),
    ] {
        con.execute(
            "INSERT INTO t2 VALUES (?1, ?2)",
            rusqlite::params![id, value],
        )
        .unwrap();
    }
    // The group's cached data: Ada a member, Bob an administrator, 300 its creator.
    let mut list = Vec::new();
    objects(
        &mut list,
        "p",
        &[
            participant(0, 100),
            participant(2, 200),
            participant(1, 300),
        ],
    );
    let mut data = Vec::new();
    key(&mut data, "p", 5);
    data.extend_from_slice(&object(type_hash("CachedGroupParticipants"), &list));
    con.execute(
        "INSERT INTO t18 VALUES (?1, ?2)",
        rusqlite::params![group.to_be_bytes().to_vec(), root("CachedGroupData", &data)],
    )
    .unwrap();
    // A file: data centre 4, id 99, called "plan.pdf".
    let mut res = Vec::new();
    int32(&mut res, "d", 4);
    int64(&mut res, "f", 99);
    string(&mut res, "fn", "plan.pdf");
    let mut file = Vec::new();
    key(&mut file, "r", 5);
    file.extend_from_slice(&object(type_hash("CloudDocumentMediaResource"), &res));
    string(&mut file, "mt", "application/pdf");
    int32(&mut file, "s", 2048);
    let file = root("TelegramMediaFile", &file);
    let mut web = Vec::new();
    string(&mut web, "u", "https://example.org/");
    let web = root("TelegramMediaWebpage", &web);

    let rows: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (
            index(100, 1_500_000_000, 0, 1),
            message(4, Some(100), "bonjour", &[]),
        ),
        (
            index(100, 1_500_000_100, 0, 2),
            message(0, Some(200), "salut", &[]),
        ),
        (
            index(100, 1_500_000_200, 0, 3),
            message(4, Some(100), "le plan", &[file]),
        ),
        (
            index(group, 1_500_000_300, 0, 1),
            message(4, Some(200), "https://example.org/", &[web]),
        ),
        // A hole in the numbering is not a message.
        (index(group, 1_500_000_400, 0, 2), vec![1, 1, 0, 0, 0]),
    ];
    for (k, v) in rows.into_iter().chain(more) {
        con.execute("INSERT INTO t7 VALUES (?1, ?2)", rusqlite::params![k, v])
            .unwrap();
    }
    drop(con);
    let src: Arc<dyn DataSource> =
        Arc::new(crate::datasource::file_source::FileDataSource::open(&path).unwrap());
    (dir, Database::open(src, None).unwrap())
}

#[test]
fn conversations_people_and_messages_are_read() {
    let (_dir, db) = postbox();
    let s = read(&db);
    // The owner wrote the messages that are not incoming.
    assert_eq!(s.account.id.as_deref(), Some("200"));
    assert_eq!(s.account.name.as_deref(), Some("Bob"));

    let chats: Vec<(&str, ChatKind, Option<&str>)> = s
        .chats
        .iter()
        .map(|c| (c.key.as_str(), c.kind, c.name.as_deref()))
        .collect();
    assert_eq!(
        chats,
        [
            ("100", ChatKind::Direct, Some("Ada Lovelace")),
            ("4294967301", ChatKind::Group, Some("Les amis")),
        ]
    );
    assert_eq!(s.messages.len(), 4);
    let m = |text: &str| {
        s.messages
            .iter()
            .find(|m| m.text.as_deref() == Some(text))
            .unwrap()
    };
    assert!(!m("bonjour").from_me);
    assert_eq!(m("bonjour").sender_name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(m("bonjour").sent.as_deref(), Some("2017-07-14 02:40:00"));
    assert!(m("salut").from_me);
    let file = m("le plan");
    assert_eq!(file.kind, MessageKind::Document);
    let a = file.attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some("telegram-cloud-document-4-99"));
    assert_eq!(a.title.as_deref(), Some("plan.pdf"));
    assert_eq!(a.size, Some(2048));
    let link = m("https://example.org/");
    assert_eq!(link.kind, MessageKind::Link);
    assert_eq!(
        link.attachment.as_ref().unwrap().url.as_deref(),
        Some("https://example.org/")
    );

    // The people a group has: who wrote in it, and Telegram's own list.
    let members: Vec<(&str, Option<&str>, bool, bool)> = s.chats[1]
        .members
        .iter()
        .map(|m| (m.id.as_str(), m.name.as_deref(), m.admin, m.active))
        .collect();
    assert_eq!(
        members,
        [
            ("100", Some("Ada Lovelace"), false, true),
            ("200", Some("Bob"), true, true),
            ("300", None, true, true),
        ]
    );
    assert_eq!(s.chats[1].creator.as_deref(), Some("300"));

    // Users only are contacts, with the chat they are in.
    let people: Vec<(&str, Option<&str>, u32)> = s
        .contacts
        .iter()
        .map(|c| (c.id.as_str(), c.phone.as_deref(), c.chats))
        .collect();
    assert_eq!(people, [("100", Some("+33600000001"), 1), ("200", None, 0)]);
}

#[test]
fn a_reply_quotes_the_message_it_answers() {
    // `p` the peer, `i` the identifier in the high 32 bits and the namespace in the low ones.
    let reply = |id: i64| {
        let mut b = Vec::new();
        int64(&mut b, "p", 100);
        int64(&mut b, "i", id << 32);
        root("ReplyMessageAttribute", &b)
    };
    let (_dir, db) = postbox_with(vec![
        (
            index(100, 1_500_000_300, 0, 4),
            message_with(0, Some(200), "oui", &[reply(1)], &[]),
        ),
        (
            index(100, 1_500_000_400, 0, 5),
            message_with(4, Some(100), "non", &[reply(2)], &[]),
        ),
        // What it answers is not in the store.
        (
            index(100, 1_500_000_500, 0, 6),
            message_with(4, Some(100), "?", &[reply(77)], &[]),
        ),
    ]);
    let s = read(&db);
    let quote = |text: &str| {
        s.messages
            .iter()
            .find(|m| m.text.as_deref() == Some(text))
            .unwrap()
            .quote
            .clone()
    };
    assert_eq!(quote("oui").as_deref(), Some("Ada Lovelace: bonjour"));
    assert_eq!(quote("non").as_deref(), Some("Bob: salut"));
    assert_eq!(quote("?"), None);
    assert_eq!(quote("bonjour"), None);
}

#[test]
fn paths_are_told_apart() {
    let p = "/Users/a/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/account-1/postbox/db/db_sqlite";
    assert!(is_database(p));
    assert!(!is_database(&format!("{p}-wal")));
    // The treatment finds it, with the folder its media are in.
    let l = crate::messenger::locate(p).unwrap();
    assert_eq!((l.app, l.role), (APP, crate::messenger::Role::Store));
    assert!(l.root.ends_with("/account-1/postbox"));
    assert_eq!(l.media_subfolder(), "media");
    assert_eq!(
        postbox_folder(p),
        Some(
            "/Users/a/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/account-1/postbox"
        )
    );
}

#[test]
fn damaged_stores_never_panic() {
    let (dir, _) = postbox();
    let base = std::fs::read(dir.path().join("db_sqlite")).unwrap();
    let mut seed = 5u32;
    for _ in 0..300 {
        let mut b = base.clone();
        for _ in 0..10 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed as usize >> 4) % b.len();
            b[at] ^= (seed >> 3) as u8 | 1;
        }
        let cut = (seed as usize >> 8) % b.len();
        for bytes in [b.clone(), b[..cut].to_vec()] {
            let src: Arc<dyn DataSource> =
                Arc::new(crate::datasource::memory::BytesSource::new(bytes));
            if let Ok(db) = Database::open(src, None) {
                let _ = read(&db);
            }
        }
    }
}

#[test]
#[ignore]
fn real_telegram_actions() {
    let Ok(dir) = std::env::var("FORENSICS_TELEGRAM_DIR") else {
        return;
    };
    let src = |name: &str| -> Option<Arc<dyn DataSource>> {
        Some(Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
                "{dir}/{name}"
            )))
            .ok()?,
        ))
    };
    let db = Database::open(src("db_sqlite").unwrap(), src("db_sqlite-wal")).unwrap();
    for m in read(&db)
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::System)
    {
        eprintln!("{:?} {:?} {:?}", m.sent, m.sender_name, m.text);
    }
}

#[test]
fn a_service_message_says_what_happened_and_to_whom() {
    let names = |id: i64| match id {
        100 => "Ada".to_string(),
        200 => "Bob".to_string(),
        other => other.to_string(),
    };
    let object = |fields: Vec<(&str, Postbox)>| Object {
        kind: type_hash("TelegramMediaAction"),
        fields: fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    };
    let mut blob = 2i32.to_le_bytes().to_vec();
    blob.extend_from_slice(&100i64.to_le_bytes());
    blob.extend_from_slice(&200i64.to_le_bytes());
    assert_eq!(
        action_text(
            &object(vec![
                ("_rawValue", Postbox::Int32(2)),
                ("peerIds", Postbox::Bytes(blob))
            ]),
            &names
        ),
        "addedMembers: Ada, Bob"
    );
    assert_eq!(
        action_text(
            &object(vec![
                ("_rawValue", Postbox::Int32(1)),
                ("title", Postbox::String("PROJET".into()))
            ]),
            &names
        ),
        "groupCreated: PROJET"
    );
    assert_eq!(
        action_text(
            &object(vec![
                ("_rawValue", Postbox::Int32(14)),
                ("dur", Postbox::Int32(62)),
                ("dr", Postbox::Int32(2)),
            ]),
            &names
        ),
        "phoneCall: 62 s; hung up"
    );
    // A value this does not know keeps its number; a damaged blob names nobody.
    assert_eq!(
        action_text(&object(vec![("_rawValue", Postbox::Int32(999))]), &names),
        "action 999"
    );
    assert_eq!(
        action_text(
            &object(vec![
                ("_rawValue", Postbox::Int32(3)),
                ("peerIds", Postbox::Bytes(vec![1, 0]))
            ]),
            &names
        ),
        "removedMembers"
    );
}

/// A photo's representation: its size and the file location (data centre 4,
/// `volume`, `local`, secret 7).
fn representation(side: i32, volume: i64, local: i32) -> (&'static str, Vec<u8>) {
    let mut res = Vec::new();
    int32(&mut res, "d", 4);
    int64(&mut res, "v", volume);
    int32(&mut res, "l", local);
    int64(&mut res, "s", 7);
    let mut b = Vec::new();
    int32(&mut b, "dx", side);
    int32(&mut b, "dy", side);
    key(&mut b, "r", 5);
    b.extend_from_slice(&object(type_hash("CloudFileMediaResource"), &res));
    ("TelegramMediaImageRepresentation", b)
}

#[test]
fn the_photos_of_people_and_groups_are_their_largest_file_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db_sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("CREATE TABLE t2 (key INTEGER PRIMARY KEY, value BLOB);")
        .unwrap();
    let group = (1i64 << 32) | 5;
    let mut ada = Vec::new();
    string(&mut ada, "fn", "Ada");
    objects(
        &mut ada,
        "ph",
        &[representation(80, 10, 1), representation(640, 10, 2)],
    );
    let mut bob = Vec::new();
    string(&mut bob, "fn", "Bob");
    objects(&mut bob, "ph", &[]);
    let mut club = Vec::new();
    string(&mut club, "t", "Club");
    objects(&mut club, "ph", &[representation(80, 11, 3)]);
    for (id, value) in [
        (100i64, root("TelegramUser", &ada)),
        (200, root("TelegramUser", &bob)),
        (group, root("TelegramGroup", &club)),
    ] {
        con.execute(
            "INSERT INTO t2 VALUES (?1, ?2)",
            rusqlite::params![id, value],
        )
        .unwrap();
    }
    drop(con);
    let db = Database::open(
        Arc::new(crate::datasource::file_source::FileDataSource::open(&path).unwrap()),
        None,
    )
    .unwrap();
    let pictures: Vec<(PictureOwner, String, PictureSource)> = read(&db)
        .pictures
        .into_iter()
        .map(|p| (p.owner, p.key, p.source))
        .collect();
    assert_eq!(
        pictures,
        [
            (
                PictureOwner::Contact,
                "100".into(),
                PictureSource::Path(vec![
                    "telegram-cloud-file-4-10-2-7".into(),
                    "telegram-cloud-file-4-10-1-7".into()
                ])
            ),
            (
                PictureOwner::Chat,
                group.to_string(),
                PictureSource::Path(vec!["telegram-cloud-file-4-11-3-7".into()])
            ),
        ]
    );
}

/// Two layouts of a message key: macOS writes `peer | timestamp | namespace | id`, an iOS build
/// of 2024 `peer | namespace | timestamp | id` -- the dates were all lost on the second.
#[test]
fn the_timestamp_is_found_in_both_layouts_of_a_key() {
    // 2024-02-18 11:56:10 UTC, in the cloud namespace (0).
    assert_eq!(key_times(1_708_257_370, 0), (1_708_257_370, 0));
    assert_eq!(key_times(0, 1_708_257_370), (1_708_257_370, 0));
    // A secret chat (1) and a scheduled message (3).
    assert_eq!(key_times(1, 1_708_257_370), (1_708_257_370, 1));
    assert_eq!(key_times(1_708_257_370, 3), (1_708_257_370, 3));
    // Nothing plausible: the old order, which `when` then refuses (no date, no panic).
    assert_eq!(key_times(0, 0), (0, 0));
    assert_eq!(when(key_times(-5, 7).0), None);
}

/// The reply attributes of the messages whose text contains `FORENSICS_TELEGRAM_REPLY` (a real
/// store as in `real_telegram_store`): their fields, to read how a version writes them.
#[test]
#[ignore]
fn real_telegram_reply_attributes() {
    let (Ok(dir), Ok(word)) = (
        std::env::var("FORENSICS_TELEGRAM_DIR"),
        std::env::var("FORENSICS_TELEGRAM_REPLY"),
    ) else {
        return;
    };
    let src = |name: &str| -> Option<Arc<dyn DataSource>> {
        Some(Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
                "{dir}/{name}"
            )))
            .ok()?,
        ))
    };
    let db = Database::open(src("db_sqlite").unwrap(), src("db_sqlite-wal")).unwrap();
    let reply = postbox::type_hash("ReplyMessageAttribute");
    for (rowid, key, value) in rows(&db, "t7", MAX_MESSAGES) {
        let Some(m) = parse_message(&value, reply, 0) else {
            continue;
        };
        if !m.text.contains(&word) {
            continue;
        }
        eprintln!(
            "row {rowid} key {:02x?} text {:?}",
            &key[..20.min(key.len())],
            m.text
        );
        for a in &m.attributes {
            eprintln!(
                "  attribute kind {} (reply hash {reply}): {:?}",
                a.kind, a.fields
            );
        }
    }
}

#[test]
fn a_places_map_picture_is_named_by_its_coordinates() {
    // The form Telegram gives them on iOS 17.
    assert_eq!(
        map_file(47.21837197852159, -1.55362137563425),
        "map-47.21837197852159--1.55362137563425-300x150"
    );
    assert_eq!(map_file(35.6, 78.0), "map-35.6-78-300x150");
}

/// Reactions (`ReactionsMessageAttribute`: `rp` who gave which, `r` how many), a call (a
/// `TelegramMediaAction` 14: `d` seconds, `dr` how it ended, `vc` video) and a forward flag.
#[test]
fn reactions_calls_and_forwards_are_read() {
    let reactions = |recent: bool| {
        let mut count = Vec::new();
        string(&mut count, "v", "👍");
        int32(&mut count, "c", 2);
        let mut b = Vec::new();
        objects(&mut b, "r", &[("MessageReaction", count)]);
        if recent {
            let mut by = Vec::new();
            string(&mut by, "v", "👍");
            int64(&mut by, "p", 200);
            objects(&mut b, "rp", &[("RecentReaction", by)]);
        }
        root("ReactionsMessageAttribute", &b)
    };
    let call = |reason: i32, seconds: i32, video: i32| {
        let mut b = Vec::new();
        int32(&mut b, "_rawValue", 14);
        int32(&mut b, "dr", reason);
        int32(&mut b, "d", seconds);
        int32(&mut b, "vc", video);
        root("TelegramMediaAction", &b)
    };
    // A forward: the message's flag byte set and the 12 bytes the flags before the author name.
    let mut forwarded = message(4, Some(100), "again", &[]);
    forwarded[18] = 1;
    for _ in 0..12 {
        forwarded.insert(19, 0);
    }
    let (_dir, db) = postbox_with(vec![
        (
            index(100, 1_500_000_300, 0, 4),
            message_with(4, Some(100), "liked by Bob", &[reactions(true)], &[]),
        ),
        (
            index(100, 1_500_000_400, 0, 5),
            message_with(4, Some(100), "counted", &[reactions(false)], &[]),
        ),
        (
            index(100, 1_500_000_500, 0, 6),
            message(4, Some(100), "", &[call(2, 96, 0)]),
        ),
        (
            index(100, 1_500_000_600, 0, 7),
            message(0, Some(200), "", &[call(0, 0, 1)]),
        ),
        (index(100, 1_500_000_700, 0, 8), forwarded),
    ]);
    let s = read(&db);
    let by = |text: &str| {
        s.messages
            .iter()
            .find(|m| m.text.as_deref() == Some(text))
            .unwrap()
    };
    assert_eq!(by("liked by Bob").reactions.as_deref(), Some("👍 Bob"));
    assert_eq!(by("counted").reactions.as_deref(), Some("👍 x2"));
    assert_eq!(by("incoming audio call (1:36)").kind, MessageKind::Call);
    // An outgoing call nobody answered.
    assert_eq!(by("unanswered video call").kind, MessageKind::Call);
    assert_eq!(by("again").forwarded, Some(1));
    assert_eq!(by("liked by Bob").forwarded, None);
}
