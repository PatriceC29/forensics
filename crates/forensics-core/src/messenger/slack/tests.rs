use super::*;

fn s(v: &str) -> Value {
    Value::String(v.into())
}
fn o(entries: Vec<(&str, Value)>) -> Value {
    Value::Object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn user(id: &str, name: &str, real: &str, me: bool) -> (String, Value) {
    (
        id.into(),
        o(vec![
            ("id", s(id)),
            ("name", s(name)),
            ("real_name", s(real)),
            ("is_self", Value::Bool(me)),
            (
                "profile",
                o(vec![
                    ("title", s("Comptable")),
                    ("email", s(&format!("{name}@example.org"))),
                ]),
            ),
        ]),
    )
}

fn message(channel: &str, ts: &str, who: &str, text: &str) -> (String, Value) {
    (
        ts.into(),
        o(vec![
            ("type", s("message")),
            ("ts", s(ts)),
            ("channel", s(channel)),
            ("user", s(who)),
            ("text", s(text)),
            ("client_msg_id", s(&format!("id-{ts}"))),
        ]),
    )
}

fn state(messages: Vec<(String, Value)>) -> Value {
    o(vec![
        (
            "teams",
            o(vec![(
                "T1",
                o(vec![
                    ("id", s("T1")),
                    ("name", s("L'Atelier")),
                    ("domain", s("atelier")),
                ]),
            )]),
        ),
        (
            "members",
            Value::Object(vec![
                user("U1", "gaston", "Gaston L", true),
                user("U2", "sylvie", "Sylvie M", false),
            ]),
        ),
        (
            "channels",
            o(vec![(
                "internalUseOnlyByIdMap",
                o(vec![
                    (
                        "C1",
                        o(vec![
                            ("id", s("C1")),
                            ("name", s("annonces")),
                            ("created", Value::Double(1_550_000_000.0)),
                            ("creator", s("U2")),
                            ("latest", s("1600200000.008700")),
                        ]),
                    ),
                    (
                        "D1",
                        o(vec![
                            ("id", s("D1")),
                            ("is_im", Value::Bool(true)),
                            ("user", s("U2")),
                            ("name", s("sylvie")),
                        ]),
                    ),
                ]),
            )]),
        ),
        (
            "messages",
            o(vec![
                ("C1", Value::Object(messages.clone())),
                (
                    "D1",
                    Value::Object(vec![message("D1", "1600100000.001200", "U1", "Bonjour")]),
                ),
            ]),
        ),
        (
            "membership",
            o(vec![("C1", o(vec![("U1", o(vec![])), ("U2", o(vec![]))]))]),
        ),
        (
            "reactions",
            o(vec![(
                "message-1600000000.001600-C1",
                Value::Array(vec![o(vec![
                    ("name", s("thumbsup")),
                    ("users", Value::Array(vec![s("U2")])),
                ])]),
            )]),
        ),
        (
            "files",
            o(vec![(
                "F1",
                o(vec![
                    ("id", s("F1")),
                    ("name", s("programme.pdf")),
                    ("mimetype", s("application/pdf")),
                    ("size", Value::Int(123_456)),
                    (
                        "url_private",
                        s("https://files.slack.com/files-pri/T1-F1/programme.pdf"),
                    ),
                ]),
            )]),
        ),
    ])
}

#[test]
fn a_state_gives_the_account_the_people_the_channels_and_the_messages() {
    let mut with_file = message(
        "C1",
        "1600000000.001600",
        "U2",
        "Voir <@U1> dans <#C1|annonces> &amp; <https://x.org|le site>",
    );
    if let Value::Object(e) = &mut with_file.1 {
        e.push(("files".into(), Value::Array(vec![s("F1")])));
        e.push(("thread_ts".into(), s("1600000000.001600")));
    }
    let reply = message("C1", "1600002000.000100", "U1", "Merci");
    let mut reply = reply;
    if let Value::Object(e) = &mut reply.1 {
        e.push(("thread_ts".into(), s("1600000000.001600")));
    }
    let store = read(&[state(vec![with_file, reply])]).unwrap();
    assert_eq!(store.account.app, APP);
    assert_eq!(store.account.id.as_deref(), Some("U1"));
    assert_eq!(store.account.name.as_deref(), Some("Gaston L"));
    let fact = |k: &str| {
        store
            .account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.as_str())
    };
    assert_eq!(fact("username"), Some("gaston"));
    assert_eq!(fact("email"), Some("gaston@example.org"));
    assert_eq!(fact("workspace"), Some("L'Atelier · atelier (T1)"));
    // Contacts: the workspace's people, with title and email.
    assert_eq!(store.contacts.len(), 2);
    assert_eq!(
        store.contacts[1].about.as_deref(),
        Some("Comptable · sylvie@example.org")
    );
    // Chats: the channel (named #), the direct message (named after the other).
    let c1 = store.chats.iter().find(|c| c.key == "C1").unwrap();
    assert_eq!(c1.name.as_deref(), Some("#annonces"));
    assert_eq!(c1.kind, ChatKind::Group);
    assert_eq!(c1.creator.as_deref(), Some("Sylvie M"));
    assert_eq!(c1.members.len(), 2);
    let d1 = store.chats.iter().find(|c| c.key == "D1").unwrap();
    assert_eq!(
        (d1.kind, d1.name.as_deref()),
        (ChatKind::Direct, Some("Sylvie M"))
    );
    // Messages.
    assert_eq!(store.messages.len(), 3);
    let m = store
        .messages
        .iter()
        .find(|m| m.chat == "C1" && m.sender_name.as_deref() == Some("Sylvie M"))
        .unwrap();
    assert_eq!(
        m.text.as_deref(),
        Some("Voir @Gaston L dans #annonces & le site (https://x.org)")
    );
    assert_eq!(m.sent.as_deref(), Some("2020-09-13 12:26:40"));
    assert_eq!(m.kind, MessageKind::Document);
    assert_eq!(
        m.attachment.as_ref().unwrap().title.as_deref(),
        Some("programme.pdf")
    );
    assert_eq!(m.attachment.as_ref().unwrap().size, Some(123_456));
    assert_eq!(m.reactions.as_deref(), Some(":thumbsup: Sylvie M"));
    let r = store
        .messages
        .iter()
        .find(|m| m.text.as_deref() == Some("Merci"))
        .unwrap();
    assert!(r.from_me && r.sender.is_none());
    assert!(r
        .quote
        .as_deref()
        .unwrap()
        .starts_with("Sylvie M: Voir @Gaston L"));
}

#[test]
fn the_newest_snapshot_wins_and_an_older_one_keeps_what_was_dropped() {
    let old = state(vec![
        message("C1", "1606000000.000100", "U2", "gone from memory"),
        message("C1", "1606000001.000100", "U2", "first version"),
    ]);
    let new = state(vec![message(
        "C1",
        "1606000001.000100",
        "U2",
        "second version",
    )]);
    let store = read(&[new, old]).unwrap();
    let texts: Vec<_> = store
        .messages
        .iter()
        .filter(|m| m.chat == "C1")
        .filter_map(|m| m.text.as_deref())
        .collect();
    assert_eq!(texts, ["gone from memory", "second version"]);
    // The row is the ts: stable from a run to the next.
    assert_eq!(store.messages[0].row, 1_606_000_000_000_100);
}

#[test]
fn what_is_not_a_slack_state_gives_nothing_and_odd_shapes_never_panic() {
    assert!(read(&[]).is_none());
    assert!(read(&[o(vec![("other", s("x"))])]).is_none());
    assert!(snapshot(b"\xff\x14\xff\x0f\x22\x03abc").is_none());
    assert!(snapshot(&[]).is_none());
    let odd = o(vec![
        (
            "members",
            o(vec![("U1", s("not a user")), ("U2", Value::Null)]),
        ),
        (
            "channels",
            o(vec![(
                "internalUseOnlyByIdMap",
                Value::Array(vec![Value::Int(1)]),
            )]),
        ),
        (
            "messages",
            o(vec![(
                "C1",
                o(vec![
                    (
                        "not a ts",
                        o(vec![("text", Value::Int(5)), ("user", Value::Null)]),
                    ),
                    ("1.", s("x")),
                ]),
            )]),
        ),
        ("reactions", o(vec![("message-1.-C1", Value::Int(3))])),
    ]);
    let _ = read(&[odd]);
    assert_eq!(row_of("1600000000.001600"), Some(1_600_000_000_001_600));
    assert_eq!(row_of("1600000000"), Some(1_600_000_000_000_000));
    assert_eq!(row_of("abc"), None);
    assert!(blob_number("1c") == Some(28) && blob_number("x").is_none());
    assert!(is_database("/Users/a/Library/Application Support/Slack/IndexedDB/https_app.slack.com_0.indexeddb.leveldb/CURRENT"));
    assert!(!is_database(
        "/x/IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb/CURRENT"
    ));
    assert_eq!(
        blob_folder("/a/IndexedDB/https_app.slack.com_0.indexeddb.leveldb").as_deref(),
        Some("/a/IndexedDB/https_app.slack.com_0.indexeddb.blob")
    );
}

/// A real Slack (`FORENSICS_SLACK_BLOBS`: the `….indexeddb.blob/1/00` folder): what is
/// read of all its snapshots.
#[test]
#[ignore]
fn real_slack_store() {
    let Ok(dir) = std::env::var("FORENSICS_SLACK_BLOBS") else {
        return;
    };
    let mut blobs: Vec<(u64, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            Some((
                blob_number(&e.file_name().to_string_lossy())?,
                std::fs::read(e.path()).ok()?,
            ))
        })
        .collect();
    let idb = IndexedDb::new(Default::default());
    let states = states(&idb, &mut blobs);
    eprintln!("{} states", states.len());
    let t = std::time::Instant::now();
    let store = read(&states).unwrap();
    eprintln!("read in {:?}", t.elapsed());
    eprintln!("account {:?} {:?}", store.account.name, store.account.facts);
    eprintln!(
        "{} chats, {} contacts, {} messages",
        store.chats.len(),
        store.contacts.len(),
        store.messages.len()
    );
    for c in &store.chats {
        let n = store.messages.iter().filter(|m| m.chat == c.key).count();
        eprintln!(
            "chat {} {:?} {:?} members {} messages {n} last {:?}",
            c.key,
            c.kind,
            c.name,
            c.members.len(),
            c.last_message
        );
    }
    for m in store.messages.iter().take(6) {
        eprintln!(
            "{:?} {:?} {:?} {:?}",
            m.sent,
            m.sender_name,
            m.kind,
            m.text
                .as_deref()
                .map(|t| t.chars().take(70).collect::<String>())
        );
    }
    assert!(!store.messages.is_empty());
}

#[test]
fn a_firefox_database_is_told_by_its_path() {
    let p = "/Users/a/Library/Application Support/Firefox/Profiles/x.default/storage/default/https+++app.slack.com/idb/1405058899reecdnuextPseirs.sqlite";
    assert!(is_firefox_database(p));
    assert!(!is_firefox_database(
        &p.replace("https+++app.slack.com", "https+++example.org")
    ));
    assert!(!is_firefox_database(&format!("{p}-wal")));
    assert_eq!(
        firefox_files_folder(p).as_deref(),
        Some("/Users/a/Library/Application Support/Firefox/Profiles/x.default/storage/default/https+++app.slack.com/idb/1405058899reecdnuextPseirs.files")
    );
}

/// A Firefox database with a Slack state in a file and another in its row.
#[test]
fn firefox_rows_give_their_states_from_the_files_or_from_the_rows() {
    use crate::indexeddb::structured_clone as sc;
    fn word(tag: u32, datum: u32) -> Vec<u8> {
        let mut v = datum.to_le_bytes().to_vec();
        v.extend(tag.to_le_bytes());
        v
    }
    fn text(t: &str) -> Vec<u8> {
        let mut v = word(0xFFFF_0004, 0x8000_0000 | t.len() as u32);
        v.extend(t.bytes());
        v.resize(v.len().div_ceil(8) * 8, 0);
        v
    }
    // `{members: {}}`, as a clone; Snappy as one literal.
    let mut clone = word(0xFFF1_0000, 3);
    for part in [
        word(0xFFFF_0008, 0),
        text("members"),
        word(0xFFFF_0008, 0),
        word(0xFFFF_0013, 0),
        word(0xFFFF_0013, 0),
    ] {
        clone.extend(part);
    }
    let mut raw = vec![clone.len() as u8, ((clone.len() - 1) as u8) << 2];
    raw.extend(&clone);
    assert!(sc::unsnappy(&raw).is_some());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE object_data (object_store_id INTEGER NOT NULL, key BLOB NOT NULL, index_data_values BLOB DEFAULT NULL, file_ids TEXT, data BLOB NOT NULL, PRIMARY KEY (object_store_id, key));",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO object_data VALUES (1, x'01', NULL, '.7', x'0a')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO object_data VALUES (1, x'02', NULL, NULL, ?1)",
        [&raw],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO object_data VALUES (1, x'03', NULL, NULL, x'00')",
        [],
    )
    .unwrap();
    drop(conn);
    let db = crate::sqlite::Database::open(
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(path).unwrap(),
        )),
        None,
    )
    .unwrap();
    let asked = std::cell::RefCell::new(Vec::new());
    let file = |id: u64| {
        asked.borrow_mut().push(id);
        (id == 7).then(|| raw.clone())
    };
    let states = firefox_states(&db, &file);
    assert_eq!(states.len(), 2);
    assert_eq!(asked.into_inner(), [7]);
    assert!(read(&states).is_some() || states.iter().all(|s| s.get("members").is_some()));
}

/// A real Firefox profile's Slack (`FORENSICS_SLACK_FIREFOX`: the `<hash>.sqlite` of its
/// `idb/` folder, its `<hash>.files` beside it): what is read of it.
#[test]
#[ignore]
fn real_slack_firefox_store() {
    let Ok(path) = std::env::var("FORENSICS_SLACK_FIREFOX") else {
        return;
    };
    let folder = firefox_files_folder(&path).unwrap();
    let db = crate::sqlite::Database::open(
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(&path).unwrap(),
        )),
        None,
    )
    .unwrap();
    let states = firefox_states(&db, &|id| std::fs::read(format!("{folder}/{id}")).ok());
    let store = read(&states).unwrap();
    eprintln!("account {:?} {:?}", store.account.name, store.account.facts);
    eprintln!(
        "{} chats, {} contacts, {} messages",
        store.chats.len(),
        store.contacts.len(),
        store.messages.len()
    );
    let first = store.messages.iter().filter_map(|m| m.sent.as_ref()).min();
    let last = store.messages.iter().filter_map(|m| m.sent.as_ref()).max();
    eprintln!("from {first:?} to {last:?}");
    assert!(!store.messages.is_empty());
}

/// The shape of a real Firefox state's `channels` and `members`.
#[test]
#[ignore]
fn real_slack_firefox_shape() {
    let Ok(path) = std::env::var("FORENSICS_SLACK_FIREFOX") else {
        return;
    };
    let folder = firefox_files_folder(&path).unwrap();
    let db = crate::sqlite::Database::open(
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(&path).unwrap(),
        )),
        None,
    )
    .unwrap();
    let states = firefox_states(&db, &|id| std::fs::read(format!("{folder}/{id}")).ok());
    let s = &states[0];
    for key in ["channels", "members", "membership", "teams"] {
        let v = s.get(key).unwrap();
        eprintln!(
            "{key}: {:?}",
            v.keys().into_iter().take(8).collect::<Vec<_>>()
        );
    }
    let c = s.get("channels").unwrap();
    if let Some(first) = c.keys().first().and_then(|k| c.get(k)) {
        eprintln!(
            "first channel keys: {:?}",
            first.keys().into_iter().take(12).collect::<Vec<_>>()
        );
    }
}

#[test]
fn channels_directly_under_channels_are_read_too() {
    let mut st = state(vec![message("C1", "1600000000.001600", "U2", "hello")]);
    if let Value::Object(e) = &mut st {
        let inner = e
            .iter()
            .find(|(k, _)| k == "channels")
            .and_then(|(_, c)| c.get("internalUseOnlyByIdMap").cloned())
            .unwrap();
        for (k, v) in e.iter_mut() {
            if k == "channels" {
                *v = inner.clone();
            }
        }
    }
    let store = read(&[st]).unwrap();
    let c1 = store.chats.iter().find(|c| c.key == "C1").unwrap();
    assert_eq!(c1.name.as_deref(), Some("#annonces"));
    assert_eq!(
        store.chats.iter().find(|c| c.key == "D1").unwrap().kind,
        ChatKind::Direct
    );
}

#[test]
fn downloads_link_a_file_message_to_the_file_saved_on_the_volume() {
    let json = br#"{"downloads":{"T1":{
        "F1":{"id":"F1","downloadState":"completed","downloadPath":"/Users/admin/Downloads/programme.pdf","url":"https://files.slack.com/x"},
        "F2":{"id":"F2","downloadState":"cancelled","downloadPath":"/Users/admin/Downloads/other.pdf"},
        "F3":{"id":"F3","downloadState":"completed","downloadPath":"C:\\Users\\a\\Downloads\\x.rtf"}}}}"#;
    let downloads = downloads(json);
    assert_eq!(downloads.len(), 2);
    assert_eq!(downloads["F3"], "/Users/a/Downloads/x.rtf");
    assert!(super::downloads(b"not json").is_empty());
    let mut with_file = message("C1", "1600000000.001600", "U2", "Le programme");
    if let Value::Object(e) = &mut with_file.1 {
        e.push(("files".into(), Value::Array(vec![s("F1")])));
    }
    let extra = Extra {
        downloads,
        ..Default::default()
    };
    let store = read_with(&[state(vec![with_file])], &extra).unwrap();
    let a = store
        .messages
        .iter()
        .find_map(|m| m.attachment.as_ref())
        .unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some("/Users/admin/Downloads/programme.pdf")
    );
    // The file itself is still named by its address.
    assert!(a.url.as_deref().unwrap().ends_with("programme.pdf"));
}

#[test]
fn the_pictures_of_the_cache_go_to_their_people_by_the_address_of_their_profile() {
    assert_eq!(
        image_url("1/0/https://ca.slack-edge.com/T1-U2-abc-72").as_deref(),
        Some("https://ca.slack-edge.com/T1-U2-abc-72")
    );
    assert!(image_url("1/0/https://a.slack-edge.com/bv1-9/x.js").is_none());
    assert!(image_url("no address").is_none());
    let mut st = state(vec![]);
    if let Value::Object(e) = &mut st {
        for (k, v) in e.iter_mut() {
            if k == "members" {
                if let Value::Object(users) = v {
                    for (id, u) in users.iter_mut() {
                        if id == "U2" {
                            if let Value::Object(fields) = u {
                                for (name, p) in fields.iter_mut() {
                                    if name == "profile" {
                                        if let Value::Object(pf) = p {
                                            pf.push((
                                                "image_72".into(),
                                                s("https://ca.slack-edge.com/T1-U2-abc-72"),
                                            ));
                                            pf.push((
                                                "image_192".into(),
                                                s("https://ca.slack-edge.com/T1-U2-abc-192"),
                                            ));
                                            pf.push(("status_text".into(), s("En réunion")));
                                            pf.push(("status_emoji".into(), s(":calendar:")));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let mut extra = Extra::default();
    // Only the 72 pixel picture is in the cache.
    extra.images.insert(
        "https://ca.slack-edge.com/T1-U2-abc-72".into(),
        std::sync::Arc::from(&b"PNG"[..]),
    );
    extra.images.insert(
        "https://ca.slack-edge.com/T1-U9-zzz-72".into(),
        std::sync::Arc::from(&b"other"[..]),
    );
    let store = read_with(&[st], &extra).unwrap();
    assert_eq!(store.pictures.len(), 1);
    assert_eq!(store.pictures[0].key, "U2");
    let sylvie = store.contacts.iter().find(|c| c.id == "U2").unwrap();
    assert_eq!(
        sylvie.about.as_deref(),
        Some("Comptable · sylvie@example.org · :calendar: En réunion")
    );
}

/// A real Slack folder (`FORENSICS_SLACK_APP`: `…/Application Support/Slack`): the
/// downloads and the pictures found beside the state, and what they give.
#[test]
#[ignore]
fn real_slack_beside_the_state() {
    let Ok(app) = std::env::var("FORENSICS_SLACK_APP") else {
        return;
    };
    let mut blobs: Vec<(u64, Vec<u8>)> = std::fs::read_dir(format!(
        "{app}/IndexedDB/https_app.slack.com_0.indexeddb.blob/1/00"
    ))
    .unwrap()
    .flatten()
    .filter_map(|e| {
        Some((
            blob_number(&e.file_name().to_string_lossy())?,
            std::fs::read(e.path()).ok()?,
        ))
    })
    .collect();
    let states = states(&IndexedDb::new(Default::default()), &mut blobs);
    let mut extra = Extra {
        downloads: downloads(&std::fs::read(format!("{app}/storage/root-state.json")).unwrap()),
        ..Default::default()
    };
    for e in std::fs::read_dir(format!("{app}/Cache/Cache_Data"))
        .unwrap()
        .flatten()
    {
        let Ok(bytes) = std::fs::read(e.path()) else {
            continue;
        };
        let src = crate::datasource::memory::BytesSource::new(bytes.clone());
        let Some(entry) = crate::simple_cache::parse(&src) else {
            continue;
        };
        let body: std::sync::Arc<[u8]> =
            bytes[entry.body.start as usize..entry.body.end as usize].into();
        if let Some(id) = file_thumb_id(&entry.key) {
            extra.file_thumbs.insert(id, body.clone());
        }
        if let Some(url) = image_url(&entry.key) {
            extra.images.insert(url, body);
        }
    }
    eprintln!("downloads {:?}", extra.downloads);
    eprintln!("{} pictures in the cache", extra.images.len());
    let store = read_with(&states, &extra).unwrap();
    eprintln!("{} pictures matched", store.pictures.len());
    eprintln!(
        "{} previews in the cache, {} messages with a preview, {} with an attachment",
        extra.file_thumbs.len(),
        store
            .messages
            .iter()
            .filter(|m| m
                .attachment
                .as_ref()
                .is_some_and(|a| a.thumbnail_data.is_some()))
            .count(),
        store
            .messages
            .iter()
            .filter(|m| m.attachment.is_some())
            .count()
    );
    for m in store
        .messages
        .iter()
        .filter(|m| m.attachment.as_ref().is_some_and(|a| a.path.is_some()))
    {
        eprintln!(
            "downloaded: {:?} {:?}",
            m.sent,
            m.attachment.as_ref().map(|a| (&a.title, &a.path))
        );
    }
    let with_status = store
        .contacts
        .iter()
        .filter(|c| {
            c.about
                .as_deref()
                .is_some_and(|a| a.contains(" · :") || a.split(" · ").count() > 2)
        })
        .count();
    eprintln!("contacts with a status: {with_status}");
}

/// What the messages of a real state say about files (`FORENSICS_SLACK_BLOBS`).
#[test]
#[ignore]
fn real_slack_files() {
    let Ok(dir) = std::env::var("FORENSICS_SLACK_BLOBS") else {
        return;
    };
    let mut blobs: Vec<(u64, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            Some((
                blob_number(&e.file_name().to_string_lossy())?,
                std::fs::read(e.path()).ok()?,
            ))
        })
        .collect();
    let states = states(&IndexedDb::new(Default::default()), &mut blobs);
    let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
    let mut total = 0;
    let mut sample = Vec::new();
    for st in &states {
        for (_, list) in entries(st.get("messages")) {
            for (_, m) in entries(Some(list)) {
                total += 1;
                if let Some(f) = m.get("files") {
                    let items = f.items();
                    if !items.is_empty() {
                        let k = match items[0] {
                            Value::String(_) => "ids",
                            Value::Object(_) => "objects",
                            _ => "other",
                        };
                        *kinds.entry(format!("files:{k}")).or_default() += 1;
                        if sample.len() < 2 {
                            sample.push(
                                items[0]
                                    .keys()
                                    .into_iter()
                                    .map(String::from)
                                    .collect::<Vec<_>>(),
                            );
                        }
                    }
                }
                if m.get("attachments").is_some_and(|a| !a.items().is_empty()) {
                    *kinds.entry("attachments".into()).or_default() += 1;
                }
                if let Some(st) = text(m, "subtype") {
                    *kinds.entry(format!("subtype:{st}")).or_default() += 1;
                }
            }
        }
    }
    eprintln!(
        "{total} message copies over {} states: {kinds:?}",
        states.len()
    );
    eprintln!("sample file keys: {sample:?}");
    let store = read(&states).unwrap();
    let with = store
        .messages
        .iter()
        .filter(|m| m.attachment.is_some())
        .count();
    eprintln!(
        "{} messages, {with} with an attachment",
        store.messages.len()
    );
}

#[test]
fn a_preview_of_the_cache_goes_to_the_message_that_shares_the_file() {
    assert_eq!(
        file_thumb_id("1/0/https://files.slack.com/files-tmb/T1-F1-e9906cd66d/la_clef_720.jpg")
            .as_deref(),
        Some("F1")
    );
    assert!(file_thumb_id("1/0/https://files.slack.com/edgespeed").is_none());
    assert!(file_thumb_id("1/0/https://files.slack.com/files-tmb/T1-x-y/z.jpg").is_none());
    let mut with_file = message("C1", "1600000000.001600", "U2", "Le programme");
    if let Value::Object(e) = &mut with_file.1 {
        e.push(("files".into(), Value::Array(vec![s("F1")])));
    }
    let mut extra = Extra::default();
    extra
        .file_thumbs
        .insert("F1".into(), std::sync::Arc::from(&b"PNG preview"[..]));
    extra
        .file_thumbs
        .insert("F9".into(), std::sync::Arc::from(&b"another file"[..]));
    let store = read_with(&[state(vec![with_file])], &extra).unwrap();
    let a = store
        .messages
        .iter()
        .find_map(|m| m.attachment.as_ref())
        .unwrap();
    assert_eq!(a.thumbnail_data.as_deref(), Some(&b"PNG preview"[..]));
    // Nothing else of the file is local: no path, the address is only named.
    assert!(a.path.is_none());
}
