use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use std::sync::Arc;

fn show(store: &Store) {
    eprintln!(
        "ACCOUNT {:?} {:?} {:?}; {} chats, {} contacts, {} messages",
        store.account.id,
        store.account.name,
        store.account.facts,
        store.chats.len(),
        store.contacts.len(),
        store.messages.len()
    );
    for c in &store.chats {
        eprintln!(
            "CHAT {} {:?} {:?} members {} last {:?}",
            c.key,
            c.kind,
            c.name,
            c.members.len(),
            c.last_message
        );
    }
    for m in store.messages.iter().take(6).chain(
        store
            .messages
            .iter()
            .filter(|m| !matches!(m.kind, MessageKind::Text))
            .take(4),
    ) {
        eprintln!(
            "MSG {} {:?} me={} {:?}/{:?} {:?} {:?} att {:?} quote {:?}",
            m.chat,
            m.sent,
            m.from_me,
            m.sender,
            m.sender_name,
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (&a.title, a.size)),
            m.quote
        );
    }
}

/// Real stores: `FORENSICS_SKYPE_DIR` holds `main.db`, `skype.db` (+ `-wal`) and/or
/// `FORENSICS_SKYPE_IDB` a LevelDB folder.
#[test]
#[ignore]
fn real_skype_stores() {
    let open = |name: &str, dir: &str| -> Option<Database> {
        let main: Arc<dyn DataSource> = Arc::new(BytesSource::new(
            std::fs::read(format!("{dir}/{name}")).ok()?,
        ));
        let wal = std::fs::read(format!("{dir}/{name}-wal"))
            .ok()
            .map(|b| Arc::new(BytesSource::new(b)) as Arc<dyn DataSource>);
        Database::open(main, wal).ok()
    };
    if let Ok(dir) = std::env::var("FORENSICS_SKYPE_DIR") {
        if let Some(db) = open("main.db", &dir) {
            eprintln!("=== main.db");
            show(&read_classic(&db, &Media::new()));
        }
        // An s4l store (`FORENSICS_SKYPE_S4L`: its file name, in the same folder).
        if let Some(db) = std::env::var("FORENSICS_SKYPE_S4L")
            .ok()
            .and_then(|n| open(&n, &dir))
        {
            eprintln!("=== s4l");
            let name = std::env::var("FORENSICS_SKYPE_S4L").unwrap();
            if let Some(store) = read_s4l(&db, &name, &HashMap::new(), &[]) {
                show(&store);
            }
        }
        if let Some(db) = open("skype.db", &dir) {
            eprintln!("=== skype.db");
            show(&read_windows10(&db, &Media::new()));
        }
    }
    if let Ok(dir) = std::env::var("FORENSICS_SKYPE_IDB") {
        let files: Vec<(String, Arc<dyn DataSource>)> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| {
                (
                    e.file_name().to_string_lossy().to_string(),
                    Arc::new(BytesSource::new(std::fs::read(e.path()).unwrap()))
                        as Arc<dyn DataSource>,
                )
            })
            .collect();
        eprintln!("=== indexeddb");
        show(&read_desktop(&IndexedDb::new(crate::leveldb::read(&files)), &Media::new()).unwrap());
    }
}

fn db_of(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

#[test]
fn the_markup_of_a_message_is_read() {
    // Escaped text and an emoticon's words.
    let c = parse_content("c&apos;est <ss type=\"smile\">(smile)</ss> &amp; &#233;t&#xE9;");
    assert_eq!(c.text.as_deref(), Some("c'est (smile) & été"));
    // A picture: its name (a path on the sender's machine is cut to the file), size and address.
    let c = parse_content(
        r#"<URIObject uri="https://api.asm.skype.com/v1/objects/0-weu-d8-x" type="Picture.1" width="2"><OriginalName v="C:\Users\a\x.png"></OriginalName><FileSize v="390000"></FileSize></URIObject>"#,
    );
    assert_eq!(c.kind, Some(MessageKind::Image));
    let a = c.attachment.unwrap();
    assert_eq!(a.title.as_deref(), Some("x.png"));
    assert_eq!(a.size, Some(390_000));
    assert_eq!(
        a.url.as_deref(),
        Some("https://api.asm.skype.com/v1/objects/0-weu-d8-x")
    );
    // A call, with its longest duration.
    let c = parse_content(
        r#"<partlist type="ended" alt=""><part identity="a"><duration>12</duration></part><part identity="b"><duration>11</duration></part></partlist>"#,
    );
    assert_eq!(
        (c.kind, c.text.as_deref()),
        (Some(MessageKind::Call), Some("call: ended, 12 s"))
    );
    // What happened in a group.
    let c = parse_content("<addmember><eventtime>1</eventtime><initiator>8:ada</initiator><target>8:bob</target></addmember>");
    assert_eq!(c.kind, Some(MessageKind::System));
    assert_eq!(c.text.as_deref(), Some("addmember: 8:ada → 8:bob"));
    // A reply: who and what it answers, without the application's own quote line.
    let c = parse_content(
        r#"<quote author="8:ada" authorname="Ada" timestamp="1"><legacyquote>[1] Ada: </legacyquote>le plan<legacyquote>&lt;&lt;&lt; </legacyquote></quote>d&apos;accord"#,
    );
    assert_eq!(c.text.as_deref(), Some("d'accord"));
    assert_eq!(c.quote.as_deref(), Some("Ada: le plan"));
    // Nothing, and markup with no words.
    assert_eq!(parse_content("  "), Content::default());
    assert_eq!(parse_content("<b></b>").text, None);
}

#[test]
fn damaged_markup_never_panics() {
    let sample = r#"<quote author="a" authorname="b"><legacyquote>x</legacyquote>y</quote><URIObject type="Video.1"><OriginalName v="a/b"></OriginalName></URIObject>&#99999999; &amp"#;
    for n in 0..sample.len() {
        if sample.is_char_boundary(n) {
            let _ = parse_content(&sample[..n]);
        }
    }
}

#[test]
fn a_classic_main_db_gives_people_groups_files_and_edits() {
    let db = db_of(
        "CREATE TABLE Accounts (id INTEGER PRIMARY KEY, skypename TEXT, fullname TEXT, mood_text TEXT, phone_mobile TEXT);
         INSERT INTO Accounts VALUES (1, 'live:me', 'Moi Même', 'hop', '+33600');
         CREATE TABLE Contacts (id INTEGER PRIMARY KEY, skypename TEXT, fullname TEXT, displayname TEXT, mood_text TEXT, phone_mobile TEXT);
         INSERT INTO Contacts VALUES (2, 'live:ada', 'Ada L', 'Ada', 'salut', NULL);
         CREATE TABLE Conversations (id INTEGER PRIMARY KEY, identity TEXT, displayname TEXT, given_displayname TEXT, last_activity_timestamp INTEGER, creation_timestamp INTEGER, creator TEXT);
         INSERT INTO Conversations VALUES (10, 'live:ada', 'Ada', NULL, 1600000180, NULL, NULL);
         INSERT INTO Conversations VALUES (11, '#live:me/$live:ada;abc', 'Les amis', NULL, 1600000200, 1599990000, 'live:me');
         CREATE TABLE Chats (id INTEGER PRIMARY KEY, name TEXT, participants TEXT);
         INSERT INTO Chats VALUES (5, '#live:me/$live:ada;abc', 'live:me live:ada live:bob');
         CREATE TABLE Messages (id INTEGER PRIMARY KEY, convo_id INTEGER, author TEXT, timestamp INTEGER, timestamp__ms INTEGER, type INTEGER, sending_status INTEGER, body_xml TEXT, edited_by TEXT, edited_timestamp INTEGER);
         INSERT INTO Messages VALUES (1, 10, 'live:ada', 1600000000, NULL, 61, NULL, 'Hello &amp; bonjour', NULL, NULL);
         INSERT INTO Messages VALUES (2, 10, 'live:me', 1600000060, 1600000060123, 61, 2, 'lol', 'live:me', 1600000120);
         INSERT INTO Messages VALUES (3, 11, 'live:ada', 1600000180, NULL, 201, NULL, '<URIObject uri=\"u\" type=\"File.1\"><OriginalName v=\"plan.pdf\"></OriginalName><FileSize v=\"9\"></FileSize></URIObject>', NULL, NULL);
         INSERT INTO Messages VALUES (4, 99, 'live:ada', 1, NULL, 61, NULL, 'orphan row', NULL, NULL);",
    );
    let s = read_classic(&db, &Media::new());
    assert_eq!(s.account.id.as_deref(), Some("live:me"));
    assert_eq!(s.account.name.as_deref(), Some("Moi Même"));
    assert_eq!(s.chats.len(), 2);
    let group = s.chats.iter().find(|c| c.kind == ChatKind::Group).unwrap();
    assert_eq!(group.name.as_deref(), Some("Les amis"));
    assert_eq!(
        group
            .members
            .iter()
            .map(|m| m.id.as_str())
            .collect::<Vec<_>>(),
        ["live:me", "live:ada", "live:bob"]
    );
    assert_eq!(group.members[1].name.as_deref(), Some("Ada"));
    assert_eq!(
        s.messages.len(),
        3,
        "a row of an unknown conversation is skipped"
    );
    let m = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    assert_eq!(m(1).text.as_deref(), Some("Hello & bonjour"));
    assert_eq!(
        (m(1).from_me, m(1).sender_name.as_deref()),
        (false, Some("Ada"))
    );
    assert_eq!(
        m(2).sent.as_deref(),
        Some("2020-09-13 12:27:40"),
        "the millisecond time wins"
    );
    assert!(m(2).from_me && m(2).edits.as_deref().is_some_and(|e| e.contains("edited")));
    assert_eq!(m(3).kind, MessageKind::Document);
    assert_eq!(
        m(3).attachment
            .as_ref()
            .and_then(|a| a.title.clone())
            .as_deref(),
        Some("plan.pdf")
    );
}

#[test]
fn a_windows_10_skype_db_gives_the_account_and_names_chats_by_mri() {
    let db = db_of(
        "CREATE TABLE key_value (key TEXT, value TEXT);
         INSERT INTO key_value VALUES ('mePersonMri', '8:live:me');
         INSERT INTO key_value VALUES ('ACCOUNT_FULLNAME', 'Moi');
         INSERT INTO key_value VALUES ('ACCOUNT_PHONEMOBILE', '+33600');
         CREATE TABLE contacts (mri TEXT, display_name TEXT, full_name TEXT, about_me TEXT, phone_number_mobile TEXT);
         INSERT INTO contacts VALUES ('8:live:ada', 'Ada', NULL, 'hi', NULL);
         CREATE TABLE conversations (dbid INTEGER PRIMARY KEY, id TEXT, topic TEXT, thread_users TEXT, thread_admins TEXT);
         INSERT INTO conversations VALUES (1, 'live:ada', NULL, NULL, NULL);
         INSERT INTO conversations VALUES (2, '19:abc@thread.skype', 'Bureau', '[\"8:live:me\",\"8:live:ada\"]', '8:live:ada');
         CREATE TABLE messages (dbid INTEGER PRIMARY KEY, convdbid INTEGER, clientmessageid INTEGER, originalarrivaltime INTEGER, editedtime INTEGER, author TEXT, messagetype INTEGER, content TEXT, sendingstatus INTEGER);
         INSERT INTO messages VALUES (1, 1, 111, 1600000000528, NULL, '8:live:ada', 2, 'vu', NULL);
         INSERT INTO messages VALUES (2, 2, 112, 1600000100000, 1600000200000, '8:live:me', 2, 'ok', 2);",
    );
    let s = read_windows10(&db, &Media::new());
    assert_eq!(s.account.id.as_deref(), Some("8:live:me"));
    let direct = s.chats.iter().find(|c| c.key == "live:ada").unwrap();
    assert_eq!(
        direct.name.as_deref(),
        Some("Ada"),
        "the chat id has no `8:`"
    );
    assert_eq!(direct.last_message.as_deref(), Some("2020-09-13 12:26:40"));
    let group = s
        .chats
        .iter()
        .find(|c| c.key == "19:abc@thread.skype")
        .unwrap();
    assert_eq!(
        (group.name.as_deref(), group.kind),
        (Some("Bureau"), ChatKind::Group)
    );
    assert_eq!(group.members.len(), 2);
    assert!(group.members[1].admin && !group.members[0].admin);
    let mine = s.messages.iter().find(|m| m.row == 2).unwrap();
    assert!(mine.from_me && mine.edits.is_some());
}

#[test]
fn skype_for_desktop_8_is_read_from_its_indexeddb() {
    use crate::indexeddb::fixture::{database, J};
    let idb = database(
        "s4l-live:me",
        vec![
            (
                "profilecachev8",
                vec![J::O(vec![
                    ("mri", J::S("8:live:ada")),
                    ("displayNameOverride", J::S("Ada")),
                ])],
            ),
            (
                "conversationsv14",
                vec![J::O(vec![(
                    "conv",
                    J::O(vec![("id", J::S("8:live:ada")), ("_timestamp", J::D(0.0))]),
                )])],
            ),
            (
                "messagesv12",
                vec![
                    J::O(vec![
                        ("conversationId", J::S("8:live:ada")),
                        ("creator", J::S("8:live:ada")),
                        ("createdTime", J::D(1_500_000_000_877.0)),
                        ("content", J::S("a&apos;b")),
                        ("cuid", J::S("c1")),
                        ("_isMyMessage", J::I(0)),
                        (
                            "_serverMessages",
                            J::A(vec![J::O(vec![("id", J::S("1500000000877"))])]),
                        ),
                    ]),
                    J::O(vec![
                        ("conversationId", J::S("8:live:ada")),
                        ("creator", J::S("8:live:me")),
                        ("createdTime", J::D(1_500_000_010_000.0)),
                        ("content", J::S("yes")),
                        ("_isMyMessage", J::I(1)),
                    ]),
                ],
            ),
        ],
    );
    let s = read_desktop(&idb, &Media::new()).unwrap();
    assert_eq!(s.account.id.as_deref(), Some("8:live:me"));
    assert_eq!(s.messages.len(), 2);
    assert_eq!(s.messages[0].text.as_deref(), Some("a'b"));
    assert_eq!(s.messages[0].sender_name.as_deref(), Some("Ada"));
    assert!(s.messages[1].from_me);
    let chat = &s.chats[0];
    assert_eq!(chat.name.as_deref(), Some("Ada"));
    assert_eq!(chat.last_message.as_deref(), Some("2017-07-14 02:40:10"));
    // No Skype database: no store.
    assert!(read_desktop(&database("model-storage", vec![]), &Media::new()).is_none());
}

/// The pictures of Skype for Desktop 8 are in its Chromium cache: the message
/// names the object, the cache's responses name its views, each a file `f_…`.
#[test]
fn a_desktop_picture_is_found_in_the_chromium_cache_by_its_address() {
    use crate::blockfile_cache::{Body, Entry};
    use crate::indexeddb::fixture::{database, J};
    let object = "https://api.asm.skype.com/v1/objects/0-weu-d9-aa";
    let entry = |key: &str, n: u32| Entry {
        key: key.to_string(),
        state: 0,
        body: Body::External(n),
        body_size: 1,
        headers: Body::None,
        headers_size: 0,
        created: 0,
    };
    let entries = [
        entry(&format!("{object}/views/imgpsh_thumbnail_sx"), 8),
        entry(&format!("{object}/views/imgpsh_mobile_save_anim"), 17),
        // Another object, a response of no object, a body in the block files, a
        // file that is not there.
        entry(
            "https://api.asm.skype.com/v1/objects/0-weu-d1-bb/views/x",
            9,
        ),
        entry("https://avatar.skype.com/v1/avatars/ada", 10),
        Entry {
            body: Body::Blocks(0xa001_0067),
            ..entry(&format!("{object}/views/small"), 0)
        },
        entry(&format!("{object}/views/gone"), 99),
        entry(
            "1/0/_dk_https://x https://x https://api.asm.skype.com/v1/objects/0-weu-d9-cc/views/v",
            11,
        ),
    ];
    let files: HashMap<String, u64> = [
        ("f_000008", 192_005u64),
        ("f_000011", 223_583),
        ("f_000009", 10),
        ("f_00000a", 10),
        ("f_00000b", 10),
    ]
    .into_iter()
    .map(|(n, s)| (n.to_string(), s))
    .collect();
    let media = desktop_media("/Users/a/Skype for Desktop/Cache/", &entries, &files);
    assert_eq!(
        media[object],
        (
            Some("/Users/a/Skype for Desktop/Cache/f_000011".to_string()),
            Some("/Users/a/Skype for Desktop/Cache/f_000008".to_string())
        )
    );
    // One view only: the picture, no miniature.
    assert_eq!(
        media["https://api.asm.skype.com/v1/objects/0-weu-d1-bb"],
        (
            Some("/Users/a/Skype for Desktop/Cache/f_000009".to_string()),
            None
        )
    );
    assert!(media.contains_key("https://api.asm.skype.com/v1/objects/0-weu-d9-cc"));
    assert_eq!(media.len(), 3);

    // The message that names the object gets the file.
    let content = format!(
        "<URIObject uri=\"{object}\" url_thumbnail=\"{object}/views/imgt1_anim\" type=\"Picture.1\">x<OriginalName v=\"image.png\"></OriginalName><FileSize v=\"223583\"></FileSize></URIObject>"
    );
    let idb = database(
        "s4l-live:me",
        vec![(
            "messagesv12",
            vec![J::O(vec![
                ("conversationId", J::S("8:live:ada")),
                ("creator", J::S("8:live:ada")),
                ("createdTime", J::D(1_500_000_000_877.0)),
                ("content", J::S(Box::leak(content.into_boxed_str()))),
                ("_isMyMessage", J::I(0)),
                (
                    "_serverMessages",
                    J::A(vec![J::O(vec![("id", J::S("1500000000877"))])]),
                ),
            ])],
        )],
    );
    let s = read_desktop(&idb, &media).unwrap();
    let a = s.messages[0].attachment.as_ref().unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some("/Users/a/Skype for Desktop/Cache/f_000011")
    );
    assert_eq!(
        a.thumbnail.as_deref(),
        Some("/Users/a/Skype for Desktop/Cache/f_000008")
    );
    assert_eq!(a.url.as_deref(), Some(object));
}

/// The Windows 10 app of 2019 (Skype 14) keeps the stores of Skype for Desktop
/// 8 in a SQLite file, and its pictures in `image_cache`, a file for each view
/// named after the SHA-1 of the view's address.
#[test]
fn a_skype_14_store_is_read_with_the_pictures_of_its_image_cache() {
    let object = "https://api.asm.skype.com/v1/objects/0-weu-d9-0123456789abcdef0123456789abcdef";
    // The name the cache gives this view (the rule was checked on a real one).
    assert_eq!(
        image_cache_name(&format!("{object}/views/imgpsh_thumbnail_sx")),
        "MGwAoiI-wp68apuPn_-X2bzFOtI"
    );
    let message = serde_json::json!({
        "conversationId": "8:live:gabriel",
        "creator": "8:live:gabriel",
        "createdTime": 1_560_000_000_000i64,
        "cuid": "c1",
        "_isMyMessage": 0,
        "_serverMessages": [{"id": "1560000000000"}],
        "content": format!(
            "<URIObject uri=\"{object}\" type=\"Picture.1\">x<OriginalName v=\"image.png\"></OriginalName></URIObject>"
        ),
    });
    let me = serde_json::json!({
        "conversationId": "8:live:gabriel",
        "creator": "8:live:me",
        "createdTime": 1_560_000_060_000i64,
        "_isMyMessage": 1,
        "content": "salut",
    });
    let db = db_of(&format!(
        "CREATE TABLE messagesv12 (nsp_pk TEXT PRIMARY KEY, nsp_data TEXT);
         CREATE TABLE conversationsv14 (nsp_pk TEXT PRIMARY KEY, nsp_data TEXT);
         CREATE TABLE profilecachev8 (nsp_pk TEXT PRIMARY KEY, nsp_data TEXT);
         CREATE TABLE profilecachev8_phoneNumbersIndex (nsp_pk TEXT PRIMARY KEY, nsp_data TEXT);
         CREATE TABLE conversationsv14_searchTerms (nsp_pk TEXT PRIMARY KEY, nsp_data TEXT);
         INSERT INTO profilecachev8_phoneNumbersIndex VALUES ('x', '{{}}');
         INSERT INTO conversationsv14_searchTerms VALUES ('x', '{{}}');
         INSERT INTO messagesv12 VALUES ('a', '{}');
         INSERT INTO messagesv12 VALUES ('b', '{}');
         INSERT INTO conversationsv14 VALUES ('c', '{}');
         INSERT INTO profilecachev8 VALUES ('p', '{}');",
        message.to_string().replace('\'', "''"),
        me.to_string().replace('\'', "''"),
        serde_json::json!({"conv": {"id": "8:live:gabriel", "_timestamp": 0}}),
        serde_json::json!({"mri": "8:live:gabriel", "displayNameOverride": "Gabriel"}),
    ));
    let images: HashMap<String, (String, u64)> = [
        (
            "MGwAoiI-wp68apuPn_-X2bzFOtI",
            "/p/LocalCache/image_cache/v2.ols100.1/45/MGwAoiI-wp68apuPn_-X2bzFOtI.cnt",
            200_000u64,
        ),
        ("other", "/p/x.cnt", 1),
    ]
    .into_iter()
    .map(|(n, p, s)| (n.to_string(), (p.to_string(), s)))
    .collect();
    let s = read_s4l(&db, "s4l-live%003ame.db", &images, &[]).unwrap();
    assert_eq!(s.account.id.as_deref(), Some("8:live:me"));
    assert_eq!(s.messages.len(), 2);
    assert_eq!(s.chats[0].name.as_deref(), Some("Gabriel"));
    assert_eq!(s.contacts.len(), 1);
    let a = s.messages[0].attachment.as_ref().unwrap();
    // Only the miniature was cached: it is the picture the app has.
    assert_eq!(
        a.path.as_deref(),
        Some("/p/LocalCache/image_cache/v2.ols100.1/45/MGwAoiI-wp68apuPn_-X2bzFOtI.cnt")
    );
    assert_eq!(a.url.as_deref(), Some(object));
    assert!(s.messages[1].from_me);
    // Without the cache's files the message keeps the address only.
    let bare = read_s4l(&db, "s4l-live%003ame.db", &HashMap::new(), &[]).unwrap();
    assert!(bare.messages[0].attachment.as_ref().unwrap().path.is_none());
    // A database with no `messages` table is no Skype store.
    assert!(read_s4l(
        &db_of("CREATE TABLE t (a)"),
        "s4l-live%003ame.db",
        &images,
        &[]
    )
    .is_none());
}

#[test]
fn skype_stores_are_told_apart_by_their_paths() {
    for (path, format) in [
        ("/Users/a/Library/Application Support/Skype/live#me/main.db", Some(Format::Classic)),
        ("/Users/zoe/AppData/Local/Packages/Microsoft.SkypeApp_kzf8qxf38zg5c/LocalState/live#x/skype.db", Some(Format::Windows10)),
        ("/Users/b/Library/Application Support/Microsoft/Skype for Desktop/IndexedDB/file__0.indexeddb.leveldb/CURRENT", Some(Format::Desktop)),
        ("/home/c/.config/skypeforlinux/IndexedDB/file__0.indexeddb.leveldb/CURRENT", Some(Format::Desktop)),
        ("/Users/martin/AppData/Local/Packages/Microsoft.SkypeApp_kzf8qxf38zg5c/LocalState/s4l-live%003ajoyeux.martin.db", Some(Format::S4l)),
        ("/Users/martin/AppData/Local/Packages/Microsoft.SkypeApp_kzf8qxf38zg5c/LocalState/s4l-live%003ajoyeux.martin.db-wal", None),
        ("/Users/a/Library/Application Support/Other/s4l-x.db", None),
        ("/Users/a/Library/Application Support/Other/main.db", None),
        ("/Users/a/Skype for Desktop/Cache/main.db", None),
        ("/Users/a/Library/Application Support/Signal/IndexedDB/file__0.indexeddb.leveldb/CURRENT", None),
    ] {
        assert_eq!(format_of(path), format, "{path}");
    }
    let located =
        crate::messenger::locate("/Users/a/Library/Application Support/Skype/live#me/main.db")
            .unwrap();
    assert_eq!(
        (located.app, located.role),
        ("skype", crate::messenger::Role::Store)
    );
    assert_eq!(
        crate::messenger::file_category("skype", "/x/skype/avatar/a.png"),
        "thumbnail"
    );
}

#[test]
fn a_picture_is_found_in_the_media_cache_by_its_address() {
    let uri = "https://api.asm.skype.com/v1/objects/0-weu-d8-abc";
    let hash = "A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9";
    let cache = db_of(&format!(
        "CREATE TABLE assets (id INTEGER PRIMARY KEY, key TEXT, sub_key TEXT, serialized_data BLOB);
         INSERT INTO assets VALUES (1, 'u{uri}', 'pimgpsh_fullsize', CAST('$CACHE/\\^{hash}^pimgpsh_fullsize_distr.jpg' AS BLOB));
         INSERT INTO assets VALUES (2, 'whttps://go.skype.com/x', 'tinfo', CAST('x' AS BLOB));
         INSERT INTO assets VALUES (3, 'uhttps://api.asm.skype.com/v1/objects/other', 'pimgpsh_fullsize', CAST('^{}^pimgpsh_fullsize_distr.jpg' AS BLOB));",
        "0".repeat(50)
    ));
    let files = vec![
        (
            format!("media_messaging/media_cache_v3/^{hash}^pimgpsh_mobile_save_distr.jpg"),
            380_000u64,
        ),
        (
            format!("media_messaging/media_cache_v3/^{hash}^pimgt1_distr.jpg"),
            14_000,
        ),
        (
            "media_messaging/media_cache_v3/asyncdb/cache_db.db".to_string(),
            28_672,
        ),
    ];
    let media = media(Some(&cache), &files);
    assert_eq!(media.len(), 1, "only an object with a file on disk");
    let (full, thumb) = &media[uri];
    assert!(full.as_deref().unwrap().contains("mobile_save"));
    assert!(thumb.as_deref().unwrap().contains("imgt1"));

    let db = db_of(&format!(
        "CREATE TABLE key_value (key TEXT, value TEXT);
         INSERT INTO key_value VALUES ('mePersonMri', '8:live:me');
         CREATE TABLE contacts (mri TEXT, display_name TEXT);
         CREATE TABLE conversations (dbid INTEGER PRIMARY KEY, id TEXT, topic TEXT, thread_users TEXT, thread_admins TEXT);
         INSERT INTO conversations VALUES (1, 'live:ada', NULL, NULL, NULL);
         CREATE TABLE messages (dbid INTEGER PRIMARY KEY, convdbid INTEGER, clientmessageid INTEGER, originalarrivaltime INTEGER, editedtime INTEGER, author TEXT, messagetype INTEGER, content TEXT, sendingstatus INTEGER);
         INSERT INTO messages VALUES (1, 1, 1, 1600000000528, NULL, '8:live:ada', 3, '<URIObject uri=\"{uri}\" type=\"Picture.1\"><OriginalName v=\"p.jpg\"></OriginalName><FileSize v=\"390000\"></FileSize></URIObject>', NULL);"
    ));
    let s = read_windows10(&db, &media);
    let a = s.messages[0].attachment.as_ref().unwrap();
    assert!(a
        .path
        .as_deref()
        .unwrap()
        .ends_with("pimgpsh_mobile_save_distr.jpg"));
    assert!(a
        .thumbnail
        .as_deref()
        .unwrap()
        .ends_with("pimgt1_distr.jpg"));
    assert_eq!((a.title.as_deref(), a.size), (Some("p.jpg"), Some(390_000)));
}

#[test]
fn a_classic_main_db_keeps_the_pictures_behind_a_zero_byte() {
    let db = db_of(
        "CREATE TABLE Accounts (id INTEGER PRIMARY KEY, skypename TEXT, fullname TEXT, mood_text TEXT, phone_mobile TEXT, avatar_image BLOB);
         INSERT INTO Accounts VALUES (1, 'live:me', 'Moi', NULL, NULL, X'00FFD8FFE0');
         CREATE TABLE Contacts (id INTEGER PRIMARY KEY, skypename TEXT, fullname TEXT, displayname TEXT, mood_text TEXT, phone_mobile TEXT, avatar_image BLOB);
         INSERT INTO Contacts VALUES (2, 'live:ada', 'Ada', NULL, NULL, NULL, X'0089504E47');
         INSERT INTO Contacts VALUES (3, 'live:bob', 'Bob', NULL, NULL, NULL, NULL);",
    );
    let pictures: Vec<(PictureOwner, String, PictureSource)> = read_classic(&db, &Media::new())
        .pictures
        .into_iter()
        .map(|p| (p.owner, p.key, p.source))
        .collect();
    assert_eq!(
        pictures,
        [
            (
                PictureOwner::Contact,
                "live:ada".into(),
                PictureSource::Bytes(vec![0x89, b'P', b'N', b'G'].into())
            ),
            (
                PictureOwner::Account,
                String::new(),
                PictureSource::Bytes(vec![0xff, 0xd8, 0xff, 0xe0].into())
            ),
        ]
    );
}

#[test]
fn a_windows_10_skype_db_names_the_pictures_it_wrote_and_those_it_cached() {
    let local = r"C:\Users\a\AppData\Local\Packages\S\LocalState";
    let db = db_of(&format!(
        "CREATE TABLE key_value (key TEXT, value TEXT);
         INSERT INTO key_value VALUES ('mePersonMri', '8:live:me');
         INSERT INTO key_value VALUES ('ACCOUNT_AVATARFILEPATH', '{local}\\live#3ame\\avatars\\me.jpg');
         CREATE TABLE contacts (mri TEXT, display_name TEXT, avatar_file_path TEXT);
         INSERT INTO contacts VALUES ('8:live:ada', 'Ada', '{local}\\live#3ame\\avatars\\8#3alive#3aada.jpg');
         INSERT INTO contacts VALUES ('8:bob', 'Bob', NULL);"
    ));
    let pictures: Vec<(PictureOwner, String, PictureSource)> = read_windows10(&db, &Media::new())
        .pictures
        .into_iter()
        .map(|p| (p.owner, p.key, p.source))
        .collect();
    let at = "/Users/a/AppData/Local/Packages/S/LocalState";
    let paths =
        |list: &[&str]| PictureSource::Path(list.iter().map(|p| format!("{at}/{p}")).collect());
    // The cache is named by the SHA-1 of the identifier, without its `8:`.
    let ada = paths(&[
        "live#3ame/avatars/8#3alive#3aada.jpg",
        "Avatar/d81149667688697f72cf930f528e45d989ac5e08.png",
    ]);
    let bob = paths(&["Avatar/48181acd22b3edaebc8a447868a7df7ce629920a.png"]);
    assert_eq!(
        pictures,
        [
            (PictureOwner::Contact, "8:live:ada".into(), ada.clone()),
            (PictureOwner::Contact, "live:ada".into(), ada),
            (PictureOwner::Contact, "8:bob".into(), bob.clone()),
            (PictureOwner::Contact, "bob".into(), bob),
            (
                PictureOwner::Account,
                String::new(),
                paths(&[
                    "live#3ame/avatars/me.jpg",
                    "Avatar/444352c7d8574360844b67a2d0b834f70c4d68f3.png"
                ])
            ),
        ]
    );
}

#[test]
fn the_app_folder_is_found_by_its_name_in_a_picture_path() {
    assert_eq!(
        local_state_of(r"C:\Users\a\AppData\Local\Packages\S\LocalState\live#3ame\avatars\me.jpg")
            .as_deref(),
        Some("/Users/a/AppData/Local/Packages/S/LocalState")
    );
    // Whatever the depth below it, and the case the volume wrote.
    assert_eq!(
        local_state_of(r"D:\x\localstate\f.jpg").as_deref(),
        Some("/x/localstate")
    );
    // No such folder: no guess; a URL is no drive.
    assert_eq!(local_state_of(r"C:\Users\a\avatars\f.jpg"), None);
    assert_eq!(volume_path("https://a/b"), "https://a/b");
}

/// An iPhone's Skype keeps what it shows in `FileCache` of its data container: `fileCachemetadata`
/// names each file by `<conversation><cuid>` (a picture) or `<cuid>_location_snapshot` (the map of a
/// place); the folder is under the SHA-256 of the account's name.
#[test]
fn an_iphones_file_cache_gives_pictures_and_places_their_files() {
    let (apps, hash) = ios_file_cache(
        "/private/var/mobile/Containers/Shared/AppGroup/11111111/s4l-live:.cid.0123456789abcdef.db",
    )
    .unwrap();
    assert_eq!(apps, "/private/var/mobile/Containers/Data/Application");
    // The rule was checked on a public iOS 17 image: the folder is named by this hash.
    assert_eq!(
        hash,
        "317349BE428ACD3BE6B1F931DC8E2F6453913E267C7A24F0073A11EF01CDEC9B"
    );
    assert!(ios_file_cache("/Users/a/AppData/s4l-live:x.db").is_none());
    assert!(format_of(
        "/private/var/mobile/Containers/Shared/AppGroup/11111111/s4l-live:.cid.0123456789abcdef.db"
    )
    .is_some());

    let picture = serde_json::json!({
        "conversationId": "19:abc@thread.skype", "creator": "8:live:.cid.1", "createdTime": 1_722_004_326_678i64,
        "cuid": "7253", "_isMyMessage": 0, "_serverMessages": [{"id": "1722004326678"}],
        "content": "<URIObject uri=\"https://api.asm.skype.com/v1/objects/0-jhb-d8-aa\" type=\"Picture.1\">x<OriginalName v=\"2.jpg\"></OriginalName></URIObject>",
    });
    let place = serde_json::json!({
        "conversationId": "8:live:.cid.1", "creator": "8:live:.cid.1", "createdTime": 1_722_004_506_293i64,
        "cuid": "4291", "_isMyMessage": 0, "_serverMessages": [{"id": "1722004506293"}],
        "content": "<location isUserLocation=\"1\" latitude=\"47218371\" longitude=\"-1553621\" address=\"12 rue des Essais\"><a href=\"https://x\">12 rue des Essais</a></location>",
    });
    let cache = |id: &str, file: &str| {
        serde_json::json!({"id": id, "filename": file, "size": 1}).to_string()
    };
    let db = db_of(&format!(
        "CREATE TABLE messagesv12 (nsp_pk TEXT PRIMARY KEY, nsp_data TEXT);
         CREATE TABLE fileCachemetadata (nsp_pk TEXT PRIMARY KEY, nsp_data TEXT);
         INSERT INTO messagesv12 VALUES ('a', '{}');
         INSERT INTO messagesv12 VALUES ('b', '{}');
         INSERT INTO fileCachemetadata VALUES ('x', '{}');
         INSERT INTO fileCachemetadata VALUES ('y', '{}');
         INSERT INTO fileCachemetadata VALUES ('z', '{}');",
        picture.to_string().replace('\'', "''"),
        place.to_string().replace('\'', "''"),
        cache("19:abc@thread.skype7253", "2.jpg"),
        cache(
            "4291_location_snapshot",
            "4291_location_snapshot_location_snapshot.png"
        ),
        cache("0-eus-d17-ff", "absent.png"),
    ));
    let files = vec![
        "/c/FileCache/2.jpg".to_string(),
        "/c/FileCache/4291_location_snapshot_location_snapshot.png".to_string(),
    ];
    let s = read_s4l(&db, "s4l-live:.cid.1.db", &HashMap::new(), &files).unwrap();
    let by = |cuid: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(cuid))
            .unwrap()
    };
    let p = by("7253").attachment.as_ref().unwrap();
    assert_eq!(p.path.as_deref(), Some("/c/FileCache/2.jpg"));
    assert_eq!(p.title.as_deref(), Some("2.jpg"));
    let l = by("4291");
    assert_eq!(l.kind, MessageKind::Location);
    let a = l.attachment.as_ref().unwrap();
    assert_eq!(
        a.path.as_deref(),
        Some("/c/FileCache/4291_location_snapshot_location_snapshot.png")
    );
    assert_eq!(a.latitude, Some(47.218371));
    assert_eq!(a.title.as_deref(), Some("12 rue des Essais"));
    // Without the cache's files the place still says where it is.
    let bare = read_s4l(&db, "s4l-live:.cid.1.db", &HashMap::new(), &[]).unwrap();
    let a = bare
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("4291"))
        .unwrap();
    assert!(a.attachment.as_ref().unwrap().path.is_none());
    assert_eq!(a.attachment.as_ref().unwrap().longitude, Some(-1.553621));
}

/// Android's Skype keeps what it fetched in an OkHttp cache: `files/http-cache/<md5>.1` is the body of
/// the response of the address whose MD5 the name is (`<md5>.0` begins with that address).
#[test]
fn android_skype_finds_a_picture_in_its_http_cache_by_the_md5_of_its_address() {
    let object = "https://api.asm.skype.com/v1/objects/0-eus-d13-00112233445566778899aabbccddeeff";
    // An invented address, its MD5 made with another tool.
    assert_eq!(
        http_cache_name(&format!("{object}/views/imgpsh_thumbnail_sx")),
        "c32f233630501dca83db6f8191c9e416"
    );
    let message = serde_json::json!({
        "conversationId": "8:live:ada", "creator": "8:live:ada", "createdTime": 1_700_000_000_000i64,
        "cuid": "c1", "_isMyMessage": 0, "_serverMessages": [{"id": "1700000000000"}],
        "content": format!("<URIObject uri=\"{object}\" type=\"Picture.1\">x</URIObject>"),
    });
    let db = db_of(&format!(
        "CREATE TABLE messagesv12 (nsp_pk TEXT PRIMARY KEY, nsp_data TEXT);
         INSERT INTO messagesv12 VALUES ('a', '{}');",
        message.to_string().replace('\'', "''"),
    ));
    let images: HashMap<String, (String, u64)> = [
        (
            "c32f233630501dca83db6f8191c9e416",
            "/c/c32f233630501dca83db6f8191c9e416.1",
            9u64,
        ),
        (
            &*http_cache_name(&format!("{object}/views/imgpsh_mobile_save_anim")),
            "/c/big.1",
            4_000,
        ),
    ]
    .into_iter()
    .map(|(n, p, s)| (n.to_string(), (p.to_string(), s)))
    .collect();
    let s = read_s4l(&db, "s4l-live:ada.db", &images, &[]).unwrap();
    let a = s.messages[0].attachment.as_ref().unwrap();
    // The largest view is the picture, the smallest its miniature.
    assert_eq!(a.path.as_deref(), Some("/c/big.1"));
    assert_eq!(
        a.thumbnail.as_deref(),
        Some("/c/c32f233630501dca83db6f8191c9e416.1")
    );
}
