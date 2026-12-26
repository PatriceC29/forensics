use super::*;
use crate::datasource::memory::BytesSource;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Vectors made with OpenSSL and `hashlib`, not with this code.
#[test]
fn the_chain_of_keys_matches_the_reference_derivation() {
    // A client key of 48 bytes of 1, an ODUID of 32 bytes of 2.
    assert_eq!(
        native_settings_key(&[1; 48], &[2; 32]).to_vec(),
        unhex("a322433ad247e9bb18cb398c530b8b9d8c6aa1f1715c077ad3584e5c0ee1f477")
    );
    // An endorsement key blob: `RSA1`, 2048 bits, exponent 65537, the modulus 0..=255.
    let mut ek = b"RSA1".to_vec();
    ek.extend(2048u32.to_le_bytes());
    ek.extend(3u32.to_le_bytes());
    ek.extend(256u32.to_le_bytes());
    ek.extend([0; 8]);
    ek.extend([1, 0, 1]);
    ek.extend(0..=255u8);
    assert_eq!(
        oduid_from_ek(&ek).unwrap().to_vec(),
        unhex("a8c3f46d3aa52783f03644ddef683e97c85709c7e10a7996654dfa357fa62494")
    );
    assert_eq!(
        oduid_from_seed(&[9; 32]).to_vec(),
        unhex("471ce10e1ce1515987e0eafb1ad128ce55c1dc4659487eb930d612c8dcbde6d5")
    );
    // An empty modulus or exponent is no key (so the seed is tried instead).
    let mut bare = b"RSA1".to_vec();
    bare.extend([0; 20]);
    assert_eq!(oduid_from_ek(&bare), None);
    // Not a key blob, or one cut short.
    assert_eq!(oduid_from_ek(b"nope"), None);
    assert_eq!(oduid_from_ek(&ek[..100]), None);
}

#[test]
fn paths_are_told_apart() {
    let p = "/Users/Admin/AppData/Local/Packages/5319275A.WhatsAppDesktop_cv1g1gvanyjgm/LocalState/sessions/AB12/genericStorage.db";
    assert!(is_chat_index(p));
    assert!(!is_chat_index(&p.replace("genericStorage", "contacts")));
    assert!(!is_chat_index("/Users/a/Library/genericStorage.db"));
    let (local_state, folder) = local_state_of(p).unwrap();
    assert!(local_state.ends_with("/LocalState"));
    assert_eq!(folder, "AB12");
    let located = crate::messenger::locate(p).unwrap();
    assert_eq!(located.app, "whatsapp");
    assert!(located.root.ends_with("/sessions/AB12"));
}

/// A database of the layout, one page per entry of `pages`, encrypted with
/// `key` (page `n` gets the nonce `[n; 12]`).
fn encrypted(key: &[u8; 32], pages: &[Vec<u8>]) -> Vec<u8> {
    let cipher = Cipher::open_ofb_unchecked(*key);
    let mut out = Vec::new();
    for (i, plain) in pages.iter().enumerate() {
        let number = i as u32 + 1;
        let mut page = plain.clone();
        page[4084..].fill(number as u8);
        out.extend(cipher.ofb_page_for_tests(number, &page));
        let end = out.len();
        out[end - 12..].fill(number as u8);
    }
    out
}

#[test]
fn a_page_of_the_layout_opens_with_its_key_and_only_with_it() {
    let key = [7u8; 32];
    let mut page1 = vec![0u8; 4096];
    page1[..16].copy_from_slice(b"SQLite format 3\0");
    page1[16..24].copy_from_slice(&[0x10, 0, 2, 2, 12, 0x40, 0x20, 0x20]);
    let file = encrypted(&key, &[page1]);
    // The bytes the layout leaves in the clear really are.
    assert_eq!(&file[16..24], &[0x10, 0, 2, 2, 12, 0x40, 0x20, 0x20]);
    assert_ne!(&file[..16], b"SQLite format 3\0");
    let src = BytesSource::new(file);
    assert!(Cipher::open_ofb(&src, &key).is_ok());
    assert_eq!(
        Cipher::open_ofb(&src, &[8u8; 32]).err(),
        Some(CipherError::WrongKey)
    );
}

/// A real WhatsApp Desktop (`FORENSICS_WA_WIN`: the package's `LocalState`
/// folder; `FORENSICS_WA_HIVE`: the `SYSTEM` hive of the same volume): follows
/// the chain of keys down to the messages and prints what it found.
#[test]
#[ignore]
fn real_whatsapp_desktop_stores() {
    let (Ok(dir), Ok(hive)) = (
        std::env::var("FORENSICS_WA_WIN"),
        std::env::var("FORENSICS_WA_HIVE"),
    ) else {
        return;
    };
    let open = |p: &str| -> Option<Arc<dyn DataSource>> {
        Some(Arc::new(BytesSource::new(
            std::fs::read(format!("{dir}/{p}")).ok()?,
        )))
    };
    let hive = Hive::open(&BytesSource::new(std::fs::read(hive).unwrap())).unwrap();
    let oduid = oduid_from_hive(&hive);
    eprintln!("oduid found: {}", oduid.is_some());
    let media = std::env::var("FORENSICS_WA_CACHE")
        .ok()
        .map(|dir| {
            let mut files: Vec<(String, Arc<dyn DataSource>)> = Vec::new();
            fn walk(dir: &std::path::Path, files: &mut Vec<(String, Arc<dyn DataSource>)>) {
                for e in std::fs::read_dir(dir).unwrap().flatten() {
                    if e.path().is_dir() {
                        walk(&e.path(), files);
                    } else {
                        files.push((
                            e.path().to_string_lossy().to_string(),
                            Arc::new(BytesSource::new(std::fs::read(e.path()).unwrap())),
                        ));
                    }
                }
            }
            walk(std::path::Path::new(&dir), &mut files);
            files
                .iter()
                .filter_map(|(path, src)| Some((media_id(src.as_ref())?, path.clone())))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();
    eprintln!("media cache files: {}", media.len());
    let web = std::env::var("FORENSICS_WA_IDB").ok().map(|dir| {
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
        IndexedDb::new(crate::leveldb::read(&files))
    });
    // `FORENSICS_WA_HTTP`: a copy of the web view's `Cache/Cache_Data`.
    let downloaded = std::env::var("FORENSICS_WA_HTTP")
        .ok()
        .map(|dir| {
            let open = |n: &str| -> Option<Arc<dyn DataSource>> {
                Some(Arc::new(BytesSource::new(
                    std::fs::read(format!("{dir}/{n}")).ok()?,
                )))
            };
            let entries = open("data_1")
                .map(|d| crate::blockfile_cache::entries(d.as_ref()))
                .unwrap_or_default();
            let files = std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            downloaded(&entries, &files, &open)
        })
        .unwrap_or_default();
    eprintln!(
        "downloaded media: {} ({} in files)",
        downloaded.len(),
        downloaded
            .values()
            .filter(|d| matches!(d, Downloaded::File(..)))
            .count()
    );
    for entry in std::fs::read_dir(format!("{dir}/sessions"))
        .unwrap()
        .flatten()
    {
        let folder = entry.file_name().to_string_lossy().to_string();
        let store = read(
            &Inputs {
                open: &open,
                oduid,
                web: web.as_ref(),
                media: &media,
                saved: &[],
                downloaded: &downloaded,
            },
            &folder,
        );
        eprintln!(
            "{folder}: {} chats, {} contacts, {} messages, facts {:?}",
            store.chats.len(),
            store.contacts.len(),
            store.messages.len(),
            store.account.facts
        );
        let made = store
            .pictures
            .iter()
            .filter(|p| match &p.source {
                PictureSource::Bytes(b) => {
                    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(b.to_vec()));
                    matches!(
                        crate::thumbnail::make(&src, "avatar", 96),
                        crate::thumbnail::Outcome::Made(_)
                    )
                }
                _ => false,
            })
            .count();
        eprintln!(
            "{} pictures, {made} reduced to a miniature",
            store.pictures.len()
        );
        let groups: Vec<_> = store
            .chats
            .iter()
            .filter(|c| c.kind == ChatKind::Group)
            .collect();
        eprintln!(
            "  groups {} (named {}), members {}, with creator {}",
            groups.len(),
            groups.iter().filter(|g| g.name.is_some()).count(),
            groups.iter().map(|g| g.members.len()).sum::<usize>(),
            groups.iter().filter(|g| g.creator.is_some()).count()
        );
        eprintln!(
            "  with text {} / quote {} / reactions {} / receipts {} / attachment {} / sender {}",
            store.messages.iter().filter(|m| m.text.is_some()).count(),
            store.messages.iter().filter(|m| m.quote.is_some()).count(),
            store
                .messages
                .iter()
                .filter(|m| m.reactions.is_some())
                .count(),
            store
                .messages
                .iter()
                .filter(|m| m.receipts.is_some())
                .count(),
            store
                .messages
                .iter()
                .filter(|m| m.attachment.is_some())
                .count(),
            store.messages.iter().filter(|m| m.sender.is_some()).count()
        );
        if let Some(g) = groups.iter().find(|g| g.members.len() > 3) {
            eprintln!(
                "  group {:?} created {:?} by {:?}",
                g.name, g.created, g.creator
            );
            for m in g.members.iter().take(5) {
                eprintln!(
                    "    member {} {:?} admin {} active {}",
                    m.id, m.name, m.admin, m.active
                );
            }
        }
        let linked = store
            .messages
            .iter()
            .filter(|m| m.attachment.as_ref().is_some_and(|a| a.path.is_some()))
            .count();
        let media_msgs = store
            .messages
            .iter()
            .filter(|m| m.attachment.is_some())
            .count();
        eprintln!("  media messages {media_msgs}, with a file in the cache {linked}");
        let urls: Vec<&str> = store
            .messages
            .iter()
            .filter_map(|m| m.attachment.as_ref()?.url.as_deref())
            .collect();
        let matched = urls
            .iter()
            .filter(|u| media::path_of(u).is_some_and(|p| downloaded.contains_key(p)))
            .count();
        eprintln!(
            "  with an address {}, in the HTTP cache {matched}, with a picture kept {}, keyed {}",
            urls.len(),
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
                .filter(|m| m
                    .attachment
                    .as_ref()
                    .and_then(|a| a.key.as_deref())
                    .is_some_and(|k| k != crate::crypto::attachment_keys::IN_CACHE))
                .count(),
        );
        for u in urls.iter().take(4) {
            eprintln!("    url {u}");
        }
        for k in downloaded.keys().take(4) {
            eprintln!("    cached {k}");
        }
        let mine = store.messages.iter().filter(|m| m.from_me).count();
        let mine_text = store
            .messages
            .iter()
            .filter(|m| m.from_me && m.text.is_some())
            .count();
        let kinds = store.messages.iter().filter(|m| m.text.is_none()).fold(
            std::collections::BTreeMap::<String, usize>::new(),
            |mut a, m| {
                *a.entry(m.kind.code()).or_default() += 1;
                a
            },
        );
        eprintln!("  mine {mine} with text {mine_text}; without text by kind {kinds:?}");
        if let Some(m) = store.messages.iter().find(|m| m.quote.is_some()) {
            eprintln!("  quote {:?} text {:?}", m.quote, m.text);
        }
        for c in store.chats.iter().take(6) {
            eprintln!(
                "  chat {} {:?} {:?} last {:?}",
                c.key, c.kind, c.name, c.last_message
            );
        }
        for m in store.messages.iter().step_by(500).take(6) {
            eprintln!(
                "  msg {} {:?} {:?} {:?}",
                m.chat,
                m.sent,
                m.id,
                m.text
                    .as_deref()
                    .map(|t| t.chars().take(40).collect::<String>())
            );
        }
        for c in store
            .contacts
            .iter()
            .filter(|c| c.name.is_some() || c.push_name.is_some())
            .take(5)
        {
            eprintln!(
                "  contact {} {:?} {:?} {:?}",
                c.id, c.name, c.push_name, c.phone
            );
        }
    }
}

#[test]
fn damaged_key_blobs_and_stores_never_panic() {
    let mut ek = b"RSA1".to_vec();
    ek.extend(2048u32.to_le_bytes());
    ek.extend(3u32.to_le_bytes());
    ek.extend(256u32.to_le_bytes());
    ek.extend([0; 8]);
    ek.extend([1, 0, 1]);
    ek.extend(0..=255u8);
    for n in 0..ek.len() {
        let _ = oduid_from_ek(&ek[..n]);
    }
    for i in 0..32 {
        let mut hurt = ek.clone();
        hurt[i] = 0xff;
        let _ = oduid_from_ek(&hurt);
    }
    // A store whose files are junk says why, whatever it holds.
    let junk = |len: usize| -> Option<Arc<dyn DataSource>> {
        Some(Arc::new(BytesSource::new(
            (0..len).map(|i| (i * 31 % 251) as u8).collect(),
        )))
    };
    for len in [0, 15, 4095, 4096, 9000] {
        let open = |_: &str| junk(len);
        let media = HashMap::new();
        let store = read(
            &Inputs {
                open: &open,
                oduid: Some([1; 32]),
                web: None,
                media: &media,
                saved: &[],
                downloaded: &HashMap::new(),
            },
            "AB12",
        );
        assert!(store.messages.is_empty());
        assert!(store.account.facts.iter().any(|f| f.key == "locked"));
    }
}

fn jid(user: &'static str, server: &'static str) -> crate::indexeddb::fixture::J {
    use crate::indexeddb::fixture::J;
    J::O(vec![
        ("user", J::S(user)),
        ("server", J::S(server)),
        ("_serialized", J::Str(format!("{user}@{server}"))),
    ])
}

/// The web client's stores give the groups their subject and members, the
/// messages their sender, replies, reactions and receipts -- and a message
/// with no text of its own none (its text is encrypted there).
#[test]
fn the_web_client_names_groups_and_members_and_says_who_wrote() {
    use crate::indexeddb::fixture::{database, J};
    let group = "120363000000000001@g.us";
    let db = database(
        "model-storage",
        vec![
            (
                "contact",
                vec![
                    J::O(vec![
                        ("id", J::S("111@lid")),
                        ("phoneNumber", J::S("33611111111@c.us")),
                        ("pushname", J::S("Ada")),
                    ]),
                    J::O(vec![("id", J::S("222@lid")), ("name", J::S("Bob Martin"))]),
                    J::O(vec![("id", J::S("999@lid")), ("pushname", J::S("Moi"))]),
                ],
            ),
            (
                "group-metadata",
                vec![J::O(vec![
                    ("id", J::S(group)),
                    ("subject", J::S("Bureau")),
                    ("creation", J::D(1_600_000_000.0)),
                    ("owner", J::S("111@lid")),
                ])],
            ),
            (
                "participant",
                vec![J::O(vec![
                    ("groupId", J::S(group)),
                    ("participants", J::A(vec![J::S("111@lid"), J::S("222@lid")])),
                    ("admins", J::A(vec![J::S("111@lid")])),
                    ("pastParticipants", J::A(vec![J::S("333@lid")])),
                ])],
            ),
            (
                "message",
                vec![
                    J::O(vec![
                        ("id", J::Str(format!("false_{group}_AAA_111@lid"))),
                        ("rowId", J::I(10)),
                        ("type", J::S("chat")),
                        ("t", J::D(1_700_000_000.0)),
                        ("from", J::S(group)),
                        ("author", jid("111", "lid")),
                        ("ack", J::I(0)),
                    ]),
                    J::O(vec![
                        ("id", J::Str(format!("true_{group}_BBB"))),
                        ("rowId", J::I(11)),
                        ("type", J::S("document")),
                        ("t", J::D(1_700_000_100.0)),
                        ("from", J::S("33600000000@c.us")),
                        ("quotedStanzaID", J::S("AAA")),
                        ("filename", J::S("plan.pdf")),
                        ("filehash", J::S("HASH1")),
                        ("mimetype", J::S("application/pdf")),
                        ("size", J::D(1234.0)),
                    ]),
                    J::O(vec![
                        ("id", J::Str(format!("true_{group}_CCC"))),
                        ("rowId", J::I(13)),
                        ("type", J::S("video")),
                        ("t", J::D(1_700_000_400.0)),
                        ("from", J::S("33600000000@c.us")),
                        ("size", J::D(777.0)),
                        ("isForwarded", J::B(true)),
                        ("forwardingScore", J::I(5)),
                    ]),
                    J::O(vec![
                        ("id", J::Str(format!("true_{group}_DDD"))),
                        ("rowId", J::I(14)),
                        ("type", J::S("image")),
                        ("t", J::D(1_700_000_500.0)),
                        ("from", J::S("33600000000@c.us")),
                        ("size", J::D(888.0)),
                    ]),
                    J::O(vec![
                        ("id", J::Str(format!("true_{group}_EEE"))),
                        ("rowId", J::I(15)),
                        ("type", J::S("image")),
                        ("t", J::D(1_700_000_600.0)),
                        ("from", J::S("33600000000@c.us")),
                        ("size", J::D(888.0)),
                    ]),
                    J::O(vec![
                        ("id", J::Str(format!("true_{group}_EDIT"))),
                        ("rowId", J::I(12)),
                        ("type", J::S("message_edit_encrypted")),
                        ("subtype", J::S("message_edit")),
                        ("t", J::D(1_700_000_300.0)),
                        ("protocolMessageKey", J::Str(format!("true_{group}_BBB"))),
                    ]),
                ],
            ),
            (
                "reactions",
                vec![J::O(vec![
                    ("parentMsgKey", J::Str(format!("false_{group}_AAA_111@lid"))),
                    ("reactionText", J::S("👍")),
                    ("senderUserJid", J::S("222@lid")),
                    ("timestamp", J::D(1_700_000_050_000.0)),
                ])],
            ),
            (
                "message-info",
                vec![J::O(vec![
                    ("msgKey", J::Str(format!("true_{group}_BBB"))),
                    ("receiverUserJid", J::S("111@lid")),
                    ("delivery", J::D(1_700_000_110.0)),
                    ("read", J::D(1_700_000_200.0)),
                ])],
            ),
        ],
    );
    let web = web::read(&db);
    let chat = web.chat(group);
    assert_eq!(chat.name.as_deref(), Some("Bureau"));
    assert_eq!(chat.kind, ChatKind::Group);
    assert_eq!(chat.creator.as_deref(), Some("Ada"));
    assert_eq!(chat.created.as_deref(), Some("2020-09-13 12:26:40"));
    let members: Vec<_> = chat
        .members
        .iter()
        .map(|m| (m.name.clone().unwrap_or_default(), m.admin, m.active))
        .collect();
    assert_eq!(
        members,
        vec![
            ("Ada".into(), true, true),
            ("Bob Martin".into(), false, true),
            (String::new(), false, false),
        ]
    );
    let first = &web.messages[0];
    assert!(!first.from_me);
    assert_eq!(first.sender_name.as_deref(), Some("Ada"));
    assert_eq!(first.reactions.as_deref(), Some("👍 Bob Martin"));
    let second = &web.messages[1];
    assert!(second.from_me);
    assert_eq!(second.kind, MessageKind::Document);
    assert_eq!(
        second.attachment.as_ref().and_then(|a| a.title.as_deref()),
        Some("plan.pdf")
    );
    assert_eq!(
        second.receipts.as_deref(),
        Some("Ada: Read 2023-11-14 22:16:40 UTC")
    );
    assert_eq!(web.replies.len(), 1);
    let forwarded = |id: &str| {
        web.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .and_then(|m| m.forwarded)
    };
    assert_eq!((forwarded("CCC"), forwarded("DDD")), (Some(5), None));

    // With the index's text for the first message, the store is whole.
    let media: HashMap<String, String> =
        [("HASH1".to_string(), "LocalCache/cache/aa_0".to_string())].into();
    let saved = vec![
        ("LocalState/transfers/a.mp4".to_string(), 777u64),
        ("LocalState/transfers/b.jpg".to_string(), 888),
        ("LocalState/transfers/other".to_string(), 5),
    ];
    let none = |_: &str| -> Option<Arc<dyn DataSource>> { None };
    let store = assemble(
        Err(Locked::NoOduid),
        Some(web),
        &Inputs {
            open: &none,
            oduid: None,
            web: None,
            media: &media,
            saved: &saved,
            downloaded: &HashMap::new(),
        },
    );
    let by_id = |id: &str| {
        store
            .messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .and_then(|m| m.attachment.as_ref())
            .and_then(|a| a.path.clone())
    };
    // A saved file is the message's when its size is only that message's...
    assert_eq!(by_id("CCC").as_deref(), Some("LocalState/transfers/a.mp4"));
    // ...never when two messages could be it.
    assert_eq!((by_id("DDD"), by_id("EEE")), (None, None));
    // The reply names what it answers; with no text known, its kind.
    assert_eq!(store.messages[1].quote.as_deref(), Some("Ada: [text]"));
    let file = store.messages[1].attachment.as_ref().unwrap();
    assert_eq!(file.path.as_deref(), Some("LocalCache/cache/aa_0"));
    assert_eq!(file.key.as_deref(), Some("simple-cache"));
    assert!(store.messages[0].attachment.is_none());
    assert_eq!(store.chats.len(), 1);
    assert_eq!(store.messages.len(), 5, "an edit is no message of its own");
    assert_eq!(
        store.messages[1].edits.as_deref(),
        Some("2023-11-14 22:18:20 UTC: edited (the new text is encrypted)")
    );
    assert!(store
        .account
        .facts
        .iter()
        .any(|f| f.key == "textsLocked" && f.value == "noOduid"));
}

#[test]
fn profile_pictures_come_from_the_address_book_under_each_identifier() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE ChatPictures (ChatPictureId INTEGER PRIMARY KEY, Jid TEXT, PictureData BLOB, ThumbnailData BLOB);
         INSERT INTO ChatPictures VALUES (1, '33600000001@s.whatsapp.net', NULL, x'ffd8ff01');
         INSERT INTO ChatPictures VALUES (2, '120363@g.us', x'89504e47', x'ffd8ff02');
         INSERT INTO ChatPictures VALUES (3, '999@lid', x'', x'');
         INSERT INTO ChatPictures VALUES (4, '33600000002@s.whatsapp.net', x'ffd8ff03', NULL);",
    )
    .unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let contact = |id: &str, lid: Option<&str>| Contact {
        id: id.into(),
        lid: lid.map(String::from),
        ..Default::default()
    };
    let people = vec![
        contact("33600000001@s.whatsapp.net", Some("111@lid")),
        contact("33600000002@s.whatsapp.net", None),
    ];
    let pictures = profile_pictures(&db, &people);
    let keys: Vec<(PictureOwner, &str)> =
        pictures.iter().map(|p| (p.owner, p.key.as_str())).collect();
    assert_eq!(
        keys,
        vec![
            (PictureOwner::Contact, "111@lid"),
            (PictureOwner::Contact, "33600000001@s.whatsapp.net"),
            (PictureOwner::Chat, "120363@g.us"),
            (PictureOwner::Contact, "33600000002@s.whatsapp.net"),
        ],
        "a person's picture is kept under their number's and their LID; an empty one is none"
    );
    // The picture itself first, its miniature when there is no more.
    assert_eq!(
        pictures[2].source,
        PictureSource::Bytes(vec![0x89, b'P', b'N', b'G'].into())
    );
    assert_eq!(
        pictures[0].source,
        PictureSource::Bytes(vec![0xff, 0xd8, 0xff, 1].into())
    );
}

/// `session.db`'s client key: in `session_accounts`, or in `settings` (the
/// build of April 2026), found by the SHA-1 that names the folder.
#[test]
fn the_client_key_is_found_in_either_layout_of_the_session_store() {
    let db_of = |sql: &str| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(sql).unwrap();
        drop(con);
        Database::open(
            Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
            None,
        )
        .unwrap()
    };
    let key = [1u8; 48];
    let folder = folder_name(&key);
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let old = db_of(&format!(
        "CREATE TABLE session_accounts (clientKey BLOB); \
         INSERT INTO session_accounts VALUES (x'{hex}');"
    ));
    let new = db_of(&format!(
        "CREATE TABLE settings (key int UNIQUE, value TINYBLOB); \
         INSERT INTO settings VALUES (1, x'0102'), (2, x'{hex}');"
    ));
    assert_eq!(client_key(&old, &folder), Some(key.to_vec()));
    assert_eq!(client_key(&new, &folder.to_lowercase()), Some(key.to_vec()));
    assert_eq!(client_key(&new, "0000"), None);
}

/// The index's text of a media message: the file's name (twice for a
/// document), a caption, the miniature in base64 -- the miniature taken apart.
#[test]
fn the_index_text_of_a_media_gives_its_caption_and_miniature() {
    use base64::Engine;
    let jpeg = [&[0xff, 0xd8, 0xff, 0xe0][..], &[7u8; 120]].concat();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&jpeg);
    let doc = format!("Compte rendu.pdf (1).pdf Compte rendu.pdf (1).pdf {b64}");
    assert_eq!(
        split_index_text(&doc, Some("Compte rendu.pdf (1).pdf")),
        (None, Some(jpeg.clone()))
    );
    let captioned = format!("plan.pdf voici le plan {b64}");
    assert_eq!(
        split_index_text(&captioned, Some("plan.pdf")),
        (Some("voici le plan".into()), Some(jpeg.clone()))
    );
    // Words alone, a short or a non-picture last word: kept whole.
    assert_eq!(
        split_index_text("À demain", None),
        (Some("À demain".into()), None)
    );
    let text = format!("lien {}", "QUJD".repeat(40));
    assert_eq!(split_index_text(&text, None), (Some(text.clone()), None));
    assert_eq!(split_index_text("", Some("x")), (None, None));
}

/// The HTTP cache's encrypted media by the path of their address: a file of
/// its own, or a body in the block files; an answer refusing the download
/// (a few bytes) and what is not a media are left.
#[test]
fn the_web_views_cache_gives_its_encrypted_media_by_address() {
    use crate::blockfile_cache::{Body, Entry};
    let at = |path: &str| {
        format!("1/0/_dk_https://whatsapp.com https://whatsapp.com https://media.cdn.whatsapp.net{path}?ccb=11-4")
    };
    let entry = |key: String, state: u32, body: Body, body_size: u64| Entry {
        key,
        state,
        body,
        body_size,
        headers: Body::None,
        headers_size: 0,
        created: 0,
    };
    // Block file 3, block 2 (4 KiB blocks), 40 bytes.
    let addr = 0xc003_0002u32;
    let entries = vec![
        entry(at("/v/t62.7117-24/1_n.enc"), 0, Body::External(0xb4), 5000),
        entry(at("/v/t62.7117-24/2_n.enc"), 0, Body::Blocks(addr), 40),
        entry(at("/v/t62.7118-24/3_n.enc"), 0, Body::Blocks(addr), 21),
        entry(at("/v/t62.7117-24/4_n.enc"), 0, Body::External(0xb5), 5000),
        entry(at("/v/t61.24694-24/5_n.jpg"), 0, Body::External(0xb6), 5000),
        // Evicted, a live one for the same address is preferred.
        entry(at("/v/t62.7117-24/1_n.enc"), 1, Body::External(0xb7), 5000),
    ];
    let files: std::collections::HashSet<String> = ["f_0000b4", "f_0000b6", "f_0000b7"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut data_3 = vec![0u8; 8192 + 3 * 4096];
    data_3[8192 + 2 * 4096..8192 + 2 * 4096 + 40].fill(0xab);
    let open = move |name: &str| -> Option<Arc<dyn DataSource>> {
        (name == "data_3")
            .then(|| Arc::new(BytesSource::new(data_3.clone())) as Arc<dyn DataSource>)
    };
    let found = downloaded(&entries, &files, &open);
    assert_eq!(
        found.get("/v/t62.7117-24/1_n.enc"),
        Some(&Downloaded::File(format!("{HTTP_CACHE}/f_0000b4"), 5000))
    );
    assert_eq!(
        found.get("/v/t62.7117-24/2_n.enc"),
        Some(&Downloaded::Block {
            file: format!("{HTTP_CACHE}/data_3"),
            start: 8192 + 2 * 4096,
            bytes: vec![0xab; 40]
        })
    );
    // Refused (21 bytes), its file not in the folder, not encrypted.
    assert_eq!(found.len(), 2);
}
