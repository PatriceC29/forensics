use super::*;
use crate::datasource::memory::BytesSource;

const ME: &str = "05a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4";
const CHLOE: &str = "05c3d4e5f6c3d4e5f6c3d4e5f6c3d4e5f6c3d4e5f6c3d4e5f6c3d4e5f6c3d4e5f6";

fn database() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Session.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE identity (variant TEXT, data BLOB);
         CREATE TABLE profile (id TEXT, name TEXT, nickname TEXT);
         CREATE TABLE thread (id TEXT PRIMARY KEY, variant INTEGER, creationDateTimestamp DOUBLE, shouldBeVisible INTEGER);
         CREATE TABLE closedGroup (threadId TEXT, name TEXT, expired INTEGER);
         CREATE TABLE groupMember (groupId TEXT, profileId TEXT, role INTEGER);
         CREATE TABLE openGroup (threadId TEXT, name TEXT);
         CREATE TABLE interaction (id INTEGER PRIMARY KEY, messageUuid TEXT, serverHash TEXT, threadId TEXT, authorId TEXT, variant INTEGER, body TEXT, timestampMs INTEGER, wasRead INTEGER, state INTEGER, recipientReadTimestampMs INTEGER, linkPreviewUrl TEXT);
         CREATE TABLE quote (interactionId INTEGER, authorId TEXT, timestampMs INTEGER);
         CREATE TABLE reaction (interactionId INTEGER, authorId TEXT, emoji TEXT);
         CREATE TABLE linkPreview (url TEXT, title TEXT);
         CREATE TABLE attachment (id INTEGER PRIMARY KEY, contentType TEXT, byteCount INTEGER, sourceFilename TEXT, caption TEXT, duration INTEGER, downloadUrl TEXT);
         CREATE TABLE interactionAttachment (albumIndex INTEGER, interactionId INTEGER, attachmentId INTEGER);",
    )
    .unwrap();
    let key: Vec<u8> = (0..32u8).collect();
    con.execute("INSERT INTO identity VALUES ('x25519PublicKey', ?1)", [key])
        .unwrap();
    con.execute_batch(&format!(
        "INSERT INTO profile VALUES ('{ME}', 'Alice Martin', NULL);
         INSERT INTO profile VALUES ('{CHLOE}', 'ChloePetit', 'Clo');
         INSERT INTO thread VALUES ('{CHLOE}', 0, 1765925859.316, 1);
         INSERT INTO thread VALUES ('grp', 1, 1765925859.316, 1);
         INSERT INTO closedGroup VALUES ('grp', 'The interns', 0);
         INSERT INTO groupMember VALUES ('grp', '{CHLOE}', 1);
         INSERT INTO openGroup VALUES ('https://open.getsession.org.oxen', 'Oxen Updates');
         INSERT INTO interaction VALUES (1, 'u1', NULL, '{CHLOE}', '{ME}', 1, 'Hey Chloe', 1765926412956, 1, 100, 1765926500000, NULL);
         INSERT INTO interaction VALUES (2, NULL, NULL, '{CHLOE}', '{CHLOE}', 4000, NULL, 1765926441001, 1, 401, NULL, NULL);
         INSERT INTO interaction VALUES (3, 'u3', NULL, '{CHLOE}', '{CHLOE}', 0, 'Hey Alice, wdym off?', 1765926463608, 0, 100, NULL, NULL);
         INSERT INTO interaction VALUES (4, 'u4', NULL, '{CHLOE}', '{ME}', 1, 'See this', 1765926470000, 1, 100, NULL, 'https://example.invalid/a');
         INSERT INTO interaction VALUES (5, 'u5', NULL, '{CHLOE}', '{CHLOE}', 0, 'a photo', 1765926480000, 1, 100, NULL, NULL);
         INSERT INTO interaction VALUES (6, 'u6', NULL, '{CHLOE}', '{CHLOE}', 2, NULL, 1765926490000, 1, 100, NULL, NULL);
         INSERT INTO quote VALUES (3, '{ME}', 1765926412956);
         INSERT INTO reaction VALUES (1, '{CHLOE}', '❤️');
         INSERT INTO linkPreview VALUES ('https://example.invalid/a', 'An example');
         INSERT INTO attachment VALUES (1, 'image/jpeg', 12345, 'IMG_1.jpg', NULL, NULL, NULL);
         INSERT INTO attachment VALUES (2, 'audio/aac', 999, NULL, NULL, 7, NULL);
         INSERT INTO attachment VALUES (3, 'image/png', 5, NULL, NULL, NULL, NULL);
         INSERT INTO interactionAttachment VALUES (0, 5, 1);
         INSERT INTO interactionAttachment VALUES (1, 5, 2);"
    ))
    .unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

fn store() -> Store {
    let db = Database::open(Arc::new(BytesSource::new(database())), None).unwrap();
    read(&db)
}

#[test]
fn the_account_the_conversations_and_the_people() {
    let s = store();
    let id = format!(
        "05{}",
        (0..32u8).map(|b| format!("{b:02x}")).collect::<String>()
    );
    assert_eq!(s.account.id.as_deref(), Some(id.as_str()));
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.clone())
    };
    assert_eq!(fact("sessionId").as_deref(), Some(id.as_str()));
    assert_eq!(fact("communities").as_deref(), Some("Oxen Updates"));
    // The name the owner gave wins over the one the person chose.
    let direct = s.chats.iter().find(|c| c.key == CHLOE).unwrap();
    assert_eq!(direct.name.as_deref(), Some("Clo"));
    assert_eq!(direct.created.as_deref(), Some("2025-12-16 22:57:39"));
    assert_eq!(direct.unread, 1);
    let group = s.chats.iter().find(|c| c.key == "grp").unwrap();
    assert_eq!(group.kind, ChatKind::Group);
    assert_eq!(group.name.as_deref(), Some("The interns"));
    assert!(group.members[0].admin);
    assert!(s.contacts.iter().any(|c| c.id == CHLOE
        && c.name.as_deref() == Some("Clo")
        && c.push_name.as_deref() == Some("ChloePetit")));
}

#[test]
fn messages_in_both_directions_with_what_was_said_of_them() {
    let s = store();
    let by = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    let out = by(1);
    assert!(out.from_me);
    assert_eq!(out.status, Some(100));
    assert_eq!(out.reactions.as_deref(), Some("❤️ Clo"));
    assert_eq!(
        out.receipts.as_deref(),
        Some("Clo: Read 2025-12-16 23:08:20 UTC")
    );
    let info = by(2);
    assert_eq!(info.kind, MessageKind::System);
    assert_eq!(info.event, Some(4000));
    let incoming = by(3);
    assert!(!incoming.from_me);
    assert_eq!(incoming.sender_name.as_deref(), Some("Clo"));
    // A quote names a message by author and time: its words come back.
    assert_eq!(incoming.quote.as_deref(), Some("Alice Martin: Hey Chloe"));
    let link = by(4);
    assert_eq!(link.kind, MessageKind::Link);
    assert_eq!(
        link.attachment.as_ref().unwrap().title.as_deref(),
        Some("An example")
    );
    assert_eq!(by(6).kind, MessageKind::Deleted);
}

#[test]
fn every_file_of_a_message_is_listed_and_the_unlinked_ones_are_counted() {
    let s = store();
    let of5: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.id.as_deref().is_some_and(|i| i.starts_with("u5")))
        .collect();
    assert_eq!(of5.len(), 2);
    assert_eq!(of5[0].kind, MessageKind::Image);
    assert_eq!(
        of5[0].attachment.as_ref().unwrap().title.as_deref(),
        Some("IMG_1.jpg")
    );
    assert_eq!(of5[1].kind, MessageKind::Audio);
    assert_eq!(of5[1].attachment.as_ref().unwrap().duration_s, Some(7));
    assert_ne!(of5[0].row, of5[1].row);
    // The third file belongs to no message: said, not hidden.
    let fact = s
        .account
        .facts
        .iter()
        .find(|f| f.key == "attachments")
        .unwrap();
    assert_eq!(fact.value, "2 of 3 linked to a message");
}

#[test]
fn only_the_sessions_database_folder_is_session() {
    let p = "/private/var/mobile/Containers/Shared/AppGroup/20FC/database/Session.sqlite";
    assert!(is_database(p));
    assert!(!is_database("/x/grdb/signal.sqlite"));
    assert_eq!(
        app_folder(p),
        Some("/private/var/mobile/Containers/Shared/AppGroup/20FC")
    );
    assert!(crate::messenger::locate(p).is_some_and(|l| l.app == APP));
    assert!(crate::messenger::Family::Messengers.apps().contains(&APP));
}

#[test]
fn a_store_with_no_tables_gives_an_empty_store_never_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("e.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("CREATE TABLE unrelated (a)").unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let s = read(&db);
    assert!(s.messages.is_empty() && s.chats.is_empty() && s.account.id.is_none());
}

/// Damaged stores never panic (random corruption and truncation).
#[test]
fn damaged_stores_never_panic() {
    let original = database();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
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

/// A real store (`FORENSICS_SESSION_DB`: a `Session.sqlite` with its `-wal`; `FORENSICS_KEYCHAIN`): the
/// rows of `DUMP` (a table), and the messages with files.
#[test]
#[ignore]
fn real_session_store() {
    let (Ok(path), Ok(keychain)) = (
        std::env::var("FORENSICS_SESSION_DB"),
        std::env::var("FORENSICS_KEYCHAIN"),
    ) else {
        return;
    };
    let spec = crate::messenger::ios_keychain::key_spec(
        &std::fs::read(keychain).unwrap(),
        "com.loki-project.loki-messenger",
    )
    .expect("no key spec");
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
        "{path}-wal"
    )))
    .ok();
    let db = open(
        src,
        wal.as_ref()
            .map(|w| w as &dyn crate::datasource::DataSource),
        &spec,
    )
    .unwrap();
    if let Ok(t) = std::env::var("DUMP") {
        for r in crate::messenger::store_rows(&db, &t, None).iter().take(4) {
            for c in r.columns() {
                let v = format!("{:?}", r.get(c.as_str()));
                println!("  {t}.{c} = {}", v.chars().take(100).collect::<String>());
            }
            println!("  --");
        }
    }
    let s = read(&db);
    println!("{} messages", s.messages.len());
    for m in s.messages.iter().filter(|m| m.attachment.is_some()) {
        println!(
            "{:?} {:?} {:?}",
            m.sent,
            m.kind,
            m.attachment.as_ref().map(|a| (&a.title, a.size, &a.path))
        );
    }
}

/// Session 2.6 (iOS 17) numbers nothing: an attachment's id is a UUID (text), its file is
/// `Attachments/<localRelativeFilePath>` of the group's folder, and a profile's picture is
/// `ProfileAvatars/<profilePictureFileName>`.
#[test]
fn attachments_with_uuid_ids_are_linked_to_their_files_and_profiles_to_their_pictures() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Session.sqlite");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&format!(
        "CREATE TABLE identity (variant TEXT, data BLOB);
         CREATE TABLE profile (id TEXT, name TEXT, nickname TEXT, profilePictureFileName TEXT);
         CREATE TABLE thread (id TEXT PRIMARY KEY, variant INTEGER, creationDateTimestamp DOUBLE, shouldBeVisible INTEGER);
         CREATE TABLE interaction (id INTEGER PRIMARY KEY, messageUuid TEXT, serverHash TEXT, threadId TEXT, authorId TEXT, variant INTEGER, body TEXT, timestampMs INTEGER, wasRead INTEGER, state INTEGER, recipientReadTimestampMs INTEGER, linkPreviewUrl TEXT);
         CREATE TABLE attachment (id TEXT PRIMARY KEY, contentType TEXT, byteCount INTEGER, sourceFilename TEXT, caption TEXT, duration INTEGER, downloadUrl TEXT, localRelativeFilePath TEXT);
         CREATE TABLE interactionAttachment (albumIndex INTEGER, interactionId INTEGER, attachmentId TEXT);
         INSERT INTO profile VALUES ('{ME}', 'Alice', NULL, 'AAAA.jpg');
         INSERT INTO profile VALUES ('{CHLOE}', 'Chloe', NULL, '../../etc/passwd');
         INSERT INTO thread VALUES ('{CHLOE}', 0, 1765925859.316, 1);
         INSERT INTO interaction VALUES (1, 'u1', NULL, '{CHLOE}', '{CHLOE}', 0, 'a photo', 1765926480000, 1, 100, NULL, NULL);
         INSERT INTO attachment VALUES ('DC04-1', 'image/jpeg', 173085, NULL, NULL, NULL, 'http://x/1', 'DC04-1.jpeg');
         INSERT INTO attachment VALUES ('DC04-2', 'image/jpeg', 5, NULL, NULL, NULL, 'http://x/2', '../../etc/passwd');
         INSERT INTO interactionAttachment VALUES (0, 1, 'DC04-1');
         INSERT INTO interactionAttachment VALUES (1, 1, 'DC04-2');"
    ))
    .unwrap();
    let key: Vec<u8> = (2..ME.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&ME[i..i + 2], 16).unwrap())
        .collect();
    con.execute("INSERT INTO identity VALUES ('x25519PublicKey', ?1)", [key])
        .unwrap();
    drop(con);
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let s = read(&db);
    let files: Vec<Option<String>> = s
        .messages
        .iter()
        .filter_map(|m| m.attachment.as_ref().map(|a| a.path.clone()))
        .collect();
    assert_eq!(files.len(), 2);
    assert!(files.contains(&Some("Attachments/DC04-1.jpeg".to_string())));
    // A name that leaves the folder names nothing.
    assert!(files.contains(&None));
    // The account's own picture; the other, whose name is unsafe, has none.
    assert_eq!(s.pictures.len(), 1);
    assert_eq!(s.pictures[0].owner, PictureOwner::Account);
    assert_eq!(
        s.pictures[0].source,
        PictureSource::Path(vec!["ProfileAvatars/AAAA.jpg".into()])
    );
}
