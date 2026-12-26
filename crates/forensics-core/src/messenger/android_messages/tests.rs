use std::sync::Arc;

use super::*;
use crate::messenger::{ChatKind, MessageKind};

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bugle_db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    Database::open(
        Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(path).unwrap(),
        )),
        None,
    )
    .unwrap()
}

/// A conversation with Ada (a text received, a reply with a picture), and a
/// group of three.
const STORE: &str = "
CREATE TABLE self_participants (_id INTEGER PRIMARY KEY, phone_number TEXT, participant_id INTEGER);
CREATE TABLE participants (_id INTEGER PRIMARY KEY, normalized_destination TEXT, display_destination TEXT,
  full_name TEXT, first_name TEXT, alias TEXT, contact_id INTEGER);
CREATE TABLE conversations (_id INTEGER PRIMARY KEY, name TEXT, participant_count INTEGER, archive_status INTEGER,
  sort_timestamp INTEGER, unread_count INTEGER, creation_timestamp INTEGER);
CREATE TABLE conversation_participants (_id INTEGER PRIMARY KEY, conversation_id INTEGER, participant_id INTEGER);
CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id INTEGER, sender_id INTEGER, sent_timestamp INTEGER,
  received_timestamp INTEGER, message_status INTEGER, mms_subject TEXT, rcs_message_id TEXT, sms_message_uri TEXT,
  cloud_sync_id TEXT);
CREATE TABLE parts (_id INTEGER PRIMARY KEY, message_id INTEGER, text TEXT, content_type TEXT, local_cache_path TEXT,
  storage_uri TEXT, file_name TEXT, content_description TEXT, file_size_bytes INTEGER, duration INTEGER,
  latitude REAL, longitude REAL);
INSERT INTO self_participants VALUES (1, '+33699999999', 1);
INSERT INTO participants VALUES (1, '+33699999999', '06 99 99 99 99', NULL, NULL, NULL, -1);
INSERT INTO participants VALUES (2, '+33600000001', '06 00 00 00 01', 'Ada Lovelace', 'Ada', NULL, 12);
INSERT INTO participants VALUES (3, '+33600000002', '06 00 00 00 02', NULL, NULL, NULL, -1);
INSERT INTO participants VALUES (4, 'Amazon', 'Amazon', NULL, NULL, NULL, -1);
INSERT INTO conversations VALUES (1, 'Ada Lovelace', 1, 0, 1700000100000, 2, 1690000000000);
INSERT INTO conversations VALUES (2, 'Les amis', 3, 1, 1700000200000, 0, 0);
INSERT INTO conversation_participants VALUES (1, 1, 2);
INSERT INTO conversation_participants VALUES (2, 1, 1);
INSERT INTO conversation_participants VALUES (3, 2, 2);
INSERT INTO conversation_participants VALUES (4, 2, 3);
INSERT INTO conversation_participants VALUES (5, 2, 4);
INSERT INTO messages VALUES (1, 1, 2, 1700000000000, 1700000001000, 100, NULL, 'R1', NULL, NULL);
INSERT INTO parts VALUES (1, 1, 'Salut', 'text/plain', NULL, NULL, NULL, NULL, NULL, NULL, 0, 0);
INSERT INTO messages VALUES (2, 1, 1, 1700000010000, 0, 1, 'Re', NULL, 'content://sms/5', NULL);
INSERT INTO parts VALUES (2, 2, 'La photo', 'text/plain', NULL, NULL, NULL, NULL, NULL, NULL, 0, 0);
INSERT INTO parts VALUES (3, 2, NULL, 'image/jpeg',
  '/data/user/0/com.google.android.apps.messaging/cache/telephony_cache/p1.bin', NULL, 'IMG.jpg', NULL, 99, NULL, 0, 0);
INSERT INTO parts VALUES (4, 2, NULL, 'audio/amr', NULL, NULL, 'voice.amr', NULL, 10, 4000, 0, 0);
INSERT INTO messages VALUES (3, 2, 3, 1700000020000, 0, 100, NULL, NULL, NULL, 'C1');
INSERT INTO parts VALUES (5, 3, 'Bonjour', 'text/plain', NULL, NULL, NULL, NULL, NULL, NULL, 0, 0);
";

#[test]
fn reads_conversations() {
    let s = read(&database(STORE));
    assert_eq!(s.account.id.as_deref(), Some("+33699999999"));
    let ada = &s.chats[0];
    assert_eq!(ada.kind, ChatKind::Direct);
    // A direct conversation lists its person too (a contact finds it by it).
    assert_eq!(ada.members.len(), 1);
    assert_eq!(ada.members[0].id, "+33600000001");
    assert_eq!(ada.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(ada.unread, 2);
    assert_eq!(ada.last_message.as_deref(), Some("2023-11-14 22:15:00"));
    let group = &s.chats[1];
    assert_eq!(group.kind, ChatKind::Group);
    assert!(group.archived);
    assert_eq!(group.members.len(), 3);
    assert_eq!(group.members[0].name.as_deref(), Some("Ada Lovelace"));
}

#[test]
fn reads_messages_and_their_files() {
    let s = read(&database(STORE));
    let first = &s.messages[0];
    assert!(!first.from_me);
    assert_eq!(first.text.as_deref(), Some("Salut"));
    assert_eq!(first.sender_name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(first.sent.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(first.id.as_deref(), Some("R1"));
    let reply = &s.messages[1];
    assert!(reply.from_me);
    assert_eq!(reply.kind, MessageKind::Image);
    assert_eq!(reply.text.as_deref(), Some("Re\nLa photo"));
    assert_eq!(reply.id.as_deref(), Some("content://sms/5"));
    let a = reply.attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some("cache/telephony_cache/p1.bin"));
    assert_eq!(a.title.as_deref(), Some("IMG.jpg"));
    // A second file is a message of its own.
    let extra = &s.messages[2];
    assert_eq!(extra.kind, MessageKind::Audio);
    assert_eq!(extra.attachment.as_ref().unwrap().duration_s, Some(4));
    assert_eq!(extra.sent, reply.sent);
    assert_eq!(s.messages.len(), 4);
}

#[test]
fn an_mms_file_is_found_by_its_size_and_its_time() {
    let part = |name: &str, size: u64| PartFile {
        path: format!("/Dump/data/user_de/0/com.android.providers.telephony/app_parts/{name}"),
        size,
    };
    let files = [
        // Another size, a size at the wrong time, and the right one (500 ms
        // after the message).
        part("PART_1700000010500_other", 98),
        part("PART_1600000000000_image000000.jpg", 99),
        part("PART_1700000010500_image000000.jpg", 99),
    ];
    let s = read_with_parts(&database(STORE), &files);
    let picture = s.messages[1].attachment.as_ref().unwrap();
    assert_eq!(
        picture.path.as_deref(),
        Some("/Dump/data/user_de/0/com.android.providers.telephony/app_parts/PART_1700000010500_image000000.jpg")
    );
    // Without the provider's folder the part keeps the application's cache path.
    let alone = read(&database(STORE));
    assert_eq!(
        alone.messages[1]
            .attachment
            .as_ref()
            .unwrap()
            .path
            .as_deref(),
        Some("cache/telephony_cache/p1.bin")
    );
    // A part of another size gets no file.
    let twice = read_with_parts(&database(STORE), &files[2..]);
    assert!(twice.messages[2]
        .attachment
        .as_ref()
        .unwrap()
        .path
        .is_none());
    assert_eq!(
        mms_part_folders(
            "/x/Dump/data/user/0/com.google.android.apps.messaging/databases/bugle_db"
        ),
        [
            "/x/Dump/data/user_de/0/com.android.providers.telephony/app_parts",
            "/x/Dump/data/user/0/com.android.providers.telephony/app_parts",
            "/x/Dump/data/data/com.android.providers.telephony/app_parts"
        ]
    );
    assert_eq!(
        mms_part_folders("/Dump/data/data/com.google.android.apps.messaging/databases/bugle_db"),
        [
            "/Dump/data/user_de/0/com.android.providers.telephony/app_parts",
            "/Dump/data/data/com.android.providers.telephony/app_parts",
            "/Dump/data/user/0/com.android.providers.telephony/app_parts"
        ]
    );
}

#[test]
fn counts_people() {
    let s = read(&database(STORE));
    let ada = s.contacts.iter().find(|c| c.id == "+33600000001").unwrap();
    assert!(ada.address_book);
    assert_eq!(ada.chats, 2);
    assert_eq!(ada.phone.as_deref(), Some("06 00 00 00 01"));
    // The owner is nobody's contact.
    assert!(s.contacts.iter().all(|c| c.id != "+33699999999"));
}

#[test]
fn finds_the_store() {
    let path = "/Dump/data/data/com.google.android.apps.messaging/databases/bugle_db";
    assert!(is_database(path));
    assert!(!is_database(
        "/Dump/data/data/com.google.android.apps.messaging/databases/bugle_backup_db"
    ));
    assert_eq!(
        app_folder(path),
        Some("/Dump/data/data/com.google.android.apps.messaging")
    );
}

#[test]
fn damaged_input_never_panics() {
    let s = read(&database(
        "CREATE TABLE messages (_id INTEGER PRIMARY KEY);",
    ));
    assert!(s.messages.is_empty() && s.chats.is_empty());
}

/// `FORENSICS_BUGLE_DB=<…/bugle_db>`: a real store.
#[test]
#[ignore]
fn real_bugle_db() {
    let p = std::env::var("FORENSICS_BUGLE_DB").expect("FORENSICS_BUGLE_DB");
    let wal = std::fs::read(format!("{p}-wal")).ok();
    let db = Database::open(
        Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(&p).unwrap(),
        )),
        wal.map(|w| {
            Arc::new(crate::datasource::memory::BytesSource::new(w))
                as Arc<dyn crate::datasource::DataSource>
        }),
    )
    .unwrap();
    // Optionally the provider's files, one `<size> <path>` per line.
    let files: Vec<PartFile> = std::env::var("FORENSICS_APP_PARTS")
        .ok()
        .and_then(|f| std::fs::read_to_string(f).ok())
        .map(|t| {
            t.lines()
                .filter_map(|l| {
                    let (size, path) = l.split_once(' ')?;
                    Some(PartFile {
                        path: path.to_string(),
                        size: size.parse().ok()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let s = read_with_parts(&db, &files);
    let linked = s
        .messages
        .iter()
        .filter_map(|m| m.attachment.as_ref()?.path.as_deref())
        .filter(|p| p.contains("/app_parts/"))
        .count();
    eprintln!("files from the provider: {linked}");
    for m in s.messages.iter().filter(|m| m.kind == MessageKind::Image) {
        eprintln!(
            "  image {} -> {:?}",
            m.row,
            m.attachment.as_ref().and_then(|a| a.path.as_deref())
        );
    }
    let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
    for m in &s.messages {
        *kinds.entry(m.kind.code()).or_default() += 1;
    }
    eprintln!(
        "{} chats, {} contacts, {} messages {kinds:?}; from me {}",
        s.chats.len(),
        s.contacts.len(),
        s.messages.len(),
        s.messages.iter().filter(|m| m.from_me).count()
    );
    for m in s.messages.iter().rev().take(3) {
        eprintln!(
            "{:?} {:?} {:?}",
            m.sent,
            m.sender_name,
            m.text
                .as_deref()
                .map(|t| t.chars().take(40).collect::<String>())
        );
    }
    assert!(!s.messages.is_empty());
}

/// Two files of one size, each near one message only: each is its part's.
/// Two parts that could each be either file (or a part with two candidates):
/// no link -- a confusion is possible, the part keeps the application's path.
#[test]
fn a_part_file_is_linked_only_when_no_confusion_is_possible() {
    let file = |ms: i64| PartFile {
        path: format!("/p/app_parts/PART_{ms}"),
        size: 60000,
    };
    let files = [file(1700005001500), file(1700000001500)];
    let index = PartIndex::new(&files);
    let found = index.unambiguous(&[(1, 10, 60000, 1700005000000), (2, 20, 60000, 1700000000000)]);
    assert_eq!(found[&(1, 10)].path, "/p/app_parts/PART_1700005001500");
    assert_eq!(found[&(2, 20)].path, "/p/app_parts/PART_1700000001500");
    // Two parts a minute apart, one file between them: either could be its.
    let one = [file(1700005001500)];
    let index = PartIndex::new(&one);
    let found = index.unambiguous(&[(1, 10, 60000, 1700005000000), (2, 20, 60000, 1700005060000)]);
    assert!(found.is_empty());
    // One part, two files of its size near it: no link either.
    let two = [file(1700005001500), file(1700005002500)];
    let index = PartIndex::new(&two);
    assert!(index
        .unambiguous(&[(1, 10, 60000, 1700005000000)])
        .is_empty());
    // A size no file has, or a negative one: nothing.
    assert!(index.unambiguous(&[(1, 10, -1, 1700005000000)]).is_empty());
}

#[test]
fn a_contact_card_is_a_contact_whatever_the_case_of_its_type() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO messages VALUES (4, 1, 2, 1700000030000, 0, 100, NULL, NULL, NULL, NULL);
         INSERT INTO parts VALUES (6, 4, 'BEGIN:VCARD', 'text/x-vCard', NULL, NULL, 'ada.vcf', NULL, 40, NULL, 0, 0);"
    ));
    let s = read(&db);
    let card = s.messages.iter().find(|m| m.row == 4).unwrap();
    assert_eq!(card.kind, MessageKind::Contact);
    assert!(card.text.is_none());
}

#[test]
fn a_damaged_part_row_is_skipped_not_a_panic() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO parts VALUES (9223372036854775807, 2, NULL, 'image/png', NULL, NULL, 'b.png', NULL, 5, NULL, 0, 0);"
    ));
    let s = read(&db);
    assert_eq!(s.messages.len(), 4);
}

#[test]
fn the_data_partition_opened_alone_finds_its_mms_folders() {
    assert_eq!(
        mms_part_folders("/data/com.google.android.apps.messaging/databases/bugle_db"),
        [
            "/user_de/0/com.android.providers.telephony/app_parts",
            "/data/com.android.providers.telephony/app_parts",
            "/user/0/com.android.providers.telephony/app_parts"
        ]
    );
}

#[test]
fn an_unnamed_group_is_named_by_its_people() {
    let db = database(&format!(
        "{STORE}
         UPDATE conversations SET name = NULL WHERE _id = 2;"
    ));
    let s = read(&db);
    let group = s.chats.iter().find(|c| c.kind == ChatKind::Group).unwrap();
    assert_eq!(
        group.name.as_deref(),
        Some("Ada Lovelace, 06 00 00 00 02, Amazon")
    );
}

#[test]
fn an_address_is_no_file() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO messages VALUES (5, 1, 2, 1700000040000, 0, 100, NULL, NULL, NULL, NULL);
         INSERT INTO parts VALUES (7, 5, NULL, 'image/jpeg', NULL, 'content://media/external/images/9', 'x.jpg', NULL, 0, NULL, 0, 0);"
    ));
    let s = read(&db);
    let m = s.messages.iter().find(|m| m.row == 5).unwrap();
    assert!(m.attachment.as_ref().unwrap().path.is_none());
}

#[test]
fn a_phone_path_of_a_messages_part_is_the_extractions() {
    let volume_path = |store: &str, d: &str| -> Option<String> {
        crate::messenger::android_store_data(store)?.device_path(d)
    };
    let store = "/Dump/data/data/com.google.android.apps.messaging/databases/bugle_db";
    assert_eq!(
        volume_path(store, "/storage/emulated/0/Pictures/a.jpg").as_deref(),
        Some("/Dump/data/media/0/Pictures/a.jpg")
    );
    // An extraction path is not the phone's.
    assert_eq!(volume_path(store, "/Dump/data/user_de/0/x/PART_1"), None);
    assert_eq!(volume_path("/Users/a/chat.db", "/sdcard/a"), None);
}

#[test]
fn a_file_uri_is_decoded() {
    // A store whose part names its file by a URI.
    let db = database(
        "CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id INTEGER, sender_id INTEGER, sent_timestamp INTEGER);
         CREATE TABLE conversations (_id INTEGER PRIMARY KEY, name TEXT);
         CREATE TABLE parts (_id INTEGER PRIMARY KEY, message_id INTEGER, content_type TEXT, uri TEXT);
         INSERT INTO conversations VALUES (1, 'Ada');
         INSERT INTO messages VALUES (1, 1, NULL, 1700000000000);
         INSERT INTO parts VALUES (1, 1, 'image/jpeg', 'file:///data/user/0/com.google.android.apps.messaging/files/rcs_attachments/My%20Photo%C3%A9.jpg');",
    );
    let s = read(&db);
    assert_eq!(
        s.messages[0].attachment.as_ref().unwrap().path.as_deref(),
        Some("files/rcs_attachments/My Photoé.jpg")
    );
}

#[test]
fn a_second_users_mms_are_in_the_systems_provider() {
    // The telephony provider is user 0's, whoever the store's user is.
    assert_eq!(
        mms_part_folders("/D/data/user/10/com.google.android.apps.messaging/databases/bugle_db"),
        [
            "/D/data/user_de/0/com.android.providers.telephony/app_parts",
            "/D/data/user/0/com.android.providers.telephony/app_parts",
            "/D/data/data/com.android.providers.telephony/app_parts"
        ]
    );
}

#[test]
fn without_self_rows_the_owner_is_the_sim_subscriptions_participant() {
    let db = database(
        "CREATE TABLE self_participants (_id INTEGER PRIMARY KEY, phone_number TEXT, participant_id INTEGER);
         CREATE TABLE participants (_id INTEGER PRIMARY KEY, sub_id INTEGER, normalized_destination TEXT,
           display_destination TEXT, full_name TEXT, contact_id INTEGER);
         CREATE TABLE conversations (_id INTEGER PRIMARY KEY, name TEXT, participant_count INTEGER);
         CREATE TABLE conversation_participants (_id INTEGER PRIMARY KEY, conversation_id INTEGER, participant_id INTEGER);
         CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id INTEGER, sender_id INTEGER, sent_timestamp INTEGER);
         INSERT INTO participants VALUES (1, 1, '+33699999999', '06 99', NULL, -1);
         INSERT INTO participants VALUES (2, -2, '+33600000001', '06 01', 'Ada', 3);
         INSERT INTO conversations VALUES (1, 'Ada', 1);
         INSERT INTO conversation_participants VALUES (1, 1, 2), (2, 1, 1);
         INSERT INTO messages VALUES (1, 1, 1, 1700000000000), (2, 1, 2, 1700000001000);",
    );
    let s = read(&db);
    assert!(s.messages[0].from_me && !s.messages[1].from_me);
    assert!(s.contacts.iter().all(|c| c.id != "+33699999999"));
}

#[test]
fn a_part_that_names_its_own_file_keeps_it_and_leaves_the_mms_file() {
    // An RCS image (its own file) and an MMS part of the same size a second
    // later: the provider's file is the MMS part's.
    let db = database(
        "CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id INTEGER, sender_id INTEGER,
           sent_timestamp INTEGER, received_timestamp INTEGER);
         CREATE TABLE conversations (_id INTEGER PRIMARY KEY, name TEXT);
         CREATE TABLE parts (_id INTEGER PRIMARY KEY, message_id INTEGER, content_type TEXT, uri TEXT,
           file_size_bytes INTEGER, local_cache_path TEXT);
         INSERT INTO conversations VALUES (1, 'Ada');
         INSERT INTO messages VALUES (1, 1, NULL, 1700000000000, 1700000000000);
         INSERT INTO messages VALUES (2, 1, NULL, 1700000001000, 1700000001000);
         INSERT INTO parts VALUES (1, 1, 'image/jpeg',
           'file:///data/user/0/com.google.android.apps.messaging/files/rcs_attachments/1.jpg', 99, NULL);
         INSERT INTO parts VALUES (2, 2, 'image/jpeg', 'content://mms/part/7', 99,
           '/data/user/0/com.google.android.apps.messaging/cache/telephony_cache/p.bin');",
    );
    let files = [PartFile {
        path: "/D/data/user_de/0/com.android.providers.telephony/app_parts/PART_1700000001500"
            .into(),
        size: 99,
    }];
    let s = read_with_parts(&db, &files);
    let path = |row: i64| {
        s.messages
            .iter()
            .find(|m| m.row == row)
            .and_then(|m| m.attachment.as_ref()?.path.clone())
    };
    assert_eq!(path(1).as_deref(), Some("files/rcs_attachments/1.jpg"));
    assert_eq!(path(2).as_deref(), Some(files[0].path.as_str()));
}

#[test]
fn a_damaged_part_loses_only_itself() {
    // Three files: the second's row id is damaged, the third is kept.
    let db = database(&format!(
        "{STORE}
         INSERT INTO parts VALUES (9007199254740991, 2, NULL, 'image/png', NULL, NULL, 'b.png', NULL, 5, NULL, 0, 0);
         INSERT INTO parts VALUES (40, 2, NULL, 'image/gif', NULL, NULL, 'c.gif', NULL, 6, NULL, 0, 0);"
    ));
    let s = read(&db);
    assert!(s
        .messages
        .iter()
        .any(|m| m.attachment.as_ref().and_then(|a| a.title.as_deref()) == Some("c.gif")));
}

#[test]
fn an_mms_layout_part_is_no_attachment() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO messages VALUES (7, 1, 2, 1700000060000, 0, 100, NULL, NULL, NULL, NULL);
         INSERT INTO parts VALUES (50, 7, '<smil/>', 'application/smil', NULL, NULL, NULL, NULL, 10, NULL, 0, 0);
         INSERT INTO parts VALUES (51, 7, NULL, 'image/jpeg', NULL, NULL, 'p.jpg', NULL, 20, NULL, 0, 0);"
    ));
    let s = read(&db);
    let m: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.sent == s.messages.iter().find(|x| x.row == 7).unwrap().sent)
        .collect();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].kind, MessageKind::Image);
}

#[test]
fn one_number_one_contact_the_named_one() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO participants VALUES (9, '+33600000001', '06 00 00 00 01', NULL, NULL, NULL, -1);"
    ));
    for _ in 0..5 {
        let s = read(&db);
        let ada: Vec<_> = s
            .contacts
            .iter()
            .filter(|c| c.id == "+33600000001")
            .collect();
        assert_eq!(ada.len(), 1);
        assert_eq!(ada[0].name.as_deref(), Some("Ada Lovelace"));
    }
}

#[test]
fn only_a_private_path_is_cut_at_the_package() {
    let package = "com.google.android.apps.messaging";
    assert_eq!(
        relative(
            "/data/user/0/com.google.android.apps.messaging/cache/p.bin",
            package
        ),
        "cache/p.bin"
    );
    assert_eq!(
        relative(
            "/data/data/com.google.android.apps.messaging/files/x.jpg",
            package
        ),
        "files/x.jpg"
    );
    // The shared storage's folder of the application is the phone's path.
    let shared = "/storage/emulated/0/Android/data/com.google.android.apps.messaging/files/x.jpg";
    assert_eq!(relative(shared, package), shared);
}

#[test]
fn a_participant_without_a_number_has_no_phone() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO participants VALUES (12, NULL, NULL, 'Ghost', NULL, NULL, 5);
         INSERT INTO conversation_participants VALUES (6, 1, 12);"
    ));
    let s = read(&db);
    let ghost = s
        .contacts
        .iter()
        .find(|c| c.id == "participant:12")
        .unwrap();
    assert!(ghost.phone.is_none());
}

#[test]
fn a_name_alone_is_not_an_address_book_entry() {
    // Amazon (a service: a name, no contact) is in the group.
    let s = read(&database(&format!(
        "{STORE}
         UPDATE participants SET full_name = 'Amazon' WHERE _id = 4;"
    )));
    let amazon = s.contacts.iter().find(|c| c.id == "Amazon").unwrap();
    assert!(!amazon.address_book);
    assert!(amazon.name.is_none());
    assert_eq!(amazon.push_name.as_deref(), Some("Amazon"));
}
