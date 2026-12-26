use std::sync::Arc;

use super::*;
use crate::messenger::{ChatKind, MessageKind};

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("msgstore.db");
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

/// A direct chat with Ada, and a group: text, an image, a reply, a reaction, a
/// deletion, a group event, a call and its note.
const STORE: &str = "
CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, type INTEGER, raw_string TEXT);
CREATE TABLE jid_map (lid_row_id INTEGER PRIMARY KEY, jid_row_id INTEGER);
CREATE TABLE lid_display_name (lid_row_id INTEGER PRIMARY KEY, display_name TEXT);
CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, hidden INTEGER, subject TEXT, created_timestamp INTEGER,
  archived INTEGER, sort_timestamp INTEGER, unseen_message_count INTEGER);
CREATE TABLE group_participant_user (_id INTEGER PRIMARY KEY, group_jid_row_id INTEGER, user_jid_row_id INTEGER, rank INTEGER);
CREATE TABLE group_past_participant_user (_id INTEGER PRIMARY KEY, group_jid_row_id INTEGER, user_jid_row_id INTEGER);
CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER, key_id TEXT, sender_jid_row_id INTEGER,
  status INTEGER, timestamp INTEGER, message_type INTEGER, text_data TEXT, starred INTEGER);
CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY, file_path TEXT, file_size INTEGER, message_url TEXT,
  media_name TEXT, media_duration INTEGER);
CREATE TABLE message_location (message_row_id INTEGER PRIMARY KEY, latitude REAL, longitude REAL, place_name TEXT, url TEXT);
CREATE TABLE message_vcard (_id INTEGER PRIMARY KEY, message_row_id INTEGER, vcard TEXT);
CREATE TABLE message_text (message_row_id INTEGER PRIMARY KEY, url TEXT, page_title TEXT);
CREATE TABLE message_system (message_row_id INTEGER PRIMARY KEY, action_type INTEGER);
CREATE TABLE message_system_chat_participant (message_row_id INTEGER, user_jid_row_id INTEGER);
CREATE TABLE message_edit_info (message_row_id INTEGER PRIMARY KEY, edited_timestamp INTEGER);
CREATE TABLE message_forwarded (message_row_id INTEGER PRIMARY KEY, forward_score INTEGER);
CREATE TABLE message_poll_option (_id INTEGER PRIMARY KEY, message_row_id INTEGER, option_name TEXT);
CREATE TABLE message_quoted (message_row_id INTEGER PRIMARY KEY, from_me INTEGER, sender_jid_row_id INTEGER, key_id TEXT, text_data TEXT);
CREATE TABLE message_add_on (_id INTEGER PRIMARY KEY, from_me INTEGER, sender_jid_row_id INTEGER, parent_message_row_id INTEGER);
CREATE TABLE message_add_on_reaction (message_add_on_row_id INTEGER PRIMARY KEY, reaction TEXT, sender_timestamp INTEGER);
CREATE TABLE receipt_user (_id INTEGER PRIMARY KEY, message_row_id INTEGER, receipt_user_jid_row_id INTEGER,
  receipt_timestamp INTEGER, read_timestamp INTEGER, played_timestamp INTEGER);
CREATE TABLE call_log (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, from_me INTEGER, call_id TEXT, timestamp INTEGER,
  video_call INTEGER, duration INTEGER, call_result INTEGER, group_jid_row_id INTEGER);
CREATE TABLE message_call_log (message_row_id INTEGER PRIMARY KEY, call_log_row_id INTEGER);
CREATE TABLE message_thumbnail (message_row_id INTEGER PRIMARY KEY, thumbnail BLOB);
INSERT INTO message_thumbnail VALUES (1, X'ffd8ffe0');
INSERT INTO message_thumbnail VALUES (3, X'');
INSERT INTO message_thumbnail VALUES (2, X'ffd8ffe1');
INSERT INTO jid VALUES (1, '33600000001', 's.whatsapp.net', 0, '33600000001@s.whatsapp.net');
INSERT INTO jid VALUES (2, '120363', 'g.us', 1, '120363@g.us');
INSERT INTO jid VALUES (3, '33600000002', 's.whatsapp.net', 0, '33600000002@s.whatsapp.net');
INSERT INTO jid VALUES (4, '999', 'lid', 2, '999@lid');
INSERT INTO jid VALUES (5, '33600000003', 's.whatsapp.net', 0, '33600000003@s.whatsapp.net');
INSERT INTO jid_map VALUES (4, 3);
INSERT INTO chat VALUES (1, 1, 0, NULL, NULL, 0, 1700000100000, 2);
INSERT INTO chat VALUES (2, 2, 0, 'Les amis', 1600000000000, 1, 1700000200000, 0);
INSERT INTO group_participant_user VALUES (1, 2, 4, 1);
INSERT INTO group_past_participant_user VALUES (1, 2, 5);
INSERT INTO message VALUES (1, 1, 0, 'A1', 1, 0, 1700000000000, 0, 'Salut', 0);
INSERT INTO message VALUES (2, 1, 1, 'A2', NULL, 13, 1700000010000, 1, 'la photo', 1);
INSERT INTO message_media VALUES (2, 'Media/WhatsApp Images/IMG-1.jpg', 1234, NULL, NULL, 0);
INSERT INTO message VALUES (3, 1, 0, 'A3', 1, 0, 1700000020000, 0, 'Bien reçu', 0);
INSERT INTO message_quoted VALUES (3, 1, NULL, 'A2', NULL);
INSERT INTO message_add_on VALUES (1, 1, NULL, 3);
INSERT INTO message_add_on_reaction VALUES (1, '👍', 1700000030000);
INSERT INTO message VALUES (4, 2, 0, 'B1', 4, 0, 1700000040000, 0, 'Bonjour le groupe', 0);
INSERT INTO message VALUES (5, 2, 0, 'B2', 4, 0, 1700000050000, 15, NULL, 0);
INSERT INTO message VALUES (6, 2, 0, 'B3', 4, 0, 1700000060000, 7, NULL, 0);
INSERT INTO message_system VALUES (6, 4);
INSERT INTO message_system_chat_participant VALUES (6, 5);
INSERT INTO message VALUES (7, 1, 0, 'C1', 1, 0, 1700000070000, 90, NULL, 0);
INSERT INTO message_call_log VALUES (7, 1);
INSERT INTO call_log VALUES (1, 1, 0, 'CALL1', 1700000070000, 0, 42, 5, 0);
INSERT INTO message VALUES (8, 1, 1, 'A4', NULL, 13, 1700000080000, 0, 'vu', 0);
INSERT INTO message_edit_info VALUES (8, 1700000085000);
INSERT INTO receipt_user VALUES (1, 8, 1, 1700000081000, 1700000082000, NULL);
";

const BOOK: &str = "
CREATE TABLE wa_contacts (_id INTEGER PRIMARY KEY, jid TEXT, display_name TEXT, wa_name TEXT, number TEXT,
  phone_label TEXT, status TEXT, status_timestamp INTEGER);
INSERT INTO wa_contacts VALUES (1, '33600000001@s.whatsapp.net', 'Ada', 'ada l', '+33600000001', 'mobile', 'dispo', 1700000000000);
INSERT INTO wa_contacts VALUES (2, '33600000002@s.whatsapp.net', 'Bob', NULL, '+33600000002', NULL, NULL, NULL);
";

fn store() -> Store {
    read(
        &database(STORE),
        Some(&database(BOOK)),
        (Some("33699999999".into()), Some("123@lid".into())),
    )
}

#[test]
fn reads_chats_and_names() {
    let s = store();
    assert_eq!(s.account.id.as_deref(), Some("33699999999@s.whatsapp.net"));
    let ada = s
        .chats
        .iter()
        .find(|c| c.key.starts_with("33600000001"))
        .unwrap();
    assert_eq!(ada.kind, ChatKind::Direct);
    assert_eq!(ada.name.as_deref(), Some("Ada"));
    assert_eq!(ada.unread, 2);
    assert_eq!(ada.last_message.as_deref(), Some("2023-11-14 22:15:00"));
    let group = s.chats.iter().find(|c| c.key == "120363@g.us").unwrap();
    assert_eq!(group.kind, ChatKind::Group);
    assert_eq!(group.name.as_deref(), Some("Les amis"));
    assert!(group.archived);
    // The hidden identifier is named by the number it stands for.
    let hidden = group.members.iter().find(|m| m.id == "999@lid").unwrap();
    assert_eq!(hidden.name.as_deref(), Some("Bob"));
    assert!(hidden.admin && hidden.active);
    assert!(group.members.iter().any(|m| !m.active));
}

#[test]
fn reads_messages() {
    let s = store();
    let by_id = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    let image = by_id("A2");
    assert!(image.from_me && image.starred);
    assert_eq!(image.kind, MessageKind::Image);
    assert_eq!(image.text.as_deref(), Some("la photo"));
    let a = image.attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some("Media/WhatsApp Images/IMG-1.jpg"));
    assert_eq!(a.size, Some(1234));
    // The miniature the database keeps rides with its message; an empty one
    // is none.
    let first = by_id("A1");
    assert_eq!(
        first.attachment.as_ref().unwrap().thumbnail_data.as_deref(),
        Some(&[0xff, 0xd8, 0xff, 0xe0][..])
    );
    let reply = by_id("A3");
    assert!(reply.attachment.is_none());
    assert_eq!(reply.sender_name.as_deref(), Some("Ada"));
    assert_eq!(reply.quote.as_deref(), Some("me: la photo"));
    assert_eq!(reply.reactions.as_deref(), Some("👍 me"));
    assert_eq!(by_id("B2").kind, MessageKind::Deleted);
    let event = by_id("B3");
    assert_eq!(event.kind, MessageKind::System);
    assert_eq!(event.event, Some(4));
    assert_eq!(
        event.text.as_deref(),
        Some("system event 4: 33600000003@s.whatsapp.net")
    );
    let edited = by_id("A4");
    assert!(edited
        .edits
        .as_deref()
        .unwrap()
        .starts_with("edited 2023-11-14"));
    assert_eq!(
        edited.receipts.as_deref(),
        Some("Ada: read 2023-11-14 22:14:42 UTC")
    );
}

#[test]
fn messages_deleted_from_the_file_come_back_as_deleted_messages_in_their_chat() {
    let mut sql = format!("PRAGMA secure_delete=OFF; {STORE}");
    for i in 100..400 {
        sql.push_str(&format!(
            "INSERT INTO message VALUES ({i}, 1, 0, 'K{i}', 1, 0, {}, 0, 'rendez-vous à {i} heures', 0);",
            1_700_001_000_000i64 + i * 1000
        ));
    }
    // Apart from one another, as when a person clears a few messages.
    sql.push_str("DELETE FROM message WHERE _id IN (104, 108, 112, 116, 120, 124);");
    let s = read(
        &database(&sql),
        Some(&database(BOOK)),
        (Some("33699999999".into()), Some("123@lid".into())),
    );
    let ada = s
        .chats
        .iter()
        .find(|c| c.key.starts_with("33600000001"))
        .unwrap();
    let in_ada = |m: &&Message| m.chat == ada.key;
    let gone: Vec<_> = s
        .messages
        .iter()
        .filter(in_ada)
        .filter(|m| {
            m.text
                .as_deref()
                .is_some_and(|t| t.starts_with("rendez-vous"))
        })
        .filter(|m| m.kind == MessageKind::Deleted)
        .collect();
    assert!(
        gone.iter()
            .any(|m| m.text.as_deref() == Some("rendez-vous à 104 heures")),
        "{:?}",
        gone.iter().map(|m| m.text.clone()).collect::<Vec<_>>()
    );
    // The others are as before, and no deleted message shares a live one's row.
    let live = s
        .messages
        .iter()
        .filter(|m| {
            m.text
                .as_deref()
                .is_some_and(|t| t.starts_with("rendez-vous"))
        })
        .filter(|m| m.kind == MessageKind::Text)
        .count();
    assert_eq!(live, 294);
    assert!(gone.iter().all(|g| s
        .messages
        .iter()
        .filter(|m| m.kind != MessageKind::Deleted)
        .all(|m| m.row != g.row)));
}

#[test]
fn a_call_is_told_once() {
    let s = store();
    let calls: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Call)
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].text.as_deref(),
        Some("call: voice, incoming, 42 s")
    );
    assert_eq!(calls[0].sender_name.as_deref(), Some("Ada"));
    // The message that noted it is not a second line.
    assert!(s.messages.iter().all(|m| m.id.as_deref() != Some("C1")));
}

#[test]
fn people_are_counted() {
    let s = store();
    let ada = s
        .contacts
        .iter()
        .find(|c| c.name.as_deref() == Some("Ada"))
        .unwrap();
    assert!(ada.address_book);
    assert_eq!(ada.push_name.as_deref(), Some("ada l"));
    assert_eq!(ada.chats, 1);
    assert_eq!(ada.about.as_deref(), Some("dispo"));
}

#[test]
fn finds_the_files_around_the_store() {
    let path = "/Dump/data/data/com.whatsapp/databases/msgstore.db";
    assert!(is_message_store(path));
    assert!(!is_message_store(
        "/Dump/data/data/com.other/databases/msgstore.db"
    ));
    assert_eq!(
        media_folders(path),
        [
            "/Dump/data/media/0/Android/media/com.whatsapp/WhatsApp",
            "/Dump/data/media/0/WhatsApp"
        ]
    );
    assert_eq!(
        companion_paths(path).unwrap().1,
        "/Dump/data/data/com.whatsapp/files/me"
    );
}

#[test]
fn the_media_root_is_the_folder_that_exists() {
    let path = "/Dump/data/data/com.whatsapp/databases/msgstore.db";
    let legacy = "/Dump/data/media/0/WhatsApp";
    let scoped = "/Dump/data/media/0/Android/media/com.whatsapp/WhatsApp";
    // Not the iPhone's `Message/` folder: a message's path starts at `Media/`.
    assert_eq!(media_root(path, &|f| f == legacy).as_deref(), Some(legacy));
    assert_eq!(media_root(path, &|f| f == scoped).as_deref(), Some(scoped));
    assert_eq!(media_root(path, &|_| false).as_deref(), Some(legacy));
}

#[test]
fn reads_the_own_number() {
    let bytes = b"\xac\xed\x00\x05sr\x00\x0fcom.whatsapp.Me\x00t\x0233t\x00\x0b33600000001t\x00\x111000000000001@lid";
    let (number, lid) = own_from_me_file(bytes);
    assert_eq!(number.as_deref(), Some("33600000001"));
    assert_eq!(lid.as_deref(), Some("1000000000001@lid"));
}

#[test]
fn damaged_input_never_panics() {
    let good = std::fs::read("/dev/null").unwrap_or_default();
    let _ = own_from_me_file(&good);
    let _ = own_from_me_file(&[0xff; 100]);
    let empty = database("CREATE TABLE message (_id INTEGER PRIMARY KEY);");
    let s = read(&empty, None, (None, None));
    assert!(s.messages.is_empty() && s.chats.is_empty());
}

/// `FORENSICS_WA_ANDROID=<.../com.whatsapp>`: a real extraction's folder.
#[test]
#[ignore]
fn real_msgstore() {
    let dir = std::env::var("FORENSICS_WA_ANDROID").expect("FORENSICS_WA_ANDROID");
    let open = |p: String| {
        let main = std::fs::read(&p).ok()?;
        let wal = std::fs::read(format!("{p}-wal")).ok();
        Database::open(
            Arc::new(crate::datasource::memory::BytesSource::new(main)),
            wal.map(|w| {
                Arc::new(crate::datasource::memory::BytesSource::new(w))
                    as Arc<dyn crate::datasource::DataSource>
            }),
        )
        .ok()
    };
    let db = open(format!("{dir}/databases/msgstore.db")).unwrap();
    let book = open(format!("{dir}/databases/wa.db"));
    let own = own_from_me_file(&std::fs::read(format!("{dir}/files/me")).unwrap_or_default());
    let started = std::time::Instant::now();
    let s = read(&db, book.as_ref(), own);
    eprintln!(
        "account {:?}: {} chats, {} contacts, {} messages in {:?}",
        s.account.id,
        s.chats.len(),
        s.contacts.len(),
        s.messages.len(),
        started.elapsed()
    );
    let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
    for m in &s.messages {
        *kinds.entry(m.kind.code()).or_default() += 1;
    }
    eprintln!("{kinds:?}");
    let named = s.chats.iter().filter(|c| c.name.is_some()).count();
    eprintln!("chats named: {named}/{}", s.chats.len());
    for m in s.messages.iter().filter(|m| m.quote.is_some()).take(2) {
        eprintln!("quote: {:?} / {:?}", m.quote, m.text);
    }
    for m in s.messages.iter().filter(|m| m.reactions.is_some()).take(2) {
        eprintln!("reactions: {:?}", m.reactions);
    }
    for m in s.messages.iter().filter(|m| m.receipts.is_some()).take(1) {
        eprintln!("receipts: {:?}", m.receipts);
    }
    for m in s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Call)
        .take(3)
    {
        eprintln!("call: {:?} {:?}", m.text, m.sender_name);
    }
    for m in s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::System)
        .take(4)
    {
        eprintln!("system: {:?} {:?}", m.event, m.text);
    }
    // The miniatures of the database go through the viewers as the treatment does.
    let registry = crate::viewer::ViewerRegistry::with_defaults();
    let (mut kept, mut decoded) = (0, 0);
    for bytes in s
        .messages
        .iter()
        .filter_map(|m| m.attachment.as_ref()?.thumbnail_data.as_ref())
    {
        kept += 1;
        let source: Arc<dyn crate::datasource::DataSource> =
            Arc::new(crate::datasource::memory::BytesSource::new(bytes.to_vec()));
        if let crate::thumbnail::Outcome::Made(t) =
            crate::thumbnail::make_picture(&registry, &source, "thumbnail.jpg", 240)
        {
            assert!(t.jpeg.starts_with(&[0xff, 0xd8]));
            decoded += 1;
        }
    }
    eprintln!("miniatures: {kept} kept, {decoded} decoded");
    assert!(!s.messages.is_empty());
}

#[test]
fn a_picture_keeps_its_database_miniature_for_when_its_file_is_gone() {
    let s = store();
    let image = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("A2"))
        .unwrap();
    assert_eq!(
        image.attachment.as_ref().unwrap().thumbnail_data.as_deref(),
        Some(&[0xff, 0xd8, 0xff, 0xe1][..])
    );
}

#[test]
fn a_call_note_is_left_out_only_for_a_call_of_its_own_conversation() {
    // A note in the group at the very time of the call with Ada: another
    // conversation's call, so the note stays.
    let db = database(&format!(
        "{STORE}
         INSERT INTO message VALUES (11, 2, 0, 'G1', 4, 0, 1700000070000, 90, NULL, 0);"
    ));
    let s = read(&db, None, (None, None));
    assert!(s.messages.iter().any(|m| m.id.as_deref() == Some("G1")));
}

#[test]
fn a_damaged_call_row_is_skipped_not_a_panic() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO call_log VALUES (9223372036854775807, 1, 1, 'CALLX', 1700009000000, 0, 3, 5, 0);"
    ));
    let s = read(&db, None, (None, None));
    assert!(s.messages.iter().all(|m| m.id.as_deref() != Some("CALLX")));
    assert!(s.messages.iter().any(|m| m.id.as_deref() == Some("CALL1")));
}

#[test]
fn a_call_note_the_log_lacks_is_kept() {
    // A note of a call (type 90) tied to no call of the log, an hour after
    // the only one: the log does not have it, the note is all there is.
    let db = database(&format!(
        "{STORE}
         INSERT INTO message VALUES (9, 1, 0, 'C2', 1, 0, 1700003670000, 90, NULL, 0);
         INSERT INTO message VALUES (10, 1, 0, 'C3', 1, 0, 1700007270000, 90, NULL, 0);
         INSERT INTO message_call_log VALUES (10, 99);"
    ));
    let s = read(&db, None, (None, None));
    let kept: Vec<_> = s
        .messages
        .iter()
        .filter(|m| matches!(m.id.as_deref(), Some("C2" | "C3")))
        .collect();
    assert_eq!(kept.len(), 2);
    assert!(kept.iter().all(|m| m.kind == MessageKind::Call));
    // The note of a call the log has is still not a second line.
    assert!(s.messages.iter().all(|m| m.id.as_deref() != Some("C1")));
}

#[test]
fn the_data_partition_root_is_found_whatever_is_above_it() {
    use crate::messenger::AndroidData;
    let of = |app| {
        let d = AndroidData::of_app(app);
        (d.root, d.user)
    };
    assert_eq!(of("/Dump/data/data/com.whatsapp"), ("/Dump/data", 0));
    assert_eq!(of("/x/data/user/0/com.whatsapp"), ("/x/data", 0));
    // A work profile, a second user.
    assert_eq!(of("/x/data/user/10/com.whatsapp.w4b"), ("/x/data", 10));
    // The partition itself as the volume.
    assert_eq!(of("/data/com.whatsapp"), ("", 0));
    assert_eq!(of("/user/10/com.whatsapp"), ("", 10));
    assert_eq!(
        media_folders("/x/data/user/10/com.whatsapp.w4b/databases/msgstore.db"),
        [
            "/x/data/media/10/Android/media/com.whatsapp.w4b/WhatsApp Business",
            "/x/data/media/10/WhatsApp Business"
        ]
    );
    assert_eq!(
        media_folders("/data/com.whatsapp/databases/msgstore.db"),
        [
            "/media/0/Android/media/com.whatsapp/WhatsApp",
            "/media/0/WhatsApp"
        ]
    );
}

/// `files/me` as Java writes it: `com.whatsapp.Me` and its four strings.
fn me_file(cc: &str, jabber: &str, lid: &str, number: &str) -> Vec<u8> {
    let utf = |s: &str| {
        let mut v = (s.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(s.as_bytes());
        v
    };
    let mut b = vec![0xac, 0xed, 0x00, 0x05, 0x73, 0x72];
    b.extend(utf("com.whatsapp.Me"));
    b.extend([0u8; 8]);
    b.push(0x02);
    b.extend(4u16.to_be_bytes());
    for (i, name) in ["cc", "jabber_id", "lid", "number"].iter().enumerate() {
        b.push(b'L');
        b.extend(utf(name));
        if i == 0 {
            b.push(0x74);
            b.extend(utf("Ljava/lang/String;"));
        } else {
            b.extend([0x71, 0x00, 0x7e, 0x00, 0x01]);
        }
    }
    b.extend([0x78, 0x70]);
    for v in [cc, jabber, lid, number] {
        b.push(0x74);
        b.extend(utf(v));
    }
    b
}

#[test]
fn the_own_number_is_the_objects_field_not_a_guess() {
    // A hidden identifier written without its `@lid`, longer than the number:
    // the heuristic would have taken it for the number.
    let bytes = me_file("33", "33600000001", "100000000000012", "600000001");
    let (number, lid) = own_from_me_file(&bytes);
    assert_eq!(number.as_deref(), Some("33600000001"));
    assert_eq!(lid.as_deref(), Some("100000000000012@lid"));
    // Without `jabber_id`, the country code and the number.
    let bytes = me_file("33", "", "", "600000001");
    assert_eq!(own_from_me_file(&bytes).0.as_deref(), Some("33600000001"));
}

#[test]
fn the_account_says_its_identifiers() {
    let s = store();
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.as_str())
    };
    assert_eq!(fact("jid"), Some("33699999999@s.whatsapp.net"));
    assert_eq!(fact("lid"), Some("123@lid"));
    assert_eq!(fact("thumbnailsLeftOut"), None);
}

#[test]
fn a_call_logged_under_a_hidden_identifier_goes_to_the_numbers_conversation() {
    // Bob's conversation is under his number; the log names him by `999@lid`.
    let db = database(&format!(
        "{STORE}
         INSERT INTO chat VALUES (3, 3, 0, NULL, NULL, 0, 1700000300000, 0);
         INSERT INTO call_log VALUES (2, 4, 1, 'CALL2', 1700000400000, 1, 12, 5, 0);"
    ));
    let s = read(&db, None, (None, None));
    let call = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("CALL2"))
        .unwrap();
    assert_eq!(call.chat, "33600000002@s.whatsapp.net");
    assert!(s.chats.iter().all(|c| c.key != "999@lid"));
}

#[test]
fn a_call_row_beyond_what_the_view_holds_exactly_is_skipped() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO call_log VALUES (4503599627370496, 1, 1, 'CALLY', 1700009000000, 0, 3, 5, 0);"
    ));
    let s = read(&db, None, (None, None));
    assert!(s.messages.iter().all(|m| m.id.as_deref() != Some("CALLY")));
}

#[test]
fn a_path_of_the_phone_is_found_in_the_extraction() {
    let volume_path = |store: &str, d: &str| -> Option<String> {
        crate::messenger::android_store_data(store)?.device_path(d)
    };
    let store = "/Dump/data/data/com.whatsapp/databases/msgstore.db";
    assert_eq!(
        volume_path(store, "/storage/emulated/0/WhatsApp/Media/IMG-1.jpg").as_deref(),
        Some("/Dump/data/media/0/WhatsApp/Media/IMG-1.jpg")
    );
    assert_eq!(
        volume_path(store, "/data/user/0/com.whatsapp/files/x.jpg").as_deref(),
        Some("/Dump/data/data/com.whatsapp/files/x.jpg")
    );
    // A second user's paths, and the shared storage of the store's own user.
    let work = "/Dump/data/user/10/com.whatsapp/databases/msgstore.db";
    assert_eq!(
        volume_path(work, "/data/user/10/com.whatsapp/files/x.jpg").as_deref(),
        Some("/Dump/data/user/10/com.whatsapp/files/x.jpg")
    );
    assert_eq!(
        volume_path(work, "/storage/emulated/10/DCIM/a.jpg").as_deref(),
        Some("/Dump/data/media/10/DCIM/a.jpg")
    );
    assert_eq!(
        volume_path(work, "/sdcard/DCIM/a.jpg").as_deref(),
        Some("/Dump/data/media/10/DCIM/a.jpg")
    );
    assert_eq!(
        volume_path(work, "/data/user_de/10/x/PART_1").as_deref(),
        Some("/Dump/data/user_de/10/x/PART_1")
    );
    assert_eq!(volume_path(store, "/proc/self/x"), None);
}

#[test]
fn a_member_back_in_a_group_is_listed_once() {
    // Bob (999@lid) is a member now and also in the past members.
    let db = database(&format!(
        "{STORE}
         INSERT INTO group_past_participant_user VALUES (2, 2, 4);"
    ));
    let s = read(&db, Some(&database(BOOK)), (None, None));
    let group = s.chats.iter().find(|c| c.key == "120363@g.us").unwrap();
    let bob: Vec<_> = group.members.iter().filter(|m| m.id == "999@lid").collect();
    assert_eq!(bob.len(), 1);
    assert!(bob[0].active);
}

#[test]
fn a_hidden_identifier_counts_with_its_numbers_address_book_entry() {
    // A conversation with Bob under his hidden identifier: his address-book
    // entry (under his number) is the one that counts it, no second Bob.
    let db = database(&format!(
        "{STORE}
         INSERT INTO chat VALUES (3, 4, 0, NULL, NULL, 0, 1700000300000, 0);"
    ));
    let s = read(&db, Some(&database(BOOK)), (None, None));
    let bob = s
        .contacts
        .iter()
        .find(|c| c.id == "33600000002@s.whatsapp.net")
        .unwrap();
    // His conversation and the group he is in.
    assert_eq!(bob.chats, 2);
    assert!(s.contacts.iter().all(|c| c.id != "999@lid"));
}

#[test]
fn only_the_owners_messages_keep_their_receipts() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO receipt_user VALUES (2, 1, 1, 1700000001000, 1700000002000, NULL);"
    ));
    let s = read(&db, Some(&database(BOOK)), (None, None));
    let incoming = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("A1"))
        .unwrap();
    assert!(incoming.receipts.is_none());
    let sent = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("A4"))
        .unwrap();
    assert!(sent.receipts.is_some());
}

#[test]
fn each_miniature_is_made_again_as_it_is_read() {
    let mut seen = 0;
    let mut reduce = |raw: &[u8]| {
        seen += 1;
        // The first kept as a smaller one, the other dropped.
        (raw == [0xff, 0xd8, 0xff, 0xe0]).then(|| std::sync::Arc::from(vec![1u8, 2]))
    };
    // The picture's file is not in the extraction: its miniature is made too.
    let s = read_with(&database(STORE), None, (None, None), &mut reduce, &|_| {
        false
    });
    assert_eq!(seen, 2);
    let with: Vec<_> = s
        .messages
        .iter()
        .filter_map(|m| m.attachment.as_ref()?.thumbnail_data.as_deref())
        .collect();
    assert_eq!(with, [&[1u8, 2][..]]);
}

#[test]
fn a_databases_folder_written_otherwise_is_still_the_stores() {
    let path = "/host/data/data/com.whatsapp/Databases/msgstore.db";
    assert!(is_message_store(path));
    assert_eq!(
        companion_paths(path).unwrap().0,
        "/host/data/data/com.whatsapp/Databases/wa.db"
    );
    assert_eq!(media_folders(path).len(), 2);
}

#[test]
fn a_backup_on_the_shared_storage_is_not_the_applications_store() {
    assert!(!is_message_store(
        "/Dump/data/media/0/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db"
    ));
    assert!(is_message_store(
        "/Dump/data/data/com.whatsapp.w4b/databases/msgstore.db"
    ));
}

#[test]
fn an_extraction_laid_out_by_user_keeps_its_layout() {
    use crate::messenger::AndroidData;
    let d = AndroidData::of_app("/ext/data/user/0/com.whatsapp");
    assert_eq!(
        d.device_path("/data/user/0/com.whatsapp/files/x.jpg")
            .as_deref(),
        Some("/ext/data/user/0/com.whatsapp/files/x.jpg")
    );
    assert_eq!(
        d.device_path("/data/data/com.whatsapp/files/x.jpg")
            .as_deref(),
        Some("/ext/data/user/0/com.whatsapp/files/x.jpg")
    );
    assert_eq!(d.apps(), "/ext/data/user/0");
}

#[test]
fn a_picture_whose_file_is_there_keeps_no_miniature() {
    let mut seen = 0;
    let mut reduce = |raw: &[u8]| {
        seen += 1;
        Some(std::sync::Arc::from(raw))
    };
    let s = read_with(&database(STORE), None, (None, None), &mut reduce, &|path| {
        path == "Media/WhatsApp Images/IMG-1.jpg"
    });
    // Only the text message's (nothing else draws it) is made.
    assert_eq!(seen, 1);
    let image = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("A2"))
        .unwrap();
    assert!(image.attachment.as_ref().unwrap().thumbnail_data.is_none());
}

#[test]
fn an_older_store_is_said_unread_not_read_empty() {
    assert!(check_layout(&database(STORE)).is_ok());
    let old = database(
        "CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_remote_jid TEXT, data TEXT);
         CREATE TABLE chat_list (_id INTEGER PRIMARY KEY, key_remote_jid TEXT);",
    );
    assert!(check_layout(&old).unwrap_err().contains("ancien format"));
}

#[test]
fn a_vcards_name_is_read_whatever_its_parameters() {
    assert_eq!(
        vcard_name("BEGIN:VCARD\nFN:Ada\nEND:VCARD").as_deref(),
        Some("Ada")
    );
    assert_eq!(
        vcard_name("BEGIN:VCARD\nFN;CHARSET=UTF-8:Éloïse\n").as_deref(),
        Some("Éloïse")
    );
    assert_eq!(
        vcard_name("FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:=C3=89lo=C3=AFse\n").as_deref(),
        Some("Éloïse")
    );
    assert_eq!(vcard_name("N:Lovelace;Ada\n"), None);
}

#[test]
fn the_nearest_layout_marker_tells_the_partition() {
    use crate::messenger::AndroidData;
    let d = AndroidData::of_app("/Exports/data/data/phoneA/data/user/10/com.whatsapp");
    assert_eq!(
        (d.root, d.user, d.by_user),
        ("/Exports/data/data/phoneA/data", 10, true)
    );
    let d = AndroidData::of_app("/x/user/3/Dump/data/data/com.whatsapp");
    assert_eq!(
        (d.root, d.user, d.by_user),
        ("/x/user/3/Dump/data", 0, false)
    );
}

/// A store caught in the middle of the move to the 2022 layout (WhatsApp 2.20): the new tables hold the
/// chats and the files, the messages are still in `messages` (`media_wa_type` declared as text).
#[test]
fn a_store_still_holding_its_messages_in_the_old_table_is_read() {
    let db = database(
        "CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, type INTEGER, raw_string TEXT);
         CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, hidden INTEGER, subject TEXT, created_timestamp INTEGER,
           archived INTEGER, sort_timestamp INTEGER, unseen_message_count INTEGER);
         CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER, key_id TEXT, sender_jid_row_id INTEGER,
           status INTEGER, timestamp INTEGER, message_type INTEGER, text_data TEXT, starred INTEGER);
         CREATE TABLE message_media (message_row_id INTEGER PRIMARY KEY, file_path TEXT, file_size INTEGER, message_url TEXT,
           media_name TEXT, media_duration INTEGER);
         CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_remote_jid TEXT, key_from_me INTEGER, key_id TEXT, status INTEGER,
           data TEXT, timestamp INTEGER, media_wa_type TEXT, media_caption TEXT, latitude REAL, longitude REAL,
           remote_resource TEXT, starred INTEGER);
         INSERT INTO jid VALUES (1, '33600000001', 's.whatsapp.net', 0, '33600000001@s.whatsapp.net');
         INSERT INTO jid VALUES (2, '120363', 'g.us', 1, '120363@g.us');
         INSERT INTO chat VALUES (1, 1, 0, NULL, NULL, 0, 1700000100000, 0);
         INSERT INTO chat VALUES (2, 2, 0, 'Group', NULL, 0, 1700000100000, 0);
         INSERT INTO message_media VALUES (2, 'Media/WhatsApp Images/IMG-1.jpg', 10, 'https://example.org/a.enc', NULL, 0);
         INSERT INTO messages VALUES (-1, '-1', 0, '-1', -1, NULL, 0, '-1', NULL, 0.0, 0.0, NULL, NULL);
         INSERT INTO messages VALUES (1, '33600000001@s.whatsapp.net', 1, 'K1', 13, 'Hello there', 1700000000000, '0', NULL, 0.0, 0.0, '', 0);
         INSERT INTO messages VALUES (2, '33600000001@s.whatsapp.net', 0, 'K2', 0, NULL, 1700000010000, '1', NULL, 0.0, 0.0, '', 0);
         INSERT INTO messages VALUES (3, '33600000001@s.whatsapp.net', 1, 'K3', 13, NULL, 1700000020000, '16', 'Here I am', 35.5, -78.25, '', 0);
         INSERT INTO messages VALUES (4, '120363@g.us', 0, 'K4', 0, 'Hi all', 1700000030000, '0', NULL, 0.0, 0.0, '33600000009@s.whatsapp.net', 0);
         INSERT INTO messages VALUES (5, 'status@broadcast', 0, 'S1', 0, NULL, 1700000040000, '1', NULL, 0.0, 0.0, '', 0);",
    );
    assert!(check_layout(&db).is_ok());
    let s = read(&db, None, (None, None));
    // The notice of no conversation and the status update (no chat of its own) are left out.
    assert_eq!(s.messages.len(), 4);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(by("K1").from_me);
    assert_eq!(by("K1").text.as_deref(), Some("Hello there"));
    assert_eq!(by("K1").sent.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(by("K2").kind, MessageKind::Image);
    assert_eq!(
        by("K2").attachment.as_ref().unwrap().path.as_deref(),
        Some("Media/WhatsApp Images/IMG-1.jpg")
    );
    // A place: its coordinates and its caption.
    assert_eq!(by("K3").kind, MessageKind::Location);
    assert_eq!(by("K3").text.as_deref(), Some("Here I am"));
    let place = by("K3").attachment.as_ref().unwrap();
    assert_eq!(
        (place.latitude, place.longitude),
        (Some(35.5), Some(-78.25))
    );
    // A group's message names who wrote it.
    assert_eq!(
        by("K4").sender.as_deref(),
        Some("33600000009@s.whatsapp.net")
    );
    // A store whose `message` table has rows is read from it alone.
    let both = database(
        "CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, type INTEGER, raw_string TEXT);
         CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER);
         CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER, key_id TEXT, timestamp INTEGER, message_type INTEGER, text_data TEXT);
         CREATE TABLE messages (_id INTEGER PRIMARY KEY, key_remote_jid TEXT, key_from_me INTEGER, key_id TEXT, data TEXT, timestamp INTEGER, media_wa_type TEXT);
         INSERT INTO jid VALUES (1, '1', 's.whatsapp.net', 0, '1@s.whatsapp.net');
         INSERT INTO chat VALUES (1, 1);
         INSERT INTO message VALUES (1, 1, 1, 'N1', 1700000000000, 0, 'new');
         INSERT INTO messages VALUES (1, '1@s.whatsapp.net', 1, 'O1', 'old', 1700000000000, '0');",
    );
    let s = read(&both, None, (None, None));
    assert_eq!(s.messages.len(), 1);
    assert_eq!(s.messages[0].text.as_deref(), Some("new"));
}
