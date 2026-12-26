use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;

fn open(path: &str) -> Option<Database> {
    Database::open(Arc::new(BytesSource::new(std::fs::read(path).ok()?)), None).ok()
}

/// A real iPhone (`FORENSICS_IPHONE_LIBRARY`: its `mobile/Library` folder).
#[test]
#[ignore]
fn real_iphone_messages() {
    let Ok(dir) = std::env::var("FORENSICS_IPHONE_LIBRARY") else {
        return;
    };
    let t = std::time::Instant::now();
    let s = read_with_calls(
        &open(&format!("{dir}/SMS/sms.db")).unwrap(),
        open(&format!("{dir}/AddressBook/AddressBook.sqlitedb")).as_ref(),
        open(&format!("{dir}/AddressBook/AddressBookImages.sqlitedb")).as_ref(),
        open(&format!("{dir}/CallHistoryDB/CallHistory.storedata")).as_ref(),
    );
    eprintln!(
        "{} chats, {} contacts, {} messages, {} pictures in {:?}; account {:?} {:?}",
        s.chats.len(),
        s.contacts.len(),
        s.messages.len(),
        s.pictures.len(),
        t.elapsed(),
        s.account.id,
        s.account.facts
    );
    let mut kinds: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
    for m in &s.messages {
        let e = kinds.entry(m.kind.code()).or_default();
        e.0 += 1;
        if m.text.is_none() {
            e.1 += 1;
        }
    }
    eprintln!("KINDS {kinds:?}");
    eprintln!(
        "quotes {}, reactions {}, edits {}, receipts {}, forwarded {}, with a file {}",
        s.messages.iter().filter(|m| m.quote.is_some()).count(),
        s.messages.iter().filter(|m| m.reactions.is_some()).count(),
        s.messages.iter().filter(|m| m.edits.is_some()).count(),
        s.messages.iter().filter(|m| m.receipts.is_some()).count(),
        s.messages.iter().filter(|m| m.forwarded.is_some()).count(),
        s.messages
            .iter()
            .filter(|m| m.attachment.as_ref().is_some_and(|a| a.path.is_some()))
            .count()
    );
    let mut seen = std::collections::HashSet::new();
    for m in s.messages.iter().filter(|m| {
        matches!(
            m.kind,
            MessageKind::System | MessageKind::Other(_) | MessageKind::Deleted | MessageKind::Link
        )
    }) {
        let t = m.text.clone().unwrap_or_default();
        if seen.insert(format!(
            "{}:{}",
            m.kind.code(),
            t.split(':').next().unwrap_or("")
        )) {
            eprintln!(
                "S {} {}",
                m.kind.code(),
                t.chars().take(110).collect::<String>()
            );
        }
    }
    for m in s
        .messages
        .iter()
        .filter(|m| m.reactions.is_some() || m.quote.is_some() || m.edits.is_some())
        .take(8)
    {
        eprintln!(
            "R {:?} | q {:?} | r {:?} | e {:?}",
            m.text
                .as_deref()
                .map(|t| t.chars().take(40).collect::<String>()),
            m.quote,
            m.reactions,
            m.edits
                .as_deref()
                .map(|e| e.chars().take(80).collect::<String>())
        );
    }
    for c in s.chats.iter().take(6) {
        eprintln!(
            "C {:?} {:?} {} members last {:?}",
            c.kind,
            c.name,
            c.members.len(),
            c.last_message
        );
    }
}

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

/// The typedstream of an `NSAttributedString` holding `text`.
fn styled(text: &str) -> Vec<u8> {
    let mut out = b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+".to_vec();
    let n = text.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        out.push(0x81);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    }
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(b"\x86\x84\x02iI\x01\x03\x92\x84\x84\x84");
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

#[test]
fn the_plain_text_of_a_typedstream_is_read_whatever_its_length() {
    assert_eq!(
        typedstream_text(&styled("Bonjour")).as_deref(),
        Some("Bonjour")
    );
    let long = "é".repeat(200);
    assert_eq!(
        typedstream_text(&styled(&long)).as_deref(),
        Some(long.as_str())
    );
    // An attachment is an object, not a word.
    assert_eq!(typedstream_text(&styled("\u{fffc}")), None);
    assert_eq!(
        typedstream_text(&styled("\u{fffc} voilà")).as_deref(),
        Some("voilà")
    );
    // Damaged: a length that runs past the end reads to it; nothing panics.
    let mut cut = styled("Bonjour tout le monde");
    cut.truncate(cut.len() - 20);
    let _ = typedstream_text(&cut);
    assert_eq!(typedstream_text(b"no string here"), None);
}

#[test]
fn conversations_tapbacks_replies_edits_and_files_are_read() {
    // An edit: the earlier text, dated; an unsent message.
    let mut edit = plist::Dictionary::new();
    let mut version = plist::Dictionary::new();
    version.insert("t".into(), plist::Value::Data(styled("avant")));
    version.insert("d".into(), plist::Value::Real(800_000_050.0));
    let mut parts = plist::Dictionary::new();
    parts.insert(
        "0".into(),
        plist::Value::Array(vec![plist::Value::Dictionary(version)]),
    );
    edit.insert("ec".into(), plist::Value::Dictionary(parts));
    let mut edited = Vec::new();
    plist::Value::Dictionary(edit)
        .to_writer_binary(&mut edited)
        .unwrap();
    let mut unsent = plist::Dictionary::new();
    unsent.insert(
        "rp".into(),
        plist::Value::Array(vec![plist::Value::Integer(0.into())]),
    );
    let mut gone = Vec::new();
    plist::Value::Dictionary(unsent)
        .to_writer_binary(&mut gone)
        .unwrap();
    let (edited, gone, body) = (hex(&edited), hex(&gone), hex(&styled("corps en style")));
    let sql = format!(
        "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, country TEXT, service TEXT);
         CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, style INTEGER, chat_identifier TEXT, service_name TEXT, account_login TEXT, display_name TEXT, last_addressed_handle TEXT, is_archived INTEGER, is_filtered INTEGER);
         CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
         CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER, message_date INTEGER);
         CREATE TABLE chat_recoverable_message_join (chat_id INTEGER, message_id INTEGER, delete_date INTEGER);
         CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, mime_type TEXT, uti TEXT, transfer_name TEXT, total_bytes INTEGER, is_sticker INTEGER, hide_attachment INTEGER);
         CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
         CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, attributedBody BLOB, handle_id INTEGER, date INTEGER, date_read INTEGER, date_delivered INTEGER, date_edited INTEGER, is_from_me INTEGER, is_forward INTEGER, item_type INTEGER, group_action_type INTEGER, group_title TEXT, other_handle INTEGER, associated_message_guid TEXT, associated_message_type INTEGER, associated_message_emoji TEXT, balloon_bundle_id TEXT, thread_originator_guid TEXT, subject TEXT, message_summary_info BLOB);
         INSERT INTO handle VALUES (1, '+33600000001', 'fr', 'iMessage');
         INSERT INTO handle VALUES (2, 'bob@example.org', NULL, 'iMessage');
         INSERT INTO chat VALUES (1, 'iMessage;-;+33600000001', 45, '+33600000001', 'iMessage', 'P:+33700000000', NULL, '+33700000000', 0, 0);
         INSERT INTO chat VALUES (2, 'iMessage;+;chat1', 43, 'chat1', 'iMessage', 'P:+33700000000', 'Les amis', '+33700000000', 1, 0);
         INSERT INTO chat_handle_join VALUES (1, 1);
         INSERT INTO chat_handle_join VALUES (2, 1);
         INSERT INTO chat_handle_join VALUES (2, 2);
         INSERT INTO attachment VALUES (1, '~/Library/SMS/Attachments/ab/11/G1/photo.heic', 'image/heic', 'public.heic', 'photo.heic', 5000, 0, 0);
         INSERT INTO attachment VALUES (2, '~/Library/SMS/Attachments/ab/11/G2/clip.mov', 'video/quicktime', 'com.apple.quicktime-movie', 'clip.mov', 9000, 0, 0);
         INSERT INTO attachment VALUES (3, '~/Library/SMS/Attachments/ab/11/G3/x.pluginPayloadAttachment', NULL, NULL, NULL, 10, 0, 0);
         INSERT INTO message VALUES (1, 'G-1', 'Salut', NULL, 1, 800000000000000000, 800000100000000000, 0, 0, 0, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO message VALUES (2, 'G-2', NULL, X'{body}', 0, 800000200000000000, 800000300000000000, 800000250000000000, 0, 1, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL, 'G-1', NULL, NULL);
         INSERT INTO message VALUES (3, 'G-3', 'Aimé', NULL, 1, 800000400000000000, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 'p:0/G-2', 2000, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO message VALUES (4, 'G-4', 'Rire', NULL, 2, 800000410000000000, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 'p:0/G-2', 2003, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO message VALUES (5, 'G-5', 'Retiré', NULL, 2, 800000420000000000, 0, 0, 0, 0, 0, 0, 0, NULL, 0, 'p:0/G-2', 3003, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO message VALUES (6, 'G-6', 'deux photos', NULL, 0, 800000500000000000, 0, 0, 0, 1, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, 'Objet', NULL);
         INSERT INTO message VALUES (7, 'G-7', NULL, NULL, 1, 800000600000000000, 0, 0, 0, 0, 0, 2, 0, 'Nouveau nom', 0, NULL, 0, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO message VALUES (8, 'G-8', 'corrigé', NULL, 0, 800000700000000000, 0, 0, 800000710000000000, 1, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, X'{edited}');
         INSERT INTO message VALUES (9, 'G-9', NULL, NULL, 1, 800000800000000000, 0, 0, 0, 0, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, X'{gone}');
         INSERT INTO message VALUES (10, 'G-10', 'effacé mais là', NULL, 1, 800000900000000000, 0, 0, 0, 0, 1, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO message VALUES (11, 'G-11', 'https://example.org', NULL, 2, 800001000000000000, 0, 0, 0, 0, 0, 0, 0, NULL, 0, NULL, 0, NULL, 'com.apple.messages.URLBalloonProvider', NULL, NULL, NULL);
         INSERT INTO message VALUES (12, 'G-12', 'orphelin', NULL, 1, 800001100000000000, 0, 0, 0, 0, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO message VALUES (14, 'G-14', 'sans conversation', NULL, 2, 800001300000000000, 0, 0, 0, 0, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO message VALUES (13, 'G-13', NULL, NULL, 1, 800001200000000000, 0, 0, 0, 0, 0, 1, 0, NULL, 2, NULL, 0, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO chat_message_join VALUES (1, 1, 0);
         INSERT INTO chat_message_join VALUES (1, 2, 0);
         INSERT INTO chat_message_join VALUES (1, 3, 0);
         INSERT INTO chat_message_join VALUES (1, 4, 0);
         INSERT INTO chat_message_join VALUES (1, 5, 0);
         INSERT INTO chat_message_join VALUES (2, 6, 0);
         INSERT INTO chat_message_join VALUES (2, 7, 0);
         INSERT INTO chat_message_join VALUES (2, 8, 0);
         INSERT INTO chat_message_join VALUES (2, 9, 0);
         INSERT INTO chat_message_join VALUES (2, 11, 0);
         INSERT INTO chat_message_join VALUES (2, 13, 0);
         INSERT INTO chat_recoverable_message_join VALUES (2, 10, 0);
         INSERT INTO message_attachment_join VALUES (6, 1);
         INSERT INTO message_attachment_join VALUES (6, 2);
         INSERT INTO message_attachment_join VALUES (6, 3);"
    );
    let book = database(
        "CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Last TEXT, Organization TEXT);
         CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, value TEXT);
         INSERT INTO ABPerson VALUES (1, 'Ada', 'Lovelace', NULL);
         INSERT INTO ABPerson VALUES (2, 'Bob', NULL, NULL);
         INSERT INTO ABMultiValue VALUES (1, 1, 3, '06 00 00 00 01');
         INSERT INTO ABMultiValue VALUES (2, 2, 4, 'Bob@Example.org');",
    );
    let images = database(
        "CREATE TABLE ABFullSizeImage (record_id INTEGER, format INTEGER, data BLOB);
         CREATE TABLE ABThumbnailImage (record_id INTEGER, format INTEGER, data BLOB);
         INSERT INTO ABFullSizeImage VALUES (1, 0, X'FFD8FFE0');
         INSERT INTO ABThumbnailImage VALUES (2, 0, X'00112233');",
    );
    let s = read(&database(&sql), Some(&book), Some(&images));

    // The account: the number the conversations were addressed to.
    assert_eq!(s.account.id.as_deref(), Some("+33700000000"));
    // Conversations: a direct one takes the address book's name, a group its own.
    let names: Vec<(&str, Option<&str>, ChatKind)> = s
        .chats
        .iter()
        .map(|c| (c.key.as_str(), c.name.as_deref(), c.kind))
        .collect();
    assert_eq!(
        names,
        [
            (
                "iMessage;-;+33600000001",
                Some("Ada Lovelace"),
                ChatKind::Direct
            ),
            ("iMessage;+;chat1", Some("Les amis"), ChatKind::Group),
            // A message no conversation holds, nor one of its number, is kept in one of its own.
            (
                "unassigned",
                Some("(deleted messages of no conversation)"),
                ChatKind::Other(-1)
            )
        ]
    );
    assert!(s.chats[1].archived);
    assert_eq!(
        s.chats[1]
            .members
            .iter()
            .map(|m| m.name.clone())
            .collect::<Vec<_>>(),
        [Some("Ada Lovelace".into()), Some("Bob".into())]
    );
    let by = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    // Tapbacks are no messages: a reaction of the one they name (added, removed).
    assert!(s.messages.iter().all(|m| ![3, 4, 5].contains(&m.row)));
    assert_eq!(by(2).reactions.as_deref(), Some("❤️ Ada Lovelace"));
    // The styled text is read, the receipts say delivered and read, a reply quotes.
    assert_eq!(by(2).text.as_deref(), Some("corps en style"));
    assert_eq!(by(2).quote.as_deref(), Some("Ada Lovelace: Salut"));
    assert!(by(2).receipts.as_deref().unwrap().contains("delivered"));
    assert!(by(1)
        .receipts
        .as_deref()
        .unwrap()
        .starts_with("read on this phone"));
    assert_eq!(by(2).sent.as_deref(), Some("2026-05-09 06:16:40"));
    // Two files: the first with the message, the other as a message of its own;
    // the payload of an app is no file. The subject leads the text.
    assert_eq!(
        (by(6).kind, by(6).text.as_deref()),
        (MessageKind::Image, Some("Objet\n\ndeux photos"))
    );
    assert_eq!(
        by(6).attachment.as_ref().unwrap().path.as_deref(),
        Some("Attachments/ab/11/G1/photo.heic")
    );
    let extra: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.row > EXTRA_ATTACHMENT_ROW)
        .collect();
    assert_eq!(extra.len(), 1);
    assert_eq!(
        (
            extra[0].kind,
            extra[0].attachment.as_ref().unwrap().title.as_deref()
        ),
        (MessageKind::Video, Some("clip.mov"))
    );
    // A group event says what happened.
    assert_eq!(
        (by(7).kind, by(7).text.as_deref()),
        (MessageKind::System, Some("group name changed: Nouveau nom"))
    );
    assert_eq!(
        by(13).text.as_deref(),
        Some("member added: Bob (by Ada Lovelace)")
    );
    // An edit keeps its earlier text, with its date.
    assert_eq!(
        by(8).edits.as_deref(),
        Some("2026-05-09 06:14:10 UTC: avant")
    );
    // An unsent message and a recently deleted one are deleted, the latter with its words.
    assert_eq!(by(9).kind, MessageKind::Deleted);
    assert_eq!(
        (by(10).kind, by(10).text.as_deref()),
        (MessageKind::Deleted, Some("effacé mais là"))
    );
    // A link's preview is a link.
    assert_eq!(by(11).kind, MessageKind::Link);
    // A message taken out of its conversation is deleted: in the two-person
    // conversation of its number, else in the unassigned one.
    assert_eq!(
        (by(12).chat.as_str(), by(12).kind, by(12).text.as_deref()),
        (
            "iMessage;-;+33600000001",
            MessageKind::Deleted,
            Some("orphelin")
        )
    );
    assert_eq!(
        (by(14).chat.as_str(), by(14).kind),
        ("unassigned", MessageKind::Deleted)
    );
    // The people, named by number or by address, with the pictures that are pictures.
    let people: Vec<(&str, Option<&str>)> = s
        .contacts
        .iter()
        .map(|c| (c.id.as_str(), c.name.as_deref()))
        .collect();
    assert_eq!(
        people,
        [
            ("+33600000001", Some("Ada Lovelace")),
            ("bob@example.org", Some("Bob"))
        ]
    );
    assert_eq!(s.pictures.len(), 1);
    assert_eq!(s.pictures[0].key, "+33600000001");
    // The last message of each conversation (Ada's: the one taken out of it).
    assert_eq!(
        s.chats[0].last_message.as_deref(),
        Some("2026-05-09 06:31:40")
    );
}

#[test]
fn messages_deleted_from_the_file_come_back_as_deleted_messages_in_their_chat() {
    let mut sql = String::from(
        "PRAGMA secure_delete=OFF;
         CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, country TEXT, service TEXT);
         CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, style INTEGER, chat_identifier TEXT, service_name TEXT, account_login TEXT, display_name TEXT, last_addressed_handle TEXT, is_archived INTEGER, is_filtered INTEGER);
         CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
         CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER, message_date INTEGER);
         CREATE TABLE chat_recoverable_message_join (chat_id INTEGER, message_id INTEGER, delete_date INTEGER);
         CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, mime_type TEXT, uti TEXT, transfer_name TEXT, total_bytes INTEGER, is_sticker INTEGER, hide_attachment INTEGER);
         CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
         CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, attributedBody BLOB, handle_id INTEGER, date INTEGER, date_read INTEGER, date_delivered INTEGER, date_edited INTEGER, is_from_me INTEGER, is_forward INTEGER, item_type INTEGER, group_action_type INTEGER, group_title TEXT, other_handle INTEGER, associated_message_guid TEXT, associated_message_type INTEGER, associated_message_emoji TEXT, balloon_bundle_id TEXT, thread_originator_guid TEXT, subject TEXT, message_summary_info BLOB);
         INSERT INTO handle VALUES (1, '+33600000001', 'fr', 'iMessage');
         INSERT INTO chat VALUES (7, 'iMessage;-;+33600000001', 45, '+33600000001', 'iMessage', 'P:+33700000000', NULL, '+33700000000', 0, 0);
         INSERT INTO chat_handle_join VALUES (7, 1);",
    );
    for i in 1..=300 {
        sql.push_str(&format!(
            "INSERT INTO message VALUES ({i}, 'G-{i}', 'rendez-vous à {i} heures', NULL, 1, {}, 0, 0, 0, 0, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL);
             INSERT INTO chat_message_join VALUES (7, {i}, {});",
            800_000_000_000_000_000i64 + i as i64 * 1_000_000_000,
            800_000_000_000_000_000i64 + i as i64 * 1_000_000_000,
        ));
    }
    // (The conversation is the seventh: a join's first value that is 0 or 1 is
    // stored in no byte at all, so a lost one cannot be told from NULL.)
    // What the phone's own delete leaves: the message and its join, gone from the
    // tables, still in the file.
    sql.push_str(
        "DELETE FROM message WHERE ROWID IN (4, 8, 12, 16, 20, 24);
         DELETE FROM chat_message_join WHERE message_id IN (4, 8, 12, 16, 20, 24);",
    );
    let store = read_with_calls(&database(&sql), None, None, None);
    let live: Vec<_> = store
        .messages
        .iter()
        .filter(|m| m.kind != MessageKind::Deleted)
        .collect();
    assert_eq!(live.len(), 294);
    let gone: Vec<_> = store
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .collect();
    let said = |m: &&Message| m.text.clone().unwrap_or_default();
    assert!(
        gone.iter().any(|m| said(m) == "rendez-vous à 4 heures"),
        "{:?}",
        gone.iter().map(said).collect::<Vec<_>>()
    );
    // Each is in the conversation its own join said, not in the unassigned one,
    // and none shares the row of a live message.
    let four = gone
        .iter()
        .find(|m| said(m) == "rendez-vous à 4 heures")
        .unwrap();
    assert_eq!(four.chat, store.chats[0].key);
    assert!(live.iter().all(|m| m.row != four.row));
}

#[test]
fn a_damaged_store_never_panics() {
    // Nothing of the tables: nothing.
    let empty = read(&database("CREATE TABLE t (a);"), None, None);
    assert!(empty.chats.is_empty() && empty.messages.is_empty());
    // Whatever the bytes of a styled text or a summary, the readers answer or say nothing.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..2000 {
        let len = (seed % 300) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let _ = typedstream_text(&bytes);
        let _ = summary(&bytes);
    }
    let mut cut = styled("Bonjour");
    for n in 0..cut.len() {
        let _ = typedstream_text(&cut[..n]);
    }
    cut.clear();
}

#[test]
fn paths_with_letters_that_change_size_when_lowered_are_cut_in_the_right_place() {
    // `İ` is two bytes and three once lowered: only ASCII is lowered, so the
    // offset found is the path's own and nothing panics or shifts.
    assert_eq!(
        attachment_path("/var/mobile/İİİ/Library/SMS/Attachments/ab/G/photo.jpg"),
        "Attachments/ab/G/photo.jpg"
    );
    assert_eq!(
        attachment_path("~/Library/SMS/Attachments/x.jpg"),
        "Attachments/x.jpg"
    );
    assert_eq!(
        library_of("/İİ/private/var/mobile/Library/SMS/sms.db"),
        Some("/İİ/private/var/mobile/Library")
    );
    assert_eq!(library_of("/nothing/here/sms.db"), None);
}

#[test]
fn a_tapback_that_is_not_an_emoji_is_still_a_reaction_and_a_corrupt_row_cannot_overflow() {
    assert_eq!(tapback_emoji(2007, None).as_deref(), Some("[sticker]"));
    assert_eq!(tapback_emoji(2006, None).as_deref(), Some("[reaction]"));
    assert_eq!(tapback_emoji(2006, Some("🎉")).as_deref(), Some("🎉"));
    assert_eq!(tapback_emoji(2999, None), None);
    // Two attachments after the first, on a message whose row is enormous.
    let sql = "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
         CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, style INTEGER, chat_identifier TEXT);
         CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
         CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, mime_type TEXT, transfer_name TEXT);
         CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
         CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, date INTEGER, is_from_me INTEGER);
         INSERT INTO chat VALUES (1, 'SMS;-;1', 45, '1');
         INSERT INTO message VALUES (9223372036854775000, 'G', 'x', 800000000000000000, 1);
         INSERT INTO chat_message_join VALUES (1, 9223372036854775000);
         INSERT INTO attachment VALUES (5, '~/Library/SMS/Attachments/a/1.jpg', 'image/jpeg', '1.jpg');
         INSERT INTO attachment VALUES (6, '~/Library/SMS/Attachments/a/2.jpg', 'image/jpeg', '2.jpg');
         INSERT INTO attachment VALUES (7, '~/Library/SMS/Attachments/a/3.jpg', 'image/jpeg', '3.jpg');
         INSERT INTO message_attachment_join VALUES (9223372036854775000, 5);
         INSERT INTO message_attachment_join VALUES (9223372036854775000, 6);
         INSERT INTO message_attachment_join VALUES (9223372036854775000, 7);";
    let s = read(&database(sql), None, None);
    let rows: Vec<i64> = s.messages.iter().map(|m| m.row).collect();
    assert_eq!(
        rows,
        [
            9223372036854775000,
            EXTRA_ATTACHMENT_ROW + 6,
            EXTRA_ATTACHMENT_ROW + 7
        ]
    );
}

#[test]
fn a_member_added_is_not_a_changed_number_when_the_columns_say_nothing() {
    // `other_handle` NULL and `handle_id` NULL are not the same person.
    let sql = "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
         CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, style INTEGER, chat_identifier TEXT);
         CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
         CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, date INTEGER, is_from_me INTEGER, item_type INTEGER, group_action_type INTEGER);
         INSERT INTO chat VALUES (1, 'iMessage;+;c', 43, 'c');
         INSERT INTO message VALUES (1, 'G', NULL, 800000000000000000, 0, 1, 0);
         INSERT INTO chat_message_join VALUES (1, 1);";
    let s = read(&database(sql), None, None);
    assert_eq!(s.messages[0].text.as_deref(), Some("member added: ?"));
}

#[test]
fn the_call_history_adds_the_calls_to_the_conversation_with_the_same_number() {
    let sql = "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
         CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, style INTEGER, chat_identifier TEXT);
         CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
         CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, date INTEGER, is_from_me INTEGER);
         INSERT INTO chat VALUES (1, 'iMessage;-;+33600000001', 45, '+33600000001');
         INSERT INTO message VALUES (1, 'G', 'salut', 800000000000000000, 0);
         INSERT INTO chat_message_join VALUES (1, 1);";
    let calls = database(
        "CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, ZANSWERED INTEGER, ZCALLTYPE INTEGER, ZORIGINATED INTEGER, ZDATE REAL, ZDURATION REAL, ZADDRESS BLOB, ZNAME TEXT, ZLOCATION TEXT, ZSERVICE_PROVIDER TEXT, ZUNIQUE_ID TEXT);
         INSERT INTO ZCALLRECORD VALUES (1, 1, 1, 0, 800000500.0, 125.0, CAST('06 00 00 00 01' AS BLOB), NULL, NULL, 'com.apple.Telephony', 'C1');
         INSERT INTO ZCALLRECORD VALUES (2, 0, 1, 0, 800000600.0, 0.0, CAST('+33600000001' AS BLOB), 'Ada', 'Paris', 'com.apple.Telephony', 'C2');
         INSERT INTO ZCALLRECORD VALUES (3, 0, 8, 1, 800000700.0, 0.0, CAST('+33699999999' AS BLOB), NULL, NULL, 'com.apple.FaceTime', 'C3');
         INSERT INTO ZCALLRECORD VALUES (4, 1, 0, 1, 800000800.0, 30.0, CAST('+33699999999' AS BLOB), NULL, NULL, 'UKFA9XBX6K.net.whatsapp.WhatsApp', 'C4');
         INSERT INTO ZCALLRECORD VALUES (5, 1, 16, 0, 800000900.0, 9.0, CAST('Ada@Example.org' AS BLOB), NULL, NULL, 'com.apple.FaceTime', 'C5');",
    );
    let book = database(
        "CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Last TEXT, Organization TEXT);
         CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, value TEXT);
         INSERT INTO ABPerson VALUES (1, 'Ada', 'Lovelace', NULL);
         INSERT INTO ABMultiValue VALUES (1, 1, 3, '06 00 00 00 01');
         INSERT INTO ABMultiValue VALUES (2, 1, 4, 'ada@example.org');",
    );
    let s = read_with_calls(&database(sql), Some(&book), None, Some(&calls));
    let calls: Vec<(&str, bool, &str)> = s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Call)
        .map(|m| (m.chat.as_str(), m.from_me, m.text.as_deref().unwrap()))
        .collect();
    assert_eq!(
        calls,
        [
            // A number written differently is the same conversation.
            (
                "iMessage;-;+33600000001",
                false,
                "call: phone, incoming, connected, 125 s"
            ),
            (
                "iMessage;-;+33600000001",
                false,
                "call: phone, incoming, missed, caller id Ada, from Paris"
            ),
            // A number with no conversation gets one, named by the log.
            (
                "Call;-;+33699999999",
                true,
                "call: FaceTime video, outgoing, not answered"
            ),
            (
                "Call;-;+33699999999",
                true,
                "call: app call, WhatsApp, outgoing, connected, 30 s"
            ),
            // An address of the book is the book's person: named, in its own conversation.
            (
                "Call;-;Ada@Example.org",
                false,
                "call: FaceTime audio, incoming, connected, 9 s"
            ),
        ]
    );
    let chat = s
        .chats
        .iter()
        .find(|c| c.key == "Call;-;Ada@Example.org")
        .unwrap();
    assert_eq!(chat.name.as_deref(), Some("Ada Lovelace"));
    assert!(s.contacts.iter().any(|c| c.id == "+33699999999"));
    // The last call is the last message of its conversation.
    let ada = s
        .chats
        .iter()
        .find(|c| c.key == "iMessage;-;+33600000001")
        .unwrap();
    assert_eq!(ada.last_message.as_deref(), Some("2026-05-09 06:23:20"));
}
