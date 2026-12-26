use std::sync::Arc;

use super::*;
use crate::messenger::{ChatKind, MessageKind};

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ChatStorage.sqlite");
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

/// A small store: a direct chat and a group, with an image, a deletion and a
/// group event.
const STORE: &str = "
CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZARCHIVED INTEGER, ZHIDDEN INTEGER, ZREMOVED INTEGER,
  ZSESSIONTYPE INTEGER, ZUNREADCOUNT INTEGER, ZLASTMESSAGEDATE TIMESTAMP, ZCONTACTJID VARCHAR, ZPARTNERNAME VARCHAR);
CREATE TABLE ZWAGROUPINFO (Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZCREATIONDATE TIMESTAMP, ZCREATORJID VARCHAR);
CREATE TABLE ZWAGROUPMEMBER (Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZISACTIVE INTEGER, ZISADMIN INTEGER,
  ZMEMBERJID VARCHAR, ZCONTACTNAME VARCHAR, ZFIRSTNAME VARCHAR);
CREATE TABLE ZWAPROFILEPUSHNAME (Z_PK INTEGER PRIMARY KEY, ZJID VARCHAR, ZPUSHNAME VARCHAR);
CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZGROUPMEMBER INTEGER, ZISFROMME INTEGER,
  ZMESSAGETYPE INTEGER, ZMESSAGESTATUS INTEGER, ZSTARRED INTEGER, ZGROUPEVENTTYPE INTEGER, ZMESSAGEDATE TIMESTAMP,
  ZFROMJID VARCHAR, ZPUSHNAME VARCHAR, ZSTANZAID VARCHAR, ZTEXT VARCHAR, ZTOJID VARCHAR);
CREATE TABLE ZWAMEDIAITEM (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZFILESIZE INTEGER, ZMOVIEDURATION INTEGER,
  ZLATITUDE FLOAT, ZLONGITUDE FLOAT, ZMEDIALOCALPATH VARCHAR, ZMEDIAURL VARCHAR, ZTHUMBNAILLOCALPATH VARCHAR,
  ZTITLE VARCHAR, ZVCARDNAME VARCHAR, ZXMPPTHUMBPATH VARCHAR, ZMETADATA BLOB);
CREATE TABLE ZWAMESSAGEINFO (Z_PK INTEGER PRIMARY KEY, ZMESSAGE INTEGER, ZRECEIPTINFO BLOB);
INSERT INTO ZWACHATSESSION VALUES (1, 0, 0, 0, 0, 2, 800000000.0, '33600000001@s.whatsapp.net', 'Ada');
INSERT INTO ZWACHATSESSION VALUES (2, 1, 0, 0, 1, 0, 800000500.0, '120363@g.us', 'Les amis');
INSERT INTO ZWAGROUPINFO VALUES (1, 2, 790000000.0, '33600000002@s.whatsapp.net');
INSERT INTO ZWAGROUPMEMBER VALUES (1, 2, 1, 1, '33600000002@s.whatsapp.net', 'Bob', NULL);
INSERT INTO ZWAGROUPMEMBER VALUES (2, 2, 0, 0, '33600000003@lid', NULL, NULL);
INSERT INTO ZWAPROFILEPUSHNAME VALUES (1, '33600000003@lid', 'Chloé');
INSERT INTO ZWAMESSAGE VALUES (1, 1, NULL, 0, 0, NULL, 0, NULL, 800000000.0, '33600000001@s.whatsapp.net', NULL, 'AAA', 'Salut', NULL);
INSERT INTO ZWAMESSAGE VALUES (2, 1, NULL, 1, 1, 8, 1, NULL, 800000100.0, NULL, NULL, 'BBB', NULL, '33600000001@s.whatsapp.net');
INSERT INTO ZWAMESSAGE VALUES (3, 2, 1, 0, 0, NULL, 0, NULL, 800000200.0, '120363@g.us', NULL, 'CCC', 'Bonjour à tous', NULL);
INSERT INTO ZWAMESSAGE VALUES (4, 2, 2, 0, 14, NULL, 0, NULL, 800000300.0, '120363@g.us', NULL, 'DDD', NULL, NULL);
INSERT INTO ZWAMESSAGE VALUES (5, 2, NULL, 0, 6, NULL, 0, 4, 800000400.0, NULL, NULL, 'EEE', '33600000003@lid', NULL);
INSERT INTO ZWAMESSAGE VALUES (6, 99, NULL, 0, 0, NULL, 0, NULL, 800000400.0, NULL, NULL, 'FFF', 'orphan', NULL);
INSERT INTO ZWAMEDIAITEM VALUES (1, 2, 195434, NULL, NULL, NULL, 'Media/33600000001@s.whatsapp.net/a/b/x.jpg', 'https://mmg.whatsapp.net/x', NULL, 'Le chat', NULL, NULL, NULL);
";

#[test]
fn conversations_messages_people_and_files_are_read() {
    let db = database(STORE);
    let s = read(&db, None, None);
    assert_eq!(s.account.app, "whatsapp");
    assert_eq!(s.chats.len(), 2);
    let direct = &s.chats[0];
    assert_eq!(
        (direct.kind, direct.name.as_deref(), direct.unread),
        (ChatKind::Direct, Some("Ada"), 2)
    );
    assert_eq!(direct.last_message.as_deref(), Some("2026-05-09 06:13:20"));
    let group = &s.chats[1];
    assert_eq!(group.kind, ChatKind::Group);
    assert!(group.archived);
    assert_eq!(group.creator.as_deref(), Some("33600000002@s.whatsapp.net"));
    assert!(group.created.is_some());
    assert_eq!(group.members.len(), 2);
    assert!(group.members[0].admin && group.members[0].active);
    // A member who left is kept; named by the push name when the address book does not.
    assert!(!group.members[1].active);
    assert_eq!(group.members[1].name.as_deref(), Some("Chloé"));

    // The message of a chat that does not exist is left out.
    assert_eq!(s.messages.len(), 5);
    let m = &s.messages[0];
    assert_eq!(
        (m.from_me, m.kind, m.text.as_deref()),
        (false, MessageKind::Text, Some("Salut"))
    );
    assert_eq!(m.sender.as_deref(), Some("33600000001@s.whatsapp.net"));
    let mine = &s.messages[1];
    assert!(mine.from_me && mine.sender.is_none() && mine.starred);
    assert_eq!((mine.kind, mine.status), (MessageKind::Image, Some(8)));
    let file = mine.attachment.as_ref().unwrap();
    assert_eq!(file.size, Some(195_434));
    assert_eq!(file.title.as_deref(), Some("Le chat"));
    assert!(file.path.as_deref().unwrap().ends_with("x.jpg"));
    // In a group, the member row says who sent it.
    assert_eq!(s.messages[2].sender_name.as_deref(), Some("Bob"));
    assert_eq!(s.messages[3].kind, MessageKind::Deleted);
    assert_eq!(s.messages[3].sender_name.as_deref(), Some("Chloé"));
    assert_eq!(
        (s.messages[4].kind, s.messages[4].event),
        (MessageKind::System, Some(4))
    );
}

/// A protobuf field of bytes.
fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
    let tag = u16::from(number) << 3 | 2;
    let mut out = if tag < 128 {
        vec![tag as u8]
    } else {
        vec![(tag & 0x7f) as u8 | 0x80, (tag >> 7) as u8]
    };
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
    out
}

fn hex(bytes: Vec<u8>) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

#[test]
fn replies_and_reactions_are_read() {
    let ada = "33600000001@s.whatsapp.net";
    let own = "33699999999@s.whatsapp.net";
    // 7: ZMETADATA of a reply to "AAA" that copies the quoted text.
    let quoted_text = [
        field(5, b"AAA"),
        field(6, ada.as_bytes()),
        field(19, &field(1, b"Salut")),
    ]
    .concat();
    // 8: a reply to "BBB" (the image) that says nothing else.
    let bare = field(5, b"BBB");
    let reaction = |who: Option<&str>, emoji: &str| {
        let mut entry = field(1, b"ID");
        if let Some(w) = who {
            entry.extend(field(2, w.as_bytes()));
        }
        entry.extend(field(3, emoji.as_bytes()));
        field(1, &entry)
    };
    let receipt = field(
        7,
        &[
            reaction(Some(ada), "👍"),
            reaction(None, "❤️"),
            reaction(Some(ada), "👍"),
        ]
        .concat(),
    );
    let sql = format!(
        "{STORE}
INSERT INTO ZWAMESSAGE VALUES (7, 1, NULL, 1, 0, NULL, 0, NULL, 800000600.0, NULL, NULL, 'GGG', 'Oui', '{ada}');
INSERT INTO ZWAMESSAGE VALUES (8, 1, NULL, 0, 0, NULL, 0, NULL, 800000700.0, '{ada}', NULL, 'HHH', 'Ok', '{own}');
INSERT INTO ZWAMEDIAITEM VALUES (7, 7, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, X'{}');
INSERT INTO ZWAMEDIAITEM VALUES (8, 8, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, X'{}');
INSERT INTO ZWAMESSAGEINFO VALUES (1, 1, X'{}');
",
        hex(quoted_text),
        hex(bare),
        hex(receipt)
    );
    let s = read(&database(&sql), None, None);
    let by_id = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(
        by_id("GGG").quote.as_deref(),
        Some("33600000001@s.whatsapp.net: Salut")
    );
    // No author in the record, no text: the quoted message itself says both.
    assert_eq!(
        by_id("HHH").quote.as_deref(),
        Some("33699999999@s.whatsapp.net: Le chat")
    );
    assert_eq!(by_id("AAA").quote, None);
    // Grouped by emoji; the account's own reaction has no reactor in the record.
    assert_eq!(
        by_id("AAA").reactions.as_deref(),
        Some("👍 33600000001@s.whatsapp.net, 33600000001@s.whatsapp.net; ❤️ 33699999999@s.whatsapp.net")
    );
    assert_eq!(by_id("GGG").reactions, None);
}

const CALLS: &str = "
CREATE TABLE ZWAAGGREGATECALLEVENT (Z_PK INTEGER PRIMARY KEY, ZINCOMING INTEGER, ZMISSED INTEGER, ZVIDEO INTEGER);
CREATE TABLE ZWACDCALLEVENT (Z_PK INTEGER PRIMARY KEY, Z1CALLEVENTS INTEGER, ZDATE TIMESTAMP, ZDURATION FLOAT,
  ZCALLIDSTRING VARCHAR, ZGROUPCALLCREATORUSERJIDSTRING VARCHAR, ZGROUPJIDSTRING VARCHAR, ZOUTCOME INTEGER);
CREATE TABLE ZWACDCALLEVENTPARTICIPANT (Z_PK INTEGER PRIMARY KEY, Z1PARTICIPANTS INTEGER, ZJIDSTRING VARCHAR);
INSERT INTO ZWAAGGREGATECALLEVENT VALUES (1, 0, 0, 0), (2, 1, 0, 0), (3, 1, 1, 1), (4, 0, 0, 1), (5, 1, 0, 0), (6, 0, 0, 0);
INSERT INTO ZWACDCALLEVENT VALUES (1, 1, 800000600.0, 24.0, 'C1', NULL, NULL, 0);
INSERT INTO ZWACDCALLEVENT VALUES (2, 2, 800000610.0, 13.0, 'C2', '33600000002@s.whatsapp.net', '120363@g.us', 2);
INSERT INTO ZWACDCALLEVENT VALUES (3, 3, 800000700.0, 0.0, 'C3', NULL, NULL, 1);
INSERT INTO ZWACDCALLEVENT VALUES (4, 4, 800000800.0, 5.0, 'C4', NULL, NULL, 0);
INSERT INTO ZWACDCALLEVENT VALUES (5, 1, 800000600.0, 24.0, 'C1', NULL, NULL, 0);
INSERT INTO ZWACDCALLEVENT VALUES (6, 5, 800000900.0, 9.0, 'C5', '33600000004@s.whatsapp.net', NULL, 0);
INSERT INTO ZWACDCALLEVENT VALUES (7, 6, 800001000.0, 0.0, 'C6', NULL, NULL, 1);
INSERT INTO ZWACDCALLEVENTPARTICIPANT VALUES (1, 1, '33600000001@s.whatsapp.net'), (2, 3, '1234@lid'),
  (3, 4, '33600000009@s.whatsapp.net'), (4, 5, '33600000001@s.whatsapp.net'),
  (5, 6, '33600000001@s.whatsapp.net'), (6, 6, '33600000005@s.whatsapp.net'), (7, 7, '33600000001@s.whatsapp.net');
";

#[test]
fn calls_are_lines_of_their_conversation() {
    // A missed call the store noted itself (type 59) is that message.
    let sql = format!(
        "{STORE} INSERT INTO ZWAMESSAGE VALUES (7, 1, NULL, 0, 59, NULL, 0, 5, 800000700.0, '33600000001@s.whatsapp.net', NULL, 'GGG', NULL, NULL);"
    );
    let s = read(&database(&sql), None, Some(&database(CALLS)));
    let calls: Vec<_> = s
        .messages
        .iter()
        .filter(|m| m.kind == MessageKind::Call)
        .map(|m| {
            (
                m.chat.as_str(),
                m.from_me,
                m.sender.as_deref(),
                m.text.as_deref().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        calls,
        [
            (
                "33600000001@s.whatsapp.net",
                false,
                Some("33600000001@s.whatsapp.net"),
                "call: video, incoming, missed"
            ),
            (
                "33600000001@s.whatsapp.net",
                true,
                None,
                "call: voice, outgoing, 24 s"
            ),
            (
                "120363@g.us",
                false,
                Some("33600000002@s.whatsapp.net"),
                "call: voice, incoming, group, outcome 2, 13 s"
            ),
            (
                "33600000009@s.whatsapp.net",
                true,
                None,
                "call: video, outgoing, 5 s"
            ),
            // An incoming call that also rang others is in the caller's
            // conversation, not in that of whoever is listed first.
            (
                "33600000004@s.whatsapp.net",
                false,
                Some("33600000004@s.whatsapp.net"),
                "call: voice, incoming, group, 9 s"
            ),
            (
                "33600000001@s.whatsapp.net",
                true,
                None,
                "call: voice, outgoing, not connected"
            ),
        ],
        "one line per call, the duplicate dropped, the noted one enriched in place"
    );
    // The call to someone with no conversation gets one.
    assert!(s
        .chats
        .iter()
        .any(|c| c.key == "33600000009@s.whatsapp.net" && c.kind == ChatKind::Direct));
    // A store without the log, or a log without the tables, adds nothing.
    let none = read(
        &database(&sql),
        None,
        Some(&database("CREATE TABLE t (a);")),
    );
    assert!(none.messages.iter().all(|m| m.kind != MessageKind::Call));
}

#[test]
fn the_address_book_names_the_people() {
    let db = database(STORE);
    let book = database(
        "CREATE TABLE ZWAADDRESSBOOKCONTACT (Z_PK INTEGER PRIMARY KEY, ZFULLNAME VARCHAR, ZGIVENNAME VARCHAR,
           ZBUSINESSNAME VARCHAR, ZWHATSAPPID VARCHAR, ZLID VARCHAR);
         INSERT INTO ZWAADDRESSBOOKCONTACT VALUES (1, 'Chloé Martin', NULL, NULL, '33600000003@s.whatsapp.net', '33600000003@lid');",
    );
    let s = read(&db, Some(&book), None);
    assert_eq!(s.chats[1].members[1].name.as_deref(), Some("Chloé Martin"));
    assert_eq!(s.messages[3].sender_name.as_deref(), Some("Chloé Martin"));
}

/// A picture's `ZLATITUDE`/`ZLONGITUDE` are its size, not a place: only a
/// location message keeps them.
#[test]
fn only_a_location_message_has_coordinates() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO ZWAMESSAGE VALUES (7, 1, NULL, 0, 1, NULL, 0, NULL, 800000500.0, NULL, NULL, 'GGG', 'À côté de la gare', NULL);
         INSERT INTO ZWAMESSAGE VALUES (8, 1, NULL, 0, 5, NULL, 0, NULL, 800000600.0, NULL, NULL, 'HHH', NULL, NULL);
         INSERT INTO ZWAMEDIAITEM VALUES (2, 7, 91625, NULL, 1560.0, 720.0, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
         INSERT INTO ZWAMEDIAITEM VALUES (3, 8, NULL, NULL, 48.8606, 2.3376, NULL, NULL, NULL, NULL, NULL, NULL, NULL);"
    ));
    let s = read(&db, None, None);
    let message = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    let picture = message("GGG");
    assert_eq!(picture.kind, MessageKind::Image);
    let a = picture.attachment.as_ref().unwrap();
    assert_eq!((a.latitude, a.longitude, a.size), (None, None, Some(91625)));
    let place = message("HHH").attachment.as_ref().unwrap();
    assert_eq!(
        (place.latitude, place.longitude),
        (Some(48.8606), Some(2.3376))
    );
}

/// A name WhatsApp stores as a protobuf record in base64 is the name inside it
/// (or none), a plain name stays as it is.
#[test]
fn names_stored_as_records_are_decoded_and_plain_ones_kept() {
    assert_eq!(
        display_name("CgxQZXRpdGUgZmxldXIQgOLPqgY="),
        Some("Petite fleur".into())
    );
    assert_eq!(display_name("CIDiz6oGIABIAZABAPABAg=="), None);
    // Plain names that look like base64 (a multiple of four letters) are not records.
    for plain in [
        "Alex",
        "Test",
        "ABCD",
        "Jeremy",
        "Léa",
        "Jean-Paul",
        "Zoé Sans Chat",
        "👍",
    ] {
        assert_eq!(display_name(plain), Some(plain.into()), "{plain}");
    }
    assert_eq!(display_name("  "), None);
    assert_eq!(display_name(""), None);
    // A group member's record has a `+` in front; some hold no name.
    assert_eq!(
        display_name("+CgxQZXRpdGUgZmxldXIQgOLPqgY="),
        Some("Petite fleur".into())
    );
    assert_eq!(display_name("+CgAQgOLPqgY="), None);
    assert_eq!(display_name("+EAA="), None);
    // A name that is a number, or starts with a plus, stays.
    assert_eq!(
        display_name("+33 6 00 00 00 06"),
        Some("+33 6 00 00 00 06".into())
    );
    assert_eq!(display_name("+Alex"), Some("+Alex".into()));
}

/// Members and senders whose name is such a record are named by it; a sender
/// with none is named by what else says it (their messages' name), not by the
/// encoded text.
#[test]
fn a_member_and_a_sender_with_an_encoded_name_are_named() {
    let db = database(&format!(
        "{STORE}
         INSERT INTO ZWAGROUPMEMBER VALUES (3, 2, 1, 0, '33600000004@lid', NULL, '+CgxQZXRpdGUgZmxldXIQgOLPqgY=');
         INSERT INTO ZWAGROUPMEMBER VALUES (4, 2, 1, 0, '33600000005@lid', NULL, NULL);
         INSERT INTO ZWAMESSAGE VALUES (12, 2, 3, 0, 0, NULL, 0, NULL, 800001000.0, '120363@g.us', 'CIDiz6oGIABIAZABAPABAg==', 'LLL', 'bonjour', NULL);
         INSERT INTO ZWAMESSAGE VALUES (13, 2, 4, 0, 0, NULL, 0, NULL, 800001100.0, '120363@g.us', 'CIDiz6oGIABIAZABAPABAg==', 'MMM', 'sans nom', NULL);
         INSERT INTO ZWAMESSAGE VALUES (14, 2, 4, 0, 0, NULL, 0, NULL, 800001200.0, '120363@g.us', 'CgVaYXppZRCA4s+qBg==', 'NNN', 'avec nom', NULL);"
    ));
    let s = read(&db, None, None);
    let group = &s.chats[1];
    let member = |id: &str| group.members.iter().find(|m| m.id == id).unwrap();
    assert_eq!(
        member("33600000004@lid").name.as_deref(),
        Some("Petite fleur")
    );
    // Named by what their message says of them, from the later one.
    assert_eq!(member("33600000005@lid").name.as_deref(), Some("Zazie"));
    let message = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(message("LLL").sender_name.as_deref(), Some("Petite fleur"));
    // Their earlier message, with no name in it, is named too.
    assert_eq!(message("MMM").sender_name.as_deref(), Some("Zazie"));
    assert_eq!(message("NNN").sender_name.as_deref(), Some("Zazie"));
    let contact = s
        .contacts
        .iter()
        .find(|c| c.id == "33600000005@lid")
        .unwrap();
    assert_eq!(contact.push_name.as_deref(), Some("Zazie"));
    // Never the raw record.
    assert!(s
        .messages
        .iter()
        .filter_map(|m| m.sender_name.as_deref())
        .all(|n| !n.ends_with('=')));
}

/// The owner's identifiers are read in the messages they sent, with their
/// profile picture, the devices of the account and the people they blocked.
#[test]
fn the_account_is_read_from_what_its_owner_sent() {
    let db = database(&format!(
        "{STORE}
         CREATE TABLE ZWAPROFILEPICTUREITEM (Z_PK INTEGER PRIMARY KEY, ZJID VARCHAR, ZPATH VARCHAR);
         CREATE TABLE ZWABLACKLISTITEM (Z_PK INTEGER PRIMARY KEY, ZJID VARCHAR);
         INSERT INTO ZWAMESSAGE VALUES (9, 1, NULL, 1, 0, 8, 0, NULL, 800000700.0, NULL, 'GhozMzYwMDAwMDAwOUBzLndoYXRzYXBwLm5ldCAA', 'III', 'envoyé', NULL);
         INSERT INTO ZWAMESSAGE VALUES (10, 1, NULL, 1, 0, 8, 0, NULL, 800000800.0, NULL, 'GhozMzYwMDAwMDAwOUBzLndoYXRzYXBwLm5ldCAA', 'JJJ', 'envoyé 2', NULL);
         INSERT INTO ZWAMESSAGE VALUES (11, 2, NULL, 1, 0, 8, 0, NULL, 800000900.0, NULL, 'GhEzNjAwMDAwMDA5OTk5OUBsaWQgAA==', 'KKK', 'dans le groupe', NULL);
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (1, '36000000099999@lid', 'Media/Profile/33600000009-1234');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (2, 'a_33600000009@s.whatsapp.net', 'CiIKHDMzNjAwMDAwMDA5OjBAcy53aGF0c2FwcC5uZXQQAQojCh0zMzYwMDAwMDAwOTo3MEBzLndoYXRzYXBwLm5ldBAHCiMKHTMzNjAwMDAwMDA5OjY1QHMud2hhdHNhcHAubmV0EAEQBw==');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (3, '33600000001@s.whatsapp.net', 'Media/Profile/33600000001-55');
         INSERT INTO ZWABLACKLISTITEM VALUES (1, '33600000001@s.whatsapp.net');"
    ));
    let s = read(&db, None, None);
    assert_eq!(s.account.id.as_deref(), Some("33600000009@s.whatsapp.net"));
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.as_str())
    };
    assert_eq!(fact("jid"), Some("33600000009@s.whatsapp.net"));
    assert_eq!(fact("phone"), Some("+33600000009"));
    assert_eq!(fact("lid"), Some("36000000099999@lid"));
    // Their own picture, not a contact's.
    assert_eq!(
        fact("profilePicture"),
        Some("Media/Profile/33600000009-1234")
    );
    assert_eq!(fact("devices"), Some("0, 65, 70"));
    assert_eq!(fact("blocked"), Some("1"));
    // A store with nothing sent says nothing, never panics.
    let none = read(&database(STORE), None, None);
    assert!(none.account.facts.is_empty());
    assert_eq!(none.account.id, None);
}

/// One entry a person, whichever of their two identifiers a place uses; the
/// address book's name and details, the name they gave themselves, how many
/// conversations they are in.
#[test]
fn contacts_are_one_entry_a_person_with_their_two_identifiers_merged() {
    let db = database(STORE);
    let book = database(
        "CREATE TABLE ZWAADDRESSBOOKCONTACT (Z_PK INTEGER PRIMARY KEY, ZFULLNAME VARCHAR, ZGIVENNAME VARCHAR,
           ZBUSINESSNAME VARCHAR, ZWHATSAPPID VARCHAR, ZLID VARCHAR, ZPHONENUMBER VARCHAR,
           ZPHONENUMBERLABEL VARCHAR, ZABOUTTEXT VARCHAR, ZABOUTTIMESTAMP TIMESTAMP);
         INSERT INTO ZWAADDRESSBOOKCONTACT VALUES
           (1, 'Chloé Martin', NULL, NULL, '33600000003@s.whatsapp.net', '33600000003@lid',
            '+33 6 00 00 00 03', '_$!<Mobile>!$_', 'Disponible', 800000000.0),
           (2, 'Zoé Sans Chat', NULL, NULL, '33600000009@s.whatsapp.net', NULL, '+33600000009', NULL, ' ', NULL);",
    );
    let s = read(&db, Some(&book), None);
    let by_name = |n: &str| {
        s.contacts
            .iter()
            .find(|c| c.name.as_deref() == Some(n))
            .unwrap()
    };
    // Four people in all: Chloé (address book + push name + a group, once
    // although the group knows her by her @lid), Zoé (address book only),
    // Bob (a group's member), Ada (a direct chat).
    assert_eq!(s.contacts.len(), 4);
    let chloe = by_name("Chloé Martin");
    assert!(chloe.address_book);
    assert_eq!(chloe.id, "33600000003@s.whatsapp.net");
    assert_eq!(chloe.lid.as_deref(), Some("33600000003@lid"));
    assert_eq!(chloe.push_name.as_deref(), Some("Chloé"));
    assert_eq!(chloe.phone.as_deref(), Some("+33 6 00 00 00 03"));
    assert_eq!(chloe.phone_label.as_deref(), Some("Mobile"));
    assert_eq!(chloe.about.as_deref(), Some("Disponible"));
    assert!(chloe.about_date.is_some());
    assert_eq!(chloe.chats, 1);
    // A blank "about" is none; someone in no conversation is still listed.
    let zoe = by_name("Zoé Sans Chat");
    assert_eq!(
        (zoe.about.as_deref(), zoe.about_date.as_deref(), zoe.chats),
        (None, None, 0)
    );
    // Met in a group only: no address-book name, a number from the identifier.
    let bob = s
        .contacts
        .iter()
        .find(|c| c.id == "33600000002@s.whatsapp.net")
        .unwrap();
    assert!(!bob.address_book);
    assert_eq!(bob.phone.as_deref(), Some("+33600000002"));
    assert_eq!(bob.chats, 1);
    let ada = s
        .contacts
        .iter()
        .find(|c| c.id == "33600000001@s.whatsapp.net")
        .unwrap();
    assert_eq!(ada.chats, 1);
    // Without an address book: the people met, the @lid one named by push name.
    let alone = read(&db, None, None);
    assert_eq!(alone.contacts.len(), 3);
    assert!(alone
        .contacts
        .iter()
        .any(|c| c.id == "33600000003@lid" && c.push_name.as_deref() == Some("Chloé")));
}

#[test]
fn a_database_without_the_tables_gives_nothing_and_a_damaged_one_never_panics() {
    assert_eq!(
        read(&database("CREATE TABLE t (a);"), None, None)
            .messages
            .len(),
        0
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.sqlite");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(STORE).unwrap();
    drop(conn);
    let bytes = std::fs::read(path).unwrap();
    let mut x = 0x1357_9bdfu32;
    for _ in 0..200 {
        let mut b = bytes.clone();
        for _ in 0..5 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let at = x as usize % b.len();
            b[at] = (x >> 8) as u8;
        }
        if x.is_multiple_of(7) {
            b.truncate(x as usize % b.len());
        }
        if let Ok(db) = Database::open(
            Arc::new(crate::datasource::memory::BytesSource::new(b)),
            None,
        ) {
            let _ = read(&db, None, None);
        }
    }
}

#[test]
fn the_store_is_recognized_by_its_path() {
    assert!(is_chat_storage(
        "/Users/a/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite"
    ));
    assert!(!is_chat_storage(
        "/Users/a/Library/Application Support/Other/ChatStorage.sqlite"
    ));
    assert!(is_contacts(
        "/Users/a/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ContactsV2.sqlite"
    ));
    // A full file system extraction of an iPhone names the application group by a UUID only.
    assert!(is_chat_storage(
        "/private/var/mobile/Containers/Shared/AppGroup/11111111-2222-4333-8444-555555555555/ChatStorage.sqlite"
    ));
    assert!(is_contacts(
        "/private/var/mobile/Containers/Shared/AppGroup/11111111-2222-4333-8444-555555555555/ContactsV2.sqlite"
    ));
    assert!(!is_chat_storage(
        "/private/var/mobile/Containers/Data/Application/11111111/Documents/ChatStorage.sqlite"
    ));
}

/// The store of a real Mac (`FORENSICS_WHATSAPP_DIR`: the shared container, with
/// `ChatStorage.sqlite`, its `-wal` and `ContactsV2.sqlite`): counts.
#[test]
#[ignore]
fn real_whatsapp_store() {
    let Ok(dir) = std::env::var("FORENSICS_WHATSAPP_DIR") else {
        return;
    };
    let open = |name: &str| {
        let main = std::fs::read(format!("{dir}/{name}")).ok()?;
        let wal = std::fs::read(format!("{dir}/{name}-wal")).ok().map(|w| {
            Arc::new(crate::datasource::memory::BytesSource::new(w))
                as Arc<dyn crate::datasource::DataSource>
        });
        Database::open(
            Arc::new(crate::datasource::memory::BytesSource::new(main)),
            wal,
        )
        .ok()
    };
    let t = std::time::Instant::now();
    let s = read(
        &open("ChatStorage.sqlite").unwrap(),
        open("ContactsV2.sqlite").as_ref(),
        open("CallHistory.sqlite").as_ref(),
    );
    eprintln!(
        "{} chats, {} messages in {:?}",
        s.chats.len(),
        s.messages.len(),
        t.elapsed()
    );
    let call_only = s
        .chats
        .iter()
        .filter(|c| {
            let mut mine = s.messages.iter().filter(|m| m.chat == c.key).peekable();
            mine.peek().is_some() && mine.all(|m| m.kind == MessageKind::Call)
        })
        .count();
    eprintln!("{call_only} conversations hold nothing but calls");
    for m in s.messages.iter().filter(|m| m.kind == MessageKind::Call) {
        eprintln!("{:?} {} {:?}", m.sent, m.chat, m.text);
    }
    let quotes = s.messages.iter().filter(|m| m.quote.is_some()).count();
    let reacted = s.messages.iter().filter(|m| m.reactions.is_some()).count();
    eprintln!("{quotes} replies, {reacted} messages with reactions");
    for m in s
        .messages
        .iter()
        .filter(|m| m.quote.is_some() || m.reactions.is_some())
        .take(6)
    {
        eprintln!("{:?} | {:?} | {:?}", m.text, m.quote, m.reactions);
    }
    let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
    for m in &s.messages {
        *kinds.entry(m.kind.code()).or_default() += 1;
    }
    eprintln!("{kinds:?}");
    let unnamed = s
        .messages
        .iter()
        .filter(|m| !m.from_me && m.sender_name.is_none())
        .count();
    let files = s
        .messages
        .iter()
        .filter(|m| m.attachment.as_ref().is_some_and(|a| a.path.is_some()))
        .count();
    eprintln!("{unnamed} received messages with no name, {files} with a file path");
    for c in s.chats.iter().take(5) {
        eprintln!(
            "{:?} {:?} {} members, last {:?}",
            c.kind,
            c.name,
            c.members.len(),
            c.last_message
        );
    }
}

#[test]
fn a_file_is_located_in_its_store() {
    use crate::messenger::{locate, Role};
    let l = locate(
        "/Users/a/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite",
    )
    .unwrap();
    assert_eq!((l.app, l.role), ("whatsapp", Role::Store));
    assert!(l.root.ends_with("group.net.whatsapp.WhatsApp.shared"));
    assert_eq!(l.media_subfolder(), "Message");
    // The Business application's own container.
    assert!(locate(
        "/U/Library/Group Containers/group.net.whatsapp.WhatsAppSMB.shared/ContactsV2.sqlite"
    )
    .is_some_and(|l| l.role == Role::Contacts));
    assert!(locate("/Users/a/Documents/ChatStorage.sqlite").is_none());
}

/// How well the real people are named (`FORENSICS_WHATSAPP_DIR`).
#[test]
#[ignore]
fn real_names() {
    use std::sync::Arc;
    let Ok(dir) = std::env::var("FORENSICS_WHATSAPP_DIR") else {
        return;
    };
    let open = |name: &str| {
        let main = std::fs::read(format!("{dir}/{name}")).ok()?;
        let wal = std::fs::read(format!("{dir}/{name}-wal")).ok().map(|w| {
            Arc::new(crate::datasource::memory::BytesSource::new(w))
                as Arc<dyn crate::datasource::DataSource>
        });
        Database::open(
            Arc::new(crate::datasource::memory::BytesSource::new(main)),
            wal,
        )
        .ok()
    };
    let store = read(
        &open("ChatStorage.sqlite").unwrap(),
        open("ContactsV2.sqlite").as_ref(),
        None,
    );
    let incoming: Vec<_> = store
        .messages
        .iter()
        .filter(|m| !m.from_me && m.kind != MessageKind::System)
        .collect();
    let unnamed = incoming.iter().filter(|m| m.sender_name.is_none()).count();
    let encoded = |n: &str| n.ends_with('=') && !n.contains(' ');
    eprintln!(
        "incoming {} unnamed {} encoded {}",
        incoming.len(),
        unnamed,
        incoming
            .iter()
            .filter(|m| m.sender_name.as_deref().is_some_and(encoded))
            .count()
    );
    let members: Vec<_> = store.chats.iter().flat_map(|c| &c.members).collect();
    eprintln!(
        "members {} unnamed {} encoded {}",
        members.len(),
        members.iter().filter(|m| m.name.is_none()).count(),
        members
            .iter()
            .filter(|m| m.name.as_deref().is_some_and(encoded))
            .count()
    );
    let contacts = &store.contacts;
    eprintln!(
        "contacts {} with a name {} with a push name {} with neither {}",
        contacts.len(),
        contacts.iter().filter(|c| c.name.is_some()).count(),
        contacts.iter().filter(|c| c.push_name.is_some()).count(),
        contacts
            .iter()
            .filter(|c| c.name.is_none() && c.push_name.is_none())
            .count()
    );
}

#[test]
fn profile_pictures_are_the_latest_of_each_jid_with_the_owner_told() {
    let db = database(&format!(
        "{STORE}
         CREATE TABLE ZWAPROFILEPICTUREITEM (Z_PK INTEGER PRIMARY KEY, ZJID VARCHAR, ZPATH VARCHAR);
         INSERT INTO ZWAMESSAGE VALUES (9, 1, NULL, 1, 0, 8, 0, NULL, 800000700.0, NULL, 'GhozMzYwMDAwMDAwOUBzLndoYXRzYXBwLm5ldCAA', 'III', 'envoyé', NULL);
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (1, '33600000009@s.whatsapp.net', 'Media/Profile/33600000009-100');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (2, '33600000001@s.whatsapp.net', 'Media/Profile/33600000001-55');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (3, '33600000001@s.whatsapp.net', 'Media/Profile/33600000001-90');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (4, '120363@g.us', 'Media/Profile/120363-7');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (5, 'a_33600000009@s.whatsapp.net', 'CiI=');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (6, '33600000002@s.whatsapp.net', 'elsewhere/x');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (7, '33600000003@s.whatsapp.net', 'Media/Profile/33600000003-30.jpg');
         INSERT INTO ZWAPROFILEPICTUREITEM VALUES (8, '33600000003@s.whatsapp.net', 'Media/Profile/33600000003-80.thumb');"
    ));
    let s = read(&db, None, None);
    let by = |owner: PictureOwner, key: &str| {
        s.pictures
            .iter()
            .find(|p| p.owner == owner && p.key == key)
            .map(|p| p.source.clone())
    };
    // The most recent of a person's, the thumbnail first.
    assert_eq!(
        by(PictureOwner::Contact, "33600000001@s.whatsapp.net"),
        Some(PictureSource::Path(vec![
            "Media/Profile/33600000001-90.thumb".into(),
            "Media/Profile/33600000001-90.jpg".into()
        ]))
    );
    // A path that names a file already is the picture, not its extension.
    assert_eq!(
        by(PictureOwner::Contact, "33600000003@s.whatsapp.net"),
        Some(PictureSource::Path(vec![
            "Media/Profile/33600000003-80.thumb".into(),
            "Media/Profile/33600000003-80.jpg".into()
        ]))
    );
    assert!(by(PictureOwner::Chat, "120363@g.us").is_some());
    assert!(by(PictureOwner::Account, "").is_some(), "the owner's own");
    assert_eq!(
        s.pictures.len(),
        4,
        "the device record and a path elsewhere are no pictures"
    );
}

/// A protobuf field of a number (small ones).
fn number(field_number: u8, value: u8) -> Vec<u8> {
    vec![field_number << 3, value]
}

#[test]
fn what_the_records_say_is_the_text_of_a_call_an_invitation_a_template_and_an_event() {
    // A video call missed by who was called, with one participant.
    let call = field(
        87,
        &field(
            1,
            &[
                number(1, 1),
                number(2, 1),
                number(3, 0),
                number(4, 0),
                field(
                    5,
                    &[field(1, b"33600000001@s.whatsapp.net"), number(2, 1)].concat(),
                ),
            ]
            .concat(),
        ),
    );
    let call = hex(call);
    // A group call that lasted 90 s, answered, with Bob and Chloé.
    let group_call = hex(field(
        87,
        &field(
            1,
            &[
                number(2, 0),
                number(3, 90),
                field(
                    5,
                    &[field(1, b"33600000002@s.whatsapp.net"), number(2, 0)].concat(),
                ),
                field(5, &[field(1, b"33600000003@lid"), number(2, 0)].concat()),
            ]
            .concat(),
        ),
    ));
    let invite = hex(field(
        28,
        &[
            field(1, b"120999@g.us"),
            field(4, "Fête".as_bytes()),
            field(6, b"Rejoins-nous"),
        ]
        .concat(),
    ));
    // A template: its text is the longest line in the record, a link is not text.
    let poll = hex(field(
        8,
        &[
            field(2, "Quel jour ?".as_bytes()),
            field(3, &field(1, b"Samedi")),
            field(3, &field(1, b"Dimanche")),
        ]
        .concat(),
    ));
    let template = hex(field(
        24,
        &[
            field(
                1,
                &field(4, b"https://static.whatsapp.net/downloadable?id=1"),
            ),
            field(6, "Profite de la promo du jour 🎉".as_bytes()),
            field(8, &field(2, b"En savoir plus")),
        ]
        .concat(),
    ));
    let sql = format!(
        "{STORE}
         INSERT INTO ZWACHATSESSION VALUES (3, 0, 0, 0, 4, 0, 800000500.0, '120364@g.us', 'Communauté');
         INSERT INTO ZWACHATSESSION VALUES (4, 0, 0, 0, 5, 0, 800000500.0, '120365@newsletter', 'La chaîne');
         INSERT INTO ZWAMESSAGE VALUES (10, 1, NULL, 0, 59, NULL, 0, 0, 800000600.0, '33600000001@s.whatsapp.net', NULL, 'H10', NULL, NULL);
         INSERT INTO ZWAMEDIAITEM VALUES (10, 10, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, X'{call}');
         INSERT INTO ZWAMESSAGE VALUES (11, 2, NULL, 1, 59, NULL, 0, 0, 800000610.0, NULL, NULL, 'H11', NULL, NULL);
         INSERT INTO ZWAMEDIAITEM VALUES (11, 11, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, X'{group_call}');
         INSERT INTO ZWAMESSAGE VALUES (12, 2, 1, 0, 27, NULL, 0, 0, 800000620.0, '120363@g.us', NULL, 'H12', NULL, NULL);
         INSERT INTO ZWAMEDIAITEM VALUES (12, 12, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, X'{invite}');
         INSERT INTO ZWAMESSAGE VALUES (13, 1, NULL, 0, 20, NULL, 0, 0, 800000630.0, '33600000001@s.whatsapp.net', NULL, 'H13', NULL, NULL);
         INSERT INTO ZWAMEDIAITEM VALUES (13, 13, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, X'{template}');
         INSERT INTO ZWAMESSAGE VALUES (14, 2, 1, 0, 6, NULL, 0, 1, 800000640.0, NULL, NULL, 'H14', 'Nouveau nom', NULL);
         INSERT INTO ZWAMESSAGE VALUES (15, 2, 1, 0, 6, NULL, 0, 56, 800000650.0, NULL, NULL, 'H15', '{{\"previous_subject\":\"Ancien\",\"new_subject\":\"Neuf\"}}', NULL);
         INSERT INTO ZWAMESSAGE VALUES (16, 2, 1, 0, 6, NULL, 0, 15, 800000660.0, NULL, NULL, 'H16', NULL, NULL);
         INSERT INTO ZWAMESSAGE VALUES (17, 2, 1, 0, 6, NULL, 0, 12, 800000670.0, NULL, NULL, 'H17', '{{\"reason\":0,\"is_open_group\":true,\"parent_group_name\":\"Asso\"}}', NULL);
         INSERT INTO ZWAMESSAGE VALUES (18, 1, NULL, 0, 10, NULL, 0, 38, 800000680.0, NULL, NULL, 'H18', NULL, NULL);
         INSERT INTO ZWAMESSAGE VALUES (19, 2, 1, 0, 6, NULL, 0, 99, 800000690.0, NULL, NULL, 'H19', '33600000003@lid;33600000002@s.whatsapp.net', NULL);
         INSERT INTO ZWAMESSAGE VALUES (20, 2, 1, 0, 6, NULL, 0, 9, 800000700.0, NULL, NULL, 'H20', '33600000003@lid', NULL);
         INSERT INTO ZWAMESSAGE VALUES (22, 2, 1, 0, 6, NULL, 0, 2, 800000720.0, NULL, NULL, 'H22', '33600000003@lid', NULL);
         INSERT INTO ZWAMESSAGE VALUES (23, 2, 1, 0, 6, NULL, 0, 2, 800000730.0, NULL, NULL, 'H23', NULL, NULL);
         INSERT INTO ZWAMESSAGE VALUES (24, 2, 1, 0, 6, NULL, 0, 50, 800000740.0, NULL, NULL, 'H24', '33600000003@lid;33600000002@s.whatsapp.net,33600000009@s.whatsapp.net', NULL);
         INSERT INTO ZWAMESSAGE VALUES (25, 2, 1, 0, 6, NULL, 0, 7, 800000750.0, NULL, NULL, 'H25', '33600000003@lid', NULL);
         INSERT INTO ZWAMESSAGE VALUES (26, 4, NULL, 0, 55, NULL, 0, 1, 800000760.0, NULL, NULL, 'H26', NULL, NULL);
         INSERT INTO ZWAMESSAGE VALUES (27, 1, NULL, 0, 66, NULL, 0, 0, 800000770.0, NULL, NULL, 'H27', NULL, NULL);
         INSERT INTO ZWAMESSAGE VALUES (28, 1, NULL, 0, 46, NULL, 0, 0, 800000780.0, NULL, NULL, 'H28', NULL, NULL);
         INSERT INTO ZWAMESSAGEINFO VALUES (28, 28, X'{poll}');
         INSERT INTO ZWAMESSAGE VALUES (21, 1, NULL, 0, 38, NULL, 0, 0, 800000710.0, '33600000001@s.whatsapp.net', NULL, 'H21', NULL, NULL);"
    );
    let s = read(&database(&sql), None, None);
    let by = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    assert_eq!(
        (by(10).kind, by(10).text.as_deref()),
        (MessageKind::Call, Some("call: video, incoming, missed"))
    );
    assert_eq!(
        (by(11).kind, by(11).text.as_deref()),
        (
            MessageKind::Call,
            Some("call: voice, outgoing, group, connected, with Bob; Chloé, 90 s")
        )
    );
    assert_eq!(
        by(12).text.as_deref(),
        Some("group invitation: Fête (120999@g.us) -- Rejoins-nous")
    );
    assert_eq!(
        by(13).text.as_deref(),
        Some("Profite de la promo du jour 🎉")
    );
    let event = |row: i64| (by(row).kind, by(row).text.as_deref().unwrap().to_string());
    assert_eq!(
        event(14),
        (
            MessageKind::System,
            "subject changed: Nouveau nom (by Bob)".into()
        )
    );
    assert_eq!(event(15).1, "subject changed: Ancien -> Neuf (by Bob)");
    assert_eq!(event(16).1, "member joined via invite link: Bob");
    assert_eq!(
        event(17).1,
        "group created: is_open_group; parent_group_name=Asso (by Bob)"
    );
    // A notice of the application says what the application's code means.
    assert_eq!(
        (event(18).0, by(18).event, event(18).1),
        (
            MessageKind::System,
            Some(38),
            "notification: official business account".into()
        )
    );
    // An event with no known words keeps its code and says whom it names.
    assert_eq!(event(19).1, "group event (code 99): Chloé, Bob (by Bob)");
    assert_eq!(event(20).1, "number changed: Bob / Chloé");
    // The text of an addition says who did it; the member row, to whom.
    assert_eq!(event(22).1, "member added: Bob (by Chloé)");
    assert_eq!(event(23).1, "member added: Bob (by this account)");
    assert_eq!(
        event(24).1,
        "members added: Bob, 33600000009@s.whatsapp.net (by Chloé)"
    );
    assert_eq!(event(25).1, "member removed: Bob (by Chloé)");
    assert_eq!(event(26).1, "channel created");
    assert!(by(27)
        .text
        .as_deref()
        .unwrap()
        .starts_with("message association"));
    assert_eq!(
        by(28).text.as_deref(),
        Some("poll: Quel jour ? -- options: Samedi; Dimanche")
    );
    // A photo to be seen once is an image that says so.
    assert_eq!(
        (by(21).kind, by(21).text.as_deref()),
        (MessageKind::Image, Some("view once"))
    );
    // Channels and the groups of a community are told apart.
    let kinds: Vec<_> = s.chats.iter().map(|c| c.kind).collect();
    assert_eq!(kinds[2], ChatKind::Group);
    assert_eq!(kinds[3], ChatKind::Channel);
    // A call whose outcome is unknown keeps the rest of what the record says.
    let strange = hex(field(
        87,
        &field(
            1,
            &[
                number(1, 1),
                number(2, 9),
                number(3, 5),
                field(
                    5,
                    &[field(1, b"33600000001@s.whatsapp.net"), number(2, 9)].concat(),
                ),
            ]
            .concat(),
        ),
    ));
    let sql_strange = format!(
        "{STORE}
         INSERT INTO ZWAMESSAGE VALUES (30, 1, NULL, 0, 59, NULL, 0, 0, 800000900.0, '33600000001@s.whatsapp.net', NULL, 'H30', NULL, NULL);
         INSERT INTO ZWAMEDIAITEM VALUES (30, 30, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, X'{strange}');"
    );
    let strange = read(&database(&sql_strange), None, None);
    assert_eq!(
        strange
            .messages
            .iter()
            .find(|m| m.row == 30)
            .unwrap()
            .text
            .as_deref(),
        Some("call: video, incoming, outcome 9, 5 s")
    );
    // A call whose list of people names no one after the `;` falls back to the member row.
    assert_eq!(
        events::group_event_text(6, 2, Some("Bob"), Some("33600000003@lid;"), &|j| j
            .to_string()),
        "member added: Bob (by 33600000003@lid)"
    );
    // A call the store describes is not a second line beside the log's.
    let none = read(
        &database(&sql),
        None,
        Some(&database("CREATE TABLE t (a);")),
    );
    assert_eq!(none.messages.len(), s.messages.len());
}

#[test]
fn damaged_records_never_panic() {
    // Whatever the bytes, the decoders answer or say nothing.
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..2000 {
        let len = (seed % 200) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let _ = events::call_log(&bytes);
        let _ = events::group_invite(&bytes);
        let _ = events::template_text(&bytes);
    }
}

#[test]
fn a_message_is_forwarded_by_the_bits_of_its_flags() {
    let sql = format!(
        "{STORE}
         ALTER TABLE ZWAMESSAGE ADD COLUMN ZFLAGS INTEGER;
         UPDATE ZWAMESSAGE SET ZFLAGS = 0;
         UPDATE ZWAMESSAGE SET ZFLAGS = 128 + 256 WHERE Z_PK = 1;
         UPDATE ZWAMESSAGE SET ZFLAGS = 128 + 512 WHERE Z_PK = 3;
         UPDATE ZWAMESSAGE SET ZFLAGS = 128 + 256 + 512 WHERE Z_PK = 2;
         UPDATE ZWAMESSAGE SET ZFLAGS = 256 WHERE Z_PK = 4;"
    );
    let s = read(&database(&sql), None, None);
    let forwarded: Vec<(i64, Option<i64>)> =
        s.messages.iter().map(|m| (m.row, m.forwarded)).collect();
    assert_eq!(
        forwarded,
        [(1, Some(1)), (2, None), (3, Some(1)), (4, None), (5, None)]
    );
}

#[test]
fn the_phones_own_address_book_names_the_numbers_whatsapp_does_not() {
    let sql = format!(
        "{STORE}
         INSERT INTO ZWACHATSESSION VALUES (5, 0, 0, 0, 0, 0, 800000500.0, '33600000005@s.whatsapp.net', '\u{202a}+33 6 00 00 00 05\u{202c}');
         INSERT INTO ZWAGROUPMEMBER VALUES (9, 2, 1, 0, '33600000007@s.whatsapp.net', NULL, NULL);
         INSERT INTO ZWAMESSAGE VALUES (40, 2, 9, 0, 0, NULL, 0, 0, 800000800.0, '120363@g.us', NULL, 'H40', 'coucou', NULL);
         INSERT INTO ZWAMESSAGE VALUES (41, 5, NULL, 0, 0, NULL, 0, 0, 800000810.0, '33600000005@s.whatsapp.net', NULL, 'H41', 'salut', NULL);"
    );
    let book = database(
        "CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Last TEXT, Organization TEXT);
         CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, value TEXT);
         INSERT INTO ABPerson VALUES (1, 'Ada', 'Lovelace', NULL);
         INSERT INTO ABPerson VALUES (2, NULL, NULL, 'Garage Dupont');
         INSERT INTO ABPerson VALUES (3, 'Eve', NULL, NULL);
         INSERT INTO ABMultiValue VALUES (1, 1, 3, '06 00 00 00 05');
         INSERT INTO ABMultiValue VALUES (2, 2, 3, '+33 6 00 00 00 07');
         INSERT INTO ABMultiValue VALUES (3, 3, 4, 'eve@example.org');
         INSERT INTO ABMultiValue VALUES (4, 3, 3, '123');",
    );
    let s = read_with_book(&database(&sql), None, None, Some(&book));
    // A number written without its country code is the same number; a
    // conversation named by its number takes the name.
    let chat = s
        .chats
        .iter()
        .find(|c| c.key == "33600000005@s.whatsapp.net")
        .unwrap();
    assert_eq!(chat.name.as_deref(), Some("Ada Lovelace"));
    // A sender nothing else names is named, an organization by its name.
    let said = s.messages.iter().find(|m| m.row == 40).unwrap();
    assert_eq!(said.sender_name.as_deref(), Some("Garage Dupont"));
    let who = s
        .contacts
        .iter()
        .find(|c| c.id == "33600000007@s.whatsapp.net")
        .unwrap();
    assert_eq!(
        (who.name.as_deref(), who.address_book),
        (Some("Garage Dupont"), true)
    );
    // A number too short to tell, an e-mail address, are no names.
    assert!(s.contacts.iter().all(|c| c.name.as_deref() != Some("Eve")));
    // Without the book, nothing changes.
    let plain = read(&database(&sql), None, None);
    assert_eq!(
        plain
            .chats
            .iter()
            .find(|c| c.key == "33600000005@s.whatsapp.net")
            .unwrap()
            .name
            .as_deref(),
        Some("\u{202a}+33 6 00 00 00 05\u{202c}")
    );
}
