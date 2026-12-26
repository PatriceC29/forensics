use std::sync::Arc;

use aes::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};

use super::*;

/// The UUID of the virtual machine the client was observed in, and the key
/// and IV the client derived from it (logged from its OpenSSL calls).
const VM_UUID: &str = "95A2AC8F-8034-52E3-B28E-4653D81D867C";
const UUID: &str = "11111111-2222-3333-4444-555555555555";

#[test]
fn the_key_is_the_one_the_client_derives() {
    let (key, iv) = field_key(VM_UUID);
    assert!(key.starts_with(&[0xa6, 0x1e, 0xa6, 0x80, 0xd2, 0x54]));
    assert_eq!(iv[..4], [0xe0, 0xa8, 0x06, 0xa5]);
    assert!(is_uuid(VM_UUID));
    assert!(!is_uuid("95A2AC8F-8034-52E3-B28E-4653D81D867"));
    assert!(!is_uuid("login.keychain-db"));
}

/// A field as the client writes it: `1 0…0` up to a multiple of 8, PKCS#7,
/// AES-256-CBC, base64.
fn seal(text: &str, uuid: &str) -> String {
    let (key, iv) = field_key(uuid);
    let mut plain = text.as_bytes().to_vec();
    plain.push(b'1');
    while !plain.len().is_multiple_of(8) {
        plain.push(b'0');
    }
    let len = plain.len();
    plain.resize(len + 16, 0);
    let n = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded::<Pkcs7>(&mut plain, len)
        .unwrap()
        .len();
    plain.truncate(n);
    base64::engine::general_purpose::STANDARD.encode(plain)
}

#[test]
fn a_field_comes_back_whatever_it_ends_with() {
    let k = field_key(UUID);
    for t in [
        "",
        "Ada",
        "1000",
        "Camille Leblanc",
        "exactly eight",
        "été 2022 ✓",
    ] {
        assert_eq!(decrypt(&seal(t, UUID), &k).as_deref(), Some(t), "{t}");
    }
    // Another Mac's key, garbage, a field that is not base64: nothing.
    assert_eq!(decrypt(&seal("Ada", VM_UUID), &k), None);
    assert_eq!(decrypt("not base64 !", &k), None);
    assert_eq!(decrypt("AAAA", &k), None);
}

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("z.sqlite");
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

fn stores() -> (Database, Database) {
    let chat = format!(
        "CREATE TABLE zoom_conf_chat_gen2_enc (guid text primary key, confID text, time integer64, content text, read integer, sender integer, receiver integer, senderName text, receiverName text, msgType integer, senderJid text, receiverJid text);
         INSERT INTO zoom_conf_chat_gen2_enc VALUES ('{g1}', '{c}', 1700000000, '{m1}', 0, 16780000, 0, '{ada}', '{bob}', 0, '', '');
         INSERT INTO zoom_conf_chat_gen2_enc VALUES ('{g2}', '{c}', 1700001976, '{m2}', 1, 16770000, 0, '{eve}', '', 0, '', '');
         INSERT INTO zoom_conf_chat_gen2_enc VALUES ('{g3}', '{c}', 1700001985, '{m3}', 0, 16770000, 77, '{eve}', '{bob}', 0, '', '');",
        g1 = seal("00000001-0000-4000-8000-000000000001", UUID),
        g2 = seal("00000002-0000-4000-8000-000000000002", UUID),
        g3 = seal("00000003-0000-4000-8000-000000000003", UUID),
        m3 = seal("Bob, une question", UUID),
        c = seal("AAECAwQFBgcICQoLDA0ODw==", UUID),
        m1 = seal("Bonjour à tous", UUID),
        m2 = seal("https://example.org/a", UUID),
        ada = seal("Ada", UUID),
        bob = seal("Bob", UUID),
        eve = seal("Eve", UUID),
    );
    let kv = format!(
        "CREATE TABLE zoom_kv (key text, value text, section text);
         INSERT INTO zoom_kv VALUES ('com.zoom.client.version', '5.11.1.8356', 'ZoomChat');
         INSERT INTO zoom_kv VALUES ('com.zoom.client.saved.username.forjoin.enc', '{u}', 'ZoomChat');
         INSERT INTO zoom_kv VALUES ('com.zoom.client.saved.meetingid.enc', '{m}', 'ZoomChat');",
        u = seal("berenice", UUID),
        m = seal("80000000001|Conseil;70000000002|", UUID),
    );
    (database(&chat), database(&kv))
}

#[test]
fn the_chat_and_the_meetings_are_read_with_the_mac_that_opens_them() {
    let (chat, kv) = stores();
    // The account's other Mac first: the one that opens the fields is kept.
    let s = read(&chat, Some(&kv), &[VM_UUID.into(), UUID.into()]);
    assert_eq!(s.account.app, APP);
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.as_str())
    };
    assert_eq!(fact("username"), Some("berenice"));
    assert_eq!(fact("version"), Some("5.11.1.8356"));
    assert_eq!(fact("textsLocked"), None);
    let names: Vec<_> = s.chats.iter().filter_map(|c| c.name.as_deref()).collect();
    assert!(names.contains(&"Conseil (80000000001)"));
    assert!(names.contains(&"70000000002"));
    assert!(names.contains(&"Meeting AAECAwQFBgcICQoLDA0ODw=="));
    assert_eq!(s.messages.len(), 3);
    let m = &s.messages[0];
    assert_eq!(m.text.as_deref(), Some("Bonjour à tous"));
    // `receiver` is 0 (everyone): Bob is a member, not a private addressee.
    assert_eq!(m.sender_name.as_deref(), Some("Ada"));
    assert_eq!(m.sender.as_deref(), Some("Ada"));
    assert_eq!(m.sent.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(
        m.id.as_deref(),
        Some("00000001-0000-4000-8000-000000000001")
    );
    assert_eq!(m.chat, "conf:AAECAwQFBgcICQoLDA0ODw==");
    assert_eq!(s.messages[1].sender_name.as_deref(), Some("Eve"));
    // A message with an addressee of its own says so.
    assert_eq!(s.messages[2].sender_name.as_deref(), Some("Eve → Bob"));
    assert_eq!(s.messages[2].sender.as_deref(), Some("Eve"));
    // The people met in the chat, once each, in the one conversation.
    let people: Vec<_> = s
        .contacts
        .iter()
        .map(|c| (c.id.as_str(), c.chats))
        .collect();
    assert_eq!(people, [("Ada", 1), ("Bob", 1), ("Eve", 1)]);
    assert!(s.contacts.iter().all(|c| !c.address_book));
    // ...and the members of that conversation, which the contacts are counted by.
    let conf = s.chats.iter().find(|c| c.key == m.chat).unwrap();
    let members: Vec<_> = conf.members.iter().map(|x| x.id.as_str()).collect();
    assert_eq!(members, ["Ada", "Bob", "Eve"]);
    assert!(s
        .chats
        .iter()
        .filter(|c| c.key != m.chat)
        .all(|c| c.members.is_empty()));
    let conf = s.chats.iter().find(|c| c.key == m.chat).unwrap();
    assert_eq!(conf.last_message.as_deref(), Some("2023-11-14 22:46:25"));
}

#[test]
fn without_the_mac_the_messages_are_kept_and_said_encrypted() {
    let (chat, kv) = stores();
    let s = read(&chat, Some(&kv), &[VM_UUID.into()]);
    assert!(s
        .account
        .facts
        .iter()
        .any(|f| f.key == "textsLocked" && f.value == "zoomNoUuid"));
    assert_eq!(s.messages.len(), 3);
    assert!(s.messages[0]
        .text
        .as_deref()
        .unwrap()
        .starts_with("[encrypted"));
}

#[test]
fn damaged_stores_never_panic() {
    let empty = database("CREATE TABLE other (a);");
    let s = read(&empty, None, &[UUID.into()]);
    assert!(s.messages.is_empty());
    let odd = database(
        "CREATE TABLE zoom_conf_chat_gen2_enc (guid, confID, time, content, read, sender, receiver, senderName, receiverName, msgType, senderJid, receiverJid);
         INSERT INTO zoom_conf_chat_gen2_enc VALUES (1, x'00ff', 'not a time', 3.5, NULL, 'x', NULL, '////', 'AAAA', NULL, 7, NULL);
         CREATE TABLE zoom_kv (key, value, section);
         INSERT INTO zoom_kv VALUES ('com.zoom.client.saved.meetingid.enc', '%%%', NULL);",
    );
    let s = read(&odd, Some(&odd), &[UUID.into(), String::new()]);
    assert_eq!(s.messages.len(), 1);
    assert_eq!(field_key("").0.len(), 32);
}

/// A real Mac's Zoom (`FORENSICS_ZOOM_DIR`: `zoommeeting.enc.db`,
/// `zoomus.enc.db`; `FORENSICS_ZOOM_KEY`: the "Zoom Safe Meeting Storage"
/// secret; `FORENSICS_ZOOM_UUIDS`: the names of `~/Library/Keychains/<UUID>`,
/// `|`-separated): what is read of it.
#[test]
#[ignore]
fn real_zoom_store() {
    let (Ok(dir), Ok(key), Ok(uuids)) = (
        std::env::var("FORENSICS_ZOOM_DIR"),
        std::env::var("FORENSICS_ZOOM_KEY"),
        std::env::var("FORENSICS_ZOOM_UUIDS"),
    ) else {
        return;
    };
    let file = |name: &str| -> Arc<dyn crate::datasource::DataSource> {
        Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
                "{dir}/{name}"
            )))
            .unwrap(),
        )
    };
    let meetings = open(file("zoommeeting.enc.db"), None, key.as_bytes()).unwrap();
    let client = open(file("zoomus.enc.db"), None, key.as_bytes()).ok();
    let uuids: Vec<String> = uuids.split('|').map(String::from).collect();
    let s = read(&meetings, client.as_ref(), &uuids);
    eprintln!("facts: {:?}", s.account.facts);
    for c in &s.chats {
        eprintln!("chat {} {:?} last {:?}", c.key, c.name, c.last_message);
    }
    for m in &s.messages {
        let text: String = m
            .text
            .clone()
            .unwrap_or_default()
            .chars()
            .take(60)
            .collect();
        eprintln!("{:?} {:?} {:?} {text:?}", m.sent, m.sender_name, m.status);
    }
    assert!(!s.messages.is_empty());
    assert!(s.account.facts.iter().all(|f| f.key != "textsLocked"));
}
