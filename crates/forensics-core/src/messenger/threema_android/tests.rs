use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha512;

use super::*;
use crate::datasource::memory::BytesSource;

const MASTER: [u8; 32] = [0x5c; 32];
const SALT: [u8; 16] = *b"0123456789abcdef";
const PAGE: usize = 4096;
const RESERVE: usize = 80;

/// `protection | key XOR constant | salt | SHA-1 verification`.
fn key_file(protection: u8, key: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![protection];
    out.extend(key.iter().zip(OBFUSCATION).map(|(k, o)| k ^ o));
    out.extend([0u8; 8]);
    out.extend(&Sha1::digest(key)[..4]);
    out
}

#[test]
fn the_key_file_gives_the_master_key_only_in_the_clear_and_checked() {
    assert_eq!(master_key(&key_file(0, &MASTER)), Ok(MASTER));
    // A passphrase (2), a layout this does not know, a file too short, none.
    assert_eq!(master_key(&key_file(2, &MASTER)), Err(Locked::Protected));
    assert_eq!(master_key(&key_file(7, &MASTER)), Err(Locked::Protected));
    assert_eq!(master_key(&[0; 20]), Err(Locked::Protected));
    assert_eq!(master_key(&[]), Err(Locked::NoKeyFile));
    // The verification tells a damaged key.
    let mut bad = key_file(0, &MASTER);
    bad[5] ^= 1;
    assert_eq!(master_key(&bad), Err(Locked::WrongKey));
    assert_eq!(
        locked(Locked::Protected).account.facts[0].value,
        "threemaProtected"
    );
}

#[test]
fn a_picture_is_named_by_the_base_32_of_a_hash_and_a_file_by_its_uid() {
    // RFC 4648's vectors.
    assert_eq!(base32(b""), "");
    assert_eq!(base32(b"f"), "MY");
    assert_eq!(base32(b"fo"), "MZXQ");
    assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    let name = picture_name('p', "ABCD1234");
    assert!(name.starts_with(".p-") && name.len() == 3 + 52, "{name}");
    assert_ne!(name, picture_name('p', "ABCD1235"));
    assert_eq!(file_name("A1B2C3D4-e5f6-4a7b"), ".a1b2c3d4e5f64a7b");
    assert_eq!(
        preference(
            "<map><string name=\"identity\">ABCD1234</string><string name=\"nickname\">A &amp; B</string></map>",
            "nickname"
        )
        .as_deref(),
        Some("A & B")
    );
}

/// What SQLCipher 4 writes for `plain` under `passphrase` and a round of PBKDF2.
fn seal(plain: &[u8], passphrase: &[u8]) -> Vec<u8> {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha512>(passphrase, &SALT, 1, &mut key);
    let salted: Vec<u8> = SALT.iter().map(|b| b ^ 0x3a).collect();
    let mut mac_key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha512>(&key, &salted, 2, &mut mac_key);
    let mut out = Vec::new();
    for (i, page) in plain.chunks(PAGE).enumerate() {
        let number = i as u32 + 1;
        let start = if number == 1 { 16 } else { 0 };
        let iv = [number as u8; 16];
        let mut body = page[start..PAGE - RESERVE].to_vec();
        let len = body.len();
        cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded::<NoPadding>(&mut body, len)
            .unwrap();
        let mut sealed = Vec::new();
        if number == 1 {
            sealed.extend(SALT);
        }
        sealed.extend(body);
        sealed.extend(iv);
        let mut mac = Hmac::<Sha512>::new_from_slice(&mac_key).unwrap();
        mac.update(&sealed[start..]);
        mac.update(&number.to_le_bytes());
        sealed.extend(mac.finalize().into_bytes());
        out.extend(sealed);
    }
    out
}

fn plain_store(sql: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("PRAGMA page_size = 4096;").unwrap();
    let mut reserve: i32 = RESERVE as i32;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            con.handle(),
            c"main".as_ptr(),
            38,
            std::ptr::from_mut(&mut reserve).cast(),
        )
    };
    assert_eq!(rc, 0);
    con.execute_batch(sql).unwrap();
    drop(con);
    std::fs::read(&path).unwrap()
}

const SCHEMA: &str = "
CREATE TABLE contacts (identity VARCHAR PRIMARY KEY, firstName VARCHAR, lastName VARCHAR, publicNickName VARCHAR);
CREATE TABLE message (id INTEGER PRIMARY KEY AUTOINCREMENT, uid VARCHAR, apiMessageId VARCHAR, identity VARCHAR, outbox SMALLINT, type INTEGER, body VARCHAR, caption VARCHAR, state VARCHAR, postedAtUtc BIGINT, deliveredAtUtc DATETIME, readAtUtc DATETIME, quotedMessageId VARCHAR, deletedAtUtc DATETIME);
CREATE TABLE m_group (id INTEGER PRIMARY KEY AUTOINCREMENT, name VARCHAR, creatorIdentity VARCHAR, createdAt VARCHAR, deleted SMALLINT, isArchived TINYINT);
CREATE TABLE group_member (id INTEGER PRIMARY KEY AUTOINCREMENT, identity VARCHAR, groupId INTEGER);
CREATE TABLE m_group_message (id INTEGER PRIMARY KEY AUTOINCREMENT, uid VARCHAR, apiMessageId VARCHAR, groupId INTEGER, identity VARCHAR, outbox SMALLINT, type INTEGER, body VARCHAR, caption VARCHAR, state VARCHAR, postedAtUtc BIGINT, quotedMessageId VARCHAR, deletedAtUtc DATETIME);
INSERT INTO contacts VALUES ('PEER0001', 'Ada', 'Test', 'ada!');
INSERT INTO contacts VALUES ('PEER0002', NULL, NULL, 'Bo');
INSERT INTO message (uid, apiMessageId, identity, outbox, type, body, state, postedAtUtc, deliveredAtUtc, readAtUtc) VALUES ('u-1', 'aa01', 'PEER0001', 1, 0, 'Hello Ada', 'READ', 1714662900000, 1714662901000, 1714662950000);
INSERT INTO message (uid, apiMessageId, identity, outbox, type, body, state, postedAtUtc) VALUES ('u-2', 'aa02', 'PEER0001', 0, 0, 'Hi there', 'USERACK', 1714662960000);
INSERT INTO message (uid, apiMessageId, identity, outbox, type, body, state, postedAtUtc, quotedMessageId) VALUES ('u-3', 'aa03', 'PEER0001', 1, 0, 'a reply', 'READ', 1714662970000, 'aa02');
INSERT INTO message (uid, apiMessageId, identity, outbox, type, body, caption, state, postedAtUtc) VALUES ('11112222-3333-4444-5555-666677778888', 'aa04', 'PEER0001', 1, 8, '[null,null,\"image/jpeg\",1000,\"cat.jpg\",1,true,null,\"image/jpeg\",{\"w\":5,\"h\":6}]', 'a cat', 'READ', 1714662980000);
INSERT INTO message (uid, apiMessageId, identity, outbox, type, body, state, postedAtUtc) VALUES ('aaaabbbb-3333-4444-5555-666677778888', 'aa05', 'PEER0001', 0, 8, '[\"0102\",\"0304\",\"application/pdf\",50,\"a.pdf\",0,false,null,null,{}]', 'READ', 1714662990000);
INSERT INTO message (uid, identity, outbox, type, body, state, postedAtUtc) VALUES ('u-6', 'PEER0001', 1, 9, '[1,{\"status\":2,\"callId\":5,\"duration\":100}]', NULL, 1714663000000);
INSERT INTO message (uid, identity, outbox, type, body, state, postedAtUtc) VALUES ('u-7', 'PEER0001', 0, 9, '[1,{\"status\":1,\"callId\":6}]', NULL, 1714663010000);
INSERT INTO message (uid, apiMessageId, identity, outbox, type, body, caption, state, postedAtUtc) VALUES ('u-8', 'aa08', 'PEER0001', 1, 4, '[38.5,-77.25,4.0,\"1 Main St, Town\",null]', '1 Main St, Town', 'READ', 1714663020000);
INSERT INTO message (uid, apiMessageId, identity, outbox, type, body, state, postedAtUtc, deletedAtUtc) VALUES ('u-9', 'aa09', 'PEER0002', 0, 0, 'gone', NULL, 1714663030000, 1714663040000);
INSERT INTO m_group VALUES (1, 'The group', 'PEER0001', '1714660000000', 0, 0);
INSERT INTO group_member (identity, groupId) VALUES ('PEER0001', 1), ('PEER0002', 1);
INSERT INTO m_group_message (uid, apiMessageId, groupId, identity, outbox, type, body, state, postedAtUtc) VALUES ('g-1', 'bb01', 1, 'PEER0002', 0, 0, 'hello group', NULL, 1714663050000);
";

fn store(files: &[String]) -> Store {
    let passphrase = format!("x\"{}\"", hex(&MASTER));
    let sealed = seal(&plain_store(SCHEMA), passphrase.as_bytes());
    let db = open(Arc::new(BytesSource::new(sealed)), None, &MASTER).unwrap();
    let prefs =
        "<map><string name=\"identity\">OWNER001</string><string name=\"nickname\">Me</string></map>";
    read(&db, &MASTER, Some(prefs), files)
}

#[test]
fn a_sealed_store_opens_with_the_master_key_and_a_wrong_key_does_not() {
    let passphrase = format!("x\"{}\"", hex(&MASTER));
    let sealed = seal(&plain_store(SCHEMA), passphrase.as_bytes());
    let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(sealed));
    assert!(open(Arc::clone(&src), None, &MASTER).is_ok());
    assert!(matches!(open(src, None, &[1; 32]), Err(Locked::WrongKey)));
    // A file that is no database never panics.
    assert!(open(Arc::new(BytesSource::new(vec![9; 100])), None, &MASTER).is_err());
}

#[test]
fn the_conversations_messages_calls_places_and_thumbs_are_read() {
    let s = store(&[]);
    assert_eq!(s.account.id.as_deref(), Some("OWNER001"));
    assert_eq!(s.account.name.as_deref(), Some("Me"));
    let keys: Vec<_> = s.chats.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(keys, ["group-1", "PEER0001", "PEER0002"]);
    let group = &s.chats[0];
    assert_eq!(group.name.as_deref(), Some("The group"));
    assert_eq!(group.creator.as_deref(), Some("PEER0001"));
    assert_eq!(group.members.len(), 2);
    assert!(group.members[0].admin && !group.members[1].admin);
    assert_eq!(group.created.as_deref(), Some("2024-05-02 14:26:40"));
    let direct = &s.chats[1];
    assert_eq!(direct.name.as_deref(), Some("Ada Test"));
    assert_eq!(
        s.chats[2].name.as_deref(),
        Some("ada!").filter(|_| false).or(Some("Bo"))
    );

    let by = |uid_row: i64| s.messages.iter().find(|m| m.row == uid_row).unwrap();
    // A sent message: the time the sender's clock says, who got it and read it.
    let first = by(1);
    assert_eq!(first.text.as_deref(), Some("Hello Ada"));
    assert!(first.from_me);
    assert_eq!(first.sent.as_deref(), Some("2024-05-02 15:15:00"));
    assert_eq!(
        first.receipts.as_deref(),
        Some("Ada Test: Delivered 2024-05-02 15:15:01 UTC\nAda Test: Read 2024-05-02 15:15:50 UTC")
    );
    // The owner's thumb on a received message; a reply names what it quotes.
    let second = by(2);
    assert_eq!(second.sender.as_deref(), Some("PEER0001"));
    assert_eq!(second.sender_name.as_deref(), Some("Ada Test"));
    assert_eq!(second.reactions.as_deref(), Some("👍 me"));
    assert_eq!(by(3).quote.as_deref(), Some("Ada Test: Hi there"));
    // Calls: how it ended and how long.
    assert_eq!(by(6).kind, MessageKind::Call);
    assert_eq!(by(6).text.as_deref(), Some("call: finished, 100 s"));
    assert!(by(6).from_me);
    assert_eq!(by(7).text.as_deref(), Some("call: missed"));
    assert!(!by(7).from_me);
    // A place.
    let place = by(8);
    assert_eq!(place.kind, MessageKind::Location);
    let a = place.attachment.as_ref().unwrap();
    assert_eq!((a.latitude, a.longitude), (Some(38.5), Some(-77.25)));
    assert_eq!(a.title.as_deref(), Some("1 Main St, Town"));
    // Deleted for everyone.
    assert_eq!(by(9).kind, MessageKind::Deleted);
    // A group's message: its rows are offset, its sender is its own.
    let g = s.messages.iter().find(|m| m.chat == "group-1").unwrap();
    assert_eq!(g.text.as_deref(), Some("hello group"));
    assert_eq!(g.sender_name.as_deref(), Some("Bo"));
    assert_eq!(g.row, GROUP_ROWS + 1);
    // No file in the volume: said, and no path.
    let cat = by(4);
    assert_eq!(cat.kind, MessageKind::Image);
    assert_eq!(cat.text.as_deref(), Some("a cat"));
    assert!(cat.attachment.as_ref().unwrap().path.is_none());
    assert_eq!(
        s.account
            .facts
            .iter()
            .find(|f| f.key == "attachments")
            .unwrap()
            .value,
        "0 of 2 with their file in the volume"
    );
}

#[test]
fn a_file_is_linked_by_the_uid_the_store_gives_and_a_picture_by_the_hash_of_the_identity() {
    use base64::Engine;
    let dir = "/m/Android/data/ch.threema.app/files/data";
    let files = vec![
        format!("{dir}/.111122223333444455556666 77778888").replace(' ', ""),
        // Its thumbnail is another file: never taken for the file.
        format!("{dir}/.11112222333344445555666677778888_T"),
        format!("{dir}/.avatar/{}.nomedia", picture_name('p', "PEER0001")),
        format!("{dir}/.avatar/{}.nomedia", picture_name('a', "PEER0001")),
        format!("{dir}/.avatar/{}.nomedia", picture_name('c', "OWNER001")),
        // Another person's file, with nothing in the store.
        format!("{dir}/.ffffffffffffffffffffffffffffffff"),
    ];
    let s = store(&files);
    let cat = s.messages.iter().find(|m| m.row == 4).unwrap();
    let a = cat.attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(a.size, Some(1000));
    assert_eq!(a.title.as_deref(), Some("cat.jpg"));
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(a.key.as_deref().unwrap())
            .unwrap(),
        MASTER
    );
    // The other file has no `.<uid>` among the files: not linked, not guessed.
    let pdf = s.messages.iter().find(|m| m.row == 5).unwrap();
    assert_eq!(pdf.kind, MessageKind::Document);
    assert!(pdf.attachment.as_ref().unwrap().path.is_none());
    assert!(pdf.attachment.as_ref().unwrap().key.is_none());
    assert_eq!(
        s.account
            .facts
            .iter()
            .find(|f| f.key == "attachments")
            .unwrap()
            .value,
        "1 of 2 with their file in the volume"
    );
    // The contact's own picture before the address book's; the account's.
    let of = |owner: PictureOwner, key: &str| {
        s.pictures
            .iter()
            .find(|p| p.owner == owner && p.key == key)
            .map(|p| match &p.source {
                PictureSource::Encrypted { path, .. } => path.clone(),
                _ => String::new(),
            })
    };
    assert_eq!(
        of(PictureOwner::Contact, "PEER0001").as_deref(),
        Some(files[2].as_str())
    );
    assert_eq!(
        of(PictureOwner::Account, "").as_deref(),
        Some(files[4].as_str())
    );
    assert!(of(PictureOwner::Contact, "PEER0002").is_none());
}

#[test]
fn a_damaged_store_never_panics() {
    let passphrase = format!("x\"{}\"", hex(&MASTER));
    let sealed = seal(&plain_store(SCHEMA), passphrase.as_bytes());
    let mut seed = 0x2545_f491u32;
    for _ in 0..40 {
        let mut bytes = sealed.clone();
        // Random cuts and flips: the key authenticates the first page only, the rest is
        // whatever the file holds.
        for _ in 0..4 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = PAGE + seed as usize % (bytes.len() - PAGE);
            bytes[at] ^= 0x55;
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        bytes.truncate(PAGE + seed as usize % (bytes.len() - PAGE));
        if let Ok(db) = open(Arc::new(BytesSource::new(bytes)), None, &MASTER) {
            let _ = read(&db, &MASTER, None, &[]);
        }
    }
}
