use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

/// qTox's schema 4, as qTox 1.17 creates it; invented people and words.
const HISTORY: &str = "
PRAGMA secure_delete = OFF;
CREATE TABLE peers (id INTEGER PRIMARY KEY, public_key TEXT NOT NULL UNIQUE);
CREATE TABLE aliases (id INTEGER PRIMARY KEY, owner INTEGER, display_name BLOB NOT NULL, UNIQUE(owner, display_name));
CREATE TABLE history (id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, chat_id INTEGER NOT NULL, sender_alias INTEGER NOT NULL, message BLOB NOT NULL, file_id INTEGER);
CREATE TABLE file_transfers (id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL, file_restart_id BLOB NOT NULL, file_name BLOB NOT NULL, file_path BLOB NOT NULL, file_hash BLOB NOT NULL, file_size INTEGER NOT NULL, direction INTEGER NOT NULL, file_state INTEGER NOT NULL);
INSERT INTO peers VALUES (0, 'AAAA'), (1, 'MEME'), (2, 'BBBB');
INSERT INTO aliases VALUES (1, 1, CAST('ann' AS BLOB)), (2, 0, CAST('Bob' AS BLOB)),
  (3, 1, CAST('Bob' AS BLOB)), (4, 2, CAST('Eve' AS BLOB));
INSERT INTO file_transfers VALUES
  (1, 0, x'01', CAST('plan.png' AS BLOB), CAST('C:/Users/ann/Pictures/plan.png' AS BLOB), zeroblob(32), 1200, 1, 5),
  (2, 0, x'02', CAST('film.mp4' AS BLOB), CAST('F:/film.mp4' AS BLOB), zeroblob(32), 9000, 0, 4);
INSERT INTO history VALUES
  (1, 1704732981000, 0, 1, CAST('/me offers friendship, \"Salut\"' AS BLOB), NULL),
  (2, 1704733024000, 0, 2, CAST('Bonjour Ann' AS BLOB), NULL),
  (3, 1704733100000, 0, 2, CAST('' AS BLOB), 1),
  (4, 1704733200000, 0, 3, CAST('' AS BLOB), 2),
  (5, 1704733300000, 2, 4, CAST('Rendez-vous demain' AS BLOB), NULL),
  (6, 1704733400000, 2, 1, CAST('Le code est 4721 et rien de plus a dire ici' AS BLOB), NULL);
DELETE FROM history WHERE id = 6;
";

#[test]
fn the_history_gives_its_conversations_authors_files_and_deleted_messages() {
    let db = open(HISTORY);
    let on_volume = |p: &str| p == "/Users/ann/Pictures/plan.png";
    let s = read(&db, "ann", None, &on_volume);
    assert_eq!(s.account.id.as_deref(), Some("MEME"));
    assert_eq!(s.account.name.as_deref(), Some("ann"));
    assert_eq!(s.chats.len(), 2);
    let bob = s.chats.iter().find(|c| c.key == "AAAA").unwrap();
    assert_eq!(bob.name.as_deref(), Some("Bob"));
    let by_row = |n: i64| s.messages.iter().find(|m| m.row == n).unwrap();
    assert!(by_row(1).from_me);
    assert_eq!(by_row(1).sent.as_deref(), Some("2024-01-08 16:56:21"));
    let reply = by_row(2);
    assert!(!reply.from_me);
    assert_eq!(reply.sender_name.as_deref(), Some("Bob"));
    assert_eq!(reply.text.as_deref(), Some("Bonjour Ann"));
    // Received: linked by the path the history gives.
    let got = by_row(3);
    assert_eq!(got.kind, MessageKind::Image);
    let att = got.attachment.as_ref().unwrap();
    assert_eq!(att.path.as_deref(), Some("/Users/ann/Pictures/plan.png"));
    assert_eq!(att.size, Some(1200));
    assert!(got.text.as_deref().unwrap().contains("SHA-256 0000"));
    // Sent under the account's key with the friend's name (qTox does so): the account's, from another
    // drive, named not linked, its transfer cancelled.
    let sent = by_row(4);
    assert!(sent.from_me);
    assert_eq!(sent.kind, MessageKind::Video);
    assert!(sent.attachment.as_ref().unwrap().path.is_none());
    assert!(sent.text.as_deref().unwrap().contains("F:/film.mp4"));
    assert!(sent.text.as_deref().unwrap().contains("transfer cancelled"));
    // Deleted from the history, still in the file.
    let gone = by_row(6);
    assert_eq!(gone.kind, MessageKind::Deleted);
    assert!(gone.from_me);
    assert!(gone
        .text
        .as_deref()
        .unwrap()
        .starts_with("Le code est 4721"));
    assert!(s.account.facts.iter().any(|f| f.key == "recoveredDeleted"));
    assert!(s
        .account
        .facts
        .iter()
        .any(|f| f.key == "attachments" && f.value == "1 of 2 with a file on this volume"));
    // The account is no contact of its own.
    assert_eq!(
        s.contacts.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        ["AAAA", "BBBB"]
    );
}

/// A Tox state as toxcore writes one: the keys, one friend, the name and status message.
fn state() -> Vec<u8> {
    let mut b = vec![0, 0, 0, 0];
    b.extend(0x15ed_1b1f_u32.to_le_bytes());
    let mut section = |kind: u16, d: &[u8]| {
        b.extend((d.len() as u32).to_le_bytes());
        b.extend(kind.to_le_bytes());
        b.extend(0x01ce_u16.to_le_bytes());
        b.extend(d);
    };
    let mut keys = vec![1, 2, 3, 4];
    keys.extend([0xaa; 32]);
    keys.extend([0x55; 32]); // the secret key: never read
    section(1, &keys);
    let mut f = vec![0u8; FRIEND_LEN];
    f[0] = 3;
    f[1..33].copy_from_slice(&[0xbb; 32]);
    f[1060..1063].copy_from_slice(b"Bob");
    f[1188..1190].copy_from_slice(&3u16.to_be_bytes());
    f[1190..1197].copy_from_slice(b"Sur Tox");
    f[2198..2200].copy_from_slice(&7u16.to_be_bytes());
    f[2208..2216].copy_from_slice(&1_704_733_400u64.to_be_bytes());
    section(3, &f);
    section(4, b"ann");
    section(5, b"Disponible");
    section(255, &[]);
    b
}

#[test]
fn the_tox_state_gives_the_tox_id_names_and_when_friends_were_last_seen() {
    let p = profile(&state()).unwrap();
    assert_eq!(p.public_key, "AA".repeat(32));
    // The key, the nospam, then their XOR two bytes at a time: 32 x 0xAA cancel out, 01^03, 02^04.
    assert_eq!(p.tox_id, format!("{}010203040206", "AA".repeat(32)));
    assert_eq!(p.name.as_deref(), Some("ann"));
    assert_eq!(p.status_message.as_deref(), Some("Disponible"));
    let f = &p.friends[0];
    assert_eq!(f.public_key, "BB".repeat(32));
    assert_eq!(f.name.as_deref(), Some("Bob"));
    assert_eq!(f.status_message.as_deref(), Some("Sur Tox"));
    assert_eq!(f.last_seen.as_deref(), Some("2024-01-08 17:03:20"));
    // An encrypted state, or anything else: none.
    assert!(profile(b"toxEsave and more bytes").is_none());
    // Damaged: never a panic.
    let good = state();
    for cut in 0..good.len() {
        let _ = profile(&good[..cut]);
    }
    let mut seed = 11u32;
    for _ in 0..300 {
        let mut b = good.clone();
        for _ in 0..6 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let i = (seed as usize >> 8) % b.len();
            b[i] = (seed >> 3) as u8;
        }
        let _ = profile(&b);
    }
}

#[test]
fn the_state_names_the_account_and_its_friends() {
    let db = open(HISTORY);
    let tox = profile(&state()).unwrap();
    let s = read(&db, "fichier", Some(&tox), &|_| false);
    assert_eq!(s.account.name.as_deref(), Some("ann"));
    assert!(s.account.facts.iter().any(|f| f.key == "toxId"));
    assert!(s
        .account
        .facts
        .iter()
        .any(|f| f.key == "statusMessage" && f.value == "Disponible"));
    // A friend of the state with no message is a contact too.
    let bob = s.contacts.iter().find(|c| c.id == "BB".repeat(32)).unwrap();
    assert_eq!(bob.push_name.as_deref(), Some("Bob"));
    assert_eq!(bob.last_seen.as_deref(), Some("2024-01-08 17:03:20"));
    // A person of the history keeps the name they wrote under.
    let a = s.contacts.iter().find(|c| c.id == "AAAA").unwrap();
    assert_eq!(a.push_name.as_deref(), Some("Bob"));
}

#[test]
fn a_history_is_told_by_its_folder() {
    assert!(is_database("/Users/ann/AppData/Roaming/tox/ann.db"));
    assert!(is_database("/home/ann/.config/tox/ann.db"));
    assert!(is_database(
        "/Users/ann/Library/Application Support/Tox/ann.db"
    ));
    assert!(!is_database("/Users/ann/AppData/Roaming/tox/images/x.db"));
    assert!(!is_database("/Users/ann/AppData/Roaming/other/ann.db"));
}

/// `FORENSICS_QTOX`: a real `<profile>.db`, extracted. Every path the history names is taken as present.
#[test]
#[ignore]
fn real_qtox() {
    let Ok(path) = std::env::var("FORENSICS_QTOX") else {
        return;
    };
    let db = Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap();
    let tox = std::env::var("FORENSICS_QTOX_STATE")
        .ok()
        .and_then(|p| profile(&std::fs::read(p).unwrap()));
    let s = read(&db, "profile", tox.as_ref(), &|_| true);
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for c in &s.chats {
        println!("chat {} {:?} last {:?}", c.key, c.name, c.last_message);
    }
    for c in &s.contacts {
        println!(
            "contact {} {:?} {:?} {:?}",
            c.id, c.push_name, c.about, c.last_seen
        );
    }
    let mut kinds = std::collections::BTreeMap::new();
    for m in &s.messages {
        *kinds
            .entry(format!("{:?} me={}", m.kind, m.from_me))
            .or_insert(0) += 1;
        if let Some(a) = &m.attachment {
            println!(
                "file {:?} {:?} {:?} {:?} | {:?}",
                m.sent, a.title, a.path, a.size, m.text
            );
        }
    }
    println!("{} messages {kinds:?}", s.messages.len());
}
