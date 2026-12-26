use super::*;
use crate::datasource::memory::BytesSource;
use aes::cipher::BlockModeEncrypt;
use plist::{Dictionary, Uid, Value};

const MASTER: [u8; 32] = [0x11; 32];
const MASTER_IV: [u8; 16] = [0x22; 16];

/// The archive of `persistedkey`: `masterKey` and `initializationVector`.
fn persisted() -> Vec<u8> {
    let mut root = Dictionary::new();
    root.insert("masterKey".into(), Value::Uid(Uid::new(2)));
    root.insert("initializationVector".into(), Value::Uid(Uid::new(3)));
    let mut top = Dictionary::new();
    top.insert("root".into(), Value::Uid(Uid::new(1)));
    let mut d = Dictionary::new();
    d.insert("$archiver".into(), Value::String("NSKeyedArchiver".into()));
    d.insert("$top".into(), Value::Dictionary(top));
    d.insert(
        "$objects".into(),
        Value::Array(vec![
            Value::String("$null".into()),
            Value::Dictionary(root),
            Value::Data(MASTER.to_vec()),
            Value::Data(MASTER_IV.to_vec()),
        ]),
    );
    let mut out = Vec::new();
    Value::Dictionary(d).to_writer_binary(&mut out).unwrap();
    out
}

/// What the application keeps a sealed key as: the key's plain text (here 32 bytes, plus the padding the
/// application's own block gives) encrypted with the master key.
fn seal(plain: &[u8]) -> Vec<u8> {
    let mut body = plain.to_vec();
    body.resize(plain.len().next_multiple_of(16), 0);
    let len = body.len();
    cbc::Encryptor::<aes::Aes256>::new_from_slices(&MASTER, &MASTER_IV)
        .unwrap()
        .encrypt_padded::<NoPadding>(&mut body, len)
        .unwrap();
    body
}

fn gallery() -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gallery");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TABLE snap_key_iv (snap_id TEXT, key BLOB, iv BLOB, encrypted INTEGER);
         CREATE TABLE snap_location_table (snap_id TEXT, latitude REAL, longitude REAL);
         INSERT INTO snap_location_table VALUES ('AAAAAAAA-0000-0000-0000-000000000001', 47.2183715, -1.5536215);
         INSERT INTO snap_location_table VALUES ('bbbbbbbb-0000-0000-0000-000000000002', 0.0, 0.0);",
    )
    .unwrap();
    con.execute(
        "INSERT INTO snap_key_iv VALUES ('aaaaaaaa-0000-0000-0000-000000000001', ?1, ?2, 0)",
        rusqlite::params![vec![1u8; 32], vec![2u8; 16]],
    )
    .unwrap();
    // A sealed row, its key and IV in the application's blocks.
    con.execute(
        "INSERT INTO snap_key_iv VALUES ('BBBBBBBB-0000-0000-0000-000000000002', ?1, ?2, 1)",
        rusqlite::params![seal(&[3u8; 32]), seal(&[4u8; 16])],
    )
    .unwrap();
    // A row with a key of the wrong length is left out.
    con.execute(
        "INSERT INTO snap_key_iv VALUES ('cccccccc', ?1, ?2, 0)",
        rusqlite::params![vec![1u8; 5], vec![2u8; 16]],
    )
    .unwrap();
    drop(con);
    Database::open(
        std::sync::Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

#[test]
fn the_memories_come_back_with_their_keys_sealed_or_not_and_their_places() {
    let db = gallery();
    let m = read(&db, Some(&persisted()));
    assert_eq!(m.len(), 2);
    let plain = m.iter().find(|m| m.id.starts_with("aaaaaaaa")).unwrap();
    assert_eq!(plain.key, [vec![1u8; 32], vec![2u8; 16]].concat());
    assert_eq!(plain.latitude, Some(47.2183715));
    // The sealed row opens with the master key; a place of zeros is no place.
    let sealed = m.iter().find(|m| m.id.starts_with("bbbbbbbb")).unwrap();
    assert_eq!(sealed.key, [vec![3u8; 32], vec![4u8; 16]].concat());
    assert_eq!(sealed.latitude, None);
    // Without the master key a sealed row is left out, not guessed.
    let without = read(&db, None);
    assert_eq!(without.len(), 1);
    assert!(master_of(b"not a plist").is_none());
    assert_eq!(master_of(&persisted()).unwrap().1, MASTER_IV);
}
