use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

fn field(number: u64, body: &[u8]) -> Vec<u8> {
    let mut out = varint(number << 3 | 2);
    out.extend(varint(body.len() as u64));
    out.extend(body);
    out
}

/// The protocol buffer of an asset message: `11` the asset, whose `4` is the remote data.
fn asset_proto(key: &[u8; 32], asset_id: &str) -> Vec<u8> {
    let remote = [
        field(1, key),
        field(2, &[7u8; 32]),
        field(3, asset_id.as_bytes()),
    ]
    .concat();
    field(11, &field(4, &remote))
}

/// The protocol buffer of a location message: `13`, its longitude, latitude (floats) and place.
fn location_proto(lon: f32, lat: f32, place: &str) -> Vec<u8> {
    let mut inner = vec![0x0d];
    inner.extend(lon.to_le_bytes());
    inner.push(0x15);
    inner.extend(lat.to_le_bytes());
    inner.extend(field(3, place.as_bytes()));
    field(13, &inner)
}

const ME: &str = "11111111-2222-3333-4444-555555555555";
const FRIEND: &str = "66666666-7777-8888-9999-000000000000";

fn open() -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(&format!(
        "CREATE TABLE Messages (_id TEXT PRIMARY KEY, conv_id TEXT, msg_type TEXT, user_id TEXT, content TEXT, protos BLOB, time INTEGER, edit_time INTEGER, duration INTEGER, asset_id TEXT);
         CREATE TABLE Conversations (_id TEXT PRIMARY KEY, name TEXT, conv_type INTEGER, last_event_time INTEGER, generated_name TEXT);
         CREATE TABLE Users (_id TEXT PRIMARY KEY, name TEXT, handle TEXT, email TEXT, phone TEXT, display_name TEXT);
         CREATE TABLE Assets2 (_id TEXT PRIMARY KEY, mime TEXT, size INTEGER, name TEXT);
         INSERT INTO Users VALUES ('{ME}', 'Owner', 'owner_h', 'owner@example.org', '+15550001', NULL);
         INSERT INTO Users VALUES ('{FRIEND}', 'Friend', 'friend_h', NULL, NULL, NULL);
         INSERT INTO Conversations VALUES ('{FRIEND}', NULL, 2, 1581000000000, NULL);
         INSERT INTO Assets2 VALUES ('3-5-aaa', 'image/jpeg', 1000, NULL);
         INSERT INTO Assets2 VALUES ('3-5-bbb', 'image/jpeg', 2000, NULL);
         INSERT INTO Messages VALUES ('m0', '{FRIEND}', 'StartedUsingDevice', '{ME}', NULL, NULL, 0, NULL, NULL, NULL);
         INSERT INTO Messages VALUES ('m1', '{FRIEND}', 'Text', '{ME}', '[{{\"type\":\"Text\",\"content\":\"Hello there\"}}]', NULL, 1581192000000, NULL, NULL, NULL);
         INSERT INTO Messages VALUES ('m2', '{FRIEND}', 'Text', '{FRIEND}', '[{{\"type\":\"Text\",\"content\":\"Hi back\"}}]', NULL, 1581192060000, 1581192100000, NULL, NULL);
         INSERT INTO Messages VALUES ('m6', '{FRIEND}', 'SuccessfulCall', '{ME}', NULL, NULL, 1581192600000, NULL, 70949, NULL);
         INSERT INTO Messages VALUES ('m7', '{FRIEND}', 'SuccessfulCall', '{FRIEND}', NULL, NULL, 1581192700000, NULL, 65636, NULL);
         INSERT INTO Messages VALUES ('m8', '{FRIEND}', 'MissedCall', '{FRIEND}', NULL, NULL, 1581192800000, NULL, NULL, NULL);"
    ))
    .unwrap();
    for (id, kind, user, time, proto, asset) in [
        (
            "m3",
            "Asset",
            FRIEND,
            1581192200000i64,
            asset_proto(&[9u8; 32], "3-5-aaa"),
            Some("3-5-aaa"),
        ),
        (
            "m4",
            "Asset",
            ME,
            1581192300000,
            asset_proto(&[8u8; 32], "3-5-bbb"),
            Some("3-5-bbb"),
        ),
        (
            "m5",
            "Location",
            ME,
            1581192400000,
            location_proto(-78.5, 35.25, "A Street, A Town"),
            None,
        ),
    ] {
        con.execute(
            "INSERT INTO Messages (_id, conv_id, msg_type, user_id, protos, time, asset_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![id, FRIEND, kind, user, proto, time, asset],
        )
        .unwrap();
    }
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

#[test]
fn a_conversation_is_read_with_its_assets_places_and_calls() {
    let files = vec!["/app/cache/assets_x/3-5-aaa".to_string()];
    let s = read(&open(), ME, &files);
    assert_eq!(s.account.id.as_deref(), Some(ME));
    assert_eq!(s.account.name.as_deref(), Some("Owner"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].name.as_deref(), Some("Friend"));
    assert_eq!(s.messages.len(), 9);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(by("m1").text.as_deref(), Some("Hello there"));
    assert!(by("m1").from_me);
    assert_eq!(by("m1").sent.as_deref(), Some("2020-02-08 20:00:00"));
    assert!(!by("m2").from_me);
    assert_eq!(by("m2").sender_name.as_deref(), Some("Friend"));
    assert!(by("m2")
        .edits
        .as_deref()
        .unwrap()
        .starts_with("edited 2020-02-08"));
    assert_eq!(by("m0").kind, MessageKind::System);
    assert!(by("m0").sent.is_none());
    // An asset whose file is in the cache carries the key that opens it: `WIR` and the 32 bytes.
    let found = by("m3").attachment.as_ref().unwrap();
    assert_eq!(by("m3").kind, MessageKind::Image);
    assert_eq!(found.path.as_deref(), Some(files[0].as_str()));
    assert_eq!(found.size, Some(1000));
    let key = base64::engine::general_purpose::STANDARD
        .decode(found.key.as_deref().unwrap())
        .unwrap();
    assert_eq!(key.len(), KEY_LEN);
    assert_eq!(&key[..3], b"WIR");
    assert_eq!(&key[3..], &[9u8; 32]);
    // One whose file is not there has no path and no key.
    let missing = by("m4").attachment.as_ref().unwrap();
    assert!(missing.path.is_none() && missing.key.is_none());
    let place = by("m5").attachment.as_ref().unwrap();
    assert_eq!(by("m5").kind, MessageKind::Location);
    assert_eq!(
        (place.latitude, place.longitude),
        (Some(35.25), Some(-78.5))
    );
    assert_eq!(place.title.as_deref(), Some("A Street, A Town"));
    assert_eq!(by("m6").text.as_deref(), Some("call: outgoing, 71 s"));
    assert_eq!(by("m7").text.as_deref(), Some("call: incoming, 66 s"));
    assert_eq!(by("m8").text.as_deref(), Some("call: missed"));
    assert_eq!(
        s.account.facts.last().unwrap().value,
        "1 of 2 with an encrypted file in the cache"
    );
    assert_eq!(s.contacts.len(), 1);
}

#[test]
fn the_store_is_found_by_its_uuid_name() {
    assert!(is_database(&format!(
        "/x/data/data/com.wire/databases/{ME}"
    )));
    assert!(!is_database(&format!(
        "/x/data/data/com.wire/databases/{ME}-wal"
    )));
    assert!(!is_database("/x/data/data/com.wire/databases/ZGlobal.db"));
    assert!(!is_database(&format!(
        "/x/data/data/com.other/databases/{ME}"
    )));
    assert_eq!(
        assets_folder(&format!("/x/data/data/com.wire/databases/{ME}")).as_deref(),
        Some(format!("/x/data/data/com.wire/cache/assets_{ME}").as_str())
    );
}

#[test]
fn damaged_protocol_buffers_and_junk_never_panic() {
    assert!(asset_keys(&[]).is_none());
    assert!(asset_keys(&[0xff; 40]).is_none());
    assert!(location_of(&[0x3a, 0x05, 1, 2]).is_none());
    // A place out of the globe is not one.
    assert!(location_of(&location_proto(500.0, 0.0, "x")).is_none());
    let db = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch("CREATE TABLE Messages (a);").unwrap();
        drop(con);
        Database::open(
            Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
            None,
        )
        .unwrap()
    };
    assert!(read(&db, ME, &[]).messages.is_empty());
}

/// A real store (`FORENSICS_WIRE_ANDROID_DB`: the account's store, named by its UUID; the cache folder is
/// `FORENSICS_WIRE_ASSETS`, optional).
#[test]
#[ignore]
fn real_wire_android_store() {
    let Ok(path) = std::env::var("FORENSICS_WIRE_ANDROID_DB") else {
        return;
    };
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let account = path.rsplit('/').next().unwrap().to_string();
    let files: Vec<String> = std::env::var("FORENSICS_WIRE_ASSETS")
        .ok()
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|d| {
            d.filter_map(|e| Some(e.ok()?.path().to_string_lossy().into_owned()))
                .collect()
        })
        .unwrap_or_default();
    let s = read(&Database::open(src, None).unwrap(), &account, &files);
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (
                &a.path,
                a.key.is_some(),
                a.latitude,
                a.longitude,
                &a.title
            ))
        );
    }
}
