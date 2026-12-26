use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

fn len(field: u64, body: &[u8]) -> Vec<u8> {
    let mut out = varint(field << 3 | 2);
    out.extend(varint(body.len() as u64));
    out.extend(body);
    out
}

fn num(field: u64, n: u64) -> Vec<u8> {
    let mut out = varint(field << 3);
    out.extend(varint(n));
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A message: time, own number, other number, kind, direction, the body field, an attachment.
fn blob(
    ts: u64,
    kind: u64,
    direction: u64,
    body: Option<Vec<u8>>,
    attachment: Option<(&str, &str)>,
) -> String {
    let duration = if kind == 7 { 95.0f32 } else { 0.0 };
    let mut m = len(1, b"id");
    m.extend(num(2, ts));
    m.extend(len(3, b"+10000000001"));
    m.extend(len(
        4,
        &[len(1, b"+10000000002"), len(2, b"+10000000002")].concat(),
    ));
    m.extend(num(5, kind));
    m.extend(varint(9 << 3 | 5));
    m.extend(duration.to_bits().to_le_bytes());
    m.extend(num(13, direction));
    if let Some(b) = body {
        m.extend(len(10, &b));
    }
    if let Some((mime, key)) = attachment {
        let part = len(
            3,
            &[len(1, mime.as_bytes()), len(2, key.as_bytes())].concat(),
        );
        m.extend(len(15, &part));
    }
    format!("x'{}'", hex(&m))
}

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

fn store(photos: &HashMap<String, String>) -> Store {
    // A sent text whose words are fragments, a received plain one, a picture, a call record.
    let fragments = [
        len(1, &[num(13, 101), len(14, b"Are you ")].concat()),
        len(1, &[num(13, 101), len(14, b"there?")].concat()),
    ]
    .concat();
    let sql = format!(
        "CREATE TABLE message_t (message_id TEXT, message_ts INTEGER, conversation_id TEXT, message_blob BLOB);
         CREATE TABLE contact_t (e164_phone_number TEXT, blocked INTEGER, contact_name TEXT);
         INSERT INTO contact_t VALUES ('+10000000002', 0, 'Peer'), ('+10000000003', 0, '+10000000003');
         INSERT INTO message_t VALUES ('m1', 1708963153563, 't.+10000000002', {a});
         INSERT INTO message_t VALUES ('m2', 1709048825290, 't.+10000000002', {b});
         INSERT INTO message_t VALUES ('m3', 1709049361740, 't.+10000000002', {c});
         INSERT INTO message_t VALUES ('m4', 1709049971510, 'c.ABC', {d});",
        a = blob(1_708_963_153_563, 11, 6, Some(fragments), None),
        b = blob(1_709_048_825_290, 10, 5, Some(b"I am, a day later.".to_vec()), None),
        c = blob(1_709_049_361_740, 11, 6, Some(b"MMS Sent".to_vec()), Some(("image/jpeg", "m3-1"))),
        d = blob(1_709_049_971_510, 7, 2, Some(Vec::new()), None),
    );
    read(&open(&sql), photos)
}

#[test]
fn texts_fragments_calls_and_the_number_of_the_account_are_read() {
    let s = store(&HashMap::new());
    assert_eq!(s.account.id.as_deref(), Some("+10000000001"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].key, "+10000000002");
    assert_eq!(s.contacts.len(), 2);
    assert_eq!(s.contacts[0].name.as_deref(), Some("Peer"));
    let m = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    // Fragments are joined; the direction is field 13.
    assert_eq!(m("m1").text.as_deref(), Some("Are you there?"));
    assert!(m("m1").from_me);
    assert_eq!(m("m1").sent.as_deref(), Some("2024-02-26 15:59:13"));
    assert_eq!(m("m2").text.as_deref(), Some("I am, a day later."));
    assert!(!m("m2").from_me);
    assert_eq!(m("m4").kind, MessageKind::Call);
    assert!(m("m4").from_me);
    assert_eq!(m("m4").text.as_deref(), Some("call: outgoing, 95 s"));
}

#[test]
fn a_picture_is_the_file_the_applications_own_cache_names() {
    assert!(is_database(
        "/x/com.google.android.apps.googlevoice/files/accounts/1/LegacyMsgDbInstance.db"
    ));
    let s = store(&HashMap::new());
    let a = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("m3"))
        .unwrap();
    assert_eq!(a.kind, MessageKind::Image);
    assert!(a.text.is_none() && a.attachment.as_ref().unwrap().path.is_none());
    let mut photos = HashMap::new();
    photos.insert(
        "m3-1".to_string(),
        "/a/cache/Photo MMS images/m3-14.jpg".to_string(),
    );
    let s = store(&photos);
    let a = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("m3"))
        .unwrap();
    assert_eq!(
        a.attachment.as_ref().unwrap().path.as_deref(),
        Some("/a/cache/Photo MMS images/m3-14.jpg")
    );
    assert_eq!(
        s.account.facts[0].value,
        "1 of 1 with a file the application names"
    );
}

#[test]
fn the_cache_gives_the_key_and_the_path_under_the_applications_folder() {
    let key = len(1, b"m3-1");
    let resp = [
        len(1, &len(1, b"/data/user/0/com.google.android.apps.googlevoice/cache/Photo MMS images/m3-14.jpg")),
        len(2, &len(2, b"image/jpeg")),
    ]
    .concat();
    let sql = format!(
        "CREATE TABLE cache_table (request_data BLOB, response_data BLOB, write_ms INTEGER); INSERT INTO cache_table VALUES (x'{}', x'{}', 0);",
        hex(&key),
        hex(&resp)
    );
    let p = photo_paths(&open(&sql), "/vol/app");
    assert_eq!(p["m3-1"], "/vol/app/cache/Photo MMS images/m3-14.jpg");
    // Nothing climbs out of the folder.
    let resp = len(1, b"/x/cache/../../etc/passwd");
    let sql = format!(
        "CREATE TABLE cache_table (request_data BLOB, response_data BLOB, write_ms INTEGER); INSERT INTO cache_table VALUES (x'{}', x'{}', 0);",
        hex(&key),
        hex(&resp)
    );
    assert!(photo_paths(&open(&sql), "/vol/app").is_empty());
    assert!(words(&[0xff; 12]).is_none());
}

#[test]
fn a_voicemail_with_its_transcript_stays_a_call_record() {
    let sql = format!(
        "CREATE TABLE message_t (message_id TEXT, message_ts INTEGER, conversation_id TEXT, message_blob BLOB);
         INSERT INTO message_t VALUES ('v1', 1709049971510, 'c.V', {b});",
        b = blob(1_709_049_971_510, 2, 1, Some(b"Call me back.".to_vec()), None),
    );
    let s = read(&open(&sql), &HashMap::new());
    let v = &s.messages[0];
    assert_eq!(v.kind, MessageKind::Call);
    assert!(!v.from_me);
    assert_eq!(
        v.text.as_deref(),
        Some("voicemail: incoming\nCall me back.")
    );
}

#[test]
fn damaged_messages_never_panic() {
    let good = {
        let fragments = len(1, &[num(13, 101), len(14, b"Are you ")].concat());
        let mut m = len(1, b"id");
        m.extend(num(2, 1_708_963_153_563));
        m.extend(len(4, &len(1, b"+10000000002")));
        m.extend(num(13, 6));
        m.extend(len(10, &fragments));
        m.extend(len(
            15,
            &len(3, &[len(1, b"image/jpeg"), len(2, b"k-1")].concat()),
        ));
        m
    };
    for n in 0..good.len() {
        let mut bad = good.clone();
        bad[n] = bad[n].wrapping_add(0x55);
        for b in [&bad[..], &good[..n]] {
            let _ = words(b);
            let _ = attachment_of(b);
            let sql = format!(
                "CREATE TABLE message_t (message_id TEXT, message_ts INTEGER, conversation_id TEXT, message_blob BLOB);
                 INSERT INTO message_t VALUES ('x', 0, 'c.X', x'{}'), ('y', 0, 't.+1', x'{}');",
                hex(b),
                hex(b)
            );
            let _ = read(&open(&sql), &HashMap::new());
            let cache = format!(
                "CREATE TABLE cache_table (request_data BLOB, response_data BLOB); INSERT INTO cache_table VALUES (x'{}', x'{}');",
                hex(b),
                hex(b)
            );
            let _ = photo_paths(&open(&cache), "/a");
        }
    }
}

#[test]
fn a_text_in_a_call_conversation_stays_a_text() {
    let sql = format!(
        "CREATE TABLE message_t (message_id TEXT, message_ts INTEGER, conversation_id TEXT, message_blob BLOB);
         INSERT INTO message_t VALUES ('t1', 1709049971510, 'c.V', {b});",
        b = blob(1_709_049_971_510, 11, 6, Some(b"On my way.".to_vec()), None),
    );
    let s = read(&open(&sql), &HashMap::new());
    assert_eq!(s.messages[0].kind, MessageKind::Text);
    assert!(s.messages[0].from_me);
    assert_eq!(s.messages[0].text.as_deref(), Some("On my way."));
}

#[test]
fn a_damaged_record_with_words_in_a_call_conversation_stays_a_text() {
    // Words, but neither a kind nor a direction: nothing says it is a call.
    let mut m = len(1, b"id");
    m.extend(num(2, 1_709_049_971_510));
    m.extend(len(10, b"See you"));
    let sql = format!(
        "CREATE TABLE message_t (message_id TEXT, message_ts INTEGER, conversation_id TEXT, message_blob BLOB);
         INSERT INTO message_t VALUES ('d1', 0, 'c.V', x'{}');",
        hex(&m)
    );
    let s = read(&open(&sql), &HashMap::new());
    assert_eq!(s.messages[0].kind, MessageKind::Text);
    assert_eq!(s.messages[0].text.as_deref(), Some("See you"));
}
