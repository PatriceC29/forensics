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

/// A length-delimited field.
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

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamite.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

const SCHEMA: &str = "
CREATE TABLE Groups (row_id INTEGER PRIMARY KEY, group_id TEXT, type INTEGER, name TEXT, create_time INTEGER, creator_id TEXT, primary_dm_partner_user_id TEXT);
CREATE TABLE members (row_id INTEGER PRIMARY KEY, group_id TEXT, user_id TEXT);
CREATE TABLE users (row_id INTEGER PRIMARY KEY, user_id TEXT, name TEXT, email TEXT);
CREATE TABLE topic_messages (row_id INTEGER PRIMARY KEY, id TEXT, group_id TEXT, creator_id TEXT, create_time INTEGER, edit_time INTEGER, text_body TEXT, annotation BLOB, reactions BLOB, quoted_message_metadata BLOB, message_type INTEGER, delete_time INTEGER, is_tombstone INTEGER);
INSERT INTO users VALUES (1, 'U1', 'Owner Name', 'owner@example.org');
INSERT INTO users VALUES (2, 'U2', 'Peer Name', 'peer@example.org');
INSERT INTO users VALUES (3, 'BOT', 'Some Bot', NULL);
INSERT INTO Groups VALUES (1, 'G1', 2, NULL, 1707661163000000, 'U1', 'U2');
INSERT INTO Groups VALUES (2, 'S1', 1, 'The Space', 1707665744000000, 'U1', NULL);
INSERT INTO members VALUES (1, 'S1', 'U1'), (2, 'S1', 'U2');
";

/// 2024-02-11 14:19:49 UTC.
const T0: i64 = 1_707_661_189_219_734;

fn message(
    row: i64,
    group: &str,
    creator: &str,
    us: i64,
    body: Option<&str>,
    extra: &[(&str, Vec<u8>)],
) -> String {
    let mut cols =
        "row_id, id, group_id, creator_id, create_time, text_body, message_type".to_string();
    let mut vals = format!(
        "{row}, 'm{row}', '{group}', '{creator}', {us}, {}, 1",
        body.map_or("NULL".into(), |b| format!("'{}'", b.replace('\'', "''")))
    );
    for (c, b) in extra {
        cols += &format!(", {c}");
        vals += &format!(", x'{}'", hex(b));
    }
    format!("INSERT INTO topic_messages ({cols}) VALUES ({vals});")
}

fn store(files: &[String]) -> Store {
    let picture = len(
        1,
        &[
            num(1, 13),
            len(10, &[len(3, b"Image_1.png"), len(4, b"image/png")].concat()),
        ]
        .concat(),
    );
    let call = len(
        1,
        &[
            num(1, 17),
            len(
                16,
                &len(
                    6,
                    &[
                        len(1, &len(1, &len(2, b"https://meet.google.com/aaa-bbbb-ccc"))),
                        len(3, &num(1, 1_707_663_172)),
                    ]
                    .concat(),
                ),
            ),
        ]
        .concat(),
    );
    // One reaction, the owner's; a reply quoting the first message by its creation time.
    let thumb = len(
        1,
        &len(
            1,
            &[len(1, &len(1, "👍".as_bytes())), num(2, 1), num(3, 1)].concat(),
        ),
    );
    let quote = [
        num(2, T0 as u64),
        len(4, &len(1, b"U1")),
        len(5, b"Hi! Are you"),
    ]
    .concat();
    let sql = format!(
        "{SCHEMA} {} {} {} {} {} {} {}",
        message(1, "G1", "U1", T0, Some("Hi! Are you here yet?"), &[]),
        message(
            2,
            "G1",
            "U2",
            T0 + 60_000_000,
            Some("I will find a picture."),
            &[("reactions", thumb)]
        ),
        message(
            3,
            "G1",
            "U2",
            T0 + 120_000_000,
            Some("a reply"),
            &[("quoted_message_metadata", quote)]
        ),
        message(
            4,
            "G1",
            "U2",
            T0 + 180_000_000,
            None,
            &[("annotation", picture)]
        ),
        message(
            5,
            "G1",
            "U1",
            T0 + 240_000_000,
            None,
            &[("annotation", call)]
        ),
        message(6, "S1", "tombstone", T0 + 300_000_000, None, &[])
            .replace(
                "message_type) VALUES",
                "delete_time, is_tombstone, message_type) VALUES"
            )
            .replace(", 1);", ", 1708962192779711, 1, 1);"),
        message(7, "S1", "U2", T0 + 360_000_000, Some("hello space"), &[]),
    );
    read(&open(&sql), Some("Owner@example.org"), files)
}

#[test]
fn conversations_replies_thumbs_calls_and_deleted_messages_are_read() {
    let s = store(&[]);
    assert_eq!(s.account.name.as_deref(), Some("Owner Name"));
    assert_eq!(s.account.id.as_deref(), Some("owner@example.org"));
    let chat = |key: &str| s.chats.iter().find(|c| c.key == key).unwrap();
    // A direct conversation takes its partner's name; a space has members.
    assert_eq!(chat("G1").name.as_deref(), Some("Peer Name"));
    assert_eq!(chat("S1").name.as_deref(), Some("The Space"));
    assert_eq!(chat("S1").members.len(), 2);
    // The directory's bot is not a contact.
    assert_eq!(s.contacts.len(), 1);
    let m = |row: i64| s.messages.iter().find(|m| m.row == row).unwrap();
    assert!(m(1).from_me);
    assert_eq!(m(1).sent.as_deref(), Some("2024-02-11 14:19:49"));
    assert_eq!(m(2).sender_name.as_deref(), Some("Peer Name"));
    assert_eq!(m(2).reactions.as_deref(), Some("👍 me"));
    // The reply names the message quoted by its creation time, with the words the store has.
    assert_eq!(m(3).quote.as_deref(), Some("me: Hi! Are you here yet?"));
    assert_eq!(m(4).kind, MessageKind::Image);
    assert_eq!(m(5).kind, MessageKind::Call);
    assert_eq!(
        m(5).text.as_deref(),
        Some("call: Google Meet, ended 2024-02-11 14:52:52 UTC")
    );
    // A deleted message keeps its row, says when, and has no author.
    assert_eq!(m(6).kind, MessageKind::Deleted);
    assert_eq!(
        m(6).receipts.as_deref(),
        Some("Deleted 2024-02-26 15:43:12 UTC")
    );
    assert!(m(6).sender.is_none());
}

#[test]
fn a_picture_is_linked_by_its_name_only_when_one_file_bears_it() {
    let one = vec!["/m/Download/Image_1.png".to_string()];
    let s = store(&one);
    let a = s
        .messages
        .iter()
        .find(|m| m.row == 4)
        .unwrap()
        .attachment
        .clone()
        .unwrap();
    assert_eq!(a.path.as_deref(), Some("/m/Download/Image_1.png"));
    assert_eq!(a.title.as_deref(), Some("Image_1.png"));
    // Two files with that name: which is the one is not said, so none is.
    let two = vec![
        "/m/Download/Image_1.png".to_string(),
        "/m/Pictures/Image_1.png".to_string(),
    ];
    let s = store(&two);
    let a = s
        .messages
        .iter()
        .find(|m| m.row == 4)
        .unwrap()
        .attachment
        .clone()
        .unwrap();
    assert!(a.path.is_none());
    assert_eq!(
        account_of("/x/databases/user_accounts/a.b@example.org/dynamite.db"),
        Some("a.b@example.org")
    );
}

#[test]
fn junk_blobs_never_panic() {
    let junk = vec![0xff; 40];
    let sql = format!(
        "{SCHEMA} {}",
        message(
            1,
            "G1",
            "U2",
            5,
            Some("x"),
            &[
                ("annotation", junk.clone()),
                ("reactions", junk.clone()),
                ("quoted_message_metadata", junk)
            ]
        )
    );
    let s = read(&open(&sql), None, &[]);
    assert_eq!(s.messages.len(), 1);
}
