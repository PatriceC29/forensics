//! WhatsApp on Android: the application's data folder
//! `data/data/com.whatsapp/` (or `com.whatsapp.w4b`, WhatsApp Business) of a
//! full-file-system extraction.
//!
//! - `databases/msgstore.db`: the conversations. `jid` names every identifier
//!   (a phone number `@s.whatsapp.net`, a group `@g.us`, a hidden account
//!   `@lid`, `jid_map` ties a `@lid` to its number), `chat` a conversation,
//!   `message` a message (`timestamp` in milliseconds, `message_type` its
//!   kind) with one row per kind in a side table (`message_media`,
//!   `message_location`, `message_vcard`, `message_system`, `message_poll`...),
//!   `message_quoted` the message a reply answers, `message_add_on` +
//!   `message_add_on_reaction` the reactions, `receipt_user` who received and
//!   read it, `call_log` the calls.
//! - `databases/wa.db`: the address book (`wa_contacts`): the names the owner
//!   gave, the names people gave themselves.
//! - `files/me`: the account's own number (a serialised Java object).
//! - The files of a conversation are on the shared storage, in
//!   `media/0/WhatsApp/` (`Android/media/com.whatsapp/WhatsApp/` since Android
//!   11): a message's `file_path` is relative to that folder.
//!
//! The write-ahead log is applied by the SQLite reader, so what shows is the
//! store as it was when seized.

use std::collections::{HashMap, HashSet};

use super::{
    author_label, call_text, quote_line, reactions_text, words_of, Account, Attachment, Chat,
    ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::sqlite::rows::{blob, deleted_rows, each_row, int, real, text, Row};
use crate::sqlite::Database;

pub use super::whatsapp::APP;

/// Bytes of a store's miniatures kept at most (as [`read_with`]'s `reduce`
/// gives them back); the others are counted.
const MAX_THUMBNAIL_BYTES: usize = 512 << 20;
/// Rows of a table only summed up as it is read (receipts: one per recipient
/// of each message; reactions) at most.
const MAX_SCANNED: usize = 50_000_000;
/// Reactions, and receipt lines, held at most (each a few dozen bytes: what a
/// store's rows may ask for is bounded, never sized by the evidence).
const MAX_HELD: usize = 5_000_000;
/// A call's row in the account, above any message's.
const CALL_ROW_BASE: i64 = 1 << 52;
/// Two records of one call are this many milliseconds apart at most.
const SAME_CALL_MS: i64 = 5_000;

/// Whether `path` is WhatsApp's conversation store on Android.
pub fn is_message_store(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    // In the application's own folder (`com.whatsapp`, `com.whatsapp.w4b`):
    // never a backup copy on the shared storage (`WhatsApp/Databases/`).
    lower
        .strip_suffix("/databases/msgstore.db")
        .and_then(|folder| folder.rsplit('/').next())
        .is_some_and(|package| matches!(package, "com.whatsapp" | "com.whatsapp.w4b"))
}

/// The application's folder (`.../data/data/com.whatsapp`) and its `data`
/// partition and user (`super::AndroidData`).
pub(crate) fn app_folder(path: &str) -> Option<(&str, super::AndroidData<'_>)> {
    let (folder, _) = super::split_databases(path)?;
    Some((folder, super::AndroidData::of_app(folder)))
}

/// The folders the shared storage may keep the conversations' files in, the
/// most recent layout first.
pub fn media_folders(path: &str) -> Vec<String> {
    let Some((folder, data)) = app_folder(path) else {
        return Vec::new();
    };
    let package = folder.rsplit('/').next().unwrap_or("com.whatsapp");
    let name = if package.ends_with(".w4b") {
        "WhatsApp Business"
    } else {
        "WhatsApp"
    };
    let media = data.media();
    vec![
        format!("{media}/Android/media/{package}/{name}"),
        format!("{media}/{name}"),
    ]
}

/// The folder a message's `file_path` is relative to: the first of
/// [`media_folders`] that `exists`, else the legacy one (an extraction that
/// kept only the database).
pub fn media_root(path: &str, exists: &dyn Fn(&str) -> bool) -> Option<String> {
    let folders = media_folders(path);
    folders
        .iter()
        .find(|f| exists(f))
        .or(folders.last())
        .cloned()
}

/// Where `wa.db` and `files/me` are for the store at `path`.
pub fn companion_paths(path: &str) -> Option<(String, String)> {
    let (folder, databases) = super::split_databases(path)?;
    Some((
        format!("{folder}/{databases}/wa.db"),
        format!("{folder}/files/me"),
    ))
}

/// Whether `db` is a store this reads (the layout of 2022 on: `jid`, `chat`,
/// `message`); the reason it cannot when not -- never an empty account that
/// would read as a phone without conversations.
pub fn check_layout(db: &Database) -> Result<(), String> {
    let has = |table: &str| db.table(table).ok().flatten().is_some();
    if has("message") && has("jid") && has("chat") {
        Ok(())
    } else if has("messages") {
        Err("msgstore.db de l'ancien format (tables messages, chat_list) : non lu".into())
    } else {
        Err("msgstore.db sans les tables d'une base de WhatsApp (message, jid, chat)".into())
    }
}

/// The account's own number and hidden identifier in `files/me`: a serialised
/// Java object whose strings (`cc`, `jabber_id`, `lid`, `number`) are found by
/// their digits -- a number of 7 digits and more, the hidden identifier being
/// the one followed by `@lid`.
pub fn own_from_me_file(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let bytes = &bytes[..bytes.len().min(64 * 1024)];
    if let Some(fields) = java_string_fields(bytes) {
        let field = |k: &str| {
            fields
                .iter()
                .find(|(name, _)| name == k)
                .and_then(|(_, v)| v.clone())
                .filter(|v| !v.is_empty())
        };
        let digits = |v: &str| v.bytes().all(|b| b.is_ascii_digit()) && v.len() >= 5;
        let number = field("jabber_id")
            .map(|j| j.split('@').next().unwrap_or_default().to_string())
            .filter(|n| digits(n))
            .or_else(|| {
                Some(format!("{}{}", field("cc")?, field("number")?)).filter(|n| digits(n))
            });
        let lid = field("lid").map(|l| {
            if l.ends_with("@lid") {
                l
            } else {
                format!("{l}@lid")
            }
        });
        if number.is_some() || lid.is_some() {
            return (number, lid);
        }
    }
    // Not the object expected: its digits, the longest a number, the one
    // followed by `@lid` the hidden identifier.
    let mut number: Option<&[u8]> = None;
    let mut lid = None;
    let mut at = 0;
    while at < bytes.len() {
        if !bytes[at].is_ascii_digit() {
            at += 1;
            continue;
        }
        let end = bytes[at..]
            .iter()
            .position(|b| !b.is_ascii_digit())
            .map_or(bytes.len(), |n| at + n);
        let digits = &bytes[at..end];
        if digits.len() >= 7 {
            if bytes[end..].starts_with(b"@lid") {
                lid.get_or_insert(digits);
            } else if number.is_none_or(|n| n.len() < digits.len()) {
                number = Some(digits);
            }
        }
        at = end;
    }
    let text = |d: &[u8]| String::from_utf8_lossy(d).into_owned();
    (number.map(text), lid.map(|d| format!("{}@lid", text(d))))
}

/// The fields of the one object a Java serialisation stream holds (`files/me`:
/// a `com.whatsapp.Me`), by name: a `String` field's value, `None` for a null
/// one. `None` when the stream is anything else (another layout, a superclass,
/// a field of another type than a string or a primitive).
fn java_string_fields(b: &[u8]) -> Option<Vec<(String, Option<String>)>> {
    struct Cursor<'a>(&'a [u8], usize);
    impl Cursor<'_> {
        fn u8(&mut self) -> Option<u8> {
            let v = *self.0.get(self.1)?;
            self.1 += 1;
            Some(v)
        }
        fn take(&mut self, n: usize) -> Option<&[u8]> {
            let v = self.0.get(self.1..self.1.checked_add(n)?)?;
            self.1 += n;
            Some(v)
        }
        fn u16(&mut self) -> Option<usize> {
            Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?) as usize)
        }
        fn utf(&mut self) -> Option<String> {
            let n = self.u16()?;
            Some(String::from_utf8_lossy(self.take(n)?).into_owned())
        }
    }
    // The stream's handles in order: a class description, the object, strings.
    let mut handles: Vec<Option<String>> = Vec::new();
    let mut c = Cursor(b, 0);
    if c.take(4)? != [0xac, 0xed, 0x00, 0x05] || c.u8()? != 0x73 || c.u8()? != 0x72 {
        return None;
    }
    c.utf()?; // the class's name
    c.take(9)?; // serialVersionUID, flags
    handles.push(None);
    let count = c.u16()?;
    let mut fields: Vec<(u8, String)> = Vec::new();
    for _ in 0..count {
        let code = c.u8()?;
        let name = c.utf()?;
        if matches!(code, b'L' | b'[') {
            match c.u8()? {
                0x74 => handles.push(Some(c.utf()?)),
                0x71 => {
                    c.take(4)?;
                }
                _ => return None,
            }
        }
        fields.push((code, name));
    }
    // No annotation, no superclass.
    if c.u8()? != 0x78 || c.u8()? != 0x70 {
        return None;
    }
    handles.push(None); // the object
    let size = |code: u8| match code {
        b'B' | b'Z' => Some(1),
        b'C' | b'S' => Some(2),
        b'I' | b'F' => Some(4),
        b'J' | b'D' => Some(8),
        _ => None,
    };
    // Primitive values first, then the objects, each group in field order.
    let mut out = Vec::new();
    for (code, _) in fields.iter().filter(|(code, _)| size(*code).is_some()) {
        c.take(size(*code)?)?;
    }
    for (_, name) in fields.iter().filter(|(code, _)| size(*code).is_none()) {
        let value = match c.u8()? {
            0x74 => {
                let v = c.utf()?;
                handles.push(Some(v.clone()));
                Some(v)
            }
            0x70 => None,
            0x71 => {
                let h = u32::from_be_bytes(c.take(4)?.try_into().ok()?);
                let i = h.checked_sub(0x7e_0000)? as usize;
                handles.get(i)?.clone()
            }
            _ => return None,
        };
        out.push((name.clone(), value));
    }
    Some(out)
}

use super::utc_millis as when;

struct Jid {
    raw: String,
    server: String,
    user: String,
}

/// What a `message_type` is; `None` for the kinds that need more than the
/// code to be told (a text with a link preview, a call).
fn kind_of(code: i64) -> MessageKind {
    match code {
        0 => MessageKind::Text,
        1 | 42 => MessageKind::Image,
        2 => MessageKind::Audio,
        3 | 43 => MessageKind::Video,
        4 | 14 => MessageKind::Contact,
        5 | 16 => MessageKind::Location,
        7 => MessageKind::System,
        9 => MessageKind::Document,
        13 => MessageKind::Gif,
        15 | 64 => MessageKind::Deleted,
        20 => MessageKind::Sticker,
        8 | 10 | 90 => MessageKind::Call,
        n => MessageKind::Other(n),
    }
}

/// The `FN` of a vCard, its parameters (`FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:`)
/// read: a quoted-printable name is decoded.
fn vcard_name(vcard: &str) -> Option<String> {
    let line = vcard.lines().map(str::trim).find(|l| {
        l.get(..3)
            .is_some_and(|p| p.eq_ignore_ascii_case("FN:") || p.eq_ignore_ascii_case("FN;"))
    })?;
    let (params, value) = line[2..].split_once(':')?;
    let name = if params.to_ascii_uppercase().contains("QUOTED-PRINTABLE") {
        quoted_printable(value)
    } else {
        value.to_string()
    };
    Some(name.trim().to_string()).filter(|n| !n.is_empty())
}

/// `=XX` escapes undone (UTF-8 bytes), the rest as it is.
fn quoted_printable(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (
            b[i],
            b.get(i + 1).copied().and_then(hex),
            b.get(i + 2).copied().and_then(hex),
        ) {
            (b'=', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

use super::store_rows as rows_of;

/// The rows of a table that has one row per message, by message row.
/// A row of the old `messages` table in the shape of the `message` table's (`pk_of`: a chat's row by its
/// identifier); `None` for a row of no conversation the store lists (the status updates, the notice
/// written before the first chat).
/// A legacy row's `media_wa_type`, which the old layout declared as text.
fn legacy_type(r: &Row) -> Option<i64> {
    int(r, "media_wa_type").or_else(|| text(r, "media_wa_type")?.trim().parse().ok())
}

fn legacy_row(r: &Row, pk_of: &HashMap<&str, i64>) -> Option<Row> {
    use crate::sqlite::Value;
    let pk = *pk_of.get(text(r, "key_remote_jid")?.as_str())?;
    let int_of = |c: &str| int(r, c).map_or(Value::Null, Value::Int);
    let text_of = |c: &str| text(r, c).map_or(Value::Null, Value::Text);
    // The words: the text, else a media's caption.
    let words = text(r, "data")
        .filter(|t| !t.is_empty())
        .or_else(|| text(r, "media_caption").filter(|t| !t.is_empty()));
    Some(Row::from_pairs(vec![
        ("_id", int_of("_id")),
        ("chat_row_id", Value::Int(pk)),
        ("from_me", int_of("key_from_me")),
        ("key_id", text_of("key_id")),
        (
            "message_type",
            legacy_type(r).map_or(Value::Null, Value::Int),
        ),
        ("timestamp", int_of("timestamp")),
        ("text_data", words.map_or(Value::Null, Value::Text)),
        ("status", int_of("status")),
        ("starred", int_of("starred")),
        (
            "sender_raw",
            text(r, "remote_resource")
                .filter(|s| !s.is_empty())
                .map_or(Value::Null, Value::Text),
        ),
    ]))
}

fn by_message(db: &Database, table: &str) -> HashMap<i64, Row> {
    rows_of(db, table, Some("message_row_id"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "message_row_id")?, r)))
        .collect()
}

/// The conversations and messages of `db` (`msgstore.db`), the people named
/// from `contacts` (`wa.db`); `own` is the account's number and hidden
/// identifier (`files/me`).
pub fn read(
    db: &Database,
    contacts: Option<&Database>,
    own: (Option<String>, Option<String>),
) -> Store {
    read_with(db, contacts, own, &mut |raw| Some(raw.into()), &|_| false)
}

/// Type of [`read_with`]'s `reduce`.
pub type Reduce<'a> = dyn FnMut(&[u8]) -> Option<std::sync::Arc<[u8]>> + 'a;

/// [`read`], each miniature of the database handed to `reduce` as it is read
/// and kept as it gives it back (the treatment makes it again with the viewers,
/// smaller): the store's raw ones are never all held at once. `None` drops one.
/// `has_file` says whether the extraction has a message's file (its path as the
/// store writes it): a picture whose file is there keeps no miniature (the file
/// draws it).
pub fn read_with(
    db: &Database,
    contacts: Option<&Database>,
    own: (Option<String>, Option<String>),
    reduce: &mut Reduce,
    has_file: &dyn Fn(&str) -> bool,
) -> Store {
    let jids: HashMap<i64, Jid> = rows_of(db, "jid", Some("_id"))
        .into_iter()
        .filter_map(|r| {
            // The owner's own row may have an empty user.
            let user = text(&r, "user").unwrap_or_default();
            let server = text(&r, "server")?;
            let raw = text(&r, "raw_string").unwrap_or_else(|| format!("{user}@{server}"));
            Some((int(&r, "_id")?, Jid { raw, server, user }))
        })
        .collect();
    let raw_of = |id: Option<i64>| id.and_then(|i| jids.get(&i)).map(|j| j.raw.clone());
    let own_id = own.0.as_ref().map(|n| format!("{n}@s.whatsapp.net"));
    // The hidden identifier of a number and the number of a hidden one.
    let mut number_of: HashMap<String, String> = HashMap::new();
    let mut hidden_of: HashMap<String, String> = HashMap::new();
    // A hidden identifier's row and its number's, both ways.
    let mut twin: HashMap<i64, i64> = HashMap::new();
    for r in rows_of(db, "jid_map", Some("lid_row_id")) {
        if let (Some(a), Some(b)) = (int(&r, "lid_row_id"), int(&r, "jid_row_id")) {
            twin.insert(a, b);
            twin.insert(b, a);
        }
        if let (Some(lid), Some(number)) =
            (raw_of(int(&r, "lid_row_id")), raw_of(int(&r, "jid_row_id")))
        {
            hidden_of.insert(number.clone(), lid.clone());
            number_of.insert(lid, number);
        }
    }
    if let (Some(number), Some(lid)) = (&own_id, &own.1) {
        hidden_of.insert(number.clone(), lid.clone());
        number_of.insert(lid.clone(), number.clone());
    }

    // Names: the owner's address book first, then what people call themselves.
    let mut names: HashMap<String, String> = HashMap::new();
    let mut people: HashMap<String, Contact> = HashMap::new();
    if let Some(c) = contacts {
        for r in rows_of(c, "wa_contacts", Some("_id")) {
            let Some(jid) = text(&r, "jid") else {
                continue;
            };
            let given = text(&r, "display_name").filter(|n| !n.trim().is_empty());
            let push = text(&r, "wa_name").filter(|n| !n.trim().is_empty());
            if let Some(n) = given.clone().or_else(|| push.clone()) {
                names.insert(jid.clone(), n);
            }
            if jid.ends_with("@g.us") || jid.ends_with("@broadcast") {
                continue;
            }
            people.insert(
                jid.clone(),
                Contact {
                    lid: hidden_of.get(&jid).cloned(),
                    id: jid,
                    address_book: given.is_some(),
                    name: given,
                    push_name: push,
                    phone: text(&r, "number").filter(|n| !n.is_empty()),
                    phone_label: text(&r, "phone_label").filter(|n| !n.is_empty()),
                    about: text(&r, "status").filter(|n| !n.is_empty()),
                    about_date: when(int(&r, "status_timestamp")),
                    chats: 0,
                    last_seen: None,
                },
            );
        }
    }
    for r in rows_of(db, "lid_display_name", Some("lid_row_id")) {
        if let (Some(lid), Some(n)) = (raw_of(int(&r, "lid_row_id")), text(&r, "display_name")) {
            names.entry(lid).or_insert(n);
        }
    }
    for (lid, number) in &number_of {
        if let Some(n) = names.get(number).cloned() {
            names.entry(lid.clone()).or_insert(n);
        }
    }
    let me = "me";
    let name_of = |jid: &str| names.get(jid).cloned().unwrap_or_else(|| jid.to_string());

    // The people of each group, present and past.
    let mut members: HashMap<i64, Vec<Member>> = HashMap::new();
    for r in rows_of(db, "group_participant_user", Some("_id")) {
        let (Some(group), Some(user)) = (int(&r, "group_jid_row_id"), int(&r, "user_jid_row_id"))
        else {
            continue;
        };
        let id = match jids.get(&user) {
            Some(j) if j.user == "0" || j.user.is_empty() => {
                own_id.clone().unwrap_or_else(|| j.raw.clone())
            }
            Some(j) => j.raw.clone(),
            None => continue,
        };
        members.entry(group).or_default().push(Member {
            name: names.get(&id).cloned(),
            id,
            admin: int(&r, "rank").unwrap_or(0) > 0,
            active: true,
        });
    }
    // Those who left, unless they are back (a member now).
    for r in rows_of(db, "group_past_participant_user", Some("_id")) {
        if let (Some(group), Some(id)) = (
            int(&r, "group_jid_row_id"),
            raw_of(int(&r, "user_jid_row_id")),
        ) {
            let now = members.entry(group).or_default();
            if now.iter().any(|m| m.id == id) {
                continue;
            }
            now.push(Member {
                name: names.get(&id).cloned(),
                id,
                admin: false,
                active: false,
            });
        }
    }

    let mut chats = Vec::new();
    // A chat's key by its row, for the messages.
    let mut key_of: HashMap<i64, String> = HashMap::new();
    // A chat's identifier row, for the calls made in it.
    let mut jid_row_of_chat: HashMap<i64, i64> = HashMap::new();
    let mut kinds: HashMap<String, ChatKind> = HashMap::new();
    for r in rows_of(db, "chat", Some("_id")) {
        let (Some(pk), Some(jid_row)) = (int(&r, "_id"), int(&r, "jid_row_id")) else {
            continue;
        };
        let Some(jid) = jids.get(&jid_row) else {
            continue;
        };
        let key = jid.raw.clone();
        key_of.insert(pk, key.clone());
        jid_row_of_chat.insert(pk, jid_row);
        let kind = match (jid.server.as_str(), jid.user.as_str()) {
            ("g.us", _) => ChatKind::Group,
            ("broadcast", "status") => ChatKind::Status,
            ("broadcast", _) => ChatKind::Broadcast,
            ("newsletter", _) => ChatKind::Channel,
            _ => ChatKind::Direct,
        };
        kinds.insert(key.clone(), kind);
        let group = kind == ChatKind::Group;
        let mut chat = Chat::new(
            key.clone(),
            kind,
            text(&r, "subject").or_else(|| names.get(&key).cloned()),
        );
        chat.archived = int(&r, "archived") == Some(1);
        chat.hidden = int(&r, "hidden") == Some(1);
        chat.unread = int(&r, "unseen_message_count")
            .unwrap_or(0)
            .clamp(0, i64::from(u32::MAX)) as u32;
        chat.last_message = when(int(&r, "sort_timestamp"));
        chat.created = group.then(|| when(int(&r, "created_timestamp"))).flatten();
        chat.members = members.remove(&jid_row).unwrap_or_default();
        chats.push(chat);
    }

    // What the messages carry, by message row.
    let mut media: HashMap<i64, Attachment> = HashMap::new();
    for (row, r) in by_message(db, "message_media") {
        media.insert(
            row,
            Attachment {
                path: text(&r, "file_path"),
                url: text(&r, "message_url"),
                title: text(&r, "media_name"),
                size: int(&r, "file_size").filter(|s| *s > 0).map(|s| s as u64),
                duration_s: int(&r, "media_duration")
                    .filter(|s| *s > 0)
                    .map(|s| s as u64),
                ..Attachment::default()
            },
        );
    }
    for (row, r) in by_message(db, "message_location") {
        let a = media.entry(row).or_default();
        a.latitude = real(&r, "latitude").filter(|v| *v != 0.0);
        a.longitude = real(&r, "longitude").filter(|v| *v != 0.0);
        a.title = a.title.take().or_else(|| text(&r, "place_name"));
        a.url = a.url.take().or_else(|| text(&r, "url"));
    }
    // The places of a store still in `messages`.
    each_row(
        db,
        "messages",
        Some("_id"),
        super::MAX_STORE_ROWS,
        &mut |r| {
            let (Some(row), Some(lat), Some(lon)) = (
                int(&r, "_id"),
                real(&r, "latitude").filter(|v| *v != 0.0),
                real(&r, "longitude").filter(|v| *v != 0.0),
            ) else {
                return;
            };
            if matches!(legacy_type(&r), Some(5 | 16)) {
                let a = media.entry(row).or_default();
                a.latitude = Some(lat);
                a.longitude = Some(lon);
            }
        },
    );
    for r in rows_of(db, "message_vcard", Some("_id")) {
        if let (Some(row), Some(name)) = (
            int(&r, "message_row_id"),
            text(&r, "vcard").and_then(|v| vcard_name(&v)),
        ) {
            media.entry(row).or_default().contact.get_or_insert(name);
        }
    }
    let mut links: HashSet<i64> = HashSet::new();
    for (row, r) in by_message(db, "message_text") {
        if let Some(url) = text(&r, "url") {
            let a = media.entry(row).or_default();
            a.url = Some(url);
            a.title = text(&r, "page_title");
            links.insert(row);
        }
    }
    // The miniature WhatsApp keeps in the database: a link's preview, a
    // place's map -- and, for a picture whose file the extraction lacks (the
    // user deleted it), the only one left. Made again as they are read
    // (`reduce`) and kept within a budget, those of the messages that name no
    // file first (nothing else draws them), then the pictures' (drawn only if
    // their file turns out to be missing); the rest counted (the account says
    // how many were left out).
    let mut thumbnail_bytes = 0usize;
    let mut thumbnails_left_out = 0usize;
    let mut pictures_later: HashSet<i64> = HashSet::new();
    for second in [false, true] {
        if second && pictures_later.is_empty() {
            break;
        }
        each_row(
            db,
            "message_thumbnail",
            Some("message_row_id"),
            super::MAX_STORE_ROWS,
            &mut |r| {
                let (Some(row), Some(bytes)) = (int(&r, "message_row_id"), blob(&r, "thumbnail"))
                else {
                    return;
                };
                if bytes.is_empty() {
                    return;
                }
                if second {
                    if !pictures_later.contains(&row) {
                        return;
                    }
                } else if let Some(path) = media.get(&row).and_then(|a| a.path.as_deref()) {
                    // A picture: its miniature only if the file is gone, after
                    // those nothing else draws.
                    if !has_file(path) {
                        pictures_later.insert(row);
                    }
                    return;
                }
                if thumbnail_bytes >= MAX_THUMBNAIL_BYTES {
                    thumbnails_left_out += 1;
                    return;
                }
                let Some(made) = reduce(bytes) else {
                    return;
                };
                thumbnail_bytes += made.len();
                media.entry(row).or_default().thumbnail_data = Some(made);
            },
        );
    }
    let systems: HashMap<i64, i64> = by_message(db, "message_system")
        .into_iter()
        .filter_map(|(row, r)| Some((row, int(&r, "action_type")?)))
        .collect();
    let mut involved: HashMap<i64, Vec<String>> = HashMap::new();
    for r in rows_of(db, "message_system_chat_participant", None) {
        if let (Some(row), Some(who)) = (
            int(&r, "message_row_id"),
            raw_of(int(&r, "user_jid_row_id")),
        ) {
            involved.entry(row).or_default().push(name_of(&who));
        }
    }
    let edited: HashMap<i64, Option<String>> = by_message(db, "message_edit_info")
        .into_iter()
        .map(|(row, r)| (row, when(int(&r, "edited_timestamp"))))
        .collect();
    let forwarded: HashMap<i64, i64> = by_message(db, "message_forwarded")
        .into_iter()
        .map(|(row, r)| (row, int(&r, "forward_score").unwrap_or(1).max(1)))
        .collect();
    let mut options: HashMap<i64, Vec<String>> = HashMap::new();
    for r in rows_of(db, "message_poll_option", Some("_id")) {
        if let (Some(row), Some(name)) = (int(&r, "message_row_id"), text(&r, "option_name")) {
            options.entry(row).or_default().push(name);
        }
    }
    let quoted = by_message(db, "message_quoted");

    // Reactions: the latest of each person to each message; an empty one
    // takes it back.
    let mut reaction_rows: HashMap<i64, (i64, String)> = HashMap::new();
    each_row(
        db,
        "message_add_on_reaction",
        Some("message_add_on_row_id"),
        MAX_SCANNED,
        &mut |r| {
            if let (Some(id), Some(emoji)) =
                (int(&r, "message_add_on_row_id"), text(&r, "reaction"))
            {
                if reaction_rows.len() < MAX_HELD {
                    reaction_rows.insert(id, (int(&r, "sender_timestamp").unwrap_or(0), emoji));
                }
            }
        },
    );
    let mut latest: HashMap<(i64, Option<i64>, bool), (i64, String)> = HashMap::new();
    each_row(db, "message_add_on", Some("_id"), MAX_SCANNED, &mut |r| {
        let (Some(id), Some(parent)) = (int(&r, "_id"), int(&r, "parent_message_row_id")) else {
            return;
        };
        let Some((at, emoji)) = reaction_rows.remove(&id) else {
            return;
        };
        let key = (
            parent,
            int(&r, "sender_jid_row_id"),
            int(&r, "from_me") == Some(1),
        );
        if latest.get(&key).is_none_or(|(t, _)| *t <= at) {
            latest.insert(key, (at, emoji));
        }
    });
    let mut reacted: HashMap<i64, Vec<(i64, String, String)>> = HashMap::new();
    for ((parent, sender, mine), (at, emoji)) in latest {
        if emoji.is_empty() {
            continue;
        }
        let who = if mine {
            me.to_string()
        } else {
            raw_of(sender).map_or_else(|| "?".into(), |j| name_of(&j))
        };
        reacted.entry(parent).or_default().push((at, emoji, who));
    }

    // The owner's messages, from a first pass over the table (the messages
    // are read a row at a time: never the whole table held as rows).
    let mut mine: HashSet<i64> = HashSet::new();
    let mut in_table = 0usize;
    each_row(
        db,
        "message",
        Some("_id"),
        super::MAX_STORE_ROWS,
        &mut |r| {
            in_table += 1;
            if int(&r, "from_me") == Some(1) {
                mine.extend(int(&r, "_id"));
            }
        },
    );
    // A store caught in the middle of the move to the 2022 layout (WhatsApp 2.20 on an Android 10
    // image): the new tables hold the chats and the files, the messages are still in `messages`.
    let legacy = in_table == 0 && db.table("messages").ok().flatten().is_some();
    if legacy {
        each_row(
            db,
            "messages",
            Some("_id"),
            super::MAX_STORE_ROWS,
            &mut |r| {
                if int(&r, "key_from_me") == Some(1) {
                    mine.extend(int(&r, "_id"));
                }
            },
        );
    }

    // Who received and read each message the owner sent (one row per
    // recipient: a big group's are many, the others' are of no use).
    let mut receipts: HashMap<i64, Vec<(String, String)>> = HashMap::new();
    let mut receipt_lines = 0usize;
    each_row(db, "receipt_user", Some("_id"), MAX_SCANNED, &mut |r| {
        let (Some(row), Some(who)) = (
            int(&r, "message_row_id").filter(|m| mine.contains(m)),
            raw_of(int(&r, "receipt_user_jid_row_id")),
        ) else {
            return;
        };
        let line = [
            ("played", int(&r, "played_timestamp")),
            ("read", int(&r, "read_timestamp")),
            ("delivered", int(&r, "receipt_timestamp")),
        ]
        .into_iter()
        .find_map(|(what, t)| Some(format!("{what} {} UTC", when(t)?)));
        if let Some(line) = line.filter(|_| receipt_lines < MAX_HELD) {
            receipt_lines += 1;
            receipts.entry(row).or_default().push((name_of(&who), line));
        }
    });

    // The calls the log keeps, to leave out the messages that only note them
    // (a note whose call the log lacks stays: it is the only trace of it).
    let call_rows = rows_of(db, "call_log", Some("_id"));
    let call_ids: HashSet<i64> = call_rows.iter().filter_map(|r| int(r, "_id")).collect();
    // When calls were made, by who they were made with (the group, else the
    // person, under their number and their hidden identifier alike).
    let mut call_times: HashMap<i64, Vec<i64>> = HashMap::new();
    for r in &call_rows {
        let (Some(t), Some(with)) = (
            int(r, "timestamp"),
            int(r, "group_jid_row_id")
                .filter(|g| *g != 0)
                .or_else(|| int(r, "jid_row_id")),
        ) else {
            continue;
        };
        for j in std::iter::once(with).chain(twin.get(&with).copied()) {
            call_times.entry(j).or_default().push(t);
        }
    }
    for times in call_times.values_mut() {
        times.sort_unstable();
    }
    // Whether the log has a call with `jid_row` at about `t`.
    let near_a_call = |jid_row: i64, t: i64| {
        call_times.get(&jid_row).is_some_and(|times| {
            let from = times.partition_point(|c| *c < t.saturating_sub(SAME_CALL_MS));
            times
                .get(from)
                .is_some_and(|c| *c <= t.saturating_add(SAME_CALL_MS))
        })
    };
    let linked_calls: HashSet<i64> = rows_of(db, "message_call_log", Some("message_row_id"))
        .iter()
        .filter(|r| int(r, "call_log_row_id").is_some_and(|c| call_ids.contains(&c)))
        .filter_map(|r| int(r, "message_row_id"))
        .collect();

    let mut messages = Vec::new();
    // A message is read the same way whether the table holds it or SQLite
    // deleted it and left it in the file (`carved`: a `Deleted` message, with
    // the text it had).
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut read_message = |r: Row, carved: Option<usize>| {
        {
            // A carved row with the `key_id` of a message already read is an
            // earlier version of it (or a second copy), not a deleted message.
            if let Some(key) = text(&r, "key_id") {
                if !seen_keys.insert(key) && carved.is_some() {
                    return;
                }
            }
            // A row id from the evidence at or above the calls' (a damaged row)
            // would pass for one of them: skipped. A carved row whose cell lost
            // its id has one made from its place in the file, below zero.
            let id = match (int(&r, "_id"), carved) {
                (Some(id), _) => Some(id).filter(|id| (0..CALL_ROW_BASE).contains(id)),
                (None, Some(n)) => Some(-(n as i64) - 1),
                (None, None) => None,
            };
            let (Some(row), Some(chat)) = (id, int(&r, "chat_row_id").and_then(|c| key_of.get(&c)))
            else {
                return;
            };
            let code = int(&r, "message_type").unwrap_or(0);
            let sent_ms = int(&r, "timestamp");
            // A call is told by the call log, which keeps all of them.
            if linked_calls.contains(&row)
                || (matches!(code, 10 | 90)
                    && sent_ms.is_some_and(|t| {
                        int(&r, "chat_row_id")
                            .and_then(|c| jid_row_of_chat.get(&c))
                            .is_some_and(|j| near_a_call(*j, t))
                    }))
            {
                return;
            }
            let from_me = int(&r, "from_me") == Some(1);
            let sender = if from_me {
                None
            } else {
                raw_of(int(&r, "sender_jid_row_id"))
                    .or_else(|| text(&r, "sender_raw"))
                    .or_else(|| (kinds.get(chat) != Some(&ChatKind::Group)).then(|| chat.clone()))
            };
            let mut kind = kind_of(code);
            if carved.is_some() {
                kind = MessageKind::Deleted;
            }
            let mut said = text(&r, "text_data").filter(|t| !t.is_empty());
            if kind == MessageKind::Text && links.contains(&row) && carved.is_none() {
                kind = MessageKind::Link;
            }
            let mut event = None;
            match code {
                7 => {
                    let action = systems.get(&row).copied();
                    event = action;
                    let who = involved.get(&row).map(|w| w.join(", "));
                    said = match (action, said, who) {
                        (Some(1), Some(subject), _) => Some(format!("subject changed: {subject}")),
                        (_, Some(t), _) => Some(t),
                        (Some(a), None, Some(w)) => Some(format!("system event {a}: {w}")),
                        (Some(a), None, None) => Some(format!("system event {a}")),
                        (None, None, _) => None,
                    };
                }
                66 => {
                    if let Some(o) = options.get(&row) {
                        said = Some(format!(
                            "{}: {}",
                            said.unwrap_or_else(|| "poll".into()),
                            o.join(" / ")
                        ));
                    }
                }
                10 => said = Some(call_text(vec!["missed".into()], None)),
                _ => {}
            }
            let mut attachment = media.remove(&row);
            if kind != MessageKind::Location {
                if let Some(a) = attachment.as_mut() {
                    a.latitude = None;
                    a.longitude = None;
                }
            }
            let quote = quoted.get(&row).map(|q| {
                let who = if int(q, "from_me") == Some(1) {
                    Some(me.to_string())
                } else {
                    raw_of(int(q, "sender_jid_row_id")).map(|j| name_of(&j))
                };
                (who, text(q, "text_data"), text(q, "key_id"))
            });
            messages.push((
                Message {
                    chat: chat.clone(),
                    row,
                    id: text(&r, "key_id"),
                    from_me,
                    sender_name: sender.as_ref().map(|s| name_of(s)),
                    sender,
                    sent: when(sent_ms),
                    kind,
                    text: said,
                    status: int(&r, "status"),
                    starred: int(&r, "starred") == Some(1),
                    event,
                    attachment,
                    quote: None,
                    reactions: None,
                    edits: edited.get(&row).map(|t| match t {
                        Some(t) => format!("edited {t} UTC (the earlier text is not kept)"),
                        None => "edited (the earlier text is not kept)".to_string(),
                    }),
                    receipts: receipts.remove(&row).filter(|_| from_me).map(|mut lines| {
                        lines.sort();
                        lines
                            .into_iter()
                            .map(|(who, what)| format!("{who}: {what}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    }),
                    forwarded: forwarded.get(&row).copied(),
                },
                quote,
            ));
        }
    };
    each_row(
        db,
        "message",
        Some("_id"),
        super::MAX_STORE_ROWS,
        &mut |r| read_message(r, None),
    );
    if legacy {
        let pk_of: HashMap<&str, i64> =
            key_of.iter().map(|(pk, key)| (key.as_str(), *pk)).collect();
        each_row(
            db,
            "messages",
            Some("_id"),
            super::MAX_STORE_ROWS,
            &mut |r| {
                if let Some(row) = legacy_row(&r, &pk_of) {
                    read_message(row, None);
                }
            },
        );
    }
    // What SQLite deleted and left in the file.
    for (n, (r, _)) in deleted_rows(db, "message", Some("_id"), super::MAX_STORE_ROWS)
        .into_iter()
        .enumerate()
    {
        read_message(r, Some(n));
    }

    // A reply's quoted message when the reply kept no words: found by its
    // identifier in the same chat.
    let index: HashMap<(String, String), usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(i, (m, _))| Some(((m.chat.clone(), m.id.clone()?), i)))
        .collect();
    let lines: Vec<Option<String>> = messages
        .iter()
        .map(|(m, q)| {
            let (who, words, key) = q.as_ref()?;
            let original = key
                .as_ref()
                .and_then(|k| index.get(&(m.chat.clone(), k.clone())))
                .map(|&i| &messages[i].0);
            let who = who
                .clone()
                .or_else(|| original.and_then(|o| author_label(o, Some(me))));
            let words = words.clone().or_else(|| original.map(words_of));
            quote_line(who, words)
        })
        .collect();
    let mut messages: Vec<Message> = messages.into_iter().map(|(m, _)| m).collect();
    for (m, quote) in messages.iter_mut().zip(lines) {
        m.quote = quote;
        if let Some(said) = reacted.remove(&m.row) {
            let mut said = said;
            said.sort();
            let said: Vec<(String, String)> = said
                .into_iter()
                .map(|(_, emoji, who)| (emoji, who))
                .collect();
            m.reactions = reactions_text(&said);
        }
    }

    add_calls(
        &call_rows,
        &jids,
        // A person's other identifier, both ways.
        &hidden_of
            .iter()
            .chain(&number_of)
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect(),
        &names,
        &mut chats,
        &mut messages,
        &mut kinds,
    );

    // People: the address book's, then whoever else is in a conversation.
    let mut counts: HashMap<String, u32> = HashMap::new();
    for chat in &chats {
        match chat.kind {
            ChatKind::Direct => *counts.entry(chat.key.clone()).or_default() += 1,
            ChatKind::Group => {
                for m in &chat.members {
                    *counts.entry(m.id.clone()).or_default() += 1;
                }
            }
            _ => {}
        }
    }
    // A hidden identifier whose number the address book has is that entry.
    let counts: HashMap<String, u32> =
        counts
            .into_iter()
            .fold(HashMap::new(), |mut merged, (id, n)| {
                let person = match number_of.get(&id) {
                    Some(number) if people.contains_key(number) => number.clone(),
                    _ => id,
                };
                *merged.entry(person).or_default() += n;
                merged
            });
    for id in counts.keys() {
        people.entry(id.clone()).or_insert_with(|| Contact {
            id: id.clone(),
            name: None,
            push_name: names.get(id).cloned(),
            lid: hidden_of.get(id).cloned(),
            ..Contact::default()
        });
    }
    let mut contacts: Vec<Contact> = people.into_values().collect();
    for c in &mut contacts {
        c.chats = counts.get(&c.id).copied().unwrap_or(0);
        if c.phone.is_none() && c.id.ends_with("@s.whatsapp.net") {
            c.phone = c.id.split('@').next().map(|n| format!("+{n}"));
        }
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));

    Store {
        account: Account {
            app: APP,
            id: own_id.clone(),
            name: None,
            facts: [("jid", own_id), ("lid", own.1.clone())]
                .into_iter()
                .filter_map(|(key, value)| {
                    Some(Fact {
                        key: key.into(),
                        value: value?,
                    })
                })
                .chain((thumbnails_left_out > 0).then(|| Fact {
                    key: "thumbnailsLeftOut".into(),
                    value: thumbnails_left_out.to_string(),
                }))
                .collect(),
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

/// The calls of `call_log` as messages of the conversation they were made in
/// (a group's, else the other person's; one the store has no conversation for
/// gets one).
fn add_calls(
    calls: &[Row],
    jids: &HashMap<i64, Jid>,
    other_id: &HashMap<String, String>,
    names: &HashMap<String, String>,
    chats: &mut Vec<Chat>,
    messages: &mut Vec<Message>,
    kinds: &mut HashMap<String, ChatKind>,
) {
    for r in calls {
        // A call's row, above any message's and below 2^53 (what the view's
        // numbers hold exactly); a row id from the evidence outside that is a
        // damaged row, skipped (never an overflow).
        let Some(row) = int(r, "_id")
            .filter(|pk| (0..CALL_ROW_BASE).contains(pk))
            .map(|pk| CALL_ROW_BASE + pk)
        else {
            continue;
        };
        let group = int(r, "group_jid_row_id")
            .filter(|g| *g != 0)
            .and_then(|g| jids.get(&g));
        let peer = int(r, "jid_row_id").and_then(|j| jids.get(&j));
        let Some(raw) = group.or(peer).map(|j| j.raw.clone()) else {
            continue;
        };
        // A person the store knows by their other identifier: the hidden one
        // of a number, the number of a hidden one.
        let chat = if kinds.contains_key(&raw) {
            raw.clone()
        } else {
            other_id
                .get(&raw)
                .filter(|other| kinds.contains_key(*other))
                .cloned()
                .unwrap_or_else(|| raw.clone())
        };
        if !kinds.contains_key(&chat) {
            let kind = if group.is_some() {
                ChatKind::Group
            } else {
                ChatKind::Direct
            };
            kinds.insert(chat.clone(), kind);
            chats.push(Chat::new(chat.clone(), kind, names.get(&chat).cloned()));
        }
        let incoming = int(r, "from_me") == Some(0);
        let seconds = int(r, "duration").filter(|s| *s > 0);
        let result = int(r, "call_result").unwrap_or(0);
        let mut parts = vec![if int(r, "video_call") == Some(1) {
            "video"
        } else {
            "voice"
        }
        .to_string()];
        parts.push(if incoming { "incoming" } else { "outgoing" }.into());
        if group.is_some() {
            parts.push("group".into());
        }
        if seconds.is_none() {
            // 2 is the code of a call nobody answered on this phone; the others
            // are not told apart, so the application's own code is kept.
            if incoming && result == 2 {
                parts.push("missed".into());
            } else {
                parts.push("not connected".into());
                parts.push(format!("outcome {result}"));
            }
        }
        let sender = incoming.then(|| peer.map(|p| p.raw.clone())).flatten();
        messages.push(Message {
            chat,
            row,
            id: text(r, "call_id"),
            from_me: !incoming,
            sender_name: sender.as_ref().and_then(|s| names.get(s).cloned()),
            sender,
            sent: when(int(r, "timestamp")),
            kind: MessageKind::Call,
            text: Some(call_text(parts, seconds)),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }
}

#[cfg(test)]
mod tests;
