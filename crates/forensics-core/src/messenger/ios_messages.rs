//! Messages on an iPhone: `private/var/mobile/Library/SMS/sms.db`, the store of
//! iMessage, SMS and RCS (the same schema as a Mac's `chat.db`, which the
//! macOS artefacts read). It belongs to the phone, not to a messaging
//! application: the "Extractions mobiles" treatment reads it, with the phone's
//! address book (`Library/AddressBook/AddressBook.sqlitedb`) naming the people
//! and its pictures (`AddressBookImages.sqlitedb`) their faces.
//!
//! - `chat`: a conversation (`guid` `iMessage;-;+33…`, `style` 45 two people,
//!   43 a group), `chat_handle_join` its people (`handle`: a number or an
//!   address, with its service).
//! - `message`: `chat_message_join` places it; `date` is Core Data's time in
//!   nanoseconds since 2001 (seconds before iOS 11), the text is `text` or, when
//!   the application kept the styled text, the `NSAttributedString` of
//!   `attributedBody` (a typedstream: its plain text is read here).
//! - `attachment`, by `message_attachment_join`: `~/Library/SMS/Attachments/…`.
//! - A tapback (`associated_message_type` 2000-2006, removed 3000-3006) is no
//!   message: it is a reaction of the message `associated_message_guid` names.
//!   A reply names its original in `thread_originator_guid`. An edit's earlier
//!   texts are in `message_summary_info` (`ec`), an unsent part in `rp`.
//! - `item_type` is a group event (1 members, 2 name, 3 left and the icon), a
//!   shared location (4), a kept recording (5), FaceTime (6): the meanings are
//!   those of `imessage-exporter`'s `GroupAction`.
//! - `chat_recoverable_message_join`: the messages deleted recently, still there.
//! - A live `message` no join puts in a conversation was taken out of it (its
//!   conversation deleted, or the message itself, the row not purged yet): a
//!   `Deleted` message, in the one two-person conversation whose
//!   `chat_identifier` is its number (`handle`), else in the unassigned one.
//! - The rows SQLite deleted and left in the file (`sqlite::carve`): messages the
//!   phone forgot. They are `Deleted` messages with the text they had, in the
//!   conversation the carved `chat_message_join` row gives, else in the
//!   unassigned one; a row whose `guid` a live message has is an earlier version
//!   of it (an edit), not a deleted message, and is left out. Their `row` is
//!   their `ROWID` when the cell kept it, else a negative number made from their
//!   order in the file.
//!
//! Untrusted bytes: every loop is bounded, nothing is sized by a value on disk,
//! nothing panics.

use std::collections::HashMap;
use std::sync::Arc;

use super::address_book::{phone_key, AddressBook};
use super::{
    author_label, quote_line, reactions_text, words_of, Account, Attachment, Chat, ChatKind,
    Contact, Fact, Member, Message, MessageKind, PictureOwner, PictureSource, ProfilePicture,
    Store,
};
use crate::sqlite::rows::{blob, deleted_rows, int, real, table_rows_up_to, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "ios_messages";

/// Rows read of the biggest table at most.
const MAX_ROWS: usize = 3_000_000;
/// A message's row in the account for an attachment beyond the first.
const EXTRA_ATTACHMENT_ROW: i64 = 1 << 50;
/// The conversation of the messages no conversation holds.
const UNASSIGNED: &str = "unassigned";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is the Messages store of a phone (`…/Library/SMS/sms.db`).
pub fn is_sms_db(path: &str) -> bool {
    path.to_lowercase()
        .replace('\\', "/")
        .ends_with("/library/sms/sms.db")
}

/// The folder of the phone's user library (`…/mobile/Library`) a store of its
/// `Library/SMS` folder sits in, the address book being beside it.
pub fn library_of(path: &str) -> Option<&str> {
    // ASCII lower case: the offsets of the lowered text are those of the path.
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    let end = lower.rfind("/library/sms/")? + "/library".len();
    path.get(..end)
}

/// Core Data's time -- nanoseconds since 2001, or seconds before iOS 11 -- as
/// a UTC time.
fn when(date: i64) -> Option<String> {
    if date <= 0 {
        return None;
    }
    let seconds = if date > 1_000_000_000_000 {
        date as f64 / 1e9
    } else {
        date as f64
    };
    seconds_to_time(seconds)
}

fn seconds_to_time(seconds: f64) -> Option<String> {
    let t = crate::util::apple_to_unix(seconds).filter(|t| *t > 0)?;
    crate::dates::text(t)
}

/// The plain text of an `NSAttributedString` typedstream (`attributedBody`,
/// and the earlier texts of an edit): the string that follows the `NSString`
/// class, `+` and its length (one byte, or `0x81` and two, `0x82` and four).
/// Objects (an attachment's `U+FFFC`) are left out.
pub fn typedstream_text(bytes: &[u8]) -> Option<String> {
    let class = bytes.windows(8).position(|w| w == b"NSString")?;
    let marker = bytes[class..].windows(2).position(|w| w == [0x01, b'+'])? + class + 2;
    let first = *bytes.get(marker)?;
    let (len, start) = match first {
        0x81 => (
            usize::from(u16::from_le_bytes(
                bytes.get(marker + 1..marker + 3)?.try_into().ok()?,
            )),
            marker + 3,
        ),
        0x82 => (
            usize::try_from(u32::from_le_bytes(
                bytes.get(marker + 1..marker + 5)?.try_into().ok()?,
            ))
            .ok()?,
            marker + 5,
        ),
        n if n < 0x80 => (usize::from(n), marker + 1),
        _ => return None,
    };
    // `get` clamps to what is there: a length that runs past the end reads to it.
    let body = bytes.get(start..start.checked_add(len)?.min(bytes.len()))?;
    let text = String::from_utf8_lossy(body)
        .replace('\u{fffc}', "")
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

/// The pictures of the address book (`AddressBookImages.sqlitedb`), by person:
/// the full-size one, else the thumbnail.
fn book_pictures(images: &Database) -> HashMap<i64, Vec<u8>> {
    /// A picture no bigger than this is kept.
    const MAX_BYTES: usize = 8 << 20;
    let mut out: HashMap<i64, Vec<u8>> = HashMap::new();
    for table in ["ABThumbnailImage", "ABFullSizeImage"] {
        for r in table_rows_up_to(images, table, None, MAX_ROWS) {
            if let (Some(person), Some(data)) = (int(&r, "record_id"), blob(&r, "data")) {
                // Image data starts with the picture itself (JPEG, PNG): a
                // thumbnail is a raw bitmap and is of no use.
                let picture = data.starts_with(&[0xff, 0xd8]) || data.starts_with(b"\x89PNG");
                if picture && !data.is_empty() && data.len() <= MAX_BYTES {
                    out.insert(person, data.to_vec());
                }
            }
        }
    }
    out
}

/// What a tapback says (`associated_message_type` 2000-2006), or `None`.
fn tapback_emoji(code: i64, custom: Option<&str>) -> Option<String> {
    Some(match code {
        2006 => custom
            .filter(|c| !c.is_empty())
            .unwrap_or("[reaction]")
            .to_string(),
        2007 => "[sticker]".into(),
        2000 => "❤️".into(),
        2001 => "👍".into(),
        2002 => "👎".into(),
        2003 => "😂".into(),
        2004 => "‼️".into(),
        2005 => "❓".into(),
        _ => return None,
    })
}

/// The identifier of the message a tapback or a reply names
/// (`p:0/3A6F…`, `bp:3A6F…`, or a bare one).
fn target_guid(reference: &str) -> &str {
    let after = reference.rsplit_once('/').map_or(reference, |(_, g)| g);
    after.strip_prefix("bp:").unwrap_or(after)
}

/// How an attachment is a kind of message.
fn attachment_kind(
    mime: Option<&str>,
    uti: Option<&str>,
    name: Option<&str>,
    sticker: bool,
) -> MessageKind {
    if sticker {
        return MessageKind::Sticker;
    }
    let mime = mime.unwrap_or_default().to_lowercase();
    let uti = uti.unwrap_or_default().to_lowercase();
    let ext = name
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_lowercase())
        .unwrap_or_default();
    if mime.starts_with("image/") || uti.contains("image") || uti.contains("heic") {
        MessageKind::Image
    } else if mime.starts_with("video/") || uti.contains("movie") || uti.contains("video") {
        MessageKind::Video
    } else if mime.starts_with("audio/")
        || uti.contains("audio")
        || matches!(ext.as_str(), "caf" | "m4a" | "amr")
    {
        MessageKind::Audio
    } else if mime == "text/vcard" || ext == "vcf" {
        MessageKind::Contact
    } else if mime == "text/x-vlocation" || uti.contains("location") {
        MessageKind::Location
    } else {
        MessageKind::Document
    }
}

/// An attachment's path relative to the Messages folder (`Library/SMS`).
fn attachment_path(filename: &str) -> String {
    let normal = filename.replace('\\', "/");
    // ASCII lower case: the offsets of the lowered text are those of the path.
    match normal.to_ascii_lowercase().rfind("library/sms/") {
        Some(at) => normal
            .get(at + "library/sms/".len()..)
            .unwrap_or_default()
            .to_string(),
        None => normal.trim_start_matches("~/").to_string(),
    }
}

/// The conversations, people and messages of `db` (`sms.db`), the people named
/// from `book` (the phone's address book) and shown with `images` (its pictures).
pub fn read(db: &Database, book: Option<&Database>, images: Option<&Database>) -> Store {
    read_with_calls(db, book, images, None)
}

/// A call's row in the account, above any message's.
const CALL_ROW_BASE: i64 = 1 << 52;

/// The calls of `calls` (`CallHistory.storedata`) as messages of the conversation
/// with the same number, or of one the log creates: `ZCALLTYPE` 1 is a phone
/// call, 8 a FaceTime video call, 16 a FaceTime audio call, 0 a call of another
/// application (`ZSERVICE_PROVIDER`: `…WhatsApp`).
fn add_calls(
    calls: &Database,
    book: &AddressBook,
    chats: &mut Vec<Chat>,
    messages: &mut Vec<Message>,
    people: &mut Vec<String>,
) {
    // The conversation with each number or address, by what tells it apart.
    let tell = |id: &str| -> String {
        if id.contains('@') {
            id.trim().to_lowercase()
        } else {
            phone_key(id).unwrap_or_else(|| id.to_string())
        }
    };
    let mut by_person: HashMap<String, String> = HashMap::new();
    for c in chats.iter().filter(|c| c.kind == ChatKind::Direct) {
        let id = c.key.rsplit(';').next().unwrap_or(&c.key);
        by_person.entry(tell(id)).or_insert_with(|| c.key.clone());
    }
    for r in table_rows_up_to(calls, "ZCALLRECORD", Some("Z_PK"), MAX_ROWS) {
        let Some(pk) = int(&r, "Z_PK") else { continue };
        // The address is stored as a blob of text.
        let address = blob(&r, "ZADDRESS")
            .map(|b| String::from_utf8_lossy(b).trim().to_string())
            .or_else(|| text(&r, "ZADDRESS"))
            .filter(|a| !a.is_empty());
        let key = match &address {
            Some(a) => by_person.get(&tell(a)).cloned().unwrap_or_else(|| {
                let key = format!("Call;-;{a}");
                by_person.insert(tell(a), key.clone());
                let name = book.name_of(a).cloned().unwrap_or_else(|| a.clone());
                chats.push(Chat::new(key.clone(), ChatKind::Direct, Some(name)));
                key
            }),
            None => {
                let key = "Call;-;(no number)".to_string();
                if !chats.iter().any(|c| c.key == key) {
                    chats.push(Chat::new(
                        key.clone(),
                        ChatKind::Direct,
                        Some("(calls with no number)".into()),
                    ));
                }
                key
            }
        };
        let originated = int(&r, "ZORIGINATED") == Some(1);
        let answered = int(&r, "ZANSWERED") == Some(1);
        let seconds = real(&r, "ZDURATION").map(|d| d.round() as i64);
        let provider = text(&r, "ZSERVICE_PROVIDER").unwrap_or_default();
        let kind = match int(&r, "ZCALLTYPE").unwrap_or(1) {
            8 => "FaceTime video",
            16 => "FaceTime audio",
            0 => "app call",
            _ => "phone",
        };
        let mut parts = vec![kind.to_string()];
        if int(&r, "ZCALLTYPE") == Some(0) {
            if let Some(app) = provider.rsplit('.').next().filter(|a| !a.is_empty()) {
                parts.push(app.to_string());
            }
        }
        parts.push(if originated { "outgoing" } else { "incoming" }.into());
        parts.push(
            match (originated, answered) {
                (_, true) => "connected",
                (true, false) => "not answered",
                (false, false) => "missed",
            }
            .into(),
        );
        if let Some(name) = text(&r, "ZNAME").filter(|n| !n.trim().is_empty()) {
            parts.push(format!("caller id {name}"));
        }
        if let Some(place) = text(&r, "ZLOCATION").filter(|n| !n.trim().is_empty()) {
            parts.push(format!("from {place}"));
        }
        if let Some(a) = &address {
            people.push(a.clone());
        }
        messages.push(Message {
            chat: key,
            row: CALL_ROW_BASE.saturating_add(pk.clamp(0, CALL_ROW_BASE)),
            id: text(&r, "ZUNIQUE_ID"),
            from_me: originated,
            sender: (!originated).then(|| address.clone()).flatten(),
            sender_name: (!originated)
                .then(|| address.as_deref().and_then(|a| book.name_of(a).cloned()))
                .flatten(),
            sent: real(&r, "ZDATE").and_then(seconds_to_time),
            kind: MessageKind::Call,
            text: Some(super::call_text(parts, seconds)),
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

/// [`read`] with the phone's call history (`CallHistory.storedata`).
pub fn read_with_calls(
    db: &Database,
    book: Option<&Database>,
    images: Option<&Database>,
    calls: Option<&Database>,
) -> Store {
    let book_data = book.map(AddressBook::read).unwrap_or_default();
    let faces = images.map(book_pictures).unwrap_or_default();

    let handles: HashMap<i64, String> = table_rows_up_to(db, "handle", Some("ROWID"), MAX_ROWS)
        .iter()
        .filter_map(|r| Some((int(r, "ROWID")?, text(r, "id")?)))
        .collect();
    let name_of = |handle: &str| -> Option<String> { book_data.name_of(handle).cloned() };

    // The conversations.
    let chat_rows = table_rows_up_to(db, "chat", Some("ROWID"), MAX_ROWS);
    let mut members_of: HashMap<i64, Vec<Member>> = HashMap::new();
    for r in table_rows_up_to(db, "chat_handle_join", None, MAX_ROWS) {
        if let (Some(chat), Some(id)) = (
            int(&r, "chat_id"),
            int(&r, "handle_id").and_then(|h| handles.get(&h)),
        ) {
            members_of.entry(chat).or_default().push(Member {
                id: id.clone(),
                name: name_of(id),
                admin: false,
                active: true,
            });
        }
    }
    let mut chat_key: HashMap<i64, String> = HashMap::new();
    // The two-person conversation of each number (`None`: more than one).
    let mut direct_of: HashMap<String, Option<String>> = HashMap::new();
    let mut chats: Vec<Chat> = Vec::new();
    let mut own: HashMap<String, u32> = HashMap::new();
    let mut logins: HashMap<String, u32> = HashMap::new();
    for r in &chat_rows {
        let (Some(pk), Some(key)) = (int(r, "ROWID"), text(r, "guid")) else {
            continue;
        };
        chat_key.insert(pk, key.clone());
        if let Some(h) = text(r, "last_addressed_handle").filter(|h| !h.is_empty()) {
            *own.entry(h).or_default() += 1;
        }
        if let Some(l) = text(r, "account_login").filter(|l| l.len() > 2) {
            *logins.entry(l).or_default() += 1;
        }
        let style = int(r, "style").unwrap_or(0);
        let kind = match style {
            45 => ChatKind::Direct,
            43 => ChatKind::Group,
            other => ChatKind::Other(other),
        };
        let identifier = text(r, "chat_identifier").unwrap_or_default();
        if kind == ChatKind::Direct && !identifier.is_empty() {
            direct_of
                .entry(identifier.clone())
                .and_modify(|k| *k = None)
                .or_insert_with(|| Some(key.clone()));
        }
        let name = text(r, "display_name")
            .filter(|n| !n.trim().is_empty())
            .or_else(|| {
                (kind == ChatKind::Direct)
                    .then(|| name_of(&identifier))
                    .flatten()
            })
            .or_else(|| {
                (kind == ChatKind::Direct)
                    .then(|| identifier.clone())
                    .filter(|n| !n.is_empty())
            });
        let mut chat = Chat::new(key, kind, name);
        chat.archived = int(r, "is_archived") == Some(1);
        chat.hidden = int(r, "is_filtered").unwrap_or(0) > 0;
        chat.members = members_of.remove(&pk).unwrap_or_default();
        chats.push(chat);
    }

    // The messages' conversations; the recently deleted ones' too.
    let mut message_chat: HashMap<i64, i64> = HashMap::new();
    for r in table_rows_up_to(db, "chat_message_join", None, MAX_ROWS) {
        if let (Some(c), Some(m)) = (int(&r, "chat_id"), int(&r, "message_id")) {
            message_chat.insert(m, c);
        }
    }
    // The joins SQLite deleted with their messages, for the messages it deleted;
    // by date too (`message_date` is the message's `date`), which gives a carved
    // message the rowid its own cell lost -- when no other join has that date.
    let mut joined_at: HashMap<i64, Option<i64>> = HashMap::new();
    for (r, _) in deleted_rows(db, "chat_message_join", None, MAX_ROWS) {
        if let (Some(c), Some(m)) = (int(&r, "chat_id"), int(&r, "message_id")) {
            message_chat.entry(m).or_insert(c);
            if let Some(d) = int(&r, "message_date") {
                joined_at
                    .entry(d)
                    .and_modify(|e| *e = None)
                    .or_insert(Some(m));
            }
        }
    }
    let mut recoverable: HashMap<i64, i64> = HashMap::new();
    for r in table_rows_up_to(db, "chat_recoverable_message_join", None, MAX_ROWS) {
        if let (Some(c), Some(m)) = (int(&r, "chat_id"), int(&r, "message_id")) {
            message_chat.entry(m).or_insert(c);
            recoverable.insert(m, c);
        }
    }

    // The attachments of each message.
    let mut attachment_rows: HashMap<i64, Row> = HashMap::new();
    for r in table_rows_up_to(db, "attachment", Some("ROWID"), MAX_ROWS) {
        if let Some(pk) = int(&r, "ROWID") {
            attachment_rows.insert(pk, r);
        }
    }
    let mut attachments_of: HashMap<i64, Vec<i64>> = HashMap::new();
    for r in table_rows_up_to(db, "message_attachment_join", None, MAX_ROWS) {
        if let (Some(m), Some(a)) = (int(&r, "message_id"), int(&r, "attachment_id")) {
            attachments_of.entry(m).or_default().push(a);
        }
    }

    let me_number = own
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        .map(|(h, _)| h.clone());
    let me_label = me_number.clone();

    // The messages, a first time: tapbacks and the identifiers of the rest.
    let rows = table_rows_up_to(db, "message", Some("ROWID"), MAX_ROWS);
    // The messages deleted from the file, after the live ones: not the earlier
    // versions of a live message (same `guid`), not one carved twice.
    let live_guids: std::collections::HashSet<String> =
        rows.iter().filter_map(|r| text(r, "guid")).collect();
    let mut seen_guids = std::collections::HashSet::new();
    let carved: Vec<Row> = deleted_rows(db, "message", Some("ROWID"), MAX_ROWS)
        .into_iter()
        .map(|(r, _)| r)
        .filter(|r| match text(r, "guid") {
            Some(g) => !live_guids.contains(&g) && seen_guids.insert(g),
            None => true,
        })
        .collect();
    let mut by_guid: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    // `(emoji, who)` of each message, by its identifier, in order.
    let mut tapbacks: HashMap<String, Vec<(String, String)>> = HashMap::new();
    // The identifier a message answers, by the message's position.
    let mut replies: Vec<(usize, String)> = Vec::new();
    let mut extras: Vec<Message> = Vec::new();
    let mut unassigned = false;
    let live_rows: std::collections::HashSet<i64> =
        rows.iter().filter_map(|r| int(r, "ROWID")).collect();
    let all = rows
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)));
    for (n, (r, is_carved)) in all.enumerate() {
        // A carved row whose cell lost its rowid has the one its join names, else
        // one made from its place in the file.
        let row = match (int(r, "ROWID"), is_carved) {
            (Some(row), _) => row,
            (None, true) => int(r, "date")
                .and_then(|d| joined_at.get(&d).copied().flatten())
                .filter(|m| !live_rows.contains(m))
                .unwrap_or(-(n as i64) - 1),
            (None, false) => continue,
        };
        let from_me = int(r, "is_from_me") == Some(1);
        let handle = int(r, "handle_id").and_then(|h| handles.get(&h));
        // A message no join puts in a conversation was taken out of it: the
        // conversation deleted, or the message (its row not purged yet). It is
        // still evidence: in the one two-person conversation of its number
        // when there is one, else in a conversation of its own.
        let joined = message_chat.get(&row).and_then(|c| chat_key.get(c));
        let removed = joined.is_none();
        let chat = match joined.or_else(|| {
            handle
                .and_then(|h| direct_of.get(h))
                .and_then(Option::as_ref)
        }) {
            Some(key) => key.as_str(),
            None => {
                unassigned = true;
                UNASSIGNED
            }
        };
        let sender = (!from_me).then(|| handle.cloned()).flatten();
        let sender_name = sender.as_deref().and_then(&name_of);
        let who = if from_me {
            me_label.clone().unwrap_or_else(|| "me".into())
        } else {
            sender_name
                .clone()
                .or_else(|| sender.clone())
                .unwrap_or_default()
        };

        // A tapback is a reaction, not a message.
        let association = int(r, "associated_message_type").unwrap_or(0);
        if (2000..=2007).contains(&association) || (3000..=3007).contains(&association) {
            // A reaction that was deleted says nothing of a message that is there.
            if let Some(target) = text(r, "associated_message_guid").filter(|_| !is_carved) {
                let custom = text(r, "associated_message_emoji");
                let adding = association < 3000;
                if let Some(emoji) = tapback_emoji(
                    if adding {
                        association
                    } else {
                        association - 1000
                    },
                    custom.as_deref(),
                ) {
                    let list = tapbacks
                        .entry(target_guid(&target).to_string())
                        .or_default();
                    if adding {
                        list.push((emoji, who));
                    } else {
                        list.retain(|(e, w)| !(e == &emoji && w == &who));
                    }
                }
            }
            continue;
        }

        let sent = when(int(r, "date").unwrap_or(0));
        let item_type = int(r, "item_type").unwrap_or(0);
        let mut said = text(r, "text")
            .map(|t| t.replace('\u{fffc}', "").trim().to_string())
            .filter(|t| !t.is_empty())
            .or_else(|| blob(r, "attributedBody").and_then(typedstream_text))
            .map(|t| t.chars().take(MAX_TEXT).collect::<String>());
        if let Some(subject) = text(r, "subject").filter(|s| !s.trim().is_empty()) {
            said = Some(match said {
                Some(t) => format!("{subject}\n\n{t}"),
                None => subject,
            });
        }

        let mut kind = MessageKind::Text;
        let mut event = None;
        if item_type != 0 {
            let words = item_words(r, item_type, handle, &handles, &name_of);
            kind = MessageKind::System;
            event = Some(item_type);
            said = Some(words);
        }
        // An app's bubble: a link's preview, a Find My location, a handwritten note.
        if let Some(bundle) = text(r, "balloon_bundle_id").filter(|_| item_type == 0) {
            if bundle.contains("URLBalloonProvider") {
                kind = MessageKind::Link;
            } else if said.is_none() {
                let short = bundle.rsplit('.').next().unwrap_or(&bundle);
                said = Some(format!("app message: {short}"));
                kind = MessageKind::Other(-1);
            }
        }

        // The attachments: the first goes with the message, the others follow.
        let mut files: Vec<(MessageKind, Attachment, i64)> = Vec::new();
        for a in attachments_of
            .get(&row)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let Some(att) = attachment_rows.get(a) else {
                continue;
            };
            if int(att, "hide_attachment") == Some(1) {
                continue;
            }
            let Some(filename) = text(att, "filename") else {
                continue;
            };
            if filename.ends_with(".pluginPayloadAttachment") {
                continue;
            }
            let k = attachment_kind(
                text(att, "mime_type").as_deref(),
                text(att, "uti").as_deref(),
                text(att, "transfer_name").as_deref(),
                int(att, "is_sticker") == Some(1),
            );
            files.push((
                k,
                Attachment {
                    path: Some(attachment_path(&filename)),
                    title: text(att, "transfer_name"),
                    size: int(att, "total_bytes").filter(|s| *s > 0).map(|s| s as u64),
                    ..Default::default()
                },
                *a,
            ));
        }
        let mut first = files.into_iter();
        let first_file = first.next();
        if let Some((k, _, _)) = &first_file {
            if item_type == 0 && !matches!(kind, MessageKind::Link) {
                kind = *k;
            }
        }
        let info = blob(r, "message_summary_info").and_then(summary);
        let unsent = info.as_ref().is_some_and(|s| s.unsent);
        let deleted = unsent || is_carved || removed || recoverable.contains_key(&row);
        if deleted {
            kind = MessageKind::Deleted;
        }

        let received = int(r, "date_read").and_then(when);
        let delivered = int(r, "date_delivered").and_then(when);
        let mut receipt_lines = Vec::new();
        if from_me {
            if let Some(d) = &delivered {
                receipt_lines.push(format!("delivered {d} UTC"));
            }
            if let Some(d) = &received {
                receipt_lines.push(format!("read {d} UTC"));
            }
        } else if let Some(d) = &received {
            receipt_lines.push(format!("read on this phone {d} UTC"));
        }
        let edits = info
            .map(|s| s.earlier)
            .filter(|e| !e.is_empty())
            .map(|e| e.join("\n"))
            .or_else(|| {
                (int(r, "date_edited").unwrap_or(0) > 0)
                    .then(|| "edited (the earlier text is not kept)".to_string())
            });

        let idx = messages.len();
        if let Some(guid) = text(r, "guid").filter(|_| !is_carved) {
            by_guid.insert(guid, idx);
        }
        if let Some(original) = text(r, "thread_originator_guid") {
            replies.push((idx, original));
        }
        messages.push(Message {
            chat: chat.to_string(),
            row,
            id: text(r, "guid"),
            from_me,
            sender,
            sender_name,
            sent: sent.clone(),
            kind,
            text: said,
            status: None,
            starred: false,
            event,
            attachment: first_file.map(|(_, a, _)| a),
            quote: None,
            reactions: None,
            edits,
            receipts: (!receipt_lines.is_empty()).then(|| receipt_lines.join("\n")),
            forwarded: (int(r, "is_forward") == Some(1)).then_some(1),
        });
        // More than one attachment: each further one is a message of its own.
        for (k, a, pk) in first {
            extras.push(Message {
                chat: chat.to_string(),
                // The attachment's own row names the message: stable, and unique.
                row: EXTRA_ATTACHMENT_ROW.saturating_add(pk.clamp(0, EXTRA_ATTACHMENT_ROW)),
                id: None,
                from_me,
                sender: messages[idx].sender.clone(),
                sender_name: messages[idx].sender_name.clone(),
                sent: sent.clone(),
                kind: k,
                text: None,
                status: None,
                starred: false,
                event: None,
                attachment: Some(a),
                quote: None,
                reactions: None,
                edits: None,
                receipts: None,
                forwarded: None,
            });
        }
    }

    // What each reply answers.
    for (idx, original) in replies {
        let Some(&target) = by_guid.get(target_guid(&original)) else {
            continue;
        };
        let line = {
            let t = &messages[target];
            quote_line(author_label(t, me_label.as_deref()), Some(words_of(t)))
        };
        messages[idx].quote = line;
    }
    // The tapbacks of each message.
    for (guid, said) in tapbacks {
        if let Some(&idx) = by_guid.get(&guid) {
            messages[idx].reactions = reactions_text(&said);
        }
    }
    messages.extend(extras);

    let mut call_people: Vec<String> = Vec::new();
    if let Some(calls) = calls {
        add_calls(
            calls,
            &book_data,
            &mut chats,
            &mut messages,
            &mut call_people,
        );
    }
    if unassigned {
        chats.push(Chat::new(
            UNASSIGNED.into(),
            ChatKind::Other(-1),
            Some("(deleted messages of no conversation)".into()),
        ));
    }
    // The last message of each conversation.
    let mut last: HashMap<&str, &str> = HashMap::new();
    for m in &messages {
        if let Some(s) = m.sent.as_deref() {
            let e = last.entry(m.chat.as_str()).or_insert(s);
            if s > *e {
                *e = s;
            }
        }
    }
    let last: HashMap<String, String> = last
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    for chat in &mut chats {
        chat.last_message = last.get(&chat.key).cloned();
    }

    // The people: every handle once, with the address book's name and picture.
    let mut contacts: Vec<Contact> = Vec::new();
    let mut pictures: Vec<ProfilePicture> = Vec::new();
    let mut in_chats: HashMap<String, std::collections::HashSet<&str>> = HashMap::new();
    for chat in &chats {
        for m in &chat.members {
            in_chats
                .entry(m.id.clone())
                .or_default()
                .insert(chat.key.as_str());
        }
    }
    let mut ids: Vec<&String> = handles.values().chain(call_people.iter()).collect();
    ids.sort();
    ids.dedup();
    for id in ids {
        let person = book_data.person(id);
        contacts.push(Contact {
            id: id.clone(),
            name: person.and_then(|p| book_data.names.get(&p).cloned()),
            phone: (!id.contains('@')).then(|| id.clone()),
            address_book: person.is_some(),
            chats: in_chats.get(id.as_str()).map_or(0, |s| s.len() as u32),
            ..Default::default()
        });
        if let Some(face) = person.and_then(|p| faces.get(&p)) {
            pictures.push(ProfilePicture {
                owner: PictureOwner::Contact,
                key: id.clone(),
                source: PictureSource::Bytes(Arc::from(face.as_slice())),
            });
        }
    }

    let mut facts = Vec::new();
    if let Some(n) = me_number.as_ref().filter(|n| !n.contains('@')) {
        facts.push(Fact {
            key: "phone".into(),
            value: n.clone(),
        });
    }
    let mut accounts: Vec<(&String, &u32)> = logins.iter().collect();
    accounts.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    for (login, _) in accounts {
        // `P:+33…` is a number, `E:name@…` an address, `E:` nothing.
        let value = login.split_once(':').map_or(login.as_str(), |(_, v)| v);
        if !value.is_empty() && value != "(null)" && Some(value) != me_number.as_deref() {
            facts.push(Fact {
                key: "account".into(),
                value: value.to_string(),
            });
        }
    }
    Store {
        account: Account {
            app: APP,
            id: me_number,
            name: None,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures,
    }
}

/// The words of a group event, a shared location, a kept recording, a call
/// (`item_type` 1 to 6), as `imessage-exporter` reads them.
fn item_words(
    r: &Row,
    item_type: i64,
    handle: Option<&String>,
    handles: &HashMap<i64, String>,
    name_of: &dyn Fn(&str) -> Option<String>,
) -> String {
    let label = |id: &str| name_of(id).unwrap_or_else(|| id.to_string());
    let other = int(r, "other_handle")
        .filter(|h| *h != 0)
        .and_then(|h| handles.get(&h))
        .map(|id| label(id));
    let by = handle.map(|id| label(id));
    let action = int(r, "group_action_type").unwrap_or(0);
    match (item_type, action) {
        // The member added is the sender: they changed their own number.
        (1, 0)
            if int(r, "other_handle").is_some_and(|h| h != 0)
                && int(r, "other_handle") == int(r, "handle_id") =>
        {
            format!(
                "phone number changed: {}",
                other.unwrap_or_else(|| "?".into())
            )
        }
        (1, 0) => format!(
            "member added: {}{}",
            other.unwrap_or_else(|| "?".into()),
            by.map(|b| format!(" (by {b})")).unwrap_or_default()
        ),
        (1, 1) => format!(
            "member removed: {}{}",
            other.unwrap_or_else(|| "?".into()),
            by.map(|b| format!(" (by {b})")).unwrap_or_default()
        ),
        (2, _) => match text(r, "group_title").filter(|t| !t.is_empty()) {
            Some(name) => format!("group name changed: {name}"),
            None => "group name removed".into(),
        },
        (3, 0) => format!("member left: {}", by.unwrap_or_else(|| "?".into())),
        (3, 1) | (3, 3) => "group icon changed".into(),
        (3, 2) => "group icon removed".into(),
        (3, 4) | (3, 5) | (3, 7) => "chat background changed".into(),
        (3, 6) => "chat background removed".into(),
        (4, _) => "location sharing".into(),
        (5, _) => "kept: a recording".into(),
        (6, _) => "FaceTime or SharePlay".into(),
        (7, _) => "transcript sharing stopped".into(),
        (8, _) => "emergency location sent".into(),
        (n, a) => format!("event (item type {n}, action {a})"),
    }
}

/// What `message_summary_info` says of a message: the earlier texts of an edit
/// (`ec`, each with its date) and whether a part was unsent (`rp`).
struct Summary {
    earlier: Vec<String>,
    unsent: bool,
}

fn summary(bytes: &[u8]) -> Option<Summary> {
    let value = crate::util::plist_value(bytes).ok()?;
    let dict = value.as_dictionary()?;
    let unsent = dict
        .get("rp")
        .and_then(plist::Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let mut earlier = Vec::new();
    if let Some(parts) = dict.get("ec").and_then(plist::Value::as_dictionary) {
        for (_, versions) in parts.iter().take(64) {
            for version in versions
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .take(256)
            {
                let Some(v) = version.as_dictionary() else {
                    continue;
                };
                let text = v
                    .get("t")
                    .and_then(plist::Value::as_data)
                    .and_then(typedstream_text);
                let date = v
                    .get("d")
                    .and_then(plist::Value::as_real)
                    .and_then(seconds_to_time);
                if let Some(t) = text {
                    earlier.push(match date {
                        Some(d) => format!("{d} UTC: {t}"),
                        None => t,
                    });
                }
            }
        }
    }
    Some(Summary { earlier, unsent })
}

#[cfg(test)]
mod tests;
