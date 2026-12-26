//! X (Twitter) on Android (`com.twitter.android`): `…/databases/<user id>-66.db` (`-60.db` in the 8.29 of
//! 2020), a plain SQLite store (**its recent rows are in the write-ahead log**). `<user id>` is the
//! account's own id; `0-66.db` is the logged-out one.
//!
//! - `conversation_entries`: `entry_id` (a Snowflake: the entry's identity), `conversation_id`
//!   (`<id>-<id>` for two people), `user_id` (who -- `-1` for the application's own notice), `created`
//!   (milliseconds since 1970 UTC), `entry_type` (0 a message, 25 a reaction, 34 a call), `linked_entry_id`
//!   (the message a reaction is to), `data`;
//! - `users` (`user_id`, `username`, `name`), `conversations` (`title`, `type`), `conversation_participants`.
//!
//! **`data` is the application's own binary serialization** (no published description). What is read of
//! it, checked on the script's 25 entries and nothing more: strings are a tag then a length -- `0x6A` ASCII,
//! `0x42` UTF-8 *counted in UTF-16 units*, as Java counts a string: an emoji of four bytes is two --; a 64-bit number is `0x1D` then eight bytes, big-endian; a
//! message is `4A 03 <string>` (its words) among its other fields; a reply carries the quoted entry's id
//! (`4A 04 1D <id>`); a picture is a `https://ton.twitter.com/1.1/ton/data/dm/…` address (the file is on
//! the service, not the phone); a reaction is `4A 02 <string: the kind> …` and, last, the emoji
//! (`0x42`, a count, characters, `0x58`); a call (`49 <string: how it ended> <string: audio or video>`,
//! a character -- `1` outgoing, `0` incoming --, then two `0x1D` times in milliseconds).

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, int, text};
use crate::sqlite::Database;

pub const APP: &str = "twitter";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// A serialized entry read at most this big.
const MAX_ENTRY: usize = 1 << 20;

/// Whether `path` is X's message store of an account on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.contains("/com.twitter.android/databases/") && account_of(path).is_some()
}

/// The account's id: the store's file name before `-<version>.db` (`66` in 2024, `60` in 2020; `0`, a
/// logged-out store, is none).
pub fn account_of(path: &str) -> Option<i64> {
    let name = path.rsplit('/').next()?.strip_suffix(".db")?;
    let (id, version) = name.rsplit_once('-')?;
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    id.parse::<i64>().ok().filter(|i| *i > 0)
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// A string at `at` (`0x6A` bytes, `0x42` characters): the text and the offset after it.
fn string_at(b: &[u8], at: usize) -> Option<(String, usize)> {
    let tag = *b.get(at)?;
    let n = usize::from(*b.get(at + 1)?);
    if n >= 0x80 {
        return None;
    }
    let from = at + 2;
    match tag {
        0x6A => {
            let bytes = b.get(from..from + n)?;
            Some((String::from_utf8(bytes.to_vec()).ok()?, from + n))
        }
        0x42 => {
            // `n` UTF-16 units of UTF-8: a character of four bytes is two of them.
            let (mut end, mut units) = (from, 0usize);
            while units < n {
                let lead = *b.get(end)?;
                let (len, u) = match lead {
                    0x00..=0x7F => (1, 1),
                    0xC0..=0xDF => (2, 1),
                    0xE0..=0xEF => (3, 1),
                    0xF0..=0xF7 => (4, 2),
                    _ => return None,
                };
                end += len;
                units += u;
            }
            // A pair cut in two would not be a count the application wrote.
            if units != n {
                return None;
            }
            Some((String::from_utf8(b.get(from..end)?.to_vec()).ok()?, end))
        }
        _ => None,
    }
}

/// A 64-bit number at `at`: `0x1D` then eight bytes.
fn long_at(b: &[u8], at: usize) -> Option<i64> {
    (*b.get(at)? == 0x1D)
        .then(|| b.get(at + 1..at + 9))
        .flatten()
        .map(|x| i64::from_be_bytes(x.try_into().unwrap_or([0; 8])))
}

/// What a message entry says.
#[derive(Debug, Default, PartialEq)]
struct Body {
    text: Option<String>,
    /// The address of a picture (the service's).
    media: Option<String>,
    /// The entry this one replies to.
    reply_to: Option<i64>,
}

fn parse_message(b: &[u8]) -> Body {
    let b = &b[..b.len().min(MAX_ENTRY)];
    let mut out = Body::default();
    for i in 0..b.len().saturating_sub(4) {
        if b[i] != 0x4A {
            continue;
        }
        match b[i + 1] {
            // The words, the first of them.
            0x03 if out.text.is_none() => {
                if let Some((t, _)) = string_at(b, i + 2) {
                    out.text = Some(t);
                }
            }
            // The entry this one answers: the first nested entry.
            0x04 if out.reply_to.is_none() => out.reply_to = long_at(b, i + 2),
            _ => {}
        }
    }
    // A picture's address, among the strings.
    let needle = b"https://ton.twitter.com/";
    if let Some(at) = b.windows(needle.len()).position(|w| w == needle) {
        // The string's tag and length are the two bytes before.
        if at >= 2 {
            out.media = string_at(b, at - 2).map(|(s, _)| s);
        }
    }
    // A picture's words are its short link, not words.
    if out.media.is_some()
        && out
            .text
            .as_deref()
            .is_some_and(|t| t.trim().starts_with("https://t.co/"))
    {
        out.text = None;
    }
    out
}

/// A reaction entry: its kind (`like`) and its emoji.
fn parse_reaction(b: &[u8]) -> Option<(String, String)> {
    if b.first() != Some(&0x4A) || b.get(1) != Some(&0x02) || b.last() != Some(&0x58) {
        return None;
    }
    let (kind, _) = string_at(b, 2)?;
    // The emoji is the last string: it ends where the entry does (before its closing byte).
    let emoji = (0..b.len()).find_map(|k| {
        (b[k] == 0x42)
            .then(|| string_at(b, k))
            .flatten()
            .filter(|(_, end)| *end + 1 == b.len())
            .map(|(e, _)| e)
    })?;
    Some((kind, emoji))
}

/// A call entry: how it ended, audio or video, whether the account called, its seconds.
struct Call {
    how: String,
    video: bool,
    outgoing: bool,
    seconds: Option<u64>,
}

fn parse_call(b: &[u8]) -> Option<Call> {
    if b.first() != Some(&0x49) {
        return None;
    }
    let (how, at) = string_at(b, 1)?;
    let (media, at) = string_at(b, at)?;
    let outgoing = match *b.get(at)? {
        b'1' => true,
        b'0' => false,
        _ => return None,
    };
    let (start, end) = (long_at(b, at + 1)?, long_at(b, at + 10)?);
    let seconds = end
        .checked_sub(start)
        .filter(|d| *d >= 0)
        .map(|d| (d / 1000) as u64);
    Some(Call {
        how,
        video: media.contains("VIDEO"),
        outgoing,
        seconds,
    })
}

/// The conversations and messages of `db`; `own` is the account's id ([`account_of`]).
pub fn read(db: &Database, own: Option<i64>) -> Store {
    let mut people: HashMap<i64, (Option<String>, Option<String>)> = HashMap::new();
    for r in super::store_rows(db, "users", Some("_id")) {
        if let Some(id) = int(&r, "user_id") {
            people.insert(id, (text(&r, "username"), text(&r, "name")));
        }
    }
    let label = |id: i64| {
        people
            .get(&id)
            .and_then(|(u, n)| n.clone().filter(|n| !n.is_empty()).or_else(|| u.clone()))
    };
    let handle = |id: i64| people.get(&id).and_then(|(u, _)| u.clone());

    let mut titles: HashMap<String, (Option<String>, i64)> = HashMap::new();
    for r in super::store_rows(db, "conversations", Some("_id")) {
        if let Some(c) = text(&r, "conversation_id") {
            titles.insert(
                c,
                (
                    text(&r, "title").filter(|t| !t.is_empty()),
                    int(&r, "type").unwrap_or(0),
                ),
            );
        }
    }
    let mut members: HashMap<String, Vec<i64>> = HashMap::new();
    for r in super::store_rows(db, "conversation_participants", Some("_id")) {
        if let (Some(c), Some(u)) = (text(&r, "conversation_id"), int(&r, "user_id")) {
            members.entry(c).or_default().push(u);
        }
    }

    let rows = super::store_rows(db, "conversation_entries", Some("_id"));
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    // (conversation, entry id) -> message index: what a reaction or a reply points at.
    let mut by_entry: HashMap<(String, i64), usize> = HashMap::new();
    let mut reactions: Vec<(String, i64, String)> = Vec::new();
    let mut replies: Vec<(usize, i64)> = Vec::new();
    for r in &rows {
        let (Some(conv), Some(entry), Some(Some(data))) = (
            text(r, "conversation_id"),
            int(r, "entry_id"),
            Some(blob(r, "data")),
        ) else {
            continue;
        };
        let kind = int(r, "entry_type").unwrap_or(-1);
        let user = int(r, "user_id").unwrap_or(-1);
        let from_me = own == Some(user);
        let sent = super::utc_millis(int(r, "created").filter(|t| *t > 0));
        if !at.contains_key(&conv) {
            at.insert(conv.clone(), chats.len());
            let (title, ctype) = titles.get(&conv).cloned().unwrap_or((None, 0));
            let others: Vec<i64> = conv
                .split('-')
                .filter_map(|p| p.parse::<i64>().ok())
                .chain(members.get(&conv).cloned().unwrap_or_default())
                .filter(|p| Some(*p) != own)
                .collect();
            let group = ctype != 0 || title.is_some();
            chats.push(Chat::new(
                conv.clone(),
                if group {
                    ChatKind::Group
                } else {
                    ChatKind::Direct
                },
                title.or_else(|| {
                    (!group)
                        .then(|| others.first().and_then(|o| label(*o)))
                        .flatten()
                }),
            ));
        }
        match kind {
            0 => {
                let body = parse_message(data);
                let mut m = Message {
                    chat: conv.clone(),
                    row: int(r, "_id").unwrap_or(0),
                    id: Some(entry.to_string()),
                    from_me,
                    sender: (!from_me).then(|| handle(user).unwrap_or_else(|| user.to_string())),
                    sender_name: (!from_me).then(|| label(user)).flatten(),
                    sent,
                    kind: MessageKind::Text,
                    text: body.text.map(|t| t.chars().take(MAX_TEXT).collect()),
                    status: None,
                    starred: false,
                    event: None,
                    attachment: None,
                    quote: None,
                    reactions: None,
                    edits: None,
                    receipts: None,
                    forwarded: None,
                };
                if let Some(url) = body.media {
                    m.kind = MessageKind::Image;
                    m.attachment = Some(Attachment {
                        title: url.rsplit('/').next().map(str::to_string),
                        url: Some(url),
                        ..Default::default()
                    });
                }
                if let Some(to) = body.reply_to {
                    replies.push((messages.len(), to));
                }
                by_entry.insert((conv.clone(), entry), messages.len());
                messages.push(m);
            }
            25 => {
                if let (Some((_, emoji)), Some(to)) =
                    (parse_reaction(data), int(r, "linked_entry_id"))
                {
                    let who = if from_me {
                        "me".to_string()
                    } else {
                        label(user).unwrap_or_else(|| user.to_string())
                    };
                    reactions.push((conv.clone(), to, format!("{emoji} {who}")));
                }
            }
            34 => {
                if let Some(c) = parse_call(data) {
                    let mut line = format!(
                        "call: {}, {}",
                        if c.video { "video" } else { "audio" },
                        if c.outgoing { "outgoing" } else { "incoming" }
                    );
                    if let Some(s) = c.seconds {
                        line.push_str(&format!(", {s} s"));
                    }
                    if c.how != "HUNG_UP" {
                        line.push_str(&format!(" ({})", c.how.to_lowercase().replace('_', " ")));
                    }
                    messages.push(Message {
                        chat: conv.clone(),
                        row: int(r, "_id").unwrap_or(0),
                        id: Some(entry.to_string()),
                        from_me: c.outgoing,
                        sender: None,
                        sender_name: None,
                        sent,
                        kind: MessageKind::Call,
                        text: Some(line),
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
            _ => {}
        }
    }
    for (conv, to, line) in reactions {
        if let Some(&i) = by_entry.get(&(conv, to)) {
            let m = &mut messages[i];
            m.reactions = Some(match m.reactions.take() {
                Some(r) => format!("{r}; {line}"),
                None => line,
            });
        }
    }
    for (i, to) in replies {
        let conv = messages[i].chat.clone();
        if let Some(&j) = by_entry.get(&(conv, to)) {
            messages[i].quote = messages[j].text.clone();
        }
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(&i) = at.get(&m.chat) {
            if m.sent > chats[i].last_message {
                chats[i].last_message = m.sent.clone();
            }
        }
    }
    // The people of the conversations: the store's participants and the two ids of a two-person one.
    let mut ids: std::collections::BTreeSet<i64> = members.values().flatten().copied().collect();
    for conv in at.keys() {
        ids.extend(conv.split('-').filter_map(|p| p.parse::<i64>().ok()));
    }
    let mut contacts: Vec<Contact> = ids
        .into_iter()
        .filter(|u| Some(*u) != own && people.contains_key(u))
        .map(|u| Contact {
            id: u.to_string(),
            name: label(u),
            push_name: handle(u),
            ..Default::default()
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut facts = Vec::new();
    if let Some(h) = own.and_then(handle) {
        facts.push(Fact {
            key: "username".into(),
            value: h,
        });
    }
    Store {
        account: Account {
            app: APP,
            id: own.map(|o| o.to_string()),
            name: own.and_then(label),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
