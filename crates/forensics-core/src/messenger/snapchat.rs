//! Snapchat on iOS (`com.toyopagroup.picaboo`): the conversations of an account in
//! `…/Documents/user_scoped/<user hash>/arroyo/arroyo.db` (the write-ahead log beside it holds
//! the newest rows).
//!
//! `conversation_message` keeps each message as a protocol buffer in `message_content`:
//!
//! - field 2, field 1: who wrote it -- the 16 bytes of the *account's own* user id when it is the
//!   owner (the id the `user_conversation` table has in every conversation), another encoding
//!   for the other person;
//! - field 4: the body, `4.2` its kind (1 text, 2 a snap or a picture), `4.4.2.1` the words of a
//!   text, strings of `4.5` the identifier of a media;
//! - `creation_timestamp` and `read_timestamp` in milliseconds, `is_saved` when someone saved
//!   the message in the chat. `4.2` is 6 for a message that was deleted: its words are gone.
//!
//! **Media**: the files the application caches are in `Documents/com.snap.file_manager_*_SCContent_*/`
//! under hashed names. The link is the application's own index, `global_scoped/cachecontroller/
//! cache_controller.db`, whose `CACHE_FILE_CLAIM` says for each file (`CACHE_KEY`, its name) where
//! it came from (`EXTERNAL_KEY`) and whose (`USER_ID`: a user's folder `file_manager_3_SCContent_<id>`,
//! none: the shared `file_manager_4_SCContent_`). A picture someone *sent* has for key
//! `1:<conversation>:<n>:0:0`, `n` being the first field of the message's protocol buffer; a
//! picture the owner sent has the UUID that `conversation_message.local_message_references` holds.
//! Messages the user deleted are looked for in the write-ahead log and the free pages.

use std::collections::{HashMap, HashSet};

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, deleted_rows, int, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "snapchat";
/// Nesting read in a message, fields per message, strings kept from a media descriptor.
const MAX_DEPTH: usize = 8;
const MAX_FIELDS: usize = 4096;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is the conversation store of Snapchat on iOS.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/arroyo/arroyo.db") && lower.contains("/user_scoped/")
}

/// One field of a protocol buffer.
#[derive(Debug, Clone, PartialEq)]
enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let c = *b.get(*at)?;
        *at += 1;
        v |= u64::from(c & 0x7f) << shift;
        if c < 0x80 {
            return Some(v);
        }
    }
    None
}

/// The fields of the message `b`, or `None` when it is not one (bounded: a length is checked
/// against the bytes left, the number of fields is capped).
fn fields(b: &[u8]) -> Option<Vec<(u64, Field<'_>)>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < b.len() {
        if out.len() >= MAX_FIELDS {
            return None;
        }
        let key = varint(b, &mut at)?;
        let (number, wire) = (key >> 3, key & 7);
        if number == 0 {
            return None;
        }
        let field = match wire {
            0 => Field::Varint(varint(b, &mut at)?),
            1 => {
                at = at.checked_add(8).filter(|e| *e <= b.len())?;
                Field::Fixed
            }
            2 => {
                let n = usize::try_from(varint(b, &mut at)?).ok()?;
                let end = at.checked_add(n).filter(|e| *e <= b.len())?;
                let d = &b[at..end];
                at = end;
                Field::Bytes(d)
            }
            5 => {
                at = at.checked_add(4).filter(|e| *e <= b.len())?;
                Field::Fixed
            }
            _ => return None,
        };
        out.push((number, field));
    }
    Some(out)
}

/// The first field at `path` (nested messages), whatever its kind.
fn at<'a>(b: &'a [u8], path: &[u64]) -> Option<Field<'a>> {
    let (head, rest) = path.split_first()?;
    let found = fields(b)?.into_iter().find(|(n, _)| n == head)?.1;
    if rest.is_empty() {
        return Some(found);
    }
    match found {
        Field::Bytes(inner) if rest.len() <= MAX_DEPTH => at(inner, rest),
        _ => None,
    }
}

fn bytes_at<'a>(b: &'a [u8], path: &[u64]) -> Option<&'a [u8]> {
    match at(b, path)? {
        Field::Bytes(d) => Some(d),
        _ => None,
    }
}

fn varint_at(b: &[u8], path: &[u64]) -> Option<u64> {
    match at(b, path)? {
        Field::Varint(v) => Some(v),
        _ => None,
    }
}

/// An identifier-looking string (a media's) anywhere under the message `b`.
fn media_id(b: &[u8], depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    for (_, f) in fields(b)? {
        if let Field::Bytes(d) = f {
            if let Ok(s) = std::str::from_utf8(d) {
                if s.len() >= 12
                    && s.len() <= 96
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                {
                    return Some(s.to_string());
                }
            }
            if let Some(found) = media_id(d, depth + 1) {
                return Some(found);
            }
        }
    }
    None
}

fn uuid_bytes(id: &str) -> Option<Vec<u8>> {
    let hex: String = id.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    (0..32)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

fn when(ms: Option<i64>) -> Option<String> {
    super::utc_millis(ms.filter(|m| *m > 0))
}

/// The folder (`…/Documents`) a store's path is in: where the cache and its index are.
pub fn documents_of(db_path: &str) -> Option<&str> {
    db_path.get(..db_path.find("/user_scoped/")?)
}

/// Where the application's cache index says a message's picture is: its path under `Documents`.
fn cache_index(cache: Option<&Database>) -> HashMap<String, String> {
    let Some(cache) = cache else {
        return HashMap::new();
    };
    super::store_rows(cache, "CACHE_FILE_CLAIM", None)
        .into_iter()
        .filter_map(|r| {
            let (key, file) = (text(&r, "EXTERNAL_KEY")?, text(&r, "CACHE_KEY")?);
            // A file name: nothing that could leave the folder.
            file.chars().all(|c| c.is_ascii_hexdigit()).then_some(())?;
            let folder = match text(&r, "USER_ID").filter(|u| !u.is_empty()) {
                Some(user) if user.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') => {
                    format!("com.snap.file_manager_3_SCContent_{user}")
                }
                Some(_) => return None,
                None => "com.snap.file_manager_4_SCContent_".to_string(),
            };
            Some((key, format!("{folder}/{file}")))
        })
        .collect()
}

/// When the cache's index says each file was cached (milliseconds since 1970), by lower-cased key.
fn cache_times(cache: Option<&Database>) -> HashMap<String, i64> {
    let Some(cache) = cache else {
        return HashMap::new();
    };
    super::store_rows(cache, "CACHE_FILE_CLAIM", None)
        .into_iter()
        .filter_map(|r| {
            let t = int(&r, "CREATION_TIMESTAMP_MILLIS").filter(|t| *t > 0)?;
            Some((text(&r, "EXTERNAL_KEY")?.to_lowercase(), t))
        })
        .collect()
}

/// The keys a message's `local_message_references` (an archive) names its media by: every
/// text of 20 to 120 characters in it (`<UUID>`, or `<USERNAME>~<UUID>`), and the part after a `~`.
fn reference_keys(b: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut run = 0usize;
    for i in 0..=b.len() {
        let c = b.get(i).copied();
        if c.is_some_and(|c| c.is_ascii_alphanumeric() || b"-~_.:".contains(&c)) {
            run += 1;
            continue;
        }
        if (20..=120).contains(&run) && out.len() < 16 {
            let text = String::from_utf8_lossy(&b[i - run..i]).into_owned();
            if let Some((_, after)) = text.split_once('~') {
                out.push(after.to_string());
            }
            out.push(text);
        }
        run = 0;
    }
    out
}

/// What lies beside the conversation store and completes it: the cache's index
/// (`cache_controller.db`: the file of each picture) and the people (`primary.docobjects`:
/// their names).
#[derive(Default, Clone, Copy)]
pub struct Companions<'a> {
    pub cache: Option<&'a Database>,
    pub people: Option<&'a Database>,
    /// The saved snaps (Memories), with the keys of their files.
    pub memories: &'a [super::snapchat_memories::Memory],
    /// The size of each file of the application's cache by path (a memory's file is shown
    /// decrypted, the case needs its size).
    pub sizes: Option<&'a HashMap<String, u64>>,
}

/// A person: the user name and the name shown.
type Person = (Option<String>, Option<String>);

/// The string at vtable slot `slot` of a FlatBuffers table `b` (bounded: every offset is checked).
fn flat_string(b: &[u8], slot: usize) -> Option<String> {
    let u32_at = |p: usize| -> Option<usize> {
        Some(u32::from_le_bytes(b.get(p..p.checked_add(4)?)?.try_into().ok()?) as usize)
    };
    let root = u32_at(0)?;
    let back = i32::from_le_bytes(b.get(root..root.checked_add(4)?)?.try_into().ok()?);
    let vtable = usize::try_from(i64::try_from(root).ok()? - i64::from(back)).ok()?;
    let vsize =
        u16::from_le_bytes(b.get(vtable..vtable.checked_add(2)?)?.try_into().ok()?) as usize;
    let at = vtable.checked_add(4)?.checked_add(slot.checked_mul(2)?)?;
    if at.checked_add(2)? > vtable.checked_add(vsize)? {
        return None;
    }
    let off = u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize;
    if off == 0 {
        return None;
    }
    let field = root.checked_add(off)?;
    let string = field.checked_add(u32_at(field)?)?;
    let len = u32_at(string)?;
    let bytes = b.get(string.checked_add(4)?..string.checked_add(4)?.checked_add(len)?)?;
    let s = std::str::from_utf8(bytes).ok()?;
    (len > 0 && len <= 200 && !s.chars().any(char::is_control)).then(|| s.to_string())
}

/// The people the application knows (`snapchatter`: a user id, then a record whose slots 1 and 2 are
/// the user name and the name shown), by user id.
fn people_of(db: Option<&Database>) -> HashMap<String, Person> {
    let Some(db) = db else {
        return HashMap::new();
    };
    super::store_rows(db, "snapchatter", Some("rowid"))
        .into_iter()
        .filter_map(|r| {
            let id = text(&r, "userId")?;
            let record = blob(&r, "p")?;
            Some((id, (flat_string(record, 1), flat_string(record, 2))))
        })
        .collect()
}

/// The conversations and messages of `db`.
pub fn read(db: &Database) -> Store {
    read_with(db, Companions::default())
}

/// [`read`], with the cache's index so that a media message names its file.
pub fn read_with_cache(db: &Database, cache: Option<&Database>) -> Store {
    read_with(
        db,
        Companions {
            cache,
            people: None,
            memories: &[],
            sizes: None,
        },
    )
}

/// [`read`], with what lies beside the store.
pub fn read_with(db: &Database, beside: Companions<'_>) -> Store {
    let cache = beside.cache;
    let people = people_of(beside.people);
    let name_of = |id: &str| -> Option<String> {
        let (user, shown) = people.get(id)?;
        shown.clone().or_else(|| user.clone())
    };
    let files = cache_index(cache);
    // The account is the user every conversation has; the others are the people.
    let members = super::store_rows(db, "user_conversation", None);
    let mut seen_in: HashMap<String, HashSet<String>> = HashMap::new();
    for r in &members {
        if let (Some(u), Some(c)) = (text(r, "user_id"), text(r, "client_conversation_id")) {
            seen_in.entry(u).or_default().insert(c);
        }
    }
    let own = seen_in
        .iter()
        .max_by(|a, b| a.1.len().cmp(&b.1.len()).then_with(|| b.0.cmp(a.0)))
        .map(|(u, _)| u.clone());
    let own_bytes = own.as_deref().and_then(uuid_bytes);

    let mut chats: Vec<Chat> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut others_of: HashMap<String, Vec<String>> = HashMap::new();
    let mut group_ids: HashSet<String> = HashSet::new();
    for r in &members {
        if let (Some(u), Some(c)) = (text(r, "user_id"), text(r, "client_conversation_id")) {
            // `conversation_type`: 0 a private conversation, 1 a group.
            if int(r, "conversation_type") == Some(1) {
                group_ids.insert(c.clone());
            }
            if Some(&u) != own.as_ref() {
                others_of.entry(c).or_default().push(u);
            }
        }
    }
    for r in super::store_rows(db, "conversation", None) {
        let Some(key) = text(&r, "client_conversation_id") else {
            continue;
        };
        let others = others_of.get(&key).cloned().unwrap_or_default();
        let kind = if group_ids.contains(&key) || others.len() > 1 {
            ChatKind::Group
        } else {
            ChatKind::Direct
        };
        // The people's names are in `primary.docobjects`; without them the user ids stand.
        let name = (!others.is_empty()).then(|| {
            others
                .iter()
                .map(|u| name_of(u).unwrap_or_else(|| u.clone()))
                .collect::<Vec<_>>()
                .join(", ")
        });
        let mut chat = Chat::new(key.clone(), kind, name);
        chat.created = when(int(&r, "creation_timestamp"));
        by_key.insert(key, chats.len());
        chats.push(chat);
    }

    let live = super::store_rows(db, "conversation_message", None);
    let live_keys: HashSet<(String, i64)> = live
        .iter()
        .filter_map(|r| {
            Some((
                text(r, "client_conversation_id")?,
                int(r, "client_message_id")?,
            ))
        })
        .collect();
    let mut seen: HashSet<(String, i64)> = HashSet::new();
    let carved: Vec<Row> = deleted_rows(db, "conversation_message", None, super::MAX_STORE_ROWS)
        .into_iter()
        .map(|(r, _)| r)
        .filter(|r| {
            match (
                text(r, "client_conversation_id"),
                int(r, "client_message_id"),
            ) {
                (Some(c), Some(m)) => {
                    let key = (c, m);
                    !live_keys.contains(&key) && seen.insert(key)
                }
                _ => false,
            }
        })
        .collect();

    let mut messages: Vec<Message> = Vec::new();
    let mut media_messages = 0usize;
    let mut media_linked = 0usize;
    for (n, (r, is_carved)) in live
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
        .enumerate()
    {
        let (Some(conv), Some(id)) = (
            text(r, "client_conversation_id"),
            int(r, "client_message_id"),
        ) else {
            continue;
        };
        let Some(content) = blob(r, "message_content") else {
            continue;
        };
        // A message of a conversation the store does not list still has its conversation.
        by_key.entry(conv.clone()).or_insert_with(|| {
            chats.push(Chat::new(conv.clone(), ChatKind::Direct, None));
            chats.len() - 1
        });
        // Who wrote it: the `sender_id` column, else the first field of the buffer's author.
        let sender_id = text(r, "sender_id");
        let from_me = match (&sender_id, &own) {
            (Some(s), Some(o)) => s == o,
            _ => own_bytes
                .as_deref()
                .zip(bytes_at(content, &[2, 1]))
                .is_some_and(|(mine, who)| mine == who),
        };
        // The kind: the `content_type` column, else the body's own (`4.2`).
        let kind_code = int(r, "content_type")
            .and_then(|k| u64::try_from(k).ok())
            .or_else(|| varint_at(content, &[4, 2]));
        let words = bytes_at(content, &[4, 4, 2, 1])
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(|s| s.chars().take(MAX_TEXT).collect::<String>());
        let sent = when(int(r, "creation_timestamp"));
        let mut m = Message {
            chat: conv.clone(),
            row: if is_carved { -(n as i64) - 1 } else { id },
            id: Some(format!("{conv}:{id}")),
            from_me,
            sender: (!from_me)
                .then(|| {
                    sender_id
                        .clone()
                        .or_else(|| others_of.get(&conv).and_then(|p| p.first().cloned()))
                })
                .flatten(),
            sender_name: (!from_me)
                .then(|| {
                    sender_id
                        .as_deref()
                        .or_else(|| {
                            others_of
                                .get(&conv)
                                .and_then(|p| p.first().map(String::as_str))
                        })
                        .and_then(&name_of)
                })
                .flatten(),
            sent,
            kind: MessageKind::Text,
            text: words,
            status: None,
            starred: int(r, "is_saved").is_some_and(|s| s != 0),
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        // The kind of the body: 1 a text, 6 a message that was deleted (the application keeps a
        // tombstone), 2 and 9 a picture, nothing a snap.
        match kind_code {
            Some(1) if m.text.is_some() => {}
            Some(6) => {
                m.kind = MessageKind::Deleted;
                m.text = None;
            }
            // Someone saved a picture of the conversation: a notice, not a media.
            Some(9) => {
                m.kind = MessageKind::System;
                m.event = Some(9);
            }
            // A row carved from the file can be cut short: it is a deleted message, no media.
            _ if is_carved => {}
            _ => {
                // A snap or a picture: the cache's index names its file, by the message's
                // number in its conversation (received) or the UUID it was sent under.
                media_messages += 1;
                m.kind = MessageKind::Image;
                m.event = kind_code.and_then(|k| i64::try_from(k).ok());
                let mut keys: Vec<String> = Vec::new();
                // The message's number in its conversation: `server_message_id`, else the
                // buffer's first field.
                if let Some(n) = int(r, "server_message_id")
                    .and_then(|n| u64::try_from(n).ok())
                    .or_else(|| varint_at(content, &[1]))
                {
                    keys.push(format!("1:{conv}:{n}:0:0"));
                }
                if let Some(refs) = blob(r, "local_message_references") {
                    keys.extend(reference_keys(refs));
                }
                let path = keys.iter().find_map(|k| files.get(k)).cloned();
                if path.is_some() {
                    media_linked += 1;
                }
                m.attachment = Some(Attachment {
                    title: media_id(content, 0),
                    path,
                    ..Default::default()
                });
            }
        }
        if is_carved {
            m.kind = MessageKind::Deleted;
        }
        messages.push(m);
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(c) = by_key.get(&m.chat).map(|c| &mut chats[*c]) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }

    let mut facts = Vec::new();
    let mut fact = |k: &str, v: Option<String>| {
        if let Some(value) = v {
            facts.push(Fact {
                key: k.into(),
                value,
            });
        }
    };
    fact("userId", own.clone());
    let me = own.as_deref().and_then(|o| people.get(o));
    fact("username", me.and_then(|(user, _)| user.clone()));
    if media_messages > 0 {
        fact(
            "attachments",
            Some(format!(
                "{media_messages} media messages, {media_linked} named by the cache's index"
            )),
        );
    }
    let deleted = messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .count();
    if deleted > 0 {
        fact("recoveredDeleted", Some(deleted.to_string()));
    }
    // The Memories: a conversation of the owner's own, one message for each saved snap and one
    // for its overlay, their files being the cache's (`snap-media-<id>`, `snap-overlay-<id>`).
    if !beside.memories.is_empty() {
        let lower: HashMap<String, &String> =
            files.iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
        let times = cache_times(cache);
        let chat = Chat::new(
            "memories".into(),
            ChatKind::Other(0),
            Some("Memories".into()),
        );
        let (mut with_file, mut index) = (0usize, 0i64);
        for m in beside.memories {
            let has = |kind: &str| lower.get(&format!("{kind}-{}", m.id)).map(|p| (*p).clone());
            let media = has("snap-media").or_else(|| has("snap-rendered-lowres"));
            let overlay = has("snap-overlay");
            let cached = times
                .get(&format!("snap-media-{}", m.id))
                .or_else(|| times.get(&format!("snap-rendered-lowres-{}", m.id)))
                .and_then(|t| super::utc_millis(Some(*t)));
            with_file += usize::from(media.is_some());
            for (n, (path, words)) in [
                (media, "Memory"),
                (overlay, "Memory overlay (caption, drawings)"),
            ]
            .into_iter()
            .enumerate()
            {
                if n == 1 && path.is_none() {
                    continue;
                }
                index += 1;
                let size = path
                    .as_ref()
                    .and_then(|p| beside.sizes?.get(p).copied())
                    .filter(|s| *s > 0);
                let key = (path.is_some() && size.is_some()).then(|| {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.encode(&m.key)
                });
                messages.push(Message {
                    chat: "memories".into(),
                    row: (1 << 40) + index,
                    id: Some(m.id.clone()),
                    from_me: true,
                    sender: None,
                    sender_name: None,
                    sent: None,
                    kind: MessageKind::Image,
                    text: Some(match &cached {
                        Some(c) if n == 0 => format!("{words} (cached {c} UTC)"),
                        _ => words.to_string(),
                    }),
                    status: None,
                    starred: false,
                    event: None,
                    attachment: Some(Attachment {
                        path,
                        size,
                        key,
                        latitude: m.latitude,
                        longitude: m.longitude,
                        ..Default::default()
                    }),
                    quote: None,
                    reactions: None,
                    edits: None,
                    receipts: None,
                    forwarded: None,
                });
            }
        }
        facts.push(Fact {
            key: "memories".into(),
            value: format!(
                "{} saved snaps, {with_file} with a file named by the cache's index",
                beside.memories.len()
            ),
        });
        chats.push(chat);
    }
    // The people the owner talks with (the application's list has strangers too).
    let mut talked: Vec<&String> = others_of.values().flatten().collect();
    talked.sort();
    talked.dedup();
    let contacts: Vec<Contact> = talked
        .into_iter()
        .map(|id| {
            let (user, shown) = people.get(id).cloned().unwrap_or_default();
            Contact {
                id: id.clone(),
                name: shown,
                push_name: user,
                address_book: false,
                ..Default::default()
            }
        })
        .collect();
    Store {
        account: Account {
            app: APP,
            id: own,
            name: me.and_then(|(_, shown)| shown.clone()),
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
