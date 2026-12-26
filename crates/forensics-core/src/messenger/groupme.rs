//! GroupMe on iOS (`com.groupme.iphone-app`): `…/Library/Application Support/GroupMe.sqlite`, a
//! Core Data store (the write-ahead log beside it holds the newest rows; a second, empty store
//! sits in `Documents/`, a leftover of an older version, and is not read).
//!
//! - `ZGMCHAT`: a conversation. `ZCHATTYPE` is `group` or `direct_message`, `ZCHATID` the group's or
//!   the other person's id, `ZNAME`, `ZCREATEDAT` and `ZCREATORID` for a group;
//!   `ZLASTREADIDBYOTHERUSER` / `ZLASTREADTIMEBYOTHERUSER` the last message the other person read
//!   (the "read" mark of a direct message);
//! - `ZGMMESSAGE`: one table for every kind (`Z_ENT` 15 direct, 16 group, 17 reply). A direct message
//!   points at its chat by `ZUSER` (the chat's `Z_PK`), a group message by `ZGROUP`; `ZUSERID` is
//!   the sender, `ZCREATEDAT` seconds since 2001-01-01 UTC (`ZTIMESTAMP` is the same instant as the
//!   phone showed it, local time), `ZREFERENCEID` (`message<n>` or `line<n>`) what replies and
//!   "read" marks name, `ZSYSTEM` a notice of the group (a call, a change), `ZSYSTEMEVENT` its
//!   archived kind (`group.call.started`), `ZHIDDEN` a message the user hid,
//!   `ZMESSAGEDELETIONSTATUS` (an archive) a message **deleted -- for both sides -- which the
//!   application keeps as a placeholder** (`This message has been deleted`),
//!   `ZFAVORITEDBY` (an archived set of user ids) who liked it, `ZTYPINGNOTIFICATION` a transient
//!   "..." the application stored (not a message);
//! - `ZGMATTACHMENT` (`ZMESSAGE`, `ZTYPE`): `image` (`ZURL`, an address at `i.groupme.com`),
//!   `location` (`ZLAT`, `ZLNG`, `ZVENUENAME`), `reply` (`ZREPLYID`: the `<n>` of the message it
//!   answers), `video`, `file`...;
//! - `ZGMMEMBER` (a group's people), `ZGMRELATIONSHIP` (the contacts).
//!
//! **The pictures are not on the device**: the store names each by its address, and the
//! application keeps no copy of it (no cache folder on the images examined). The application never
//! fetches it, so a picture shows its address and no file. The owner's own id is not in the store:
//! it is the one sender who talks in every direct chat without being its other person.

use std::collections::{HashMap, HashSet};

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::keyed_archive::KeyedArchive;
use crate::sqlite::rows::{blob, deleted_rows, int, real, text, text_of, Row};
use crate::sqlite::Database;

pub const APP: &str = "groupme";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Seconds between 1970-01-01 and Core Data's reference date.
const COCOA: f64 = 978_307_200.0;
/// An archive read at most this big.
const MAX_ARCHIVE: usize = 1 << 20;
/// People who liked one message, kept.
const MAX_LIKES: usize = 1000;
/// The application's own words for a message deleted by someone.
const DELETED_WORDS: &str = "This message has been deleted";

/// Whether `path` is GroupMe's store (the one in `Library/Application Support`).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/application support/groupme.sqlite")
}

fn when(secs: Option<f64>) -> Option<String> {
    // Core Data's "no date" is far in the future (year 4001): not a date.
    let s = secs.filter(|s| s.is_finite() && *s > 0.0 && *s < 3.0e9)?;
    super::utc_millis(Some(((s + COCOA) * 1000.0) as i64))
}

/// The strings of an archived `NSSet` / `NSArray`.
fn strings_of(b: &[u8]) -> Vec<String> {
    if b.len() > MAX_ARCHIVE {
        return Vec::new();
    }
    let Ok(doc) = crate::util::plist_value(b) else {
        return Vec::new();
    };
    let Some(ar) = KeyedArchive::new(&doc) else {
        return Vec::new();
    };
    let Some(root) = ar.root() else {
        return Vec::new();
    };
    ar.list(root)
        .into_iter()
        .take(MAX_LIKES)
        .filter_map(|v| ar.string(Some(v)))
        .collect()
}

/// Whether an archive (`ZSYSTEMEVENT`) says the notice is about a call.
fn is_call_event(b: &[u8]) -> bool {
    b.windows(10).any(|w| w == b"group.call")
}

/// `<n>` of `message<n>` / `line<n>` (the part replies and read marks name).
fn number_of(reference: &str) -> &str {
    reference.trim_start_matches(|c: char| c.is_ascii_alphabetic())
}

/// The conversations and messages of `db`.
pub fn read(db: &Database) -> Store {
    let chat_rows = super::store_rows(db, "ZGMCHAT", Some("Z_PK"));
    let live = super::store_rows(db, "ZGMMESSAGE", Some("Z_PK"));

    // The owner: the sender who talks in every direct chat without being its other person.
    let mut direct_of: HashMap<i64, String> = HashMap::new();
    for r in &chat_rows {
        if text(r, "ZCHATTYPE").as_deref() == Some("direct_message") {
            if let (Some(pk), Some(id)) = (int(r, "Z_PK"), text(r, "ZCHATID")) {
                direct_of.insert(pk, id);
            }
        }
    }
    let mut speakers: HashMap<&str, HashSet<i64>> = HashMap::new();
    for r in &live {
        if let (Some(chat), Some(sender)) = (
            int(r, "ZUSER").filter(|c| direct_of.contains_key(c)),
            text_ref(r, "ZUSERID"),
        ) {
            if direct_of.get(&chat).map(String::as_str) != Some(sender) {
                speakers.entry(sender).or_default().insert(chat);
            }
        }
    }
    let owner: Option<String> = speakers
        .into_iter()
        .filter(|(id, _)| id.chars().all(|c| c.is_ascii_digit()))
        .max_by_key(|(id, chats)| (chats.len(), std::cmp::Reverse(*id)))
        .map(|(id, _)| id.to_string());

    // Who is who: the contacts, the groups' members, the direct chats, then what messages say.
    let mut names: HashMap<String, String> = HashMap::new();
    let put = |names: &mut HashMap<String, String>, id: Option<String>, n: Option<String>| {
        if let (Some(id), Some(n)) = (id, n.map(|n| n.trim().to_string())) {
            if !n.is_empty() {
                names.entry(id).or_insert(n);
            }
        }
    };
    let relationships = super::store_rows(db, "ZGMRELATIONSHIP", Some("Z_PK"));
    for r in &relationships {
        put(&mut names, text(r, "ZUSERID"), text(r, "ZNAME"));
    }
    let member_rows = super::store_rows(db, "ZGMMEMBER", Some("Z_PK"));
    for r in &member_rows {
        put(&mut names, text(r, "ZGLOBALUSERID"), text(r, "ZNAME"));
    }
    for r in &chat_rows {
        if text(r, "ZCHATTYPE").as_deref() == Some("direct_message") {
            put(&mut names, text(r, "ZCHATID"), text(r, "ZNAME"));
        }
    }
    for r in &live {
        if r.get("ZSYSTEM").and_then(|_| int(r, "ZSYSTEM")) != Some(1) {
            put(&mut names, text(r, "ZUSERID"), text(r, "ZNAME"));
        }
    }
    let name_of = |id: &str| names.get(id).cloned().unwrap_or_else(|| id.to_string());

    // The conversations.
    let mut chats: Vec<Chat> = Vec::new();
    let mut by_pk: HashMap<i64, usize> = HashMap::new();
    for r in &chat_rows {
        let Some(pk) = int(r, "Z_PK") else { continue };
        let group = text(r, "ZCHATTYPE").as_deref() == Some("group");
        let id = text(r, "ZCHATID").unwrap_or_else(|| pk.to_string());
        let (key, kind) = if group {
            (format!("group-{id}"), ChatKind::Group)
        } else {
            (format!("user-{id}"), ChatKind::Direct)
        };
        let shown = text(r, "ZNAME")
            .filter(|n| !n.trim().is_empty())
            .or_else(|| names.get(&id).cloned());
        let mut chat = Chat::new(key, kind, shown);
        chat.hidden = int(r, "ZHIDDEN") == Some(1);
        chat.unread = int(r, "ZUNREADCOUNT").map_or(0, |n| n.max(0) as u32);
        chat.last_message = when(real(r, "ZLASTMESSAGEDATE"));
        if group {
            chat.created = when(real(r, "ZCREATEDAT"));
            chat.creator = text(r, "ZCREATORID");
            chat.members = member_rows
                .iter()
                .filter(|m| int(m, "ZGROUP") == Some(pk))
                .filter_map(|m| {
                    Some(Member {
                        id: text(m, "ZGLOBALUSERID")?,
                        name: text(m, "ZNAME"),
                        admin: int(m, "ZCREATOR").is_some_and(|c| c != 0),
                        active: text(m, "ZSTATE").as_deref() != Some("removed"),
                    })
                })
                .collect();
        }
        by_pk.insert(pk, chats.len());
        chats.push(chat);
    }
    let mut chat_of = |r: &Row, chats: &mut Vec<Chat>| -> Option<usize> {
        let pk = int(r, "ZGROUP").or_else(|| int(r, "ZUSER"))?;
        Some(*by_pk.entry(pk).or_insert_with(|| {
            chats.push(Chat::new(format!("chat-{pk}"), ChatKind::Other(0), None));
            chats.len() - 1
        }))
    };

    // What each message carries.
    let mut attached: HashMap<i64, Vec<Row>> = HashMap::new();
    let mut attachment_rows = 0usize;
    for r in super::store_rows(db, "ZGMATTACHMENT", Some("Z_PK")) {
        attachment_rows += 1;
        if let Some(m) = int(&r, "ZMESSAGE") {
            attached.entry(m).or_default().push(r);
        }
    }

    // Earlier versions of a row the application rewrote (a message deleted for both sides keeps
    // its row, with a placeholder): the words it had.
    let live_refs: HashSet<String> = live
        .iter()
        .filter_map(|r| text(r, "ZREFERENCEID"))
        .collect();
    let carved: Vec<Row> = deleted_rows(db, "ZGMMESSAGE", Some("Z_PK"), super::MAX_STORE_ROWS)
        .into_iter()
        .map(|(r, _)| r)
        .filter(|r| {
            text(r, "ZCHATTEXT").is_some_and(|t| !t.is_empty() && t != DELETED_WORDS)
                && int(r, "ZTYPINGNOTIFICATION") != Some(1)
        })
        .collect();
    let mut earlier: HashMap<String, String> = HashMap::new();
    for r in &carved {
        if let (Some(id), Some(t)) = (
            text(r, "ZREFERENCEID"),
            text_of(r.get("ZCHATTEXT"), MAX_TEXT),
        ) {
            earlier.entry(id).or_insert(t);
        }
    }

    let mut messages: Vec<Message> = Vec::new();
    // The `<n>` of each message's reference, to quote and to mark as read.
    let mut numbers: Vec<Option<String>> = Vec::new();
    let mut quoted: Vec<Option<String>> = Vec::new();
    let mut hidden = 0usize;
    let mut pictures = 0usize;
    let rows = live
        .iter()
        .map(|r| (r, false))
        .chain(
            carved
                .iter()
                .filter(|r| text(r, "ZREFERENCEID").is_some_and(|id| !live_refs.contains(&id)))
                .map(|r| (r, true)),
        )
        .enumerate();
    let mut seen_carved: HashSet<String> = HashSet::new();
    for (n, (r, is_carved)) in rows {
        if int(r, "ZTYPINGNOTIFICATION") == Some(1) {
            continue;
        }
        let row = match (int(r, "Z_PK"), is_carved) {
            (Some(pk), _) if pk > 0 => pk,
            (_, true) => -(n as i64) - 1,
            _ => continue,
        };
        if is_carved && !text(r, "ZREFERENCEID").is_some_and(|id| seen_carved.insert(id)) {
            continue;
        }
        let Some(at) = chat_of(r, &mut chats) else {
            continue;
        };
        let sender = text(r, "ZUSERID");
        let system = int(r, "ZSYSTEM") == Some(1);
        let from_me = !system && sender.is_some() && sender == owner;
        let reference = text(r, "ZREFERENCEID");
        let mut m = Message {
            chat: chats[at].key.clone(),
            row,
            id: reference.clone(),
            from_me,
            sender: (!from_me && !system).then(|| sender.clone()).flatten(),
            sender_name: (!from_me && !system)
                .then(|| sender.as_deref().map(&name_of))
                .flatten(),
            sent: when(real(r, "ZCREATEDAT")),
            kind: MessageKind::Text,
            text: text_of(r.get("ZCHATTEXT"), MAX_TEXT).filter(|t| !t.is_empty()),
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
        if int(r, "ZHIDDEN") == Some(1) {
            hidden += 1;
        }
        let mut reply: Option<String> = None;
        if system {
            m.kind = if blob(r, "ZSYSTEMEVENT").is_some_and(is_call_event) {
                MessageKind::Call
            } else {
                MessageKind::System
            };
        } else if blob(r, "ZMESSAGEDELETIONSTATUS").is_some() || is_carved {
            m.kind = MessageKind::Deleted;
            // The placeholder is the application's, not what the person said.
            m.text = reference
                .as_ref()
                .and_then(|id| earlier.get(id).cloned())
                .or_else(|| (is_carved).then(|| m.text.clone()).flatten())
                .filter(|t| t != DELETED_WORDS);
        } else if let Some(files) = attached.get(&row) {
            let mut extra: Vec<String> = Vec::new();
            for a in files {
                let kind = text(a, "ZTYPE").unwrap_or_default();
                let url = text(a, "ZURL");
                match kind.as_str() {
                    "reply" => reply = text(a, "ZREPLYID").or_else(|| text(a, "ZBASEREPLYID")),
                    "image" | "location" | "video" | "file" if m.attachment.is_some() => {
                        extra.push(
                            text(a, "ZVENUENAME")
                                .or_else(|| url.clone())
                                .unwrap_or(kind.clone()),
                        );
                    }
                    "image" => {
                        pictures += 1;
                        m.kind = MessageKind::Image;
                        m.attachment = Some(Attachment {
                            url,
                            ..Default::default()
                        });
                    }
                    "location" => {
                        m.kind = MessageKind::Location;
                        m.attachment = Some(Attachment {
                            title: text(a, "ZVENUENAME"),
                            latitude: real(a, "ZLAT").filter(|l| *l != 0.0),
                            longitude: real(a, "ZLNG").filter(|l| *l != 0.0),
                            ..Default::default()
                        });
                    }
                    "video" => {
                        m.kind = MessageKind::Video;
                        m.attachment = Some(Attachment {
                            url,
                            ..Default::default()
                        });
                    }
                    "file" => {
                        m.kind = MessageKind::Document;
                        m.attachment = Some(Attachment {
                            url,
                            title: text(a, "ZFILENAME"),
                            size: text(a, "ZFILESIZE").and_then(|s| s.parse().ok()),
                            ..Default::default()
                        });
                    }
                    _ => {}
                }
            }
            if !extra.is_empty() {
                let more = extra.join("\n");
                m.text = Some(match m.text.take() {
                    Some(t) => format!("{t}\n{more}"),
                    None => more,
                });
            }
        }
        if let Some(likers) = blob(r, "ZFAVORITEDBY")
            .map(strings_of)
            .filter(|l| !l.is_empty())
        {
            let who: Vec<String> = likers.iter().map(|id| name_of(id)).collect();
            m.reactions = Some(format!("❤️ {}", who.join(", ")));
        }
        numbers.push(reference.as_deref().map(|id| number_of(id).to_string()));
        quoted.push(reply);
        messages.push(m);
    }

    // What a reply answers, and what the other person has read.
    let by_number: HashMap<String, usize> = numbers
        .iter()
        .enumerate()
        .filter_map(|(i, n)| Some((n.clone()?, i)))
        .collect();
    for (i, q) in quoted.iter().enumerate() {
        if let Some(&to) = q.as_ref().and_then(|n| by_number.get(n)) {
            let line = super::quote_line(
                Some(if messages[to].from_me {
                    owner
                        .as_deref()
                        .map(&name_of)
                        .unwrap_or_else(|| "me".into())
                } else {
                    messages[to].sender_name.clone().unwrap_or_default()
                })
                .filter(|w| !w.is_empty()),
                Some(super::words_of(&messages[to])),
            );
            messages[i].quote = line;
        }
    }
    for r in &chat_rows {
        let (Some(read_id), Some(at)) = (
            text(r, "ZLASTREADIDBYOTHERUSER"),
            int(r, "Z_PK").and_then(|pk| by_pk.get(&pk)),
        ) else {
            continue;
        };
        let Some(&i) = by_number.get(number_of(&read_id)) else {
            continue;
        };
        if messages[i].chat == chats[*at].key && messages[i].from_me {
            let who = chats[*at].name.clone().unwrap_or_default();
            messages[i].receipts = Some(match when(real(r, "ZLASTREADTIMEBYOTHERUSER")) {
                Some(t) => format!("{who}: Read {t} UTC"),
                None => format!("{who}: Read"),
            });
        }
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(c) = chats.iter_mut().find(|c| c.key == m.chat) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }

    let mut facts = Vec::new();
    let mut fact = |k: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            facts.push(Fact {
                key: k.into(),
                value: v,
            });
        }
    };
    fact("userId", owner.clone());
    if attachment_rows > 0 {
        // The application keeps the pictures' addresses, never the pictures.
        fact(
            "attachments",
            Some(format!(
                "{pictures} pictures, 0 files on the device (the store names addresses only)"
            )),
        );
    }
    if hidden > 0 {
        fact("hiddenMessages", Some(hidden.to_string()));
    }
    let deleted = messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .count();
    if deleted > 0 {
        fact("recoveredDeleted", Some(deleted.to_string()));
    }
    let mut contacts: Vec<Contact> = relationships
        .iter()
        .filter_map(|r| {
            let id = text(r, "ZUSERID")?;
            (Some(&id) != owner.as_ref()).then(|| Contact {
                id,
                name: text(r, "ZNAME"),
                push_name: None,
                phone: text(r, "ZPHONENUMBER"),
                address_book: false,
                ..Default::default()
            })
        })
        .collect();
    // The people of the direct chats and groups who are not in the contacts' list.
    let known: HashSet<String> = contacts.iter().map(|c| c.id.clone()).collect();
    for (id, n) in &names {
        if Some(id) != owner.as_ref() && !known.contains(id) {
            contacts.push(Contact {
                id: id.clone(),
                name: Some(n.clone()),
                address_book: false,
                ..Default::default()
            });
        }
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.as_deref().and_then(|o| names.get(o).cloned()),
            id: owner,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

fn text_ref<'a>(r: &'a Row, key: &str) -> Option<&'a str> {
    match r.get(key)? {
        crate::sqlite::Value::Text(t) => Some(t.as_ref()),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
