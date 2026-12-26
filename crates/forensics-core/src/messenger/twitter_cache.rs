//! X (Twitter) 10.x on iOS: the direct messages are no longer in a SQLite file but in an
//! `NSKeyedArchiver` archive of the whole inbox,
//! `…/Library/Caches/com.atebits.tweetie.direct-message.cache/<account>` (`alice-<user id>`): a
//! `TFNDirectMessageContextState` with `cachedUserByUserID` (`TFNDirectMessageUser`: `userID`,
//! `username`, `fullName`) and `inbox`, whose `context` is the owner (`userID`, `accountID`) and whose
//! `trusted_`, `untrusted_` and `low_quality_conversations_timeline` hold `TFNDirectMessageConversation`s
//! (`identifier.canonicalID` `<id>-<id>`, `participants`, `conversationName`, `entries`).
//!
//! An entry is a `TFNDirectMessageEntry` (`time` an `NSDate`, `displayText` / `originalText`, `sender`, `identifier`,
//! `attachment` a `TFNDirectMessageMediaAttachment` with the address of the picture on X's servers,
//! `inReplyToMessageEntry`), a `TFNDirectMessageReactionCreatedEntry` (`message_id`, `emoji_reaction`) or
//! a `TFNDirectMessageEndAvBroadcastEntry` (a call: `call_type` 1 audio, 2 video, `started_at`,
//! `ended_at`, `is_caller`). The pictures the owner sent are in `Documents/
//! com.atebits.tweetie.direct-message.attachments/<uuid>`, named by nothing the archive says.

use std::collections::HashMap;

use plist::Value;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::keyed_archive::KeyedArchive;

pub use super::twitter::APP;
/// An archive read at most this big.
const MAX_ARCHIVE: usize = 256 << 20;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Seconds between 1970-01-01 and Cocoa's reference date.
const COCOA: f64 = 978_307_200.0;

/// Whether `path` is the inbox archive of X on iOS.
pub fn is_archive(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    lower.contains("/com.atebits.tweetie.direct-message.cache/") && !name.contains('.')
}

fn int(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    v.as_signed_integer()
        .or_else(|| v.as_unsigned_integer().and_then(|u| i64::try_from(u).ok()))
}

/// The id an entry or a conversation names itself by (`canonicalID`: a number, or text).
fn id_of(ar: &KeyedArchive, identifier: Option<&Value>) -> Option<String> {
    let id = ar.field(identifier?, "canonicalID")?;
    int(Some(id))
        .map(|n| n.to_string())
        .or_else(|| ar.string(Some(id)))
}

/// An `NSDate` (`NS.time`, seconds since 2001) as a UTC time and as seconds.
fn date(ar: &KeyedArchive, v: Option<&Value>) -> Option<f64> {
    let t = ar.field(v?, "NS.time")?.as_real()?;
    (t.is_finite() && t > 0.0).then_some(t)
}

fn when(secs: Option<f64>) -> Option<String> {
    super::utc_millis(Some(((secs? + COCOA) * 1000.0) as i64))
}

/// The conversations and messages of the archive `bytes`; `None` when it is not one.
pub fn read(bytes: &[u8]) -> Option<Store> {
    if bytes.len() > MAX_ARCHIVE {
        return None;
    }
    let doc = crate::util::plist_value(bytes).ok()?;
    let ar = KeyedArchive::new(&doc)?;
    let root = ar.get(ar.root()?);
    let inbox = ar.field(root, "inbox")?;
    let context = ar.field(inbox, "context")?;
    let owner = int(ar.field(context, "userID"));
    let account_id = ar.string(ar.field(context, "accountID"));

    // The people.
    let mut names: HashMap<i64, (Option<String>, Option<String>)> = HashMap::new();
    if let Some(users) = ar.field(root, "cachedUserByUserID") {
        for u in ar.list(users).into_iter().take(100_000) {
            if let Some(id) = int(ar.field(u, "userID")) {
                names.insert(
                    id,
                    (
                        ar.string(ar.field(u, "fullName")).filter(|n| !n.is_empty()),
                        ar.string(ar.field(u, "username")).filter(|n| !n.is_empty()),
                    ),
                );
            }
        }
    }
    let shown = |id: i64| -> Option<String> {
        let (full, user) = names.get(&id)?;
        full.clone().or_else(|| user.clone())
    };

    let mut chats: Vec<Chat> = Vec::new();
    let mut messages: Vec<Message> = Vec::new();
    // Reactions, applied once every message is known: (conversation, message id) -> who gave what.
    let mut reactions: Vec<(String, String, String, Option<i64>)> = Vec::new();
    let mut reaction_rows: Vec<usize> = Vec::new();
    let mut pictures = 0usize;
    let mut seen_chats: std::collections::HashSet<String> = std::collections::HashSet::new();
    for timeline in [
        "trusted_conversations_timeline",
        "untrusted_conversations_timeline",
        "low_quality_conversations_timeline",
    ] {
        let Some(list) = ar
            .field(inbox, timeline)
            .and_then(|t| ar.field(t, "conversations"))
        else {
            continue;
        };
        for conv in ar.list(list).into_iter().take(100_000) {
            let Some(key) = id_of(&ar, ar.field(conv, "identifier")) else {
                continue;
            };
            if !seen_chats.insert(key.clone()) {
                continue;
            }
            // The participants: their user ids, the first that is not the owner names a direct chat.
            let mut people: Vec<i64> = Vec::new();
            if let Some(ps) = ar.field(conv, "participants") {
                for p in ar.fields(ps).into_iter().map(|(_, v)| v).take(1000) {
                    if let Some(id) = ar
                        .field(p, "participatingUser")
                        .and_then(|u| int(ar.field(u, "userID")))
                    {
                        people.push(id);
                    }
                }
            }
            let others: Vec<i64> = people
                .iter()
                .copied()
                .filter(|p| Some(*p) != owner)
                .collect();
            let group = others.len() > 1;
            let name = ar
                .string(ar.field(conv, "conversationName"))
                .filter(|n| !n.is_empty())
                .or_else(|| {
                    (!group)
                        .then(|| others.first().copied().and_then(&shown))
                        .flatten()
                });
            let chat = Chat::new(
                key.clone(),
                if group {
                    ChatKind::Group
                } else {
                    ChatKind::Direct
                },
                name,
            );
            let entries = ar
                .field(conv, "entries")
                .map(|e| ar.list(e))
                .unwrap_or_default();
            for e in entries.into_iter().take(1_000_000) {
                let class = ar.class_name(e).unwrap_or_default();
                let when_entry = date(&ar, ar.field(e, "time").map(|t| t as &Value));
                let sender = ar
                    .field(e, "sender")
                    .and_then(|s| int(ar.field(s, "userID")));
                let id = id_of(&ar, ar.field(e, "identifier"));
                let row = int(ar.field(e, "primarySortKey")).unwrap_or(messages.len() as i64 + 1);
                let from_me = sender.is_some() && sender == owner;
                let mut m = Message {
                    chat: key.clone(),
                    row,
                    id: id.clone(),
                    from_me,
                    sender: (!from_me).then(|| sender.map(|s| s.to_string())).flatten(),
                    sender_name: (!from_me).then(|| sender.and_then(&shown)).flatten(),
                    sent: when(when_entry),
                    kind: MessageKind::Text,
                    text: None,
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
                match class {
                    "TFNDirectMessageReactionCreatedEntry" => {
                        let target = id_of(&ar, ar.field(e, "message_id"));
                        let emoji = ar.string(ar.field(e, "emoji_reaction"));
                        if let (Some(target), Some(emoji)) = (target, emoji) {
                            reactions.push((key.clone(), target, emoji.clone(), sender));
                            // The entry stays as a note, should its message be gone from the archive
                            // (a reaction to a message the archive no longer holds).
                            m.kind = MessageKind::System;
                            m.text = Some(format!("{emoji} reaction"));
                            m.id = None;
                            reaction_rows.push(messages.len());
                            messages.push(m);
                        }
                        continue;
                    }
                    "TFNDirectMessageEndAvBroadcastEntry" => {
                        let video = int(ar.field(e, "call_type")) == Some(2);
                        let is_caller =
                            ar.field(e, "is_caller").and_then(Value::as_boolean) == Some(true);
                        let seconds = date(&ar, ar.field(e, "started_at").map(|t| t as &Value))
                            .zip(date(&ar, ar.field(e, "ended_at").map(|t| t as &Value)))
                            .map(|(a, b)| (b - a).max(0.0) as i64);
                        m.kind = MessageKind::Call;
                        m.from_me = is_caller;
                        m.sender = None;
                        m.sender_name = None;
                        m.text = Some(match seconds {
                            Some(s) => format!(
                                "{} {} call ({}:{:02})",
                                if is_caller { "outgoing" } else { "incoming" },
                                if video { "video" } else { "audio" },
                                s / 60,
                                s % 60
                            ),
                            None => format!(
                                "{} {} call",
                                if is_caller { "outgoing" } else { "incoming" },
                                if video { "video" } else { "audio" }
                            ),
                        });
                    }
                    _ => {
                        let words = ["displayText", "originalText", "sourceText"]
                            .iter()
                            .find_map(|f| ar.string(ar.field(e, f)).filter(|t| !t.is_empty()))
                            .map(|t| t.chars().take(MAX_TEXT).collect::<String>());
                        m.text = words;
                        if let Some(media) = ar
                            .field(e, "attachment")
                            .and_then(|a| ar.field(a, "entityMedia"))
                        {
                            pictures += 1;
                            m.kind = MessageKind::Image;
                            // The text of a picture message is only the link X added to it.
                            m.text = m.text.filter(|t| !t.trim().starts_with("https://t.co/"));
                            m.attachment = Some(Attachment {
                                url: ar
                                    .string(ar.field(media, "mediaURL"))
                                    .or_else(|| ar.string(ar.field(media, "expandedURL"))),
                                ..Default::default()
                            });
                        }
                        if let Some(replied) = ar.field(e, "inReplyToMessageEntry") {
                            let who = ar
                                .field(replied, "sender")
                                .and_then(|s| int(ar.field(s, "userID")))
                                .and_then(&shown);
                            let words = ["displayText", "originalText"].iter().find_map(|f| {
                                ar.string(ar.field(replied, f)).filter(|t| !t.is_empty())
                            });
                            m.quote = super::quote_line(who, words);
                        }
                    }
                }
                messages.push(m);
            }
            chats.push(chat);
        }
    }
    // The reactions land on the message they name; the note stays only for one whose message is gone.
    let mut applied: Vec<usize> = Vec::new();
    for (n, (chat, target, emoji, by)) in reactions.into_iter().enumerate() {
        if let Some(m) = messages
            .iter_mut()
            .find(|m| m.chat == chat && m.id.as_deref() == Some(target.as_str()))
        {
            applied.push(reaction_rows[n]);
            let who = by.and_then(&shown).unwrap_or_default();
            let line = format!("{emoji} {who}").trim().to_string();
            m.reactions = Some(match m.reactions.take() {
                Some(old) => format!("{old}; {line}"),
                None => line,
            });
        }
    }
    if !applied.is_empty() {
        let mut at = 0usize;
        messages.retain(|_| {
            let keep = !applied.contains(&at);
            at += 1;
            keep
        });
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
    if let Some(u) = owner
        .and_then(|o| names.get(&o))
        .and_then(|(_, u)| u.clone())
    {
        facts.push(Fact {
            key: "username".into(),
            value: u,
        });
    }
    if pictures > 0 {
        // The pictures are on X's servers: the archive keeps their addresses, never the files.
        facts.push(Fact {
            key: "attachments".into(),
            value: format!(
                "{pictures} pictures, 0 files on the device (the archive names addresses only)"
            ),
        });
    }
    if let Some(a) = account_id {
        facts.push(Fact {
            key: "account".into(),
            value: a,
        });
    }
    let contacts: Vec<Contact> = names
        .iter()
        .filter(|(id, _)| Some(**id) != owner)
        .map(|(id, (full, user))| Contact {
            id: id.to_string(),
            name: full.clone(),
            push_name: user.clone(),
            address_book: false,
            ..Default::default()
        })
        .collect();
    Some(Store {
        account: Account {
            app: APP,
            id: owner.map(|o| o.to_string()),
            name: owner.and_then(shown),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    })
}

#[cfg(test)]
mod tests;
