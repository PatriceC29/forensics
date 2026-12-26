//! Truth Social on iOS (`com.tmediatech.truthsocial`): the chat store of its app group
//! (`group.com.tmediatech.truthsocial.chat`), `chat/v1/<account id>/ChatModel.sqlite`, a Core Data store (its
//! write-ahead log beside it holds the newest rows and the earlier versions of the pages).
//!
//! - `ZMANAGEDEVENTBASE`: every event of a conversation -- `ZTYPE` `message` (`ZCONTENT` the words as HTML,
//!   `ZMESSAGEID` its own identifier, `ZACCOUNTID` who wrote it), or what the application notes
//!   (`chatCreated`, `memberJoined`, `messageExpirationChanged`) --, `ZCHATID` the conversation's server id,
//!   `ZCREATEDAT` seconds since 2001 UTC;
//! - `ZMANAGEDCHAT` (`ZSERVERID`, `ZOTHERACCOUNTID`, `ZOWNEDBYACCOUNTID` the account's own, `ZTYPE`
//!   `channel` for an official account's), `ZMANAGEDACCOUNT` (`ZDISPLAYNAME`, `ZACCT`, `ZSERVERID`),
//!   `ZMANAGEDATTACHMENT` (`ZMESSAGE` the event's key, `ZATTACHMENTID`, `ZTYPE`, `ZURL`), `ZMANAGEDREACTION`
//!   (`ZMESSAGE`, `ZNAME` an emoji, `ZCOUNT`, `ZISME`).
//!
//! **An attachment's file** is `attachments/<chat server id>/<attachment id>.<ext>`, beside the store. A
//! message the user deleted is gone from the table: the rows SQLite left in the file are read as `Deleted`.

use std::collections::{HashMap, HashSet};

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{deleted_rows, history_rows, int, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "truth_social";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
const COCOA: f64 = 978_307_200.0;

/// Whether `path` is Truth Social's chat store.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/chatmodel.sqlite") && lower.contains("/chat/v1/")
}

/// The folder of the store (the account's, under `chat/v1/`).
pub fn folder_of(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(dir, _)| dir)
}

/// The account's id: the folder's name.
pub fn account_of(path: &str) -> Option<&str> {
    folder_of(path)?
        .rsplit('/')
        .next()
        .filter(|a| !a.is_empty())
}

fn when(secs: Option<f64>) -> Option<String> {
    let s = secs.filter(|s| s.is_finite() && *s != 0.0)?;
    super::utc_millis(Some(((s + COCOA) * 1000.0) as i64))
}

fn real_of(r: &Row, col: &str) -> Option<f64> {
    crate::sqlite::rows::real(r, col)
}

/// A message's HTML as words: the tags dropped (a paragraph or a line break ends a line), a style or a
/// script left out, the entities decoded.
pub(crate) fn html_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(at) = rest.find('<') {
        out.push_str(&rest[..at]);
        let Some(end) = rest[at..].find('>') else {
            rest = "";
            break;
        };
        let tag = rest[at + 1..at + end].trim().to_ascii_lowercase();
        if tag.starts_with("br") || tag.starts_with("/p") || tag.starts_with("/div") {
            out.push('\n');
        }
        rest = &rest[at + end + 1..];
        // A style or a script says nothing to the reader: skipped to its end tag.
        for hidden in ["style", "script"] {
            if tag == hidden || tag.starts_with(&format!("{hidden} ")) {
                let close = format!("</{hidden}");
                rest = rest
                    .to_ascii_lowercase()
                    .find(&close)
                    .map_or("", |i| &rest[i..]);
            }
        }
    }
    out.push_str(rest);
    super::skype::unescape(&out)
        .replace('\u{a0}', " ")
        .trim()
        .to_string()
}

/// The conversations and messages of `db`; `files` are the files of `attachments/` that exist
/// (`<chat server id>/<attachment id>.<ext>`), by their paths; `fallback_owner` the account's id when the store does not say (the folder's name).
pub fn read(db: &Database, fallback_owner: Option<&str>, files: &[String]) -> Store {
    // `<chat>/<attachment>` -> the file.
    let by_key: HashMap<String, &String> = files
        .iter()
        .filter_map(|p| {
            let mut parts = p.rsplit('/');
            let name = parts.next()?;
            let chat = parts.next()?;
            let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
            Some((format!("{chat}/{stem}"), p))
        })
        .collect();
    let accounts: HashMap<String, (Option<String>, Option<String>)> =
        super::store_rows(db, "ZMANAGEDACCOUNT", Some("Z_PK"))
            .into_iter()
            .filter_map(|r| {
                Some((
                    text(&r, "ZSERVERID")?,
                    (
                        text(&r, "ZDISPLAYNAME").filter(|n| !n.is_empty()),
                        text(&r, "ZACCT").filter(|n| !n.is_empty()),
                    ),
                ))
            })
            .collect();
    let shown = |id: &str| {
        accounts
            .get(id)
            .and_then(|(n, a)| n.clone().or_else(|| a.clone()))
    };
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    // The account the store says it belongs to, else the folder's name.
    let mut owner: Option<String> = None;
    for r in super::store_rows(db, "ZMANAGEDCHAT", Some("Z_PK")) {
        let Some(key) = text(&r, "ZSERVERID") else {
            continue;
        };
        owner = owner.or_else(|| text(&r, "ZOWNEDBYACCOUNTID"));
        let other = text(&r, "ZOTHERACCOUNTID");
        let kind = if text(&r, "ZTYPE").as_deref() == Some("channel") {
            ChatKind::Channel
        } else {
            ChatKind::Direct
        };
        let mut chat = Chat::new(key.clone(), kind, other.as_deref().and_then(&shown));
        chat.created = when(real_of(&r, "ZCREATEDAT"));
        chat.last_message = when(real_of(&r, "ZLASTACTIVITYDATE"));
        chat.hidden = int(&r, "ZISHIDDEN") == Some(1);
        at.insert(key, chats.len());
        chats.push(chat);
    }
    let owner = owner.or_else(|| fallback_owner.map(str::to_string));
    // What each message carries, by its row.
    let mut attached: HashMap<i64, Vec<Row>> = HashMap::new();
    for r in super::store_rows(db, "ZMANAGEDATTACHMENT", Some("Z_PK")) {
        if let Some(m) = int(&r, "ZMESSAGE") {
            attached.entry(m).or_default().push(r);
        }
    }
    let mut reacted: HashMap<i64, Vec<(String, bool)>> = HashMap::new();
    for r in super::store_rows(db, "ZMANAGEDREACTION", Some("Z_PK")) {
        if let (Some(m), Some(name)) = (int(&r, "ZMESSAGE"), text(&r, "ZNAME")) {
            reacted
                .entry(m)
                .or_default()
                .push((name, int(&r, "ZISME") == Some(1)));
        }
    }
    let live = super::store_rows(db, "ZMANAGEDEVENTBASE", Some("Z_PK"));
    let live_ids: HashSet<String> = live.iter().filter_map(|r| text(r, "ZMESSAGEID")).collect();
    let mut seen: HashSet<String> = HashSet::new();
    // What SQLite left of a deleted row, and what the log held of it before: the same message.
    let gone = deleted_rows(db, "ZMANAGEDEVENTBASE", Some("Z_PK"), super::MAX_STORE_ROWS)
        .into_iter()
        .chain(history_rows(
            db,
            "ZMANAGEDEVENTBASE",
            Some("Z_PK"),
            super::MAX_STORE_ROWS,
        ));
    let carved: Vec<Row> = gone
        .map(|(r, _)| r)
        // An earlier version of a message still held, or a second copy, is not a deleted message.
        .filter(|r| {
            text(r, "ZTYPE").as_deref() == Some("message")
                && text(r, "ZMESSAGEID").is_some_and(|m| !live_ids.contains(&m) && seen.insert(m))
        })
        .collect();
    let mut messages: Vec<Message> = Vec::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    for (n, (r, is_carved)) in live
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
        .enumerate()
    {
        let Some(chat) = text(r, "ZCHATID") else {
            continue;
        };
        let row = match (int(r, "Z_PK"), is_carved) {
            (Some(pk), _) if pk > 0 => pk,
            (_, true) => -(n as i64) - 1,
            _ => continue,
        };
        if !at.contains_key(&chat) {
            at.insert(chat.clone(), chats.len());
            chats.push(Chat::new(chat.clone(), ChatKind::Direct, None));
        }
        let kind = text(r, "ZTYPE").unwrap_or_default();
        // A message names its sender in `ZACCOUNTID1`; the events of a conversation, who they are about
        // in `ZACCOUNTID`.
        let sender = if kind == "message" {
            text(r, "ZACCOUNTID1")
        } else {
            text(r, "ZACCOUNTID")
        };
        let from_me = sender.is_some() && sender == owner;
        let mut m = Message {
            chat: chat.clone(),
            row,
            id: text(r, "ZMESSAGEID").or_else(|| text(r, "ZEVENTID")),
            from_me,
            sender: (!from_me).then(|| sender.clone()).flatten(),
            sender_name: (!from_me)
                .then(|| sender.as_deref().and_then(&shown))
                .flatten(),
            sent: when(real_of(r, "ZCREATEDAT")),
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
        if kind == "message" {
            m.text = text(r, "ZCONTENT")
                .map(|h| html_text(&h))
                .filter(|t| !t.is_empty())
                .map(|t| t.chars().take(MAX_TEXT).collect());
            if let Some(a) = int(r, "Z_PK")
                .and_then(|pk| attached.get(&pk))
                .and_then(|a| a.first())
            {
                media += 1;
                let id = text(a, "ZATTACHMENTID");
                let path = id
                    .as_ref()
                    .and_then(|i| by_key.get(&format!("{chat}/{i}")))
                    .map(|p| (*p).clone());
                if path.is_some() {
                    media_found += 1;
                }
                let ty = text(a, "ZTYPE").unwrap_or_default();
                m.kind = match ty.as_str() {
                    "video" | "gifv" => MessageKind::Video,
                    "audio" => MessageKind::Audio,
                    "image" => MessageKind::Image,
                    _ => MessageKind::Document,
                };
                m.attachment = Some(Attachment {
                    path,
                    url: text(a, "ZURL").or_else(|| text(a, "ZREMOTEURL")),
                    ..Default::default()
                });
            }
            if let Some(list) = int(r, "Z_PK").and_then(|pk| reacted.get(&pk)) {
                let said: Vec<(String, String)> = list
                    .iter()
                    .map(|(e, me)| {
                        (
                            e.clone(),
                            if *me {
                                "me".into()
                            } else {
                                chat_name(&chats, &at, &chat)
                            },
                        )
                    })
                    .collect();
                m.reactions = super::reactions_text(&said);
            }
        } else {
            m.kind = MessageKind::System;
            m.text = Some(match kind.as_str() {
                "chatCreated" => "chat created".to_string(),
                "memberJoined" => format!(
                    "member joined{}",
                    text(r, "ZACCOUNTID")
                        .and_then(|a| shown(&a))
                        .map(|n| format!(": {n}"))
                        .unwrap_or_default()
                ),
                "messageExpirationChanged" => match int(r, "ZMESSAGEEXPIRATION") {
                    Some(s) if s > 0 => format!("messages expire after {s} s"),
                    _ => "messages no longer expire".to_string(),
                },
                other => other.to_string(),
            });
        }
        if is_carved {
            m.kind = MessageKind::Deleted;
        }
        messages.push(m);
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(&i) = at.get(&m.chat) {
            if m.sent > chats[i].last_message {
                chats[i].last_message = m.sent.clone();
            }
        }
    }
    let mut facts = Vec::new();
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file beside the store"),
        });
    }
    let deleted = messages
        .iter()
        .filter(|m| m.kind == MessageKind::Deleted)
        .count();
    if deleted > 0 {
        facts.push(Fact {
            key: "recoveredDeleted".into(),
            value: deleted.to_string(),
        });
    }
    let mut contacts: Vec<Contact> = accounts
        .iter()
        .filter(|(id, _)| Some(*id) != owner.as_ref())
        .map(|(id, (name, acct))| Contact {
            id: id.clone(),
            name: name.clone(),
            push_name: acct.clone(),
            ..Default::default()
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: owner.as_deref().and_then(&shown),
            id: owner,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

/// The name a conversation goes by, for a reaction of the other person.
fn chat_name(chats: &[Chat], at: &HashMap<String, usize>, key: &str) -> String {
    at.get(key)
        .and_then(|i| chats[*i].name.clone())
        .unwrap_or_else(|| "them".into())
}

#[cfg(test)]
mod tests;
