//! Mastodon on iOS (`org.joinmastodon.app`): `Databases/shared.sqlite` of its app group
//! (`group.org.joinmastodon.app`), a Core Data store (the write-ahead log beside it holds the newest rows
//! and the earlier versions of the pages).
//!
//! **A direct message is a status of `ZVISIBILITYRAW` `direct`**, addressed to the people it mentions:
//!
//! - `ZSTATUS`: `ZAUTHOR` (a `ZMASTODONUSER`'s key), `ZCREATEDAT` (seconds since 2001 UTC), `ZCONTENT` the
//!   words as HTML (they begin with the mention of the person written to), `ZMENTIONS` a JSON array (`id`,
//!   `acct`), `ZATTACHMENTS` a JSON array (`kind`, `assetURL`, `previewURL`), `ZID` the server's identifier,
//!   `ZINREPLYTOID` the status answered;
//! - `ZMASTODONUSER` (`ZACCT`, `ZDISPLAYNAME`, `ZID`);
//! - the account is **the one the notifications are for** (`ZNOTIFICATION.ZUSERID`: the store keeps one
//!   account's, its `ZMASTODONAUTHENTICATION` being empty -- the tokens are in the keychain).
//!
//! **A picture's file** is in the application's `NSURLCache` (`Library/Caches/org.joinmastodon.app/Cache.db`:
//! `cfurl_cache_response.request_key` the picture's address, `cfurl_cache_receiver_data.receiver_data` the
//! name of its file under `fsCachedData/`): the address the status names finds it.

use std::collections::{HashMap, HashSet};

use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, deleted_rows, history_rows, int, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "mastodon";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
const COCOA: f64 = 978_307_200.0;

/// Whether `path` may be Mastodon's store: `Databases/shared.sqlite` (the tables tell).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/databases/shared.sqlite") && lower.contains("/containers/shared/appgroup/")
}

/// Whether `db` is Mastodon's store.
pub fn is_store(db: &Database) -> bool {
    ["ZSTATUS", "ZMASTODONUSER"]
        .iter()
        .all(|t| db.table(t).ok().flatten().is_some())
}

/// The folder of the applications' data containers, from the store's path.
pub fn data_containers(path: &str) -> Option<String> {
    let at = path
        .to_ascii_lowercase()
        .find("/containers/shared/appgroup/")?;
    Some(format!("{}/Containers/Data/Application", &path[..at]))
}

fn when(secs: Option<f64>) -> Option<String> {
    let s = secs.filter(|s| s.is_finite() && *s != 0.0)?;
    super::utc_millis(Some(((s + COCOA) * 1000.0) as i64))
}

/// The pictures of an `NSURLCache` (`Cache.db`): address -> the file, under `dir` (`fsCachedData/<name>`).
pub fn cached_files(cache: &Database, dir: &str) -> HashMap<String, String> {
    let mut urls: HashMap<i64, String> = HashMap::new();
    for r in super::store_rows(cache, "cfurl_cache_response", Some("entry_ID")) {
        if let (Some(id), Some(url)) = (int(&r, "entry_ID"), text(&r, "request_key")) {
            urls.insert(id, url);
        }
    }
    let mut out = HashMap::new();
    for r in super::store_rows(cache, "cfurl_cache_receiver_data", Some("entry_ID")) {
        let (Some(id), Some(1)) = (int(&r, "entry_ID"), int(&r, "isDataOnFS")) else {
            continue;
        };
        let name = text(&r, "receiver_data")
            .or_else(|| blob(&r, "receiver_data").map(|b| String::from_utf8_lossy(b).into_owned()));
        // A name: nothing that could leave the folder.
        if let (Some(url), Some(name)) = (urls.get(&id), name) {
            let name = name.trim_end_matches('\0').trim().to_string();
            if !name.is_empty() && !name.contains(['/', '\\']) && !name.contains("..") {
                out.insert(url.clone(), format!("{dir}/{name}"));
            }
        }
    }
    out
}

fn json_of(r: &Row, col: &str) -> Option<Json> {
    match r.get(col)? {
        crate::sqlite::Value::Blob(b) if b.len() <= 4 << 20 => serde_json::from_slice(b).ok(),
        crate::sqlite::Value::Text(t) if t.len() <= 4 << 20 => serde_json::from_str(t).ok(),
        _ => None,
    }
}

/// The conversations and messages of `db`; `cached` maps a picture's address to its file ([`cached_files`]).
pub fn read(db: &Database, cached: &HashMap<String, String>) -> Store {
    let users = super::store_rows(db, "ZMASTODONUSER", Some("Z_PK"));
    let mut by_pk: HashMap<i64, (String, Option<String>, Option<String>)> = HashMap::new();
    for u in &users {
        if let (Some(pk), Some(id)) = (int(u, "Z_PK"), text(u, "ZID")) {
            by_pk.insert(
                pk,
                (
                    id,
                    text(u, "ZACCT").filter(|a| !a.is_empty()),
                    text(u, "ZDISPLAYNAME").filter(|a| !a.is_empty()),
                ),
            );
        }
    }
    let shown: HashMap<String, String> = by_pk
        .values()
        .filter_map(|(id, acct, name)| Some((id.clone(), name.clone().or_else(|| acct.clone())?)))
        .collect();
    // The account: whose notifications the store holds.
    let mut votes: HashMap<String, usize> = HashMap::new();
    for n in super::store_rows(db, "ZNOTIFICATION", Some("Z_PK")) {
        if let Some(u) = text(&n, "ZUSERID") {
            *votes.entry(u).or_default() += 1;
        }
    }
    let owner = votes
        .into_iter()
        .max_by_key(|(id, n)| (*n, std::cmp::Reverse(id.clone())))
        .map(|(id, _)| id);

    let live = super::store_rows(db, "ZSTATUS", Some("Z_PK"));
    let live_ids: HashSet<String> = live.iter().filter_map(|r| text(r, "ZID")).collect();
    let mut seen: HashSet<String> = HashSet::new();
    let gone = deleted_rows(db, "ZSTATUS", Some("Z_PK"), super::MAX_STORE_ROWS)
        .into_iter()
        .chain(history_rows(
            db,
            "ZSTATUS",
            Some("Z_PK"),
            super::MAX_STORE_ROWS,
        ));
    // A direct message the table no longer has: deleted (an earlier version of one still held, or a
    // second copy, is not).
    let carved: Vec<Row> = gone
        .map(|(r, _)| r)
        .filter(|r| {
            text(r, "ZVISIBILITYRAW").as_deref() == Some("direct")
                && text(r, "ZID").is_some_and(|i| !live_ids.contains(&i) && seen.insert(i))
        })
        .collect();

    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    for (n, (r, is_carved)) in live
        .iter()
        .filter(|r| text(r, "ZVISIBILITYRAW").as_deref() == Some("direct"))
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
        .enumerate()
    {
        let row = match (int(r, "Z_PK"), is_carved) {
            (Some(pk), _) if pk > 0 => pk,
            (_, true) => -(n as i64) - 1,
            _ => continue,
        };
        let author = int(r, "ZAUTHOR").and_then(|a| by_pk.get(&a));
        let sender = author.map(|(id, _, _)| id.clone());
        let from_me = sender.is_some() && sender == owner;
        // The other person: the sender, or -- for the account's own message -- the first one it mentions.
        let mentions: Vec<String> = json_of(r, "ZMENTIONS")
            .and_then(|j| {
                Some(
                    j.as_array()?
                        .iter()
                        .filter_map(|m| m.get("id")?.as_str().map(str::to_string))
                        .collect(),
                )
            })
            .unwrap_or_default();
        let other = if from_me || owner.is_none() && sender.is_none() {
            mentions.first().cloned()
        } else {
            sender.clone()
        };
        let Some(other) = other else { continue };
        if !at.contains_key(&other) {
            at.insert(other.clone(), chats.len());
            chats.push(Chat::new(
                other.clone(),
                ChatKind::Direct,
                shown.get(&other).cloned(),
            ));
        }
        let mut m = Message {
            chat: other.clone(),
            row,
            id: text(r, "ZID"),
            from_me,
            sender_name: (!from_me)
                .then(|| sender.as_ref().and_then(|s| shown.get(s).cloned()))
                .flatten(),
            sender: (!from_me).then(|| sender.clone()).flatten(),
            sent: when(crate::sqlite::rows::real(r, "ZCREATEDAT")),
            kind: MessageKind::Text,
            text: text(r, "ZCONTENT")
                .map(|h| super::truth_social::html_text(&h))
                .filter(|t| !t.is_empty())
                .map(|t| t.chars().take(MAX_TEXT).collect()),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: when(crate::sqlite::rows::real(r, "ZEDITEDAT"))
                .map(|t| format!("edited {t} UTC")),
            receipts: None,
            forwarded: None,
        };
        if let Some(a) =
            json_of(r, "ZATTACHMENTS").and_then(|j| j.as_array().and_then(|a| a.first().cloned()))
        {
            media += 1;
            let url = a.get("assetURL").and_then(Json::as_str).map(str::to_string);
            let preview = a
                .get("previewURL")
                .and_then(Json::as_str)
                .map(str::to_string);
            let path = url.as_ref().and_then(|u| cached.get(u)).cloned();
            let thumb = preview.as_ref().and_then(|u| cached.get(u)).cloned();
            if path.is_some() || thumb.is_some() {
                media_found += 1;
            }
            m.kind = match a.get("kind").and_then(Json::as_str) {
                Some("video" | "gifv") => MessageKind::Video,
                Some("audio") => MessageKind::Audio,
                Some("image") | None => MessageKind::Image,
                Some(_) => MessageKind::Document,
            };
            m.attachment = Some(Attachment {
                path,
                thumbnail: thumb,
                url,
                ..Default::default()
            });
            // A message of a picture alone names only whom it is for.
            if m.text
                .as_deref()
                .is_some_and(|t| t.starts_with('@') && !t.contains(' '))
            {
                m.text = None;
            }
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
            value: format!("{media_found} of {media} with a file in the application's URL cache"),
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
    let mut contacts: Vec<Contact> = by_pk
        .values()
        .filter(|(id, _, _)| Some(id) != owner.as_ref())
        .map(|(id, acct, name)| Contact {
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
            name: owner.as_ref().and_then(|o| shown.get(o).cloned()),
            id: owner,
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
