//! Clubhouse on iOS (`co.alphaexploration.clubhouse`): **no message store** -- what the phone keeps of the
//! conversations is the application's URL cache, `Library/Caches/co.alphaexploration.clubhouse/Cache.db`
//! (`NSURLCache`: `cfurl_cache_response.request_key` the address, `cfurl_cache_receiver_data` the reply --
//! in the row, or in `fsCachedData/<name>` --, `cfurl_cache_blob_data.request_object` the request, a
//! property list that carries the body it sent):
//!
//! - `api/me`: the account (`user_profile`: `user_id`, `name`, `username`; `phone_number`);
//! - `api/get_conversations`, `api/get_conversation`: a conversation (`conversation_id`, `title`,
//!   `privacy_settings.type` -- `DM` --, its people) and **its voice messages** (`segments`: `segment_id`,
//!   `creator_user_profile`, `time_created`, `segment_audio_url` -- the recording, whose reply the cache may
//!   hold: found by that address);
//! - `api/add_conversation_segment`: **a voice message the account sent** -- the reply gives its
//!   `segment_id` (`<microseconds since 1970>#0<user id>`), the request's multipart body its
//!   `conversation_id` and `duration` (milliseconds), and the recording itself.
//!
//! Messages are voice only: their words are not on the phone.

use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, int, text};
use crate::sqlite::Database;

pub const APP: &str = "clubhouse";
/// A reply read at most.
const MAX_BODY: usize = 16 << 20;

/// Whether `path` is Clubhouse's URL cache.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/library/caches/co.alphaexploration.clubhouse/cache.db")
}

/// The folder of the cache's files (`fsCachedData`, beside the store).
pub fn files_folder(path: &str) -> Option<String> {
    Some(format!("{}/fsCachedData", path.rsplit_once('/')?.0))
}

/// What the cache holds for one address.
#[derive(Debug, Default, Clone)]
pub struct Entry {
    pub url: String,
    /// The reply, when the store has it in the row or `read` gave the file's.
    pub body: Option<Vec<u8>>,
    /// The file of the reply (`fsCachedData/<name>`), when it is one.
    pub file: Option<String>,
    /// The request as the cache keeps it (a property list, with the body it sent).
    pub request: Option<Vec<u8>>,
}

/// The entries of the cache `db` (its files in `dir`); `read` gives a file's bytes, asked only for the
/// addresses `wanted` says (an application's replies, never every picture of the cache).
pub fn entries(
    db: &Database,
    dir: &str,
    wanted: &dyn Fn(&str) -> bool,
    read: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Vec<Entry> {
    let mut by_id: HashMap<i64, Entry> = HashMap::new();
    for r in super::store_rows(db, "cfurl_cache_response", Some("entry_ID")) {
        if let (Some(id), Some(url)) = (int(&r, "entry_ID"), text(&r, "request_key")) {
            by_id.insert(
                id,
                Entry {
                    url,
                    ..Default::default()
                },
            );
        }
    }
    for r in super::store_rows(db, "cfurl_cache_receiver_data", Some("entry_ID")) {
        let Some(e) = int(&r, "entry_ID").and_then(|i| by_id.get_mut(&i)) else {
            continue;
        };
        if int(&r, "isDataOnFS") == Some(1) {
            let name = text(&r, "receiver_data")
                .or_else(|| {
                    blob(&r, "receiver_data").map(|b| String::from_utf8_lossy(b).into_owned())
                })
                .map(|n| n.trim_end_matches('\0').trim().to_string())
                .filter(|n| !n.is_empty() && !n.contains(['/', '\\']) && !n.contains(".."));
            if let Some(n) = name {
                let path = format!("{dir}/{n}");
                if wanted(&e.url) {
                    e.body = read(&path).filter(|b| b.len() <= MAX_BODY);
                }
                e.file = Some(path);
            }
        } else if let Some(b) = blob(&r, "receiver_data").filter(|b| b.len() <= MAX_BODY) {
            e.body = Some(b.to_vec());
        }
    }
    for r in super::store_rows(db, "cfurl_cache_blob_data", Some("entry_ID")) {
        if let (Some(e), Some(b)) = (
            int(&r, "entry_ID").and_then(|i| by_id.get_mut(&i)),
            blob(&r, "request_object").filter(|b| b.len() <= MAX_BODY),
        ) {
            e.request = Some(b.to_vec());
        }
    }
    let mut out: Vec<Entry> = by_id.into_values().collect();
    out.sort_by(|a, b| a.url.cmp(&b.url));
    out
}

/// A field of a multipart form in `body`: `name="<field>"`, an empty line, the value.
fn form_field(body: &[u8], field: &str) -> Option<String> {
    let marker = format!("name=\"{field}\"\r\n\r\n");
    let at = memchr::memmem::find(body, marker.as_bytes())? + marker.len();
    let rest = body.get(at..at + 256.min(body.len() - at))?;
    let end = memchr::memmem::find(rest, b"\r\n")?;
    String::from_utf8(rest[..end].to_vec())
        .ok()
        .filter(|v| !v.is_empty())
}

/// `2024-01-09T23:26:09.528785Z` as `2024-01-09 23:26:09`.
fn utc_of(iso: &str) -> Option<String> {
    let head = iso.get(..19)?;
    let b = head.as_bytes();
    (b[4] == b'-' && b[10] == b'T' && b[13] == b':').then(|| head.replacen('T', " ", 1))
}

/// The time a segment's id says (`<microseconds>#0<user>`), and its author.
fn segment_parts(id: &str) -> (Option<String>, Option<String>) {
    let (us, user) = id.split_once('#').unwrap_or((id, ""));
    let when = us
        .parse::<i64>()
        .ok()
        .and_then(|u| super::utc_millis(Some(u / 1000)));
    let user = user.trim_start_matches('0');
    (when, (!user.is_empty()).then(|| user.to_string()))
}

fn id_of(v: Option<&Json>) -> Option<String> {
    match v? {
        Json::Number(n) => Some(n.to_string()),
        Json::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// The conversations and voice messages the cache's `entries` hold.
pub fn read(entries: &[Entry]) -> Store {
    let json = |e: &Entry| {
        e.body
            .as_deref()
            .and_then(|b| serde_json::from_slice::<Json>(b).ok())
    };
    let mut people: HashMap<String, String> = HashMap::new();
    let mut learn = |p: &Json| {
        if let (Some(id), Some(name)) = (
            id_of(p.get("user_id")),
            p.get("username").and_then(Json::as_str),
        ) {
            let shown = p
                .get("name")
                .and_then(Json::as_str)
                .filter(|n| !n.is_empty())
                .map_or_else(|| name.to_string(), |n| format!("{n} (@{name})"));
            // The first said is kept: the account's own profile is read first.
            people.entry(id).or_insert(shown);
        }
    };
    let mut me: Option<String> = None;
    let mut phone: Option<String> = None;
    let mut conversations: Vec<Json> = Vec::new();
    // The account's own reply first: its profile names it.
    let mut ordered: Vec<&Entry> = entries.iter().collect();
    ordered.sort_by_key(|e| !e.url.ends_with("/api/me"));
    for e in ordered {
        let Some(j) = json(e) else { continue };
        if e.url.ends_with("/api/me") {
            if let Some(p) = j.get("user_profile") {
                me = id_of(p.get("user_id"));
                learn(p);
            }
            phone = j
                .get("phone_number")
                .and_then(Json::as_str)
                .map(str::to_string);
        } else if e.url.contains("/api/get_conversations") {
            conversations.extend(
                j.get("conversations")
                    .and_then(Json::as_array)
                    .cloned()
                    .unwrap_or_default(),
            );
        } else if e.url.contains("/api/get_conversation") {
            conversations.push(j);
        }
    }
    // The audio files the cache keeps, by their address without its signature.
    let unsigned = |u: &str| u.split('?').next().unwrap_or(u).to_string();
    let audio: HashMap<String, String> = entries
        .iter()
        .filter_map(|e| Some((unsigned(&e.url), e.file.clone()?)))
        .collect();
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let (mut media, mut found) = (0usize, 0usize);
    for c in &conversations {
        let Some(id) = c
            .get("conversation_id")
            .and_then(Json::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        if let Some(p) = c.get("creator_user_profile") {
            learn(p);
        }
        for key in ["segments_authors", "pending_participants"] {
            for p in c.get(key).and_then(Json::as_array).into_iter().flatten() {
                learn(p);
            }
        }
        if !at.contains_key(&id) {
            let direct = c.pointer("/privacy_settings/type").and_then(Json::as_str) == Some("DM");
            at.insert(id.clone(), chats.len());
            let mut chat = Chat::new(
                id.clone(),
                if direct {
                    ChatKind::Direct
                } else {
                    ChatKind::Group
                },
                c.get("title").and_then(Json::as_str).map(str::to_string),
            );
            chat.created = c
                .get("time_created")
                .and_then(Json::as_str)
                .and_then(utc_of);
            chats.push(chat);
        }
        for s in c
            .get("segments")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
        {
            let Some(sid) = s
                .get("segment_id")
                .and_then(Json::as_str)
                .map(str::to_string)
            else {
                continue;
            };
            if !seen.insert(sid.clone()) {
                continue;
            }
            if let Some(p) = s.get("creator_user_profile") {
                learn(p);
            }
            let author = s
                .get("creator_user_profile")
                .and_then(|p| id_of(p.get("user_id")))
                .or_else(|| segment_parts(&sid).1);
            let url = s
                .get("segment_audio_url")
                .and_then(Json::as_str)
                .map(str::to_string);
            let path = url.as_ref().and_then(|u| audio.get(&unsigned(u))).cloned();
            media += 1;
            if path.is_some() {
                found += 1;
            }
            messages.push(voice(
                &id,
                &sid,
                author,
                &me,
                s.get("time_created")
                    .and_then(Json::as_str)
                    .and_then(utc_of),
                path,
                url,
                None,
            ));
        }
    }
    // What the account sent: the reply's segment, the request's conversation.
    for e in entries
        .iter()
        .filter(|e| e.url.contains("/api/add_conversation_segment"))
    {
        let (Some(j), Some(req)) = (json(e), e.request.as_deref()) else {
            continue;
        };
        let (Some(sid), Some(conv)) = (
            j.get("segment_id")
                .and_then(Json::as_str)
                .map(str::to_string),
            form_field(req, "conversation_id"),
        ) else {
            continue;
        };
        if !seen.insert(sid.clone()) {
            continue;
        }
        if !at.contains_key(&conv) {
            at.insert(conv.clone(), chats.len());
            chats.push(Chat::new(conv.clone(), ChatKind::Direct, None));
        }
        let (when, author) = segment_parts(&sid);
        let seconds = form_field(req, "duration")
            .and_then(|d| d.parse::<u64>().ok())
            .map(|ms| (ms + 500) / 1000);
        messages.push(voice(
            &conv,
            &sid,
            author.or(me.clone()),
            &me,
            when,
            None,
            None,
            seconds,
        ));
    }
    for (i, m) in messages.iter_mut().enumerate() {
        m.row = i as i64 + 1;
        if let Some(s) = m.sender.as_ref().and_then(|s| people.get(s)) {
            m.sender_name = Some(s.clone());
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
    let mut facts = Vec::new();
    if let Some(p) = phone {
        facts.push(Fact {
            key: "phone".into(),
            value: p,
        });
    }
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{found} of {media} received recordings in the URL cache"),
        });
    }
    let mut contacts: Vec<Contact> = people
        .iter()
        .filter(|(id, _)| Some(*id) != me.as_ref())
        .map(|(id, n)| Contact {
            id: id.clone(),
            name: Some(n.clone()),
            ..Default::default()
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            name: me.as_ref().and_then(|m| people.get(m).cloned()),
            id: me,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

/// A voice message.
#[allow(clippy::too_many_arguments)]
fn voice(
    chat: &str,
    id: &str,
    author: Option<String>,
    me: &Option<String>,
    sent: Option<String>,
    path: Option<String>,
    url: Option<String>,
    seconds: Option<u64>,
) -> Message {
    let from_me = author.is_some() && author == *me;
    Message {
        chat: chat.to_string(),
        row: 0,
        id: Some(id.to_string()),
        from_me,
        sender: (!from_me).then_some(author).flatten(),
        sender_name: None,
        sent,
        kind: MessageKind::Audio,
        text: None,
        status: None,
        starred: false,
        event: None,
        attachment: Some(Attachment {
            path,
            url,
            duration_s: seconds,
            ..Default::default()
        }),
        quote: None,
        reactions: None,
        edits: None,
        receipts: None,
        forwarded: None,
    }
}

#[cfg(test)]
mod tests;
