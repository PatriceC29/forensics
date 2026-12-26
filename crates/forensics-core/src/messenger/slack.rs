//! Slack, from what its web client keeps in the IndexedDB of `app.slack.com`:
//! the desktop application (Electron, `~/Library/Application Support/Slack/`,
//! `%APPDATA%\Slack\`) and Slack in a Chromium browser.
//!
//! The database `reduxPersistence` holds one record, the **whole state of the
//! client's Redux store** -- far larger than the 64 KiB Chromium keeps inline, so
//! the value is a file of the folder's `.indexeddb.blob` sibling (Blink's version
//! tag, then a V8 stream). Each time the client saves, it writes a new file: the
//! folder keeps several snapshots, the newest having the highest number. The state
//! has (among ~110 keys, most of them interface state) `teams`, `members` (the
//! users), `channels.internalUseOnlyByIdMap` (channels, groups and direct
//! messages), `messages` (by channel, then by `ts`), `membership` (the people of
//! each channel), `reactions` (by `message-<ts>-<channel>`) and `files`.
//!
//! A message is read as the client has it: `ts` (seconds.microseconds, UTC), `user`,
//! `text` in Slack's markup (`<@U…>`, `<#C…|name>`, `<url|label>`, `&amp;`…),
//! `thread_ts`, `files`, `attachments`, `subtype`, `edited`. The snapshots are
//! merged -- the newest version of a message wins -- so a message the client has
//! since dropped from its memory is still found in an older file.
//!
//! **Slack in Firefox** keeps the same state in `storage/default/https+++app.slack.com/
//! idb/<hash>.sqlite` (table `object_data`): a value of this size is a file of
//! `<hash>.files/<id>` -- Snappy's framing around a SpiderMonkey structured clone
//! ([`crate::indexeddb::structured_clone`]) -- and the state is read the same way.
//!
//! Format notes: Slack Desktop has no parser in iLEAPP/ALEAPP (they read the
//! phone apps' databases); the names above come from the state itself.

use std::collections::{BTreeMap, HashMap};

use super::{
    reactions_text, Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message,
    MessageKind, Store,
};
use crate::indexeddb::{v8, IndexedDb, Value};

pub const APP: &str = "slack";

/// Messages read at most.
const MAX_MESSAGES: usize = 2_000_000;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Snapshots (blob files) read at most.
pub const MAX_SNAPSHOTS: usize = 64;
/// Bytes of a snapshot read at most.
pub const MAX_SNAPSHOT: u64 = 128 << 20;

/// Whether `path` is the `CURRENT` file of the IndexedDB folder of `app.slack.com`.
pub fn is_database(path: &str) -> bool {
    let p = path.to_lowercase().replace('\\', "/");
    p.ends_with("/indexeddb/https_app.slack.com_0.indexeddb.leveldb/current")
}

/// Whether `path` is the IndexedDB of `app.slack.com` in a Firefox profile.
pub fn is_firefox_database(path: &str) -> bool {
    let p = path.to_lowercase().replace('\\', "/");
    p.ends_with(".sqlite")
        && p.rsplit_once("/idb/").is_some_and(|(origin, name)| {
            origin.ends_with("/https+++app.slack.com") && !name.contains('/')
        })
}

/// The folder `<hash>.files` beside a Firefox database `<hash>.sqlite`.
pub fn firefox_files_folder(sqlite_path: &str) -> Option<String> {
    sqlite_path
        .strip_suffix(".sqlite")
        .map(|stem| format!("{stem}.files"))
}

/// The states of a Firefox database: each row of `object_data` whose value (in the
/// row, or in the file the row names) is a structured clone holding a Slack state.
/// `file` gives the bytes of `<hash>.files/<id>`.
pub fn firefox_states(
    db: &crate::sqlite::Database,
    file: &dyn Fn(u64) -> Option<Vec<u8>>,
) -> Vec<Value> {
    use crate::indexeddb::structured_clone;
    let Ok(Some(table)) = db.table("object_data") else {
        return Vec::new();
    };
    let cols = crate::sqlite::table_columns(&table.sql);
    let at = |name: &str| cols.iter().position(|c| c == name);
    let (Some(data_col), Some(files_col)) = (at("data"), at("file_ids")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let _ = db.scan(table.root, &mut |_, row| {
        // A file id is a number, `.` marking one that is stored compressed.
        let id = row.get(files_col).and_then(|v| v.as_text()).and_then(|t| {
            let digits: String = t
                .split_whitespace()
                .next()?
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse::<u64>().ok()
        });
        let bytes = match id {
            Some(id) => file(id),
            None => row
                .get(data_col)
                .and_then(|v| v.as_blob())
                .map(<[u8]>::to_vec),
        };
        if let Some(value) = bytes
            .and_then(|b| structured_clone::unsnappy(&b))
            .and_then(|b| structured_clone::parse(&b))
            .filter(|v| v.get("messages").is_some() || v.get("members").is_some())
        {
            out.push(value);
        }
        out.len() < MAX_SNAPSHOTS
    });
    out
}

/// The folder `…/https_app.slack.com_0.indexeddb.blob` beside the LevelDB folder
/// `leveldb_dir`: where the snapshots are.
pub fn blob_folder(leveldb_dir: &str) -> Option<String> {
    leveldb_dir
        .strip_suffix(".leveldb")
        .map(|stem| format!("{stem}.blob"))
}

/// The number a blob file is named by (hexadecimal): the newer, the higher.
pub fn blob_number(name: &str) -> Option<u64> {
    u64::from_str_radix(name, 16).ok()
}

/// A snapshot of the Redux state from the bytes of a blob: Blink's version tag
/// (`FF 14`), then V8's stream.
pub fn snapshot(bytes: &[u8]) -> Option<Value> {
    let body = if bytes.first() == Some(&0xff) {
        bytes.get(2..)?
    } else {
        bytes
    };
    v8::parse(body).filter(|v| v.get("messages").is_some() || v.get("members").is_some())
}

/// The states to read, **newest first**: the record the LevelDB keeps inline
/// (small states), then the blobs by decreasing number.
pub fn states(idb: &IndexedDb, blobs: &mut [(u64, Vec<u8>)]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for database in idb.database_names() {
        if !database.to_lowercase().contains("redux") {
            continue;
        }
        for store in idb.store_names(database) {
            out.extend(
                idb.store(database, store)
                    .0
                    .into_iter()
                    .filter(|v| v.get("messages").is_some() || v.get("members").is_some()),
            );
        }
    }
    blobs.sort_by_key(|b| std::cmp::Reverse(b.0));
    out.extend(
        blobs
            .iter()
            .take(MAX_SNAPSHOTS)
            .filter_map(|(_, b)| snapshot(b)),
    );
    out
}

// ---- reading values -----------------------------------------------------------

fn entries(v: Option<&Value>) -> &[(String, Value)] {
    match v {
        Some(Value::Object(e)) => e,
        _ => &[],
    }
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.str_of(key)
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// A Slack time (`ts`: `seconds.microseconds`, or a number of seconds) as a
/// UTC time.
fn when(ts: &str) -> Option<String> {
    let seconds = ts.split('.').next()?.parse::<i64>().ok()?;
    crate::dates::text(seconds).filter(|_| seconds > 0)
}

fn when_seconds(v: Option<&Value>) -> Option<String> {
    let s = v?.as_f64()?;
    if !s.is_finite() || s <= 0.0 {
        return None;
    }
    when(&format!("{}", s as i64))
}

/// A `ts` as the number a message is kept by (`seconds * 10^6 + microseconds`).
fn row_of(ts: &str) -> Option<i64> {
    let (s, us) = ts.split_once('.').unwrap_or((ts, "0"));
    let micros: String = us.chars().chain("000000".chars()).take(6).collect();
    s.parse::<i64>()
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(micros.parse().ok()?)
}

/// Slack's markup as text: `<@U1>` and `<#C1|name>` named, `<url|label>` as the
/// label and its address, the three entities Slack escapes decoded.
pub(crate) fn plain(
    raw: &str,
    users: &HashMap<String, String>,
    channels: &HashMap<String, String>,
) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(open) = rest.find('<') {
        out.push_str(&rest[..open]);
        let Some(close) = rest[open..].find('>') else {
            rest = &rest[open..];
            break;
        };
        let inner = &rest[open + 1..open + close];
        rest = &rest[open + close + 1..];
        let (target, label) = inner.split_once('|').unwrap_or((inner, ""));
        if let Some(id) = target.strip_prefix('@') {
            let name = users.get(id).map(String::as_str).unwrap_or(id);
            out.push('@');
            out.push_str(if label.is_empty() { name } else { label });
        } else if let Some(id) = target.strip_prefix('#') {
            let name = if label.is_empty() {
                channels.get(id).map(String::as_str).unwrap_or(id)
            } else {
                label
            };
            out.push('#');
            out.push_str(name);
        } else if let Some(special) = target.strip_prefix('!') {
            out.push('@');
            out.push_str(if label.is_empty() { special } else { label });
        } else if label.is_empty() {
            out.push_str(target);
        } else {
            out.push_str(&format!("{label} ({target})"));
        }
    }
    out.push_str(rest);
    let out = out
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    out.chars().take(MAX_TEXT).collect()
}

/// The names a user is known by: the one the workspace shows (display name,
/// else real name, else account name).
fn user_name(u: &Value) -> Option<String> {
    let profile = u.get("profile");
    [
        profile.and_then(|p| text(p, "display_name")),
        text(u, "real_name"),
        profile.and_then(|p| text(p, "real_name")),
        text(u, "name"),
    ]
    .into_iter()
    .flatten()
    .next()
    .map(String::from)
}

// ---- the store ----------------------------------------------------------------

/// What the application keeps beside the state and the store ties to it.
#[derive(Default)]
pub struct Extra {
    /// The files the user downloaded (`storage/root-state.json`): the id of the
    /// file in Slack -> the path it was saved to (a path of the volume).
    pub downloads: HashMap<String, String>,
    /// The pictures the cache holds, by the address they were fetched from.
    pub images: HashMap<String, std::sync::Arc<[u8]>>,
    /// The previews of shared files the cache holds (`files-tmb`: a picture's
    /// 720-pixel version, a PDF's first page), by the file's id; the largest when
    /// there are several.
    pub file_thumbs: HashMap<String, std::sync::Arc<[u8]>>,
}

/// The id of the file a preview of the cache is of
/// (`https://files.slack.com/files-tmb/<team>-<file id>-<hash>/<name>`).
pub fn file_thumb_id(cache_key: &str) -> Option<String> {
    let rest = cache_key
        .split_once("https://files.slack.com/files-tmb/")?
        .1;
    let folder = rest.split('/').next()?;
    let mut parts = folder.split('-');
    let (_team, id, _hash) = (parts.next()?, parts.next()?, parts.next()?);
    (id.starts_with('F') && id.chars().all(|c| c.is_ascii_alphanumeric())).then(|| id.to_string())
}

/// The files the user downloaded, from `storage/root-state.json`: `downloads` is
/// `team -> file id -> {downloadState, downloadPath, url, startTime…}`; only a
/// download that completed names a file.
pub fn downloads(root_state: &[u8]) -> HashMap<String, String> {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(root_state) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for team in json
        .get("downloads")
        .and_then(|d| d.as_object())
        .into_iter()
        .flat_map(|d| d.values())
    {
        for (id, d) in team.as_object().into_iter().flatten() {
            let done = d.get("downloadState").and_then(|s| s.as_str()) == Some("completed");
            if let (true, Some(path)) = (done, d.get("downloadPath").and_then(|p| p.as_str())) {
                out.insert(id.clone(), volume_path(path));
            }
        }
    }
    out
}

/// A path the application wrote (`C:\Users\a\Downloads\x`) as a path of the volume.
fn volume_path(path: &str) -> String {
    let p = path.replace('\\', "/");
    match p.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => p[2..].to_string(),
        _ => p,
    }
}

/// The address of a picture of a profile (`ca.slack-edge.com/<team>-<user>-<hash>-<size>`)
/// a cache entry's key stands for, without the cache's own prefix (`1/0/`).
pub fn image_url(cache_key: &str) -> Option<String> {
    let url = match cache_key.split_once("https://") {
        Some((_, rest)) => format!("https://{rest}"),
        None => return None,
    };
    (url.starts_with("https://ca.slack-edge.com/")
        || url.starts_with("https://avatars.slack-edge.com/"))
    .then_some(url)
}

/// Everything read of the snapshots, `states` newest first; `None` when none holds
/// a Slack state.
pub fn read(states: &[Value]) -> Option<Store> {
    read_with(states, &Extra::default())
}

/// [`read`], with what the application keeps beside its state.
pub fn read_with(states: &[Value], extra: &Extra) -> Option<Store> {
    if states.is_empty() {
        return None;
    }
    // Users, channels, files: the newest state that has each id.
    let mut users: BTreeMap<String, &Value> = BTreeMap::new();
    let mut channels: BTreeMap<String, &Value> = BTreeMap::new();
    let mut files: HashMap<String, &Value> = HashMap::new();
    let mut membership: BTreeMap<(String, String), ()> = BTreeMap::new();
    let mut reactions: HashMap<String, &Value> = HashMap::new();
    let mut team: Option<&Value> = None;
    // (channel, ts) -> the message, the newest state's.
    let mut found: BTreeMap<(String, String), &Value> = BTreeMap::new();
    for state in states {
        for (id, u) in entries(state.get("members")) {
            users.entry(id.clone()).or_insert(u);
        }
        // Slack 4.11 (2020) keeps the channels under `internalUseOnlyByIdMap`; an
        // older state (Firefox's) keeps them in `channels` itself.
        let channel_map = state
            .get("channels")
            .map(|c| c.get("internalUseOnlyByIdMap").unwrap_or(c));
        for (id, c) in entries(channel_map) {
            if matches!(c, Value::Object(_)) && c.get("id").is_some() {
                channels.entry(id.clone()).or_insert(c);
            }
        }
        for (id, f) in entries(state.get("files")) {
            files.entry(id.clone()).or_insert(f);
        }
        for (channel, people) in entries(state.get("membership")) {
            for (user, _) in entries(Some(people)) {
                membership.insert((channel.clone(), user.clone()), ());
            }
        }
        for (key, r) in entries(state.get("reactions")) {
            reactions.entry(key.clone()).or_insert(r);
        }
        if team.is_none() {
            team = entries(state.get("teams")).first().map(|(_, t)| t);
        }
        for (channel, list) in entries(state.get("messages")) {
            for (ts, m) in entries(Some(list)) {
                if found.len() < MAX_MESSAGES && matches!(m, Value::Object(_)) {
                    found.entry((channel.clone(), ts.clone())).or_insert(m);
                }
            }
        }
    }
    if users.is_empty() && channels.is_empty() && found.is_empty() {
        return None;
    }

    let names: HashMap<String, String> = users
        .iter()
        .filter_map(|(id, u)| Some((id.clone(), user_name(u)?)))
        .collect();
    let channel_names: HashMap<String, String> = channels
        .iter()
        .filter_map(|(id, c)| Some((id.clone(), text(c, "name")?.to_string())))
        .collect();
    let me = users
        .iter()
        .find(|(_, u)| flag(u, "is_self"))
        .map(|(id, _)| id.clone());

    // The messages, in their own order.
    let mut messages: Vec<Message> = Vec::new();
    for ((channel, ts), m) in &found {
        let Some(row) = row_of(ts) else {
            continue;
        };
        let user = text(m, "user").or_else(|| text(m, "bot_id"));
        let subtype = text(m, "subtype");
        let raw = text(m, "text").unwrap_or_default();
        let mut body = plain(raw, &names, &channel_names);
        let mut kind = if subtype.is_some_and(|s| s != "thread_broadcast" && s != "bot_message") {
            MessageKind::System
        } else {
            MessageKind::Text
        };
        // The files shared: the first is the attachment, the others are named.
        let file_ids: Vec<&str> = m
            .get("files")
            .map(|f| {
                f.items()
                    .into_iter()
                    .filter_map(|x| x.as_str().or_else(|| text(x, "id")))
                    .collect()
            })
            .unwrap_or_default();
        let mut attachment = None;
        let mut named: Vec<String> = Vec::new();
        for id in &file_ids {
            let inline = m
                .get("files")
                .map(|f| f.items())
                .unwrap_or_default()
                .into_iter()
                .find(|x| text(x, "id") == Some(id));
            let Some(f) = files.get(*id).copied().or(inline) else {
                named.push((*id).to_string());
                continue;
            };
            let title = text(f, "name")
                .or_else(|| text(f, "title"))
                .unwrap_or(id)
                .to_string();
            if attachment.is_none() {
                kind = match text(f, "mimetype").unwrap_or_default() {
                    t if t.starts_with("image/") => MessageKind::Image,
                    t if t.starts_with("video/") => MessageKind::Video,
                    t if t.starts_with("audio/") => MessageKind::Audio,
                    _ => MessageKind::Document,
                };
                attachment = Some(Attachment {
                    // The file the user saved: a path of the volume.
                    path: extra.downloads.get(*id).cloned(),
                    // What the cache kept of it: a preview, never the file.
                    thumbnail_data: extra.file_thumbs.get(*id).cloned(),
                    url: text(f, "url_private").map(String::from),
                    title: Some(title),
                    size: f
                        .get("size")
                        .and_then(Value::as_i64)
                        .map(|s| s.max(0) as u64),
                    ..Default::default()
                });
            } else {
                named.push(title);
            }
        }
        if !named.is_empty() {
            body = if body.is_empty() {
                format!("+ {}", named.join(", "))
            } else {
                format!("{body}\n+ {}", named.join(", "))
            };
        }
        // A link's preview, when the message has no words of its own.
        if body.is_empty() {
            if let Some(a) = m
                .get("attachments")
                .map(|a| a.items())
                .and_then(|v| v.first().copied())
            {
                let title = text(a, "title")
                    .or_else(|| text(a, "fallback"))
                    .unwrap_or_default();
                let link = text(a, "from_url")
                    .or_else(|| text(a, "title_link"))
                    .unwrap_or_default();
                body = [title, link]
                    .iter()
                    .filter(|s| !s.is_empty())
                    .copied()
                    .collect::<Vec<_>>()
                    .join(" — ");
                if !body.is_empty() && kind == MessageKind::Text {
                    kind = MessageKind::Link;
                }
            }
        }
        let said: Vec<(String, String)> = reactions
            .get(format!("message-{ts}-{channel}").as_str())
            .map(|r| {
                r.items()
                    .into_iter()
                    .flat_map(|x| {
                        let name = text(x, "name").unwrap_or_default().to_string();
                        x.get("users")
                            .map(|u| u.items())
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(move |who| {
                                who.as_str().map(|w| (format!(":{name}:"), w.to_string()))
                            })
                    })
                    .map(|(e, who)| (e, names.get(&who).cloned().unwrap_or(who)))
                    .collect()
            })
            .unwrap_or_default();
        // A reply names the message it answers.
        let quote = text(m, "thread_ts")
            .filter(|t| t != ts)
            .and_then(|t| found.get(&(channel.clone(), t.to_string())))
            .map(|parent| {
                let who = text(parent, "user").and_then(|u| names.get(u).cloned());
                let words = plain(
                    text(parent, "text").unwrap_or_default(),
                    &names,
                    &channel_names,
                );
                super::quote_line(who, (!words.is_empty()).then_some(words))
            })
            .unwrap_or(None);
        let from_me = me.is_some() && user == me.as_deref();
        messages.push(Message {
            chat: channel.clone(),
            row,
            id: text(m, "client_msg_id")
                .map(String::from)
                .or_else(|| Some(ts.clone())),
            from_me,
            sender: (!from_me).then(|| user.map(String::from)).flatten(),
            sender_name: (!from_me)
                .then(|| {
                    user.and_then(|u| names.get(u).cloned())
                        .or_else(|| text(m, "username").map(String::from))
                })
                .flatten(),
            sent: when(ts),
            kind,
            text: (!body.is_empty()).then_some(body),
            status: None,
            starred: false,
            event: None,
            attachment,
            quote,
            reactions: reactions_text(&said),
            edits: m
                .get("edited")
                .and_then(|e| text(e, "ts"))
                .and_then(when)
                .map(|d| format!("{d} UTC: edited (the earlier text is not kept)")),
            receipts: None,
            forwarded: None,
        });
        if messages.len() >= MAX_MESSAGES {
            break;
        }
    }

    // The conversations: the channels the client knows, then those only
    // messages point to.
    let mut chats: Vec<Chat> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut authors: HashMap<&str, std::collections::BTreeSet<&str>> = HashMap::new();
    for m in &messages {
        if let Some(u) = m.sender.as_deref() {
            authors.entry(m.chat.as_str()).or_default().insert(u);
        }
    }
    let mut ids: Vec<&String> = channels.keys().collect();
    for m in &messages {
        if !channels.contains_key(&m.chat) && !ids.contains(&&m.chat) {
            ids.push(&m.chat);
        }
    }
    for id in ids {
        let c = channels.get(id).copied();
        let is_im = c.is_some_and(|c| flag(c, "is_im")) || id.starts_with('D');
        let is_mpim = c.is_some_and(|c| flag(c, "is_mpim"));
        let other = c.and_then(|c| text(c, "user"));
        let name = if is_im {
            other
                .and_then(|u| names.get(u).cloned())
                .or_else(|| c.and_then(|c| text(c, "name")).map(String::from))
        } else {
            c.and_then(|c| text(c, "name")).map(String::from)
        };
        let kind = if is_im {
            ChatKind::Direct
        } else {
            ChatKind::Group
        };
        let mut chat = Chat::new(
            id.clone(),
            kind,
            name.map(|n| if is_im || is_mpim { n } else { format!("#{n}") }),
        );
        if let Some(c) = c {
            chat.created = when_seconds(c.get("created"));
            chat.creator =
                text(c, "creator").map(|u| names.get(u).cloned().unwrap_or_else(|| u.to_string()));
            chat.archived = flag(c, "is_archived");
            chat.last_message = text(c, "latest").and_then(when);
        }
        // The people: those the client lists as members, those who wrote, the
        // direct message's two.
        let mut people: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for (ch, u) in membership.keys() {
            if ch == id {
                people.insert(u);
            }
        }
        if let Some(a) = authors.get(id.as_str()) {
            people.extend(a.iter().copied());
        }
        if is_im {
            people.extend(other);
            people.extend(me.as_deref());
        }
        chat.members = people
            .into_iter()
            .map(|u| Member {
                id: u.to_string(),
                name: names.get(u).cloned(),
                admin: false,
                active: true,
            })
            .collect();
        if let Some(last) = messages
            .iter()
            .filter(|m| &m.chat == id)
            .filter_map(|m| m.sent.as_ref())
            .max()
        {
            if chat.last_message.as_ref() < Some(last) {
                chat.last_message = Some(last.clone());
            }
        }
        by_key.insert(id.clone(), chats.len());
        chats.push(chat);
    }

    let contacts: Vec<Contact> = users
        .iter()
        .map(|(id, u)| {
            let profile = u.get("profile");
            // The status the person shows, after their title and their address.
            let status = profile.and_then(|p| text(p, "status_text")).map(|t| {
                let emoji = profile
                    .and_then(|p| text(p, "status_emoji"))
                    .unwrap_or_default();
                format!("{emoji} {t}").trim().to_string()
            });
            let about = [
                profile.and_then(|p| text(p, "title")).map(String::from),
                profile
                    .and_then(|p| text(p, "email"))
                    .or_else(|| text(u, "_email_normalized_lc"))
                    .map(String::from),
                status,
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            Contact {
                id: id.clone(),
                name: user_name(u),
                push_name: text(u, "name").map(String::from),
                phone: profile.and_then(|p| text(p, "phone")).map(String::from),
                about: (!about.is_empty()).then_some(about),
                address_book: true,
                ..Default::default()
            }
        })
        .collect();

    // The pictures: the largest of a person's the cache has, by the address in
    // their profile.
    let mut pictures = Vec::new();
    if !extra.images.is_empty() {
        for (id, u) in &users {
            let profile = u.get("profile");
            let bytes = [
                "image_1024",
                "image_512",
                "image_192",
                "image_72",
                "image_48",
                "image_32",
                "image_24",
            ]
            .iter()
            .filter_map(|k| profile.and_then(|p| text(p, k)))
            .find_map(|url| extra.images.get(url));
            if let Some(b) = bytes {
                pictures.push(super::ProfilePicture {
                    owner: super::PictureOwner::Contact,
                    key: id.clone(),
                    source: super::PictureSource::Bytes(b.clone()),
                });
            }
        }
    }
    let mut facts = Vec::new();
    let me_user = me.as_ref().and_then(|m| users.get(m).copied());
    if let Some(u) = me_user {
        if let Some(n) = text(u, "name") {
            facts.push(Fact {
                key: "username".into(),
                value: n.into(),
            });
        }
        if let Some(e) = u
            .get("profile")
            .and_then(|p| text(p, "email"))
            .or_else(|| text(u, "_email_normalized_lc"))
        {
            facts.push(Fact {
                key: "email".into(),
                value: e.into(),
            });
        }
    }
    if let Some(t) = team {
        let label = [text(t, "name"), text(t, "domain")]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
        let id = text(t, "id").unwrap_or_default();
        facts.push(Fact {
            key: "workspace".into(),
            value: if id.is_empty() {
                label
            } else {
                format!("{label} ({id})")
            },
        });
    }
    Some(Store {
        account: Account {
            app: APP,
            id: me.clone(),
            name: me_user.and_then(user_name),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures,
    })
}

#[cfg(test)]
mod tests;
