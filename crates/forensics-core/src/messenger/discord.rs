//! Discord's desktop application (Windows, macOS, Linux): what its web cache
//! kept of the conversations the user opened.
//!
//! Discord's desktop client is an Electron application: its replies from the
//! API (`https://discord.com/api/v9/channels/<id>/messages?limit=50`,
//! `/users/@me`, `/users/@me/channels`...) are stored by Chromium's HTTP
//! cache under `<profile>/Cache/Cache_Data` -- the "blockfile" cache
//! (`index`, `data_0`..`data_3` and one `f_<n>` file for a large reply) or the
//! "simple" one (`<hash>_0` files) -- as **gzip** bodies of JSON. There is no
//! database of messages: what the user read is what the cache holds, as far as
//! it was not evicted. The files are not parsed as a cache: every gzip stream
//! in them is inflated (at most [`MAX_INFLATED`] bytes) and kept when it is one
//! of the replies below, which holds for both layouts and any version.
//!
//! - a list of messages: `id` (a snowflake), `channel_id`, `author`
//!   (`id`, `username`, `global_name`), `content`, `timestamp`,
//!   `edited_timestamp`, `attachments`, `type`, `referenced_message`,
//!   `reactions`;
//! - the account: `/users/@me` (`id`, `username`, `global_name`, `email`,
//!   `phone`), and other people's profiles (`user`);
//! - the channels: a list with `id`, `type`, `name`, `guild_id` (a direct
//!   conversation lists its `recipients`), and the servers (`name`, `owner`).
//!
//! A message read twice (two replies overlapping) is one, the edited copy
//! winning. A file of a message is never fetched: its address is kept.
//!
//! **The cache seldom names a channel** (a server's channels are listed only
//! when the user opened that list). The client's logs (`<profile>/logs/
//! renderer_js.log`, `discord_hook.log`) say where the user went --
//! `Transitioning to /channels/<server>/<channel>`, `/channels/@me/<channel>`
//! for a private conversation -- which gives a channel its server (still by its
//! number: no log names it) and tells a direct conversation from a server's
//! channel. A channel with no name is then shown by who writes in it.

use std::collections::HashMap;
use std::io::Read;

use flate2::read::GzDecoder;
use serde_json::Value as Json;

mod cache;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};

pub const APP: &str = "discord";

/// Bytes a gzip stream may inflate to.
const MAX_INFLATED: u64 = 32 << 20;
/// Messages kept at most.
const MAX_MESSAGES: usize = 2_000_000;
/// A message's files beyond its first are messages of their own, above any row.
const FILE_ROW_BASE: i64 = 1 << 51;

/// Whether `path` is the HTTP cache of Discord on iOS (`Library/Caches/com.hammerandchisel.discord/
/// Cache.db`: `NSURLCache`, a SQLite file whose responses are the API's JSON).
pub fn is_ios_cache(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.hammerandchisel.discord/cache.db")
}

/// Whether `path` is the HTTP cache of Discord on Android (`…/com.discord/cache/http-cache/journal`:
/// OkHttp's `DiskLruCache`, an entry being `<md5 of the address>.0` -- the address, then the headers --
/// and `<md5>.1` -- the body, gzip for the API's JSON).
pub fn is_android_cache(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.discord/cache/http-cache/journal")
}

/// The address an OkHttp cache entry (`<md5>.0`) is for: its first line.
pub fn android_entry_url(meta: &[u8]) -> Option<String> {
    let line = meta.split(|b| *b == b'\n').next()?;
    let url = std::str::from_utf8(line).ok()?.trim();
    (url.starts_with("https://") && url.len() < 4096).then(|| url.to_string())
}

/// Whether an address is one of the API's (`…/api/v9/channels/<id>/messages…`).
pub fn is_api_url(url: &str) -> bool {
    url.contains("/api/")
}

/// Whether `path` is the index of a Discord web cache: the marker of its
/// folder (`discord`, `discordptb`, `discordcanary`, `Discord`).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower
        .strip_suffix("/cache/cache_data/index")
        .and_then(|before| before.rsplit('/').next())
        .is_some_and(|app| app.starts_with("discord"))
}

/// A person, as the cache names them.
#[derive(Default, Clone)]
struct Person {
    username: Option<String>,
    global_name: Option<String>,
}

impl Person {
    fn display(&self) -> Option<String> {
        self.global_name
            .clone()
            .filter(|n| !n.is_empty())
            .or_else(|| self.username.clone())
    }
}

/// What the cache's files said, gathered file by file.
#[derive(Default)]
pub struct Carver {
    messages: HashMap<String, Json>,
    people: HashMap<String, Person>,
    me: Option<Json>,
    channels: HashMap<String, Json>,
    guilds: HashMap<String, String>,
    /// Channel -> server (`@me` for a private conversation), from the logs.
    routes: HashMap<String, String>,
    /// The cache's block files by number (`data_1` holds the entries): kept to
    /// find the media the messages name.
    blocks: HashMap<u32, Vec<u8>>,
    /// The cache's external files (`f_<hex>`) by number, with their size.
    externals: HashMap<u32, u64>,
}

fn text(v: Option<&Json>) -> Option<String> {
    v.and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn is_snowflake(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())
}

/// An RFC 3339 time as a naive UTC `YYYY-MM-DD HH:MM:SS`.
fn when(v: Option<&Json>) -> Option<String> {
    crate::dates::utc(v?.as_str()?)
}

impl Carver {
    pub fn new() -> Self {
        Self::default()
    }

    /// [`feed`](Self::feed) for the cache file `name`: a block file
    /// (`data_<n>`) is also kept, whole, to resolve the media's entries; an
    /// external file (`f_<hex>`) is only noted (it is the media itself).
    pub fn feed_named(&mut self, name: &str, bytes: Vec<u8>) {
        let lower = name.to_ascii_lowercase();
        if let Some(n) = lower
            .strip_prefix("data_")
            .and_then(|n| n.parse::<u32>().ok())
        {
            if n >= 1 && self.blocks.len() < 16 {
                self.feed(&bytes);
                self.blocks.insert(n, bytes);
                return;
            }
        }
        self.feed(&bytes);
    }

    /// An external cache file `name` of `size` bytes is in the volume: a media
    /// body whose entry says it is that file is then present.
    pub fn note_file(&mut self, name: &str, size: u64) {
        let lower = name.to_ascii_lowercase();
        if let Some(n) = lower
            .strip_prefix("f_")
            .filter(|h| h.len() == 6)
            .and_then(|h| u32::from_str_radix(h, 16).ok())
        {
            self.externals.insert(n, size);
        }
    }

    /// Looks into one cache file: every gzip stream in it.
    pub fn feed(&mut self, bytes: &[u8]) {
        let mut from = 0;
        while let Some(at) = memchr::memmem::find(&bytes[from..], &[0x1f, 0x8b, 0x08]) {
            let start = from + at;
            from = start + 3;
            let mut body = Vec::new();
            let read = GzDecoder::new(&bytes[start..])
                .take(MAX_INFLATED)
                .read_to_end(&mut body);
            // A stream cut short still gave what it had; one that gave nothing
            // is noise.
            if body.is_empty() || (read.is_err() && body.len() < 2) {
                continue;
            }
            if let Ok(json) = serde_json::from_slice::<Json>(&body) {
                self.take(json);
            }
        }
    }

    /// Looks into a body that is plain JSON (`NSURLCache` keeps the decoded reply), or gzip.
    pub fn feed_json(&mut self, bytes: &[u8]) {
        if bytes.starts_with(&[0x1f, 0x8b]) {
            return self.feed(bytes);
        }
        if bytes.len() as u64 > MAX_INFLATED {
            return;
        }
        if let Ok(json) = serde_json::from_slice::<Json>(bytes) {
            self.take(json);
        }
    }

    /// Looks into an iOS `Cache.db` (`NSURLCache`): `cfurl_cache_response` (`entry_ID`, `request_key`)
    /// and `cfurl_cache_receiver_data` (`isDataOnFS`: the body is the file of that name in
    /// `fsCachedData/`, which `external` reads; else the body is the blob). Only the API's replies.
    pub fn feed_url_cache(
        &mut self,
        db: &crate::sqlite::Database,
        external: &dyn Fn(&str) -> Option<Vec<u8>>,
    ) {
        use crate::sqlite::rows::{blob, int, text as cell};
        let wanted: std::collections::HashSet<i64> =
            super::store_rows(db, "cfurl_cache_response", Some("entry_ID"))
                .iter()
                .filter(|r| cell(r, "request_key").is_some_and(|k| k.contains("/api/")))
                .filter_map(|r| int(r, "entry_ID"))
                .collect();
        for r in super::store_rows(db, "cfurl_cache_receiver_data", Some("entry_ID")) {
            if !int(&r, "entry_ID").is_some_and(|e| wanted.contains(&e)) {
                continue;
            }
            if int(&r, "isDataOnFS") == Some(1) {
                // The name of the file, as text (or the bytes of text).
                let name = cell(&r, "receiver_data").or_else(|| {
                    blob(&r, "receiver_data").map(|b| String::from_utf8_lossy(b).into_owned())
                });
                // A name: nothing that could leave the folder.
                if let Some(bytes) = name
                    .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains(".."))
                    .and_then(|n| external(n.trim_end_matches('\0')))
                {
                    self.feed_json(&bytes);
                }
            } else if let Some(b) = blob(&r, "receiver_data") {
                self.feed_json(b);
            }
        }
    }

    /// Looks into one of the client's logs for the routes the user took
    /// (`/channels/<server>/<channel>`, `/channels/@me/<channel>`).
    pub fn feed_log(&mut self, bytes: &[u8]) {
        let mut from = 0;
        while let Some(at) = memchr::memmem::find(&bytes[from..], b"/channels/") {
            let start = from + at + "/channels/".len();
            from = start;
            let rest = &bytes[start..bytes.len().min(start + 48)];
            let digits = |b: &[u8]| b.iter().take_while(|c| c.is_ascii_digit()).count();
            let (guild, after) = if rest.starts_with(b"@me/") {
                ("@me".to_string(), 4)
            } else {
                let n = digits(rest);
                if n == 0 || n > 20 || rest.get(n) != Some(&b'/') {
                    continue;
                }
                (String::from_utf8_lossy(&rest[..n]).into_owned(), n + 1)
            };
            let n = digits(&rest[after..]);
            if n == 0 || n > 20 {
                continue;
            }
            let channel = String::from_utf8_lossy(&rest[after..after + n]).into_owned();
            if self.routes.len() < MAX_MESSAGES {
                self.routes.entry(channel).or_insert(guild);
            }
        }
    }

    fn take(&mut self, json: Json) {
        match json {
            Json::Array(items) => {
                for item in items {
                    self.take_item(item);
                }
            }
            Json::Object(_) => self.take_item(json),
            _ => {}
        }
    }

    fn person(&mut self, user: &Json) {
        let Some(id) = text(user.get("id")).filter(|i| is_snowflake(i)) else {
            return;
        };
        let p = self.people.entry(id).or_default();
        if let Some(u) = text(user.get("username")) {
            p.username = Some(u);
        }
        if let Some(g) = text(user.get("global_name")) {
            p.global_name = Some(g);
        }
    }

    fn take_item(&mut self, item: Json) {
        let Some(o) = item.as_object() else { return };
        // A message.
        if o.contains_key("channel_id") && o.contains_key("author") && o.contains_key("timestamp") {
            if let Some(a) = o.get("author") {
                self.person(a);
            }
            for m in o
                .get("mentions")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
            {
                self.person(m);
            }
            let Some(id) = text(o.get("id")).filter(|i| is_snowflake(i)) else {
                return;
            };
            if let Some(r) = o.get("referenced_message").filter(|r| r.is_object()) {
                self.take_item(r.clone());
            }
            if self.messages.len() < MAX_MESSAGES || self.messages.contains_key(&id) {
                // The edited copy wins over the first one read.
                let edited = o.get("edited_timestamp").is_some_and(|e| !e.is_null());
                if edited || !self.messages.contains_key(&id) {
                    self.messages.insert(id, item);
                }
            }
            return;
        }
        // The account (`/users/@me`) and a profile (`{user: {...}}`).
        if let Some(u) = o.get("user").filter(|u| u.is_object()) {
            self.person(u);
            return;
        }
        if o.contains_key("username") && (o.contains_key("email") || o.contains_key("mfa_enabled"))
        {
            self.person(&item);
            if self.me.is_none() {
                self.me = Some(item);
            }
            return;
        }
        // A channel (a server's or a direct conversation).
        if let (Some(id), true) = (
            text(o.get("id")).filter(|i| is_snowflake(i)),
            o.contains_key("type") && (o.contains_key("name") || o.contains_key("recipients")),
        ) {
            for r in o
                .get("recipients")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
            {
                self.person(r);
            }
            self.channels.insert(id, item);
            return;
        }
        // A server (`/users/@me/guilds`).
        if let (Some(id), Some(name), true) = (
            text(o.get("id")).filter(|i| is_snowflake(i)),
            text(o.get("name")),
            o.contains_key("owner") || o.contains_key("features"),
        ) {
            self.guilds.insert(id, name);
        }
    }

    /// The conversations and messages found.
    pub fn finish(self) -> Store {
        let me_id = self
            .me
            .as_ref()
            .and_then(|m| text(m.get("id")))
            .filter(|i| is_snowflake(i));
        let mut store = Store {
            account: Account {
                app: APP,
                id: me_id.clone(),
                name: self
                    .me
                    .as_ref()
                    .and_then(|m| text(m.get("global_name")).or_else(|| text(m.get("username")))),
                facts: Vec::new(),
            },
            ..Default::default()
        };
        if let Some(me) = &self.me {
            for (key, field) in [
                ("username", "username"),
                ("email", "email"),
                ("phone", "phone"),
                ("locale", "locale"),
            ] {
                if let Some(v) = text(me.get(field)) {
                    store.account.facts.push(Fact {
                        key: key.into(),
                        value: v,
                    });
                }
            }
        }
        let name_of = |id: &str| self.people.get(id).and_then(Person::display);

        // The media the cache holds a response for, by (channel, attachment).
        let mut media: HashMap<(String, String), Vec<cache::Cached>> = HashMap::new();
        for c in cache::attachments(&self.blocks) {
            media
                .entry((c.channel.clone(), c.attachment.clone()))
                .or_default()
                .push(c);
        }
        let mut linked: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();
        // The file of the volume that holds an attachment's cached body, if the
        // cache has one: Discord's media proxy serves a picture as a WebP, so
        // it is a copy the user was shown, not the original (unless its size
        // is the attachment's).
        let link = |a: &mut Attachment,
                    linked: &mut std::collections::HashSet<(String, String)>| {
            let Some(key) = a
                .url
                .as_deref()
                .and_then(|u| cache::attachment_of(u.as_bytes()))
            else {
                return;
            };
            let key = (key.0, key.1);
            let Some(cached) = media.get(&key) else {
                return;
            };
            linked.insert(key);
            if let Some((path, key)) = self.place(cached, a.size) {
                a.path = Some(path);
                a.key = key;
            }
        };

        // Messages in snowflake order (time order, a snowflake being a time).
        let mut ids: Vec<&String> = self.messages.keys().collect();
        ids.sort_by_key(|i| (i.len(), i.as_str()));
        let mut chats: Vec<Chat> = Vec::new();
        let mut at: HashMap<String, usize> = HashMap::new();
        let mut seen_in: HashMap<String, HashMap<String, usize>> = HashMap::new();
        let mut extra = 0i64;
        for (n, id) in ids.iter().enumerate() {
            let m = &self.messages[*id];
            let Some(channel) = text(m.get("channel_id")) else {
                continue;
            };
            let author = m.get("author");
            let author_id = author.and_then(|a| text(a.get("id")));
            let from_me = author_id.is_some() && author_id == me_id;
            let sender_name = author_id.as_deref().and_then(name_of).or_else(|| {
                author.and_then(|a| text(a.get("global_name")).or_else(|| text(a.get("username"))))
            });
            let sent = when(m.get("timestamp"));
            let idx = *at.entry(channel.clone()).or_insert_with(|| {
                chats.push(self.chat(&channel));
                chats.len() - 1
            });
            if sent > chats[idx].last_message {
                chats[idx].last_message = sent.clone();
            }
            if let Some(a) = &author_id {
                *seen_in
                    .entry(channel.clone())
                    .or_default()
                    .entry(a.clone())
                    .or_default() += 1;
            }
            let words = text(m.get("content"));
            let kind_code = m.get("type").and_then(Json::as_i64).unwrap_or(0);
            let files: Vec<&Json> = m
                .get("attachments")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .collect();
            let first = files.first().map(|f| {
                let (k, mut a) = attachment(f);
                link(&mut a, &mut linked);
                (k, a)
            });
            let kind = match (&first, kind_code) {
                (_, c) if !matches!(c, 0 | 19 | 20 | 21) => MessageKind::System,
                (Some((k, _)), _) if words.is_none() => *k,
                (Some((MessageKind::Image, _)), _) => MessageKind::Image,
                _ => MessageKind::Text,
            };
            let reactions = m
                .get("reactions")
                .and_then(Json::as_array)
                .map(|r| {
                    r.iter()
                        .filter_map(|r| {
                            let emoji = r.get("emoji")?;
                            let e = text(emoji.get("name"))?;
                            Some(format!("{e} {}", r.get("count").and_then(Json::as_i64)?))
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|r| !r.is_empty());
            let quote = m
                .get("referenced_message")
                .filter(|r| r.is_object())
                .and_then(|r| {
                    let who = r.get("author").and_then(|a| {
                        text(a.get("global_name")).or_else(|| text(a.get("username")))
                    });
                    super::quote_line(who, text(r.get("content")))
                });
            let edits = when(m.get("edited_timestamp")).map(|t| format!("edited {t} UTC"));
            let message = Message {
                chat: channel.clone(),
                row: n as i64 + 1,
                id: Some((*id).clone()),
                from_me,
                sender: author_id.clone(),
                sender_name: sender_name.clone(),
                sent: sent.clone(),
                kind,
                text: words,
                status: None,
                starred: false,
                event: kind_code.ne(&0).then_some(kind_code),
                attachment: first.map(|(_, a)| a),
                quote,
                reactions,
                edits,
                receipts: None,
                forwarded: None,
            };
            // A message's other files are messages of their own, right after.
            let rest: Vec<Message> = files
                .iter()
                .skip(1)
                .map(|f| {
                    let (k, mut a) = attachment(f);
                    link(&mut a, &mut linked);
                    extra += 1;
                    Message {
                        row: FILE_ROW_BASE + extra,
                        id: None,
                        kind: k,
                        text: None,
                        quote: None,
                        reactions: None,
                        edits: None,
                        event: None,
                        attachment: Some(a),
                        ..message.clone()
                    }
                })
                .collect();
            store.messages.push(message);
            store.messages.extend(rest);
        }

        // Media the cache holds whose message it does not: listed in their
        // channel, dated by the attachment's own snowflake (the upload).
        let mut orphans: Vec<(&(String, String), &Vec<cache::Cached>)> = media
            .iter()
            .filter(|(k, v)| !linked.contains(*k) && self.place(v, None).is_some())
            .collect();
        orphans.sort_by_key(|(k, _)| (k.1.len(), k.1.clone()));
        for ((channel, att), cached) in orphans {
            let Some((path, key)) = self.place(cached, None) else {
                continue;
            };
            let Some(best) = cached.iter().max_by_key(|c| (c.live, c.size)) else {
                continue;
            };
            let idx = *at.entry(channel.clone()).or_insert_with(|| {
                chats.push(self.chat(channel));
                chats.len() - 1
            });
            let uploaded = att
                .parse::<u64>()
                .ok()
                .and_then(|s| i64::try_from((s >> 22) + 1_420_070_400_000).ok())
                .and_then(|ms| super::utc_millis(Some(ms)));
            if uploaded > chats[idx].last_message {
                chats[idx].last_message = uploaded.clone();
            }
            extra += 1;
            let mime = best.content_type.clone().unwrap_or_default();
            let (kind, mut a) = attachment(&serde_json::json!({
                "content_type": mime,
                "filename": best.name,
                "size": best.size,
            }));
            a.path = Some(path);
            a.key = key;
            store.messages.push(Message {
                chat: channel.clone(),
                row: FILE_ROW_BASE + extra,
                id: None,
                from_me: false,
                sender: None,
                sender_name: None,
                sent: uploaded,
                kind,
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

        // Who is in a conversation: those who wrote in it, and a direct
        // conversation's recipients.
        for c in &mut chats {
            let mut people: Vec<(String, usize)> = seen_in
                .get(&c.key)
                .map(|m| m.iter().map(|(k, v)| (k.clone(), *v)).collect())
                .unwrap_or_default();
            if let Some(ch) = self.channels.get(&c.key) {
                for r in ch
                    .get("recipients")
                    .and_then(Json::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(id) = text(r.get("id")) {
                        if !people.iter().any(|(p, _)| *p == id) {
                            people.push((id, 0));
                        }
                    }
                }
            }
            people.sort();
            c.members = people
                .into_iter()
                .map(|(id, _)| Member {
                    name: name_of(&id),
                    active: true,
                    id,
                    ..Default::default()
                })
                .collect();
            if c.name.is_none() {
                let others: Vec<String> = c
                    .members
                    .iter()
                    .filter(|m| Some(&m.id) != me_id.as_ref())
                    .map(|m| {
                        m.name
                            .clone()
                            .unwrap_or_else(|| format!("…{}", tail(&m.id)))
                    })
                    .collect();
                let who = match others.len() {
                    0 => None,
                    1..=3 => Some(others.join(", ")),
                    n => Some(format!("{}, +{}", others[..2].join(", "), n - 2)),
                };
                let server = self
                    .routes
                    .get(&c.key)
                    .filter(|g| g.as_str() != "@me")
                    .map(|g| format!("server …{}", tail(g)));
                // A direct conversation is its person; a channel the people who
                // write in it, and its server when the logs say which.
                c.name = Some(match (c.kind, who, server) {
                    (ChatKind::Direct, Some(w), _) => w,
                    (_, Some(w), Some(s)) => format!("{w} ({s})"),
                    (_, Some(w), None) => w,
                    (_, None, Some(s)) => format!("channel …{} ({s})", tail(&c.key)),
                    (_, None, None) => format!("channel …{}", tail(&c.key)),
                });
            }
        }
        // The people of the cache are the contacts.
        let mut count: HashMap<&str, u32> = HashMap::new();
        for c in &chats {
            for m in &c.members {
                *count.entry(m.id.as_str()).or_default() += 1;
            }
        }
        let mut contacts: Vec<Contact> = self
            .people
            .iter()
            .map(|(id, p)| Contact {
                id: id.clone(),
                name: p.display(),
                push_name: p.username.clone(),
                chats: count.get(id.as_str()).copied().unwrap_or(0),
                ..Default::default()
            })
            .collect();
        contacts.sort_by(|a, b| a.id.cmp(&b.id));
        store.contacts = contacts;
        store.chats = chats;
        store
    }

    /// The conversation `id`: its name and kind as the channel list gave them.
    /// Where the cache keeps the body of an attachment cached as `cached`
    /// (its responses): a file of its own (`f_<n>`), else a block file
    /// (`data_<n>`, with the `att_key` saying where in it and its digest);
    /// the response whose size is `size` first (the original), then a live
    /// one, then the biggest. Discord's media proxy serves a picture as a
    /// WebP: a copy the user was shown, not the original unless its size is.
    fn place(
        &self,
        cached: &[cache::Cached],
        size: Option<u64>,
    ) -> Option<(String, Option<String>)> {
        let rank = |c: &&cache::Cached| (Some(c.size) == size, c.live, c.size);
        let external = cached
            .iter()
            .filter(|c| c.file.is_some_and(|f| self.externals.contains_key(&f)))
            .max_by_key(rank);
        if let Some(file) = external.and_then(|c| c.file) {
            return Some((format!("f_{file:06x}"), None));
        }
        cached
            .iter()
            .filter(|c| c.block.is_some())
            .max_by_key(rank)
            .and_then(|c| {
                use sha2::Digest;
                let addr = c.block?;
                let (n, range) = crate::blockfile_cache::block_range(addr, c.size)?;
                let bytes = cache::block(&self.blocks, addr, c.size as usize)?;
                let digest: [u8; 32] = sha2::Sha256::digest(bytes).into();
                Some((
                    format!("data_{n}"),
                    Some(crate::crypto::attachment_keys::block_key(
                        range.start,
                        bytes.len() as u64,
                        &digest,
                        None,
                    )),
                ))
            })
    }

    fn chat(&self, id: &str) -> Chat {
        let Some(ch) = self.channels.get(id) else {
            // A route `/channels/@me/<id>` is a private conversation.
            let private = self.routes.get(id).is_some_and(|g| g == "@me");
            let kind = if private {
                ChatKind::Direct
            } else {
                ChatKind::Group
            };
            return Chat::new(id.to_string(), kind, None);
        };
        let kind = match ch.get("type").and_then(Json::as_i64) {
            Some(1) => ChatKind::Direct,
            _ => ChatKind::Group,
        };
        let name = text(ch.get("name")).map(|n| {
            // A server's channel is shown with the server, when it is known.
            match text(ch.get("guild_id")).and_then(|g| self.guilds.get(&g).cloned()) {
                Some(g) => format!("{g} › #{n}"),
                None => format!("#{n}"),
            }
        });
        Chat::new(id.to_string(), kind, name)
    }
}

/// The last six characters of a number: what tells channels and servers apart
/// at a glance (the whole number stays in the conversation's key).
fn tail(id: &str) -> &str {
    &id[id.len().saturating_sub(6)..]
}

/// A message's file: its kind by its content type, and what is known of it
/// (never fetched: the address is kept).
fn attachment(f: &Json) -> (MessageKind, Attachment) {
    let content_type = text(f.get("content_type")).unwrap_or_default();
    let name = text(f.get("filename"));
    let kind = if content_type.starts_with("image/gif") {
        MessageKind::Gif
    } else if content_type.starts_with("image/") {
        MessageKind::Image
    } else if content_type.starts_with("video/") {
        MessageKind::Video
    } else if content_type.starts_with("audio/") {
        MessageKind::Audio
    } else {
        MessageKind::Document
    };
    (
        kind,
        Attachment {
            url: text(f.get("url")),
            title: name,
            size: f.get("size").and_then(Json::as_u64),
            duration_s: f
                .get("duration_secs")
                .and_then(Json::as_f64)
                .filter(|d| *d >= 0.0)
                .map(|d| d.round() as u64),
            ..Default::default()
        },
    )
}

/// The conversations of Discord's web cache, from the bytes of its files.
pub fn read(files: impl IntoIterator<Item = Vec<u8>>) -> Store {
    read_with_logs(files, std::iter::empty())
}

/// [`read`], with the client's logs (their routes give channels their server).
pub fn read_with_logs(
    files: impl IntoIterator<Item = Vec<u8>>,
    logs: impl IntoIterator<Item = Vec<u8>>,
) -> Store {
    let mut carver = Carver::new();
    for f in files {
        carver.feed(&f);
    }
    for l in logs {
        carver.feed_log(&l);
    }
    carver.finish()
}

/// Links the pictures of `store` to the files of the phone's cache folder, **by the name and the exact
/// size the message's attachment states** (`filename`, `size`): one file of that name and that size
/// links, none or several (two different files that share both) link nothing. `files` are `(path, size)`.
pub fn link_files(store: &mut Store, files: &[(String, u64)]) {
    let mut by_name: HashMap<&str, Vec<&(String, u64)>> = HashMap::new();
    for f in files {
        if let Some(n) = f.0.rsplit('/').next() {
            by_name.entry(n).or_default().push(f);
        }
    }
    for m in &mut store.messages {
        let Some(a) = m.attachment.as_mut() else {
            continue;
        };
        let (Some(name), Some(size)) = (a.title.as_deref(), a.size) else {
            continue;
        };
        let found: Vec<&&(String, u64)> = by_name
            .get(name)
            .map(|v| v.iter().filter(|f| f.1 == size).collect())
            .unwrap_or_default();
        if let [one] = found.as_slice() {
            a.path = Some(one.0.clone());
        }
    }
}

/// Links each message's file to the copy of it the HTTP cache kept: `files` are `(address, path of the
/// body, its size)`. **A file is the same when the address says so -- `attachments/<channel>/<file>/<name>`
/// -- whatever the host (`cdn.discordapp.com`, `media.discordapp.net`) or the query (a signature, a size
/// asked for)**; of several copies at different sizes, the biggest.
pub fn link_cached_urls(store: &mut Store, files: &[(String, String, u64)]) {
    fn key(url: &str) -> Option<String> {
        let path = url.split(['?', '#']).next()?;
        let at = path.find("/attachments/")?;
        Some(path[at..].to_string())
    }
    let mut best: HashMap<String, (&str, u64)> = HashMap::new();
    for (url, path, size) in files {
        if let Some(k) = key(url) {
            let e = best.entry(k).or_insert((path, *size));
            if *size > e.1 {
                *e = (path, *size);
            }
        }
    }
    for m in &mut store.messages {
        if let Some(a) = m.attachment.as_mut() {
            if let Some((path, _)) = a.url.as_deref().and_then(key).and_then(|k| best.get(&k)) {
                a.path = Some((*path).to_string());
            }
        }
    }
}

/// The folder of the client's logs for a cache folder (`<profile>/Cache/
/// Cache_Data` -> `<profile>/logs`).
pub fn logs_folder(cache_folder: &str) -> Option<String> {
    let lower = cache_folder.to_ascii_lowercase();
    let at = lower.strip_suffix("/cache/cache_data")?.len();
    Some(format!("{}/logs", &cache_folder[..at]))
}

/// Whether a file of the logs folder says where the user went.
pub fn is_route_log(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".log") && (n.starts_with("renderer_js") || n.starts_with("discord_hook"))
}

#[cfg(test)]
mod tests;
