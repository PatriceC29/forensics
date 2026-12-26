//! Skype, in the three shapes it keeps its conversations in:
//!
//! - **`main.db`** (Skype 7 and before, and still beside the newer store in
//!   the Windows 10 app): a plain SQLite database -- `Accounts`, `Contacts`,
//!   `Conversations` (a person: the Skype name; a group: `#owner/$other;hash`),
//!   `Chats` (a group's participants), `Messages` (`type` 61 text, 201 a file,
//!   30/39 calls...; `body_xml`, `timestamp` in seconds);
//! - **`skype.db`** (the Windows 10 app, `Microsoft.SkypeApp_*/LocalState/
//!   <live#account>/`): `messages` (`messagetype`, `content`, `originalarrivaltime`
//!   in milliseconds, `author` an MRI such as `8:live:name`), `conversations`
//!   (`thread_users`, `topic`), `contacts`, `key_value` (`mePersonMri`,
//!   `ACCOUNT_*`);
//! - **Skype for Desktop 8** (an Electron application, on every system): the
//!   IndexedDB `…/Skype for Desktop/IndexedDB/file__0.indexeddb.leveldb`, a
//!   database `s4l-live:<account>` of stores `messagesv12`, `conversationsv14`,
//!   `profilecachev8` (the version numbers change with the application).
//!
//! A message's text is the application's own markup: HTML-escaped text, with
//! `<URIObject>` for a file or picture, `<partlist>` for a call, `<quote>` for
//! a reply, and `<addmember>`/`<topicupdate>`... for what happened in a group.
//! No file is kept beside the databases: a file is only named (and its address).

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    call_text, quote_line, Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message,
    MessageKind, PictureOwner, PictureSource, ProfilePicture, Store,
};
use crate::indexeddb::{IndexedDb, Value};
use crate::sqlite::rows::{int, table_rows_keyed, table_rows_up_to, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "skype";

/// Messages read at most.
const MAX_MESSAGES: usize = 3_000_000;
/// Characters of a stored record (a JSON object) read at most.
const MAX_RECORD: usize = 4 << 20;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Members kept of one group.
const MAX_MEMBERS: usize = 100_000;

/// The shape a Skype store has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `main.db`.
    Classic,
    /// `skype.db`.
    Windows10,
    /// The IndexedDB of Skype for Desktop 8 (its `CURRENT` file stands for it).
    Desktop,
    /// `s4l-live%3a<account>.db`: the same stores as Skype for Desktop 8's
    /// IndexedDB, kept by the Windows 10 app of 2019 (Skype 14) in a SQLite
    /// database of `(nsp_pk, nsp_data)` rows, the value a JSON object.
    S4l,
}

/// The store `path` is, when it is one of Skype's.
pub fn format_of(path: &str) -> Option<Format> {
    let p = path.to_lowercase().replace('\\', "/");
    let name = p.rsplit('/').next().unwrap_or_default();
    // A full file system extraction of an iPhone names the application group by a UUID only: its
    // `s4l-<account>.db` is told by its name.
    let bare_group = p.contains("/shared/appgroup/") && name.starts_with("s4l-");
    if !p.contains("skype") && !bare_group {
        return None;
    }
    if p.contains("/cache/") || p.contains("/code cache/") {
        return None;
    }
    match name {
        "main.db" => Some(Format::Classic),
        "skype.db" => Some(Format::Windows10),
        n if n.starts_with("s4l-") && n.ends_with(".db") => Some(Format::S4l),
        "current"
            if p.ends_with("/indexeddb/file__0.indexeddb.leveldb/current")
                && (p.contains("/skype for desktop/") || p.contains("/skypeforlinux/")) =>
        {
            Some(Format::Desktop)
        }
        _ => None,
    }
}

/// The folder of the LevelDB a Desktop store's `CURRENT` is in.
pub fn leveldb_folder(current: &str) -> Option<&str> {
    current.rsplit_once(['/', '\\']).map(|(dir, _)| dir)
}

// ---- the files beside the Windows 10 stores ---------------------------------

/// What the Windows 10 app kept of the pictures it showed: by the address of the
/// object (`https://api.asm.skype.com/v1/objects/0-weu-d8-…`), the file of its
/// full size and its miniature, as paths under the account's folder.
pub type Media = HashMap<String, (Option<String>, Option<String>)>;

static CACHE_FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\^([0-9A-Fa-f]{20,64})\^p(.+)$").unwrap());
static CACHE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\^([0-9A-Fa-f]{20,64})\^p").unwrap());

/// The pictures of `media_messaging/media_cache_v3`: `asyncdb/cache_db.db`'s
/// `assets` name an object (`key`, after a letter) and the cache file that
/// holds a view of it (`serialized_data` ends with `^<hash>^p<view>_distr.<ext>`);
/// the files themselves are `^<hash>^p<view>_distr.<ext>` of the folder
/// (`files`: path under the account's folder, size), the miniature being the
/// smallest of an object's views.
pub fn media(cache_db: Option<&Database>, files: &[(String, u64)]) -> Media {
    let mut by_hash: HashMap<String, Vec<(&str, u64)>> = HashMap::new();
    for (path, size) in files {
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
        if let Some(c) = CACHE_FILE.captures(name) {
            by_hash
                .entry(c[1].to_uppercase())
                .or_default()
                .push((path, *size));
        }
    }
    let mut out = Media::new();
    let Some(db) = cache_db else {
        return out;
    };
    for r in table_rows_keyed(db, "assets", Some("id")) {
        let (Some(key), Some(data)) = (
            text(&r, "key"),
            crate::sqlite::rows::blob(&r, "serialized_data"),
        ) else {
            continue;
        };
        let Some(uri) = key.strip_prefix('u') else {
            continue;
        };
        let readable = String::from_utf8_lossy(data);
        let Some(hash) = CACHE_NAME.captures(&readable).map(|c| c[1].to_uppercase()) else {
            continue;
        };
        let Some(views) = by_hash.get(&hash) else {
            continue;
        };
        let largest = views.iter().max_by_key(|(_, s)| *s);
        let smallest = views.iter().min_by_key(|(_, s)| *s);
        let entry = out.entry(uri.to_string()).or_default();
        entry.0 = largest.map(|(p, _)| (*p).to_string());
        entry.1 = smallest
            .filter(|_| views.len() > 1)
            .map(|(p, _)| (*p).to_string());
    }
    out
}

/// The pictures Skype for Desktop 8 kept in its Chromium cache (`…/Skype for
/// Desktop/Cache`, a block-file cache): each response of an object's `views`
/// (`https://api.asm.skype.com/v1/objects/<id>/views/imgpsh_mobile_save_anim`,
/// `…/imgpsh_thumbnail_sx`) is a file `f_<number>` of that folder. By the
/// address of the object, the largest view is the picture and the smallest, when
/// there are several, its miniature. `files` gives the size of each `f_…` file
/// that exists; a response whose body is not one (a small one lives in the
/// block files) names no file. Paths are the volume's, from `cache_dir`.
pub fn desktop_media(
    cache_dir: &str,
    entries: &[crate::blockfile_cache::Entry],
    files: &HashMap<String, u64>,
) -> Media {
    let mut views: HashMap<&str, Vec<(String, u64)>> = HashMap::new();
    for e in entries {
        let Some(name) = e.file_name() else { continue };
        let Some(size) = files.get(&name).copied().filter(|s| *s > 0) else {
            continue;
        };
        // The isolation prefix some versions put before the URL is not part of it.
        let Some(url) = e.key.rfind("https://").map(|at| &e.key[at..]) else {
            continue;
        };
        let Some((uri, view)) = url.split_once("/views/") else {
            continue;
        };
        if !uri.contains("/v1/objects/") || view.is_empty() {
            continue;
        }
        views
            .entry(uri)
            .or_default()
            .push((format!("{}/{name}", cache_dir.trim_end_matches('/')), size));
    }
    views
        .into_iter()
        .map(|(uri, v)| {
            let largest = v.iter().max_by_key(|(_, s)| *s).map(|(p, _)| p.clone());
            let smallest = v
                .iter()
                .min_by_key(|(_, s)| *s)
                .filter(|_| v.len() > 1)
                .map(|(p, _)| p.clone());
            (uri.to_string(), (largest, smallest))
        })
        .collect()
}

// ---- the markup of a message -----------------------------------------------

static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<[^>]*>").unwrap());
static QUOTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<quote\b([^>]*)>(.*?)</quote>").unwrap());
static LEGACY_QUOTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<legacyquote>.*?</legacyquote>").unwrap());
static ATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(\w+)="([^"]*)""#).unwrap());
static ORIGINAL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<OriginalName v="([^"]*)""#).unwrap());
static FILE_SIZE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"<FileSize v="(\d+)""#).unwrap());
static DURATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<duration>(\d+)</duration>").unwrap());
static EVENT_TIME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<eventtime>.*?</eventtime>").unwrap());

/// The roots of the markup of what happens in a conversation.
const SYSTEM_ROOTS: &[&str] = &[
    "addmember",
    "deletemember",
    "topicupdate",
    "historydisclosed",
    "pictureupdate",
    "roleupdate",
    "joinenabledupdate",
    "blockmember",
    "ThreadActivity",
    "files",
];

/// The text with its entities (`&apos;`, `&#39;`, `&amp;`...) decoded.
pub(crate) fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let decoded = tail.find(';').filter(|e| *e <= 10).and_then(|end| {
            let name = &tail[1..end];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ => name
                    .strip_prefix("#x")
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .or_else(|| name.strip_prefix('#').and_then(|d| d.parse().ok()))
                    .and_then(char::from_u32),
            }?;
            Some((c, end + 1))
        });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = &tail[len..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// What a message's markup says.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Content {
    pub text: Option<String>,
    pub kind: Option<MessageKind>,
    pub attachment: Option<Attachment>,
    pub quote: Option<String>,
}

/// The attributes of an opening tag, by name.
fn attributes(tag: &str) -> HashMap<String, String> {
    ATTR.captures_iter(tag)
        .map(|c| (c[1].to_lowercase(), unescape(&c[2])))
        .collect()
}

pub(crate) fn parse_content(raw: &str) -> Content {
    let t = raw.trim();
    if t.is_empty() {
        return Content::default();
    }
    if t.starts_with("<URIObject") {
        let open = t.split('>').next().unwrap_or_default();
        let attrs = attributes(open);
        let kind = match attrs
            .get("type")
            .map(|t| t.to_lowercase())
            .unwrap_or_default()
        {
            t if t.starts_with("picture") || t.starts_with("image") => MessageKind::Image,
            t if t.starts_with("video") => MessageKind::Video,
            t if t.starts_with("audio") || t.starts_with("voice") => MessageKind::Audio,
            t if t.starts_with("sticker") => MessageKind::Sticker,
            _ => MessageKind::Document,
        };
        // The sender's own name for the file: a path on their machine at times.
        let name = ORIGINAL_NAME
            .captures(t)
            .map(|c| unescape(&c[1]))
            .and_then(|n| n.rsplit(['/', '\\']).next().map(String::from))
            .filter(|n| !n.is_empty());
        return Content {
            text: None,
            kind: Some(kind),
            attachment: Some(Attachment {
                title: name,
                url: attrs.get("uri").cloned(),
                size: FILE_SIZE.captures(t).and_then(|c| c[1].parse().ok()),
                ..Default::default()
            }),
            quote: None,
        };
    }
    if t.starts_with("<partlist") {
        let attrs = attributes(t.split('>').next().unwrap_or_default());
        let seconds = DURATION
            .captures_iter(t)
            .filter_map(|c| c[1].parse::<i64>().ok())
            .max();
        let what = attrs.get("type").cloned().unwrap_or_else(|| "call".into());
        return Content {
            text: Some(call_text(vec![what], seconds)),
            kind: Some(MessageKind::Call),
            ..Default::default()
        };
    }
    if let Some(root) = SYSTEM_ROOTS.iter().find(|r| {
        t.strip_prefix('<')
            .is_some_and(|rest| rest.starts_with(**r))
    }) {
        // `addmember: 8:ada → 8:bob`: the values the markup holds, in order.
        let without_time = EVENT_TIME.replace_all(t, "");
        let values: Vec<String> = TAG
            .split(&without_time)
            .map(|v| unescape(v.trim()))
            .filter(|v| !v.is_empty())
            .collect();
        return Content {
            text: Some(format!("{root}: {}", values.join(" → "))),
            kind: Some(MessageKind::System),
            ..Default::default()
        };
    }
    // A reply: `<quote author=… authorname=…>` the quoted text `</quote>` the answer.
    let (quote, rest) = match QUOTE.captures(t) {
        Some(c) => {
            let attrs = attributes(&c[1]);
            let quoted = LEGACY_QUOTE.replace_all(&c[2], "");
            let quoted = unescape(TAG.replace_all(&quoted, "").trim());
            let who = attrs
                .get("authorname")
                .or_else(|| attrs.get("author"))
                .cloned();
            let whole = c.get(0).map_or(0..0, |m| m.range());
            let answer = format!("{}{}", &t[..whole.start], &t[whole.end..]);
            (
                quote_line(who, (!quoted.is_empty()).then_some(quoted)),
                answer,
            )
        }
        None => (None, t.to_string()),
    };
    let plain = unescape(TAG.replace_all(&rest, "").trim());
    let text = (!plain.is_empty()).then(|| plain.chars().take(MAX_TEXT).collect::<String>());
    Content {
        text,
        quote,
        ..Default::default()
    }
}

// ---- shared pieces ---------------------------------------------------------

/// A Unix time in seconds, or milliseconds, as a UTC time.
fn when(seconds: i64) -> Option<String> {
    crate::dates::text(seconds).filter(|_| seconds > 0)
}

fn when_ms(ms: i64) -> Option<String> {
    when(ms / 1000)
}

/// A message from what was read of it.
#[allow(clippy::too_many_arguments)]
fn message(
    chat: &str,
    row: i64,
    id: Option<String>,
    from_me: bool,
    sender: Option<&str>,
    names: &HashMap<String, String>,
    sent: Option<String>,
    raw: &str,
    status: Option<i64>,
    edited: Option<String>,
    unknown: Option<i64>,
    media: &Media,
) -> Message {
    let mut content = parse_content(raw);
    // The picture the application kept, found by the address it was fetched from.
    if let Some(a) = content.attachment.as_mut() {
        if let Some((full, thumb)) = a.url.as_ref().and_then(|u| media.get(u)) {
            a.path = full.clone();
            a.thumbnail = thumb.clone();
        }
    }
    let kind = content.kind.unwrap_or(if content.text.is_some() {
        MessageKind::Text
    } else {
        MessageKind::Other(unknown.unwrap_or(0))
    });
    let sender = (!from_me).then_some(sender).flatten();
    Message {
        chat: chat.to_string(),
        row,
        id,
        from_me,
        sender: sender.map(String::from),
        sender_name: sender.and_then(|s| names.get(s).cloned()),
        sent,
        kind,
        text: content.text,
        status,
        starred: false,
        event: None,
        attachment: content.attachment,
        quote: content.quote,
        reactions: None,
        edits: edited.map(|d| format!("{d} UTC: edited (the earlier text is not kept)")),
        receipts: None,
        forwarded: None,
    }
}

/// A person's name by the identifier the store uses for them, or by its MRI
/// (`8:live:name`) when it leaves the `8:` off.
fn name_of(names: &HashMap<String, String>, id: &str) -> Option<String> {
    names
        .get(id)
        .or_else(|| names.get(&format!("8:{id}")))
        .cloned()
}

/// Every conversation a message is in exists, and each knows its last message.
fn complete_chats(chats: &mut Vec<Chat>, messages: &[Message], names: &HashMap<String, String>) {
    let mut last: HashMap<&str, Option<&String>> = HashMap::new();
    for m in messages {
        let at = last.entry(m.chat.as_str()).or_default();
        if m.sent.as_ref() > *at {
            *at = m.sent.as_ref();
        }
    }
    for chat in chats.iter_mut() {
        if let Some(at) = last.remove(chat.key.as_str()).flatten() {
            if chat.last_message.as_ref() < Some(at) {
                chat.last_message = Some(at.clone());
            }
        }
    }
    for (key, at) in last {
        let mut chat = Chat::new(key.to_string(), chat_kind(key), name_of(names, key));
        chat.last_message = at.cloned();
        chats.push(chat);
    }
}

/// A path the application wrote (`C:\Users\a\AppData\…`) as a path of the volume.
fn volume_path(path: &str) -> String {
    let p = path.replace('\\', "/");
    match p.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => p[2..].to_string(),
        _ => p,
    }
}

/// The picture of a `main.db` blob: the image, behind the zero byte the
/// application writes before it.
fn avatar_bytes(blob: &[u8]) -> Option<std::sync::Arc<[u8]>> {
    let image = blob.strip_prefix(&[0]).unwrap_or(blob);
    (!image.is_empty()).then(|| image.into())
}

/// The app's folder (`…/LocalState`) a file of the account's own folder
/// (`LocalState/<account>/avatars/<file>`) tells.
fn local_state_of(avatar_path: &str) -> Option<String> {
    let path = volume_path(avatar_path);
    let parts: Vec<&str> = path.split('/').collect();
    let at = parts
        .iter()
        .position(|p| p.eq_ignore_ascii_case("LocalState"))?;
    Some(parts[..=at].join("/"))
}

/// The picture the app cached for `id` (`LocalState/Avatar/<SHA-1 of the
/// identifier, without its `8:`>.png`).
fn cached_avatar(local_state: &str, id: &str) -> String {
    use sha1::{Digest, Sha1};
    let bare = id.strip_prefix("8:").unwrap_or(id);
    let hash: String = Sha1::digest(bare.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{local_state}/Avatar/{hash}.png")
}

/// A picture of a person: kept under their identifier and, the application
/// writing `8:` before it in places, without.
fn person_pictures(id: &str, source: PictureSource, out: &mut Vec<ProfilePicture>) {
    let mut keys = vec![id.to_string()];
    if let Some(bare) = id.strip_prefix("8:") {
        keys.push(bare.to_string());
    }
    out.extend(keys.into_iter().map(|key| ProfilePicture {
        owner: PictureOwner::Contact,
        key,
        source: source.clone(),
    }));
}

fn chat_kind(id: &str) -> ChatKind {
    if id.starts_with("19:") || id.starts_with('#') {
        ChatKind::Group
    } else {
        ChatKind::Direct
    }
}

/// A person by the identifier the store knows them by.
fn contact(
    id: &str,
    name: Option<String>,
    phone: Option<String>,
    about: Option<String>,
) -> Contact {
    Contact {
        id: id.to_string(),
        name,
        phone,
        about,
        address_book: true,
        ..Default::default()
    }
}

fn nonempty(r: &Row, col: &str) -> Option<String> {
    text(r, col).filter(|t| !t.trim().is_empty())
}

/// The ends of a list of people: a JSON array of identifiers, or identifiers
/// separated by blanks.
fn people(list: &str) -> Vec<String> {
    let list = list.trim();
    if list.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<Vec<serde_json::Value>>(list) {
            return v
                .iter()
                .filter_map(|e| {
                    e.as_str()
                        .or_else(|| e.get("id").and_then(|i| i.as_str()))
                        .map(String::from)
                })
                .take(MAX_MEMBERS)
                .collect();
        }
    }
    list.split_whitespace()
        .take(MAX_MEMBERS)
        .map(String::from)
        .collect()
}

fn members(list: &[String], admins: &[String], names: &HashMap<String, String>) -> Vec<Member> {
    list.iter()
        .map(|id| Member {
            id: id.clone(),
            name: names.get(id).cloned(),
            admin: admins.contains(id),
            active: true,
        })
        .collect()
}

fn account(me: &str, name: Option<String>, phone: Option<String>, mood: Option<String>) -> Account {
    let mut facts = Vec::new();
    let mut fact = |key: &str, value: Option<String>| {
        if let Some(value) = value {
            facts.push(Fact {
                key: key.into(),
                value,
            });
        }
    };
    fact("username", Some(me.to_string()));
    fact("phone", phone);
    fact("mood", mood);
    Account {
        app: APP,
        id: Some(me.to_string()),
        name,
        facts,
    }
}

// ---- main.db ----------------------------------------------------------------

/// The classic `main.db`.
pub fn read_classic(db: &Database, media: &Media) -> Store {
    let accounts = table_rows_keyed(db, "Accounts", Some("id"));
    let me = accounts
        .first()
        .and_then(|r| nonempty(r, "skypename"))
        .unwrap_or_default();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts = Vec::new();
    let mut pictures: Vec<ProfilePicture> = Vec::new();
    for r in table_rows_keyed(db, "Contacts", Some("id")) {
        let Some(id) = nonempty(&r, "skypename") else {
            continue;
        };
        let name = nonempty(&r, "displayname").or_else(|| nonempty(&r, "fullname"));
        if let Some(n) = &name {
            names.insert(id.clone(), n.clone());
        }
        let phone = nonempty(&r, "phone_mobile");
        contacts.push(contact(&id, name, phone, nonempty(&r, "mood_text")));
        if let Some(image) = crate::sqlite::rows::blob(&r, "avatar_image").and_then(avatar_bytes) {
            person_pictures(&id, PictureSource::Bytes(image), &mut pictures);
        }
    }
    if let Some(image) = accounts
        .first()
        .and_then(|r| crate::sqlite::rows::blob(r, "avatar_image"))
        .and_then(avatar_bytes)
    {
        pictures.push(ProfilePicture {
            owner: PictureOwner::Account,
            key: String::new(),
            source: PictureSource::Bytes(image),
        });
    }
    let own = accounts.first();
    if let Some(n) = own.and_then(|r| nonempty(r, "fullname")) {
        names.insert(me.clone(), n);
    }

    // The conversations by row, with a group's participants (`Chats`, by name).
    let groups: HashMap<String, Row> = table_rows_keyed(db, "Chats", Some("id"))
        .into_iter()
        .filter_map(|r| Some((text(&r, "name")?, r)))
        .collect();
    let mut chats = Vec::new();
    let mut key_of: HashMap<i64, String> = HashMap::new();
    for r in table_rows_keyed(db, "Conversations", Some("id")) {
        let (Some(row), Some(identity)) = (int(&r, "id"), nonempty(&r, "identity")) else {
            continue;
        };
        key_of.insert(row, identity.clone());
        let name = nonempty(&r, "displayname")
            .or_else(|| nonempty(&r, "given_displayname"))
            .or_else(|| names.get(&identity).cloned());
        let mut chat = Chat::new(identity.clone(), chat_kind(&identity), name);
        chat.last_message = int(&r, "last_activity_timestamp").and_then(when);
        chat.created = int(&r, "creation_timestamp").and_then(when);
        chat.creator = nonempty(&r, "creator");
        if let Some(g) = groups.get(&identity) {
            let list = text(g, "participants")
                .map(|p| people(&p))
                .unwrap_or_default();
            chat.members = members(&list, &[], &names);
        }
        chats.push(chat);
    }

    let mut messages = Vec::new();
    for r in table_rows_up_to(db, "Messages", Some("id"), MAX_MESSAGES) {
        let (Some(row), Some(chat)) = (
            int(&r, "id"),
            int(&r, "convo_id").and_then(|c| key_of.get(&c).cloned()),
        ) else {
            continue;
        };
        let author = nonempty(&r, "author");
        let from_me = author.as_deref() == Some(me.as_str());
        let sent = int(&r, "timestamp__ms")
            .and_then(when_ms)
            .or_else(|| int(&r, "timestamp").and_then(when));
        let edited = int(&r, "edited_timestamp")
            .and_then(when)
            .filter(|_| nonempty(&r, "edited_by").is_some());
        messages.push(message(
            &chat,
            row,
            Some(row.to_string()),
            from_me,
            author.as_deref(),
            &names,
            sent,
            text(&r, "body_xml").as_deref().unwrap_or_default(),
            int(&r, "sending_status"),
            edited,
            int(&r, "type"),
            media,
        ));
    }
    complete_chats(&mut chats, &messages, &names);
    Store {
        account: account(
            &me,
            own.and_then(|r| nonempty(r, "fullname")),
            own.and_then(|r| nonempty(r, "phone_mobile")),
            own.and_then(|r| nonempty(r, "mood_text")),
        ),
        chats,
        contacts,
        messages,
        pictures,
    }
}

// ---- skype.db ---------------------------------------------------------------

/// The Windows 10 app's `skype.db`.
pub fn read_windows10(db: &Database, media: &Media) -> Store {
    let kv: HashMap<String, String> = table_rows_keyed(db, "key_value", None)
        .iter()
        .filter_map(|r| Some((text(r, "key")?, text(r, "value")?)))
        .collect();
    let me = kv.get("mePersonMri").cloned().unwrap_or_default();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts = Vec::new();
    let mut pictures: Vec<ProfilePicture> = Vec::new();
    let rows = table_rows_keyed(db, "contacts", None);
    let local_state = kv
        .get("ACCOUNT_AVATARFILEPATH")
        .cloned()
        .into_iter()
        .chain(rows.iter().filter_map(|r| nonempty(r, "avatar_file_path")))
        .find_map(|p| local_state_of(&p));
    for r in rows {
        let Some(id) = nonempty(&r, "mri") else {
            continue;
        };
        let name = nonempty(&r, "display_name").or_else(|| nonempty(&r, "full_name"));
        if let Some(n) = &name {
            names.insert(id.clone(), n.clone());
        }
        contacts.push(contact(
            &id,
            name,
            nonempty(&r, "phone_number_mobile"),
            nonempty(&r, "about_me"),
        ));
        let candidates: Vec<String> = nonempty(&r, "avatar_file_path")
            .map(|p| volume_path(&p))
            .into_iter()
            .chain(local_state.as_deref().map(|l| cached_avatar(l, &id)))
            .collect();
        if !candidates.is_empty() {
            person_pictures(&id, PictureSource::Path(candidates), &mut pictures);
        }
    }
    let own_candidates: Vec<String> = kv
        .get("ACCOUNT_AVATARFILEPATH")
        .filter(|p| !p.is_empty())
        .map(|p| volume_path(p))
        .into_iter()
        .chain(
            local_state
                .as_deref()
                .filter(|_| !me.is_empty())
                .map(|l| cached_avatar(l, &me)),
        )
        .collect();
    if !own_candidates.is_empty() {
        pictures.push(ProfilePicture {
            owner: PictureOwner::Account,
            key: String::new(),
            source: PictureSource::Path(own_candidates),
        });
    }
    let own_name = kv.get("ACCOUNT_FULLNAME").cloned();
    if let Some(n) = &own_name {
        names.insert(me.clone(), n.clone());
    }

    let mut chats = Vec::new();
    let mut key_of: HashMap<i64, String> = HashMap::new();
    for r in table_rows_keyed(db, "conversations", Some("dbid")) {
        let (Some(row), Some(id)) = (int(&r, "dbid"), nonempty(&r, "id")) else {
            continue;
        };
        key_of.insert(row, id.clone());
        let name = nonempty(&r, "topic").or_else(|| name_of(&names, &id));
        let mut chat = Chat::new(id.clone(), chat_kind(&id), name);
        if chat.kind == ChatKind::Group {
            let users = text(&r, "thread_users")
                .map(|u| people(&u))
                .unwrap_or_default();
            let admins = text(&r, "thread_admins")
                .map(|u| people(&u))
                .unwrap_or_default();
            chat.members = members(&users, &admins, &names);
        }
        chats.push(chat);
    }

    let mut messages = Vec::new();
    for r in table_rows_up_to(db, "messages", Some("dbid"), MAX_MESSAGES) {
        let (Some(row), Some(chat)) = (
            int(&r, "dbid"),
            int(&r, "convdbid").and_then(|c| key_of.get(&c).cloned()),
        ) else {
            continue;
        };
        let author = nonempty(&r, "author");
        let from_me = author.as_deref() == Some(me.as_str());
        let edited = int(&r, "editedtime").filter(|t| *t > 0).and_then(when_ms);
        messages.push(message(
            &chat,
            row,
            int(&r, "clientmessageid").map(|c| c.to_string()),
            from_me,
            author.as_deref(),
            &names,
            int(&r, "originalarrivaltime").and_then(when_ms),
            text(&r, "content").as_deref().unwrap_or_default(),
            int(&r, "sendingstatus"),
            edited,
            int(&r, "messagetype"),
            media,
        ));
    }
    complete_chats(&mut chats, &messages, &names);
    Store {
        account: account(
            &me,
            own_name,
            kv.get("ACCOUNT_PHONEMOBILE").cloned(),
            kv.get("ACCOUNT_MOOD").cloned(),
        ),
        chats,
        contacts,
        messages,
        pictures,
    }
}

// ---- Skype for Desktop 8 ----------------------------------------------------

/// The database of an account in the folder (`s4l-live:<account>`), the one with
/// the most messages when there are several.
fn desktop_database(idb: &IndexedDb) -> Option<String> {
    idb.database_names()
        .into_iter()
        .filter(|n| n.starts_with("s4l-"))
        .max_by_key(|n| {
            idb.store_names(n)
                .iter()
                .find(|s| s.starts_with("messages"))
                .map_or(0, |s| idb.store(n, s).0.len())
        })
        .map(String::from)
}

/// The store of `database` whose name starts with `prefix` (the application
/// adds a version number: `messagesv12`).
fn desktop_store(idb: &IndexedDb, database: &str, prefix: &str) -> Vec<Value> {
    idb.store_names(database)
        .into_iter()
        .filter(|s| s.starts_with(prefix))
        .max()
        .map(|s| idb.store(database, s).0)
        .unwrap_or_default()
}

/// Skype for Desktop 8's IndexedDB; `None` when it holds no Skype database.
pub fn read_desktop(idb: &IndexedDb, media: &Media) -> Option<Store> {
    let database = desktop_database(idb)?;
    Some(read_stores(
        &database,
        &|prefix| desktop_store(idb, &database, prefix),
        &|_| media.clone(),
    ))
}

static LOCATION_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^<location\s([^>]*)>"#).unwrap());

/// A coordinate of a `<location>`: millionths of a degree.
fn degrees(attrs: &HashMap<String, String>, name: &str) -> Option<f64> {
    let d = attrs.get(name)?.parse::<f64>().ok()? / 1e6;
    (d.is_finite() && d.abs() <= 180.0 && d != 0.0).then_some(d)
}

/// A shared place is a location with its address, and -- on an iPhone -- the picture of the map the
/// application kept (`FileCache/<cuid>_location_snapshot…png`); a file the application's
/// cache (`FileCache`) holds for a message, by its conversation and its `cuid`, is its attachment's.
fn place_and_file(m: &mut Message, raw: &str, chat: &str, cuid: Option<&str>, media: &Media) {
    let cached = cuid.and_then(|c| {
        media
            .get(&format!("cache:{chat}{c}"))
            .or_else(|| media.get(&format!("cache:{c}_location_snapshot")))
    });
    let place = LOCATION_TAG.captures(raw.trim()).map(|c| attributes(&c[1]));
    if let Some(attrs) = place {
        let mut a = m.attachment.take().unwrap_or_default();
        a.latitude = degrees(&attrs, "latitude");
        a.longitude = degrees(&attrs, "longitude");
        a.title = attrs
            .get("address")
            .or_else(|| attrs.get("shortAddress"))
            .map(|t| unescape(t))
            .filter(|t| !t.is_empty());
        if let Some((full, _)) = cached {
            a.path = full.clone();
        }
        m.kind = MessageKind::Location;
        m.text = None;
        m.attachment = Some(a);
    } else if let (Some((full, thumb)), Some(a)) = (cached, m.attachment.as_mut()) {
        if a.path.is_none() {
            a.path = full.clone();
            a.thumbnail = thumb.clone();
        }
    }
}

/// The folder an iPhone's Skype keeps the files it shows in: `Library/Application Support/<hash>/
/// FileCache` in the application's *data* container (the store is in its app group), `<hash>` being
/// the SHA-256 of the account's name (`live:.cid.0123456789abcdef`) in capitals. The containers of
/// the applications' data and that hash.
pub fn ios_file_cache(store: &str) -> Option<(String, String)> {
    use sha2::{Digest, Sha256};
    let lower = store.to_ascii_lowercase().replace('\\', "/");
    let at = lower.find("/containers/shared/appgroup/")?;
    let name = store.rsplit(['/', '\\']).next()?;
    let account = name
        .strip_prefix("s4l-")?
        .strip_suffix(".db")?
        .replace("%003a", ":")
        .replace("%3a", ":")
        // An extraction that wrote the colon as an HTML entity (`s4l-live&#58;.cid.…`).
        .replace("&#58;", ":");
    let hash: String = Sha256::digest(account.as_bytes())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    Some((
        format!("{}/Containers/Data/Application", &store[..at]),
        hash,
    ))
}

/// What `fileCachemetadata` says of the files of the iPhone's `FileCache`: the cache's id of each
/// (`<conversation><cuid>`, or `<cuid>_location_snapshot`), the file's name.
fn file_cache_names(db: &Database) -> HashMap<String, String> {
    table_rows_up_to(db, "fileCachemetadata", None, MAX_MESSAGES)
        .iter()
        .filter_map(|r| crate::sqlite::rows::text_of(r.get("nsp_data"), MAX_RECORD))
        .filter_map(|json| serde_json::from_str::<serde_json::Value>(&json).ok())
        .filter_map(|v| {
            Some((
                v.get("id")?.as_str()?.to_string(),
                v.get("filename")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

/// The stores of a Skype 8 database -- whatever keeps them, an IndexedDB or a
/// SQLite file -- as a [`Store`]: `store` gives those whose name starts with a
/// prefix (`profilecache`, `conversations`, `messages`), `media` the pictures
/// once the messages are known.
fn read_stores(
    database: &str,
    store: &dyn Fn(&str) -> Vec<Value>,
    media: &dyn Fn(&[Value]) -> Media,
) -> Store {
    // `s4l-live:name` -> the MRI `8:live:name`.
    let me = format!("8:{}", database.strip_prefix("s4l-").unwrap_or(database));
    let mut names: HashMap<String, String> = HashMap::new();
    let mut contacts = Vec::new();
    for p in store("profilecache") {
        let Some(id) = p.str_of("mri") else {
            continue;
        };
        let name = p
            .str_of("displayNameOverride")
            .map(String::from)
            .or_else(|| {
                let full = format!(
                    "{} {}",
                    p.str_of("firstName").unwrap_or_default(),
                    p.str_of("lastName").unwrap_or_default()
                );
                (!full.trim().is_empty()).then(|| full.trim().to_string())
            });
        if let Some(n) = &name {
            names.insert(id.to_string(), n.clone());
        }
        contacts.push(contact(id, name, None, p.str_of("mood").map(String::from)));
    }

    let mut chats: Vec<Chat> = Vec::new();
    for c in store("conversations") {
        let Some(conv) = c.get("conv") else {
            continue;
        };
        let Some(id) = conv.str_of("id") else {
            continue;
        };
        let topic = conv
            .get("threadProperties")
            .and_then(|t| t.str_of("topic"))
            .or_else(|| conv.get("_convProps").and_then(|t| t.str_of("topic")));
        let mut chat = Chat::new(
            id.to_string(),
            chat_kind(id),
            topic.map(String::from).or_else(|| names.get(id).cloned()),
        );
        chat.last_message = conv
            .get("_timestamp")
            .and_then(Value::as_i64)
            .and_then(when_ms);
        chats.push(chat);
    }

    let mut messages = Vec::new();
    let stored = store("messages");
    let media = media(&stored);
    for m in stored.into_iter().take(MAX_MESSAGES) {
        let Some(chat) = m.str_of("conversationId") else {
            continue;
        };
        let created = m.get("createdTime").and_then(Value::as_i64);
        let server = m
            .get("_serverMessages")
            .and_then(|s| s.items().first().copied())
            .and_then(|s| s.str_of("id"))
            .and_then(|i| i.parse::<i64>().ok());
        let Some(row) = server.or(created).filter(|r| *r > 0) else {
            continue;
        };
        let author = m.str_of("creator");
        let from_me =
            m.get("_isMyMessage").and_then(Value::as_i64) == Some(1) || author == Some(me.as_str());
        let sent = created.and_then(when_ms);
        let content = m.str_of("content").unwrap_or_default();
        let mut message = message(
            chat,
            row,
            m.str_of("cuid").map(String::from),
            from_me,
            author,
            &names,
            sent,
            content,
            None,
            None,
            None,
            &media,
        );
        place_and_file(&mut message, content, chat, m.str_of("cuid"), &media);
        messages.push(message);
    }
    complete_chats(&mut chats, &messages, &names);
    Store {
        account: account(&me, names.get(&me).cloned(), None, None),
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

/// The views of a picture the Windows 10 app (Skype 14) may have cached: the
/// cache's file is named after the address of the view.
const CACHED_VIEWS: &[&str] = &[
    "imgpsh_thumbnail_sx",
    "imgt1",
    "imgt1_anim",
    "imgpsh_fullsize",
    "imgpsh_fullsize_anim",
    "imgpsh_mobile_save",
    "imgpsh_mobile_save_anim",
    "original",
];

static OBJECT_URI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"uri="(https://[^"/]+/v1/objects/[^"/]+)""#).unwrap());

/// The file name `LocalCache/image_cache/v2.ols100.1/<n>/<name>.cnt` the app
/// gives the response of `url`: the URL's SHA-1, in unpadded URL-safe base64.
fn image_cache_name(url: &str) -> String {
    use base64::Engine;
    use sha1::{Digest, Sha1};
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha1::digest(url.as_bytes()))
}

/// The file name (without `.0` / `.1`) Android's HTTP cache (OkHttp) gives the response of `url`: the
/// MD5 of the address, in lower case hexadecimal.
pub fn http_cache_name(url: &str) -> String {
    use md5::{Digest, Md5};
    Md5::digest(url.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The pictures of the Windows 10 app's `image_cache`, by the address of their
/// object: `images` is the cache's files by name without `.cnt` (path, size); an
/// object of `messages` whose view is cached gets it (the largest is the
/// picture, the smallest, when there are several, the miniature).
fn s4l_media(messages: &[Value], images: &HashMap<String, (String, u64)>) -> Media {
    let mut out = Media::new();
    if images.is_empty() {
        return out;
    }
    for m in messages.iter().take(MAX_MESSAGES) {
        let Some(content) = m.str_of("content") else {
            continue;
        };
        for c in OBJECT_URI.captures_iter(content) {
            let uri = &c[1];
            if out.contains_key(uri) {
                continue;
            }
            let found: Vec<&(String, u64)> = CACHED_VIEWS
                .iter()
                .flat_map(|v| {
                    let view = format!("{uri}/views/{v}");
                    // The Windows 10 app names a file by the SHA-1 of the address, Android's HTTP
                    // cache (OkHttp: `<md5>.0` the headers, `<md5>.1` the body) by its MD5.
                    [image_cache_name(&view), http_cache_name(&view)]
                })
                .filter_map(|name| images.get(&name))
                .collect();
            let largest = found.iter().max_by_key(|(_, s)| *s).map(|(p, _)| p.clone());
            let smallest = found
                .iter()
                .min_by_key(|(_, s)| *s)
                .filter(|_| found.len() > 1)
                .map(|(p, _)| p.clone());
            if largest.is_some() {
                out.insert(uri.to_string(), (largest, smallest));
            }
        }
    }
    out
}

/// A JSON value as the stores' own: an integer stays one.
fn from_json(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => n
            .as_i64()
            .map(Value::Int)
            .unwrap_or_else(|| Value::Double(n.as_f64().unwrap_or(0.0))),
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(a) => Value::Array(a.iter().map(from_json).collect()),
        serde_json::Value::Object(o) => {
            Value::Object(o.iter().map(|(k, v)| (k.clone(), from_json(v))).collect())
        }
    }
}

/// The Windows 10 app's `s4l-live%3a<account>.db` (`file_name`): its tables
/// `messagesv12`, `conversationsv14`, `profilecachev8` (the version numbers
/// change) hold, as JSON, what Skype for Desktop 8 keeps in its IndexedDB.
/// `images` are the files of the app's `image_cache` by name without `.cnt`.
pub fn read_s4l(
    db: &Database,
    file_name: &str,
    images: &HashMap<String, (String, u64)>,
    file_cache: &[String],
) -> Option<Store> {
    let database = file_name
        .strip_suffix(".db")
        .unwrap_or(file_name)
        .replace("%003a", ":")
        .replace("%3a", ":")
        // An extraction that wrote the colon as an HTML entity (`s4l-live&#58;.cid.…`).
        .replace("&#58;", ":");
    let tables: Vec<String> = db
        .objects()
        .ok()?
        .into_iter()
        .filter(|o| o.kind == "table")
        .map(|o| o.name)
        .collect();
    if !tables.iter().any(|t| t.starts_with("messages")) {
        return None;
    }
    let store = |prefix: &str| -> Vec<Value> {
        // The table with the highest version of the prefix (`messagesv12`, not
        // `profilecachev8_phoneNumbersIndex`, which sorts after `profilecachev8`).
        let version =
            |t: &str| -> Option<u32> { t.strip_prefix(prefix)?.strip_prefix('v')?.parse().ok() };
        let Some(table) = tables
            .iter()
            .filter_map(|t| Some((version(t)?, t)))
            .max()
            .map(|(_, t)| t)
        else {
            return Vec::new();
        };
        table_rows_up_to(db, table, None, MAX_MESSAGES)
            .iter()
            .filter_map(|r| crate::sqlite::rows::text_of(r.get("nsp_data"), MAX_RECORD))
            .filter_map(|json| serde_json::from_str::<serde_json::Value>(&json).ok())
            .map(|v| from_json(&v))
            .collect()
    };
    // An iPhone's `FileCache`: the files that exist, by name, and what the database says of each.
    let by_name: HashMap<&str, &String> = file_cache
        .iter()
        .filter_map(|p| Some((p.rsplit(['/', '\\']).next()?, p)))
        .collect();
    let cached: Vec<(String, String)> = file_cache_names(db)
        .into_iter()
        .filter_map(|(id, name)| {
            Some((
                format!("cache:{id}"),
                (*by_name.get(name.as_str())?).clone(),
            ))
        })
        .collect();
    Some(read_stores(&database, &store, &|messages| {
        let mut media = s4l_media(messages, images);
        for (id, path) in &cached {
            media.insert(id.clone(), (Some(path.clone()), None));
        }
        media
    }))
}

#[cfg(test)]
mod tests;
