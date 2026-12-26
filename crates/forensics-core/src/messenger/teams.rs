//! Microsoft Teams, from the IndexedDB its web client keeps: the new Teams
//! (`Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/
//! <profile>/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb`, WebView2),
//! the classic Teams (`AppData/Roaming/Microsoft/Teams/IndexedDB/…`, Electron),
//! and Teams in a browser's profile (`https_teams.microsoft.com`,
//! `https_teams.live.com`).
//!
//! The databases are named `Teams:<manager>:react-web-client:<user>:…` and keep
//! the chat service's own JSON -- the same service, and the same markup of a
//! message, as Skype's (`crate::messenger::skype`): `replychains` (a record per
//! thread of replies, its `messageMap` the messages), `conversations`
//! (`threadProperties`: topic, members), `profiles` (`mri`, `displayName`).
//! **The reader does not trust the names**: a Teams client has renamed its
//! databases and stores between versions, so every value of a Teams database is
//! walked and recognised by its shape -- a message has a `messageType` and its
//! content or times, a conversation an identifier `19:…`/`48:…`, a person an
//! `mri` and a name -- wherever it sits. A message found twice (a reply chain
//! and the conversation's last message) is one.
//!
//! A message's content is HTML (`RichText/Html`: mentions, replies, pictures,
//! emoji as images) or the Skype markup (`Event/Call`'s `<partlist>`,
//! `ThreadActivity/*`'s `<addmember>`…); files are named by `properties.files`.
//! Nothing is fetched: a picture or a file is only named, with its address.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::skype::{parse_content, unescape};
use super::{
    quote_line, reactions_text, Account, Attachment, Chat, ChatKind, Contact, Fact, Member,
    Message, MessageKind, Store,
};
use crate::indexeddb::{IndexedDb, Value};

pub const APP: &str = "teams";

/// Messages read at most.
const MAX_MESSAGES: usize = 3_000_000;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Members kept of one conversation.
const MAX_MEMBERS: usize = 100_000;
/// How deep a record is searched for what it holds (a reply chain's messages
/// are two levels down; this is far more than any Teams record needs).
const MAX_DEPTH: u32 = 8;

/// Whether `path` is the `CURRENT` file of a Teams IndexedDB folder (the file
/// that stands for the folder, which is read whole).
pub fn is_database(path: &str) -> bool {
    let p = path.to_lowercase().replace('\\', "/");
    let Some(dir) = p.strip_suffix("/current") else {
        return false;
    };
    let name = dir.rsplit('/').next().unwrap_or_default();
    name.starts_with("https_teams.")
        && name.ends_with("_0.indexeddb.leveldb")
        && dir[..dir.len() - name.len()].ends_with("/indexeddb/")
}

/// The `settings.dat` of the new Teams' package: the one file of an
/// installation nobody has used (no profile, no database), which says that
/// the application was installed for a user.
pub fn is_settings(path: &str) -> bool {
    path.to_lowercase()
        .replace('\\', "/")
        .ends_with("/packages/msteams_8wekyb3d8bbwe/settings/settings.dat")
}

/// The package's folder (`…/Packages/MSTeams_8wekyb3d8bbwe`) of a file in it.
pub fn package_folder(path: &str) -> Option<&str> {
    let lower = path.to_lowercase();
    let at = lower.find("/packages/msteams_8wekyb3d8bbwe")?;
    path.get(..at + "/packages/msteams_8wekyb3d8bbwe".len())
}

/// What an installation without data is: an account with no conversation,
/// named after the Windows user whose package it is.
pub fn installed(path: &str) -> Store {
    let lower = path.to_lowercase().replace('\\', "/");
    let user = lower.find("/users/").and_then(|at| {
        let from = at + "/users/".len();
        let name = path.replace('\\', "/")[from..]
            .split('/')
            .next()
            .map(String::from);
        name.filter(|n| !n.is_empty())
    });
    Store {
        account: Account {
            app: APP,
            id: None,
            name: None,
            facts: user
                .into_iter()
                .map(|value| Fact {
                    key: "username".into(),
                    value,
                })
                .collect(),
        },
        ..Default::default()
    }
}

// ---- reading values ---------------------------------------------------------

/// The property `key` of an object, however the client cases it
/// (`originalArrivalTime`, `originalarrivaltime`).
fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key).or_else(|| match v {
        Value::Object(entries) => entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v),
        _ => None,
    })
}

fn text_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    field(v, key)?.as_str().filter(|s| !s.is_empty())
}

/// A number the client wrote as a number or as text.
fn num_of(v: &Value, key: &str) -> Option<i64> {
    match field(v, key)? {
        Value::String(s) => s.trim().parse().ok(),
        other => other.as_i64().or_else(|| other.as_f64().map(|f| f as i64)),
    }
}

/// A value as JSON, to read the properties a message keeps as JSON text.
fn json_of(v: &Value, depth: u32) -> serde_json::Value {
    use serde_json::Value as J;
    if depth == 0 {
        return J::Null;
    }
    match v {
        Value::Undefined | Value::Null | Value::Bytes(_) => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Int(n) => J::from(*n),
        Value::Double(d) | Value::Date(d) => {
            serde_json::Number::from_f64(*d).map_or(J::Null, J::Number)
        }
        Value::String(s) => J::String(s.clone()),
        Value::Array(items) => J::Array(items.iter().map(|i| json_of(i, depth - 1)).collect()),
        Value::Object(entries) => J::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), json_of(v, depth - 1)))
                .collect(),
        ),
    }
}

/// A property that is JSON text in a record (`files`, `emotions`) or already
/// the structure.
fn structured(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::String(s) => serde_json::from_str(s).unwrap_or(serde_json::Value::Null),
        other => other.clone(),
    }
}

/// A time as a UTC string: the ISO 8601 text of the chat service, a number of
/// milliseconds, or a date.
fn when(v: &Value) -> Option<String> {
    let ms = match v {
        Value::String(s) => {
            if let Some(date) = crate::dates::utc(s) {
                return Some(date);
            }
            s.trim().parse::<f64>().ok()?
        }
        other => other.as_f64()?,
    };
    when_ms(ms)
}

fn when_ms(ms: f64) -> Option<String> {
    if !ms.is_finite() || ms <= 0.0 || ms > 8.64e15 {
        return None;
    }
    crate::dates::text_of_millis(ms as i64)
}

/// A person as the identifier the store uses: `8:orgid:<guid>`, whether it is
/// written so, as `orgid:<guid>`, or as the address of the contact
/// (`https://notifications.skype.net/v1/users/ME/contacts/8:orgid:<guid>`).
fn mri(s: &str) -> String {
    let id = s.rsplit('/').next().unwrap_or(s).trim();
    if id.starts_with("8:") || id.starts_with("19:") || id.starts_with("48:") {
        id.to_string()
    } else {
        format!("8:{id}")
    }
}

// ---- the markup of a message ------------------------------------------------

static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<[^>]*>").unwrap());
static BREAK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<br\s*/?>|</(p|div|li|tr|h[1-6])>").unwrap());
static IMG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<img\b[^>]*>").unwrap());
static ATTR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)([\w-]+)\s*=\s*"([^"]*)""#).unwrap());
static REPLY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<blockquote\b[^>]*itemtype="[^"]*Reply"[^>]*>(.*?)</blockquote>"#).unwrap()
});
static REPLY_WHO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<strong\b[^>]*>(.*?)</strong>").unwrap());
static REPLY_PREVIEW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<(?:p|span|div)\b[^>]*itemprop="preview"[^>]*>(.*?)</(?:p|span|div)>"#)
        .unwrap()
});

/// Markup as text: line breaks where blocks end, tags gone, entities decoded.
fn plain(html: &str) -> String {
    let broken = BREAK.replace_all(html, "\n");
    let text = unescape(&TAG.replace_all(&broken, ""));
    let mut out = String::new();
    let mut blank = 0;
    for line in text.lines().map(str::trim_end) {
        if line.trim().is_empty() {
            blank += 1;
            if blank > 1 || out.is_empty() {
                continue;
            }
        } else {
            blank = 0;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.trim().chars().take(MAX_TEXT).collect()
}

fn attrs(tag: &str) -> HashMap<String, String> {
    ATTR.captures_iter(tag)
        .map(|c| (c[1].to_lowercase(), unescape(&c[2])))
        .collect()
}

/// What an HTML content says: its text, the picture it carries, the message it
/// answers.
#[derive(Debug, Default)]
pub(crate) struct Html {
    pub(crate) text: Option<String>,
    pub(crate) picture: Option<Attachment>,
    pub(crate) gif: bool,
    pub(crate) quote: Option<String>,
}

pub(crate) fn html(raw: &str) -> Html {
    let mut out = Html::default();
    // The message answered, with its author, before the answer.
    let mut body = raw.to_string();
    if let Some(c) = REPLY.captures(raw) {
        let inner = &c[1];
        let who = REPLY_WHO
            .captures(inner)
            .map(|w| plain(&w[1]))
            .filter(|w| !w.is_empty());
        let words = REPLY_PREVIEW
            .captures(inner)
            .map(|p| plain(&p[1]))
            .or_else(|| {
                let all = plain(inner);
                Some(match &who {
                    Some(w) => all
                        .strip_prefix(w.as_str())
                        .unwrap_or(&all)
                        .trim()
                        .to_string(),
                    None => all,
                })
            })
            .filter(|w| !w.is_empty());
        out.quote = quote_line(who, words);
        let whole = c.get(0).map_or(0..0, |m| m.range());
        body = format!("{}{}", &raw[..whole.start], &raw[whole.end..]);
    }
    // Emoji are pictures with their character as `alt`; any other picture is
    // the message's (named by the address it is fetched from).
    let mut without = String::new();
    let mut last = 0;
    for m in IMG.find_iter(&body) {
        without.push_str(&body[last..m.start()]);
        last = m.end();
        let a = attrs(m.as_str());
        let kind = a
            .get("itemtype")
            .map(|t| t.to_lowercase())
            .unwrap_or_default();
        if kind.ends_with("/emoji") {
            without.push_str(a.get("alt").map_or("", String::as_str));
        } else if out.picture.is_none() {
            out.gif = kind.ends_with("/giphy");
            out.picture = Some(Attachment {
                url: a.get("src").cloned().filter(|s| !s.is_empty()),
                title: a.get("alt").cloned().filter(|s| !s.is_empty()),
                ..Default::default()
            });
        }
    }
    without.push_str(&body[last..]);
    let text = plain(&without);
    out.text = (!text.is_empty()).then_some(text);
    out
}

/// The emoji of a reaction's key.
pub(crate) fn emoji(key: &str) -> String {
    match key {
        "like" => "👍",
        "heart" => "❤️",
        "laugh" => "😆",
        "surprised" => "😮",
        "sad" => "🙁",
        "angry" => "😠",
        "yes" => "👍",
        "no" => "👎",
        other => return other.to_string(),
    }
    .to_string()
}

// ---- a message --------------------------------------------------------------

/// Whether `v` is a message of the chat service.
fn is_message(v: &Value) -> bool {
    matches!(v, Value::Object(_))
        && text_of(v, "messageType").is_some()
        && (field(v, "content").is_some()
            || field(v, "originalArrivalTime").is_some()
            || field(v, "composeTime").is_some())
}

/// A message as read, with the sender's own name when it carries it.
struct Read {
    message: Message,
    name: Option<String>,
    /// The account of the database it was read from (its name says it), when
    /// it does: its own messages are this user's, whatever another
    /// account of the same folder sent.
    owner: Option<String>,
}

fn message(m: &Value, chat: &str) -> Option<Read> {
    let kind_code = text_of(m, "messageType")?.to_lowercase();
    // What the client sends to say someone is typing is no message.
    if kind_code.starts_with("control/") || kind_code == "control" {
        return None;
    }
    let sent = ["originalArrivalTime", "composeTime", "clientArrivalTime"]
        .iter()
        .find_map(|k| field(m, k).and_then(when));
    let id_text = text_of(m, "id")
        .map(String::from)
        .or_else(|| num_of(m, "id").map(|n| n.to_string()));
    let id_number = id_text.as_deref().and_then(|i| i.parse::<i64>().ok());
    let created_ms = sent
        .as_deref()
        .and_then(crate::dates::secs_of)
        .map(|s| s * 1000);
    let row = id_number.filter(|n| *n > 0).or(created_ms)?;
    let sender = text_of(m, "creator")
        .or_else(|| text_of(m, "from"))
        .map(mri);
    let name = ["fromDisplayNameInToken", "imDisplayName", "fromDisplayName"]
        .iter()
        .find_map(|k| text_of(m, k))
        .map(String::from);
    let props = field(m, "properties")
        .map(|p| json_of(p, 6))
        .unwrap_or_default();
    let prop = |key: &str| props.get(key).map(structured).unwrap_or_default();
    let content = text_of(m, "content").unwrap_or_default();

    let mut kind = MessageKind::Text;
    let mut text: Option<String> = None;
    let mut attachment: Option<Attachment> = None;
    let mut quote: Option<String> = None;
    if kind_code.starts_with("event/call") || content.contains("<partlist") {
        let from = content.find("<partlist").unwrap_or(0);
        let c = parse_content(&content[from..]);
        kind = c.kind.unwrap_or(MessageKind::Call);
        text = c.text;
    } else if kind_code.starts_with("threadactivity/") || kind_code.starts_with("event/") {
        let c = parse_content(content);
        kind = MessageKind::System;
        text = c.text.or_else(|| Some(kind_code.clone()));
    } else if content.trim_start().starts_with("<URIObject") {
        // A file or a picture of the Skype markup (a recording, a card).
        let c = parse_content(content);
        kind = c.kind.unwrap_or(MessageKind::Document);
        attachment = c.attachment;
    } else {
        let h = html(content);
        text = h.text;
        quote = h.quote;
        if let Some(p) = h.picture {
            kind = if h.gif {
                MessageKind::Gif
            } else {
                MessageKind::Image
            };
            attachment = Some(p);
        }
    }

    // The files shared: the first is the attachment, the others are named.
    if let Some(files) = prop("files").as_array() {
        let named: Vec<(String, Option<String>, Option<u64>)> = files
            .iter()
            .filter_map(|f| {
                let title = ["fileName", "title"]
                    .iter()
                    .find_map(|k| f.get(k).and_then(|t| t.as_str()))?;
                let url = ["objectUrl", "baseUrl"]
                    .iter()
                    .find_map(|k| f.get(k).and_then(|t| t.as_str()))
                    .filter(|u| !u.is_empty())
                    .map(String::from);
                let size = f
                    .get("fileInfo")
                    .and_then(|i| i.get("size"))
                    .and_then(|s| s.as_u64());
                Some((title.to_string(), url, size))
            })
            .collect();
        if let Some((title, url, size)) = named.first().cloned() {
            if attachment.is_none() {
                kind = MessageKind::Document;
                attachment = Some(Attachment {
                    title: Some(title),
                    url,
                    size,
                    ..Default::default()
                });
            }
            if named.len() > 1 {
                let more = named[1..]
                    .iter()
                    .map(|f| f.0.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                text = Some(match text {
                    Some(t) => format!("{t}\n+ {more}"),
                    None => format!("+ {more}"),
                });
            }
        }
    }
    // A post of a channel has a subject.
    if let Some(subject) = props
        .get("subject")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
    {
        text = Some(match text {
            Some(t) => format!("{subject}\n{t}"),
            None => subject.to_string(),
        });
    }
    // Deleted: the client keeps the record with the time it was.
    let deleted = props
        .get("deletetime")
        .map(|d| match d {
            serde_json::Value::String(s) => s.trim() != "" && s.trim() != "0",
            serde_json::Value::Number(n) => n.as_f64().unwrap_or(0.0) > 0.0,
            _ => false,
        })
        .unwrap_or(false);
    if deleted {
        kind = MessageKind::Deleted;
    }
    let edited = props.get("edittime").and_then(|e| match e {
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        serde_json::Value::Number(n) => n.as_f64(),
        _ => None,
    });
    let edits = edited
        .and_then(when_ms)
        .map(|d| format!("{d} UTC: edited (the earlier text is not kept)"));
    // The reactions: `emotions` is `[{key, users: [{mri, time}]}]`.
    let said: Vec<(String, String)> = prop("emotions")
        .as_array()
        .map(|list| {
            list.iter()
                .flat_map(|e| {
                    let key = e.get("key").and_then(|k| k.as_str()).unwrap_or_default();
                    e.get("users")
                        .and_then(|u| u.as_array())
                        .into_iter()
                        .flatten()
                        .filter_map(move |u| {
                            u.get("mri")
                                .and_then(|m| m.as_str())
                                .map(|m| (emoji(key), mri(m)))
                        })
                })
                .collect()
        })
        .unwrap_or_default();
    // A message with nothing to show is its kind, as the others say it.
    if text.is_none() && attachment.is_none() && kind == MessageKind::Text {
        kind = MessageKind::Other(0);
        text = Some(format!("[{kind_code}]"));
    }
    Some(Read {
        message: Message {
            chat: chat.to_string(),
            row,
            id: id_text,
            from_me: false,
            sender,
            sender_name: None,
            sent,
            kind,
            text,
            status: None,
            starred: false,
            event: None,
            attachment,
            quote,
            // The people are named when the whole store is known.
            reactions: reactions_text(&said),
            edits,
            receipts: None,
            forwarded: None,
        },
        name,
        owner: None,
    })
}

// ---- what a database holds --------------------------------------------------

#[derive(Default)]
struct Found {
    messages: Vec<Read>,
    /// (identifier of the conversation, the record).
    conversations: Vec<Chat>,
    names: HashMap<String, String>,
    contacts: Vec<Contact>,
}

fn chat_kind(id: &str, members: usize) -> ChatKind {
    if id.starts_with("48:") || (id.ends_with("@unq.gbl.spaces") && members <= 2) {
        ChatKind::Direct
    } else if id.ends_with("@thread.tacv2") {
        ChatKind::Channel
    } else {
        ChatKind::Group
    }
}

/// The people of a conversation: a list of identifiers or of objects
/// (`{id, role}`), possibly as JSON text.
fn members_of(v: &Value) -> Vec<Member> {
    let list = |j: &serde_json::Value| -> Vec<Member> {
        j.as_array()
            .into_iter()
            .flatten()
            .take(MAX_MEMBERS)
            .filter_map(|m| {
                let (id, role) = match m {
                    serde_json::Value::String(s) => (s.as_str(), ""),
                    other => (
                        ["id", "mri"]
                            .iter()
                            .find_map(|k| other.get(k).and_then(|i| i.as_str()))?,
                        other.get("role").and_then(|r| r.as_str()).unwrap_or(""),
                    ),
                };
                Some(Member {
                    id: mri(id),
                    name: None,
                    admin: role.eq_ignore_ascii_case("admin"),
                    active: true,
                })
            })
            .collect()
    };
    let direct = field(v, "members").map(|m| structured(&json_of(m, 5)));
    let in_props = field(v, "threadProperties")
        .and_then(|t| field(t, "members"))
        .map(|m| structured(&json_of(m, 5)));
    direct
        .map(|d| list(&d))
        .filter(|l| !l.is_empty())
        .or_else(|| in_props.map(|p| list(&p)))
        .unwrap_or_default()
}

fn conversation(v: &Value) -> Option<Chat> {
    let id = text_of(v, "id")?;
    if !(id.starts_with("19:") || id.starts_with("48:")) {
        return None;
    }
    let props = field(v, "threadProperties");
    let topic = props
        .and_then(|p| text_of(p, "topic"))
        .or_else(|| text_of(v, "topic"))
        .or_else(|| text_of(v, "title"))
        .map(String::from);
    let members = members_of(v);
    let mut chat = Chat::new(id.to_string(), chat_kind(id, members.len()), topic);
    chat.members = members;
    chat.created = props.and_then(|p| field(p, "createdAt")).and_then(when);
    chat.creator = props.and_then(|p| text_of(p, "creator")).map(mri);
    chat.last_message = field(v, "lastMessage")
        .and_then(|m| {
            ["originalArrivalTime", "composeTime"]
                .iter()
                .find_map(|k| field(m, k))
        })
        .and_then(when);
    Some(chat)
}

fn profile(v: &Value, found: &mut Found) {
    let Some(id) = text_of(v, "mri") else {
        return;
    };
    let name = ["displayName", "name", "fullName"]
        .iter()
        .find_map(|k| text_of(v, k))
        .map(String::from)
        .or_else(|| {
            let full = format!(
                "{} {}",
                text_of(v, "givenName").unwrap_or_default(),
                text_of(v, "surname").unwrap_or_default()
            );
            (!full.trim().is_empty()).then(|| full.trim().to_string())
        });
    let id = mri(id);
    if let Some(n) = &name {
        found.names.entry(id.clone()).or_insert_with(|| n.clone());
    }
    found.contacts.push(Contact {
        id,
        name,
        address_book: true,
        ..Default::default()
    });
}

/// Walks `v` for what it holds; `chat` is the conversation of the record
/// around it.
fn scan(v: &Value, chat: Option<&str>, depth: u32, found: &mut Found) {
    if depth == 0 {
        return;
    }
    match v {
        Value::Object(entries) => {
            if is_message(v) {
                if found.messages.len() < MAX_MESSAGES {
                    if let Some(chat) = text_of(v, "conversationId").or(chat) {
                        if let Some(r) = message(v, chat) {
                            found.messages.push(r);
                        }
                    }
                }
                return;
            }
            if let Some(c) = conversation(v) {
                found.conversations.push(c);
            } else if text_of(v, "mri").is_some() {
                profile(v, found);
            }
            let here = text_of(v, "conversationId").or(chat);
            for (_, child) in entries {
                scan(child, here, depth - 1, found);
            }
        }
        Value::Array(items) => {
            for child in items {
                scan(child, chat, depth - 1, found);
            }
        }
        _ => {}
    }
}

/// The user a database name tells (`Teams:replychain-manager:react-web-client:
/// <guid>:…`): `8:orgid:<guid>`.
fn user_of(database: &str) -> Option<String> {
    static GUID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").unwrap()
    });
    GUID.find(database)
        .map(|g| format!("8:orgid:{}", g.as_str().to_lowercase()))
}

/// Teams' IndexedDB: an account for each user a database is named after
/// (several people signed in on one installation), else one for the folder;
/// nothing when the folder holds no Teams database. What no user's database
/// holds goes to the folder's account (the user who sent most). A message's
/// row is unique across the folder's accounts: a mark holds it by file and
/// row.
pub fn read(idb: &IndexedDb) -> Vec<Store> {
    let all = idb.database_names();
    let teams: Vec<&str> = all
        .iter()
        .copied()
        .filter(|n| n.to_lowercase().contains("teams"))
        .collect();
    // What each user's databases hold; `None`: those no user names.
    let mut groups: Vec<(Option<String>, Found)> = Vec::new();
    for database in &teams {
        let owner = user_of(database);
        let at = match groups.iter().position(|(o, _)| *o == owner) {
            Some(at) => at,
            None => {
                groups.push((owner.clone(), Found::default()));
                groups.len() - 1
            }
        };
        let found = &mut groups[at].1;
        let first = found.messages.len();
        for store in idb.store_names(database) {
            let (values, _) = idb.store(database, store);
            for v in &values {
                scan(v, None, MAX_DEPTH, found);
            }
        }
        for r in &mut found.messages[first..] {
            r.owner.clone_from(&owner);
        }
    }
    let sent_by = |u: &str| {
        groups
            .iter()
            .flat_map(|(_, f)| &f.messages)
            .filter(|r| r.message.sender.as_deref() == Some(u))
            .count()
    };
    let users: Vec<String> = groups.iter().filter_map(|(o, _)| o.clone()).collect();
    let me = users.iter().max_by_key(|u| sent_by(u)).cloned();
    if me.is_some() {
        if let Some(at) = groups.iter().position(|(o, _)| o.is_none()) {
            let (_, loose) = groups.remove(at);
            if let Some((_, f)) = groups.iter_mut().find(|(o, _)| *o == me) {
                f.messages.extend(loose.messages);
                f.conversations.extend(loose.conversations);
                f.names.extend(loose.names);
                f.contacts.extend(loose.contacts);
            }
        }
    }
    groups.retain(|(_, f)| {
        !(f.messages.is_empty() && f.conversations.is_empty() && f.contacts.is_empty())
    });
    groups.sort_by(|a, b| a.0.cmp(&b.0));

    // Names: the profiles', then what each message says of its sender -- the
    // folder's, to name anyone in any of its accounts.
    let mut names: HashMap<String, String> = HashMap::new();
    for (_, f) in &groups {
        names.extend(f.names.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    for r in groups.iter().flat_map(|(_, f)| &f.messages) {
        if let (Some(s), Some(n)) = (&r.message.sender, &r.name) {
            names.entry(s.clone()).or_insert_with(|| n.clone());
        }
    }
    let mut rows: HashSet<i64> = HashSet::new();
    groups
        .into_iter()
        .map(|(owner, found)| account_store(found, owner, &names, &mut rows))
        .collect()
}

/// The account of `owner` (the folder's when `None`) from what its databases
/// hold; `rows`: the rows the folder's other accounts already took.
fn account_store(
    mut found: Found,
    me: Option<String>,
    names: &HashMap<String, String>,
    rows: &mut HashSet<i64>,
) -> Store {
    // The people this account saw: its profiles and its messages' senders.
    let mut own_names = std::mem::take(&mut found.names);
    for r in &found.messages {
        if let Some(s) = &r.message.sender {
            if let Some(n) = names.get(s) {
                own_names.entry(s.clone()).or_insert_with(|| n.clone());
            }
        }
    }

    // One message once, in a stable order: the rows (the identity a message is
    // kept by) must come out the same at every run.
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut reads = std::mem::take(&mut found.messages);
    reads.sort_by(|a, b| (a.message.row, &a.message.chat).cmp(&(b.message.row, &b.message.chat)));
    let mut messages: Vec<Message> = Vec::new();
    for r in reads {
        let mut m = r.message;
        let key = (
            m.chat.clone(),
            m.id.clone().unwrap_or_else(|| m.row.to_string()),
        );
        if !seen.insert(key) {
            continue;
        }
        // Two chats may have a message with the same number: the next free
        // one, wrapping (never stuck at `i64::MAX`, nothing to loop on).
        while !rows.insert(m.row) {
            m.row = m.row.wrapping_add(1);
        }
        // Sent by the account of the database it is in -- several accounts
        // in one folder each have their own; else the folder's account.
        let mine = r.owner.as_ref().or(me.as_ref());
        m.from_me = mine.is_some() && m.sender.as_ref() == mine;
        if m.from_me {
            m.sender = None;
        } else {
            m.sender_name = m.sender.as_ref().and_then(|s| names.get(s).cloned());
        }
        if let Some(r) = m.reactions.take() {
            // `👍 8:orgid:…` -> the names the store knows.
            m.reactions = Some(
                names
                    .iter()
                    .fold(r, |text, (id, name)| text.replace(id.as_str(), name)),
            );
        }
        messages.push(m);
    }

    // The conversations: the records, then those only messages point to.
    let mut chats: Vec<Chat> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    for c in std::mem::take(&mut found.conversations) {
        match by_key.get(&c.key) {
            Some(&i) => {
                let have = &mut chats[i];
                if have.name.is_none() {
                    have.name = c.name;
                }
                if have.members.is_empty() {
                    have.members = c.members;
                }
                have.created = have.created.take().or(c.created);
                have.creator = have.creator.take().or(c.creator);
                have.last_message = have.last_message.take().max(c.last_message);
            }
            None => {
                by_key.insert(c.key.clone(), chats.len());
                chats.push(c);
            }
        }
    }
    for m in &messages {
        if !by_key.contains_key(&m.chat) {
            by_key.insert(m.chat.clone(), chats.len());
            chats.push(Chat::new(m.chat.clone(), chat_kind(&m.chat, 0), None));
        }
        let chat = &mut chats[by_key[&m.chat]];
        if chat.last_message.as_ref() < m.sent.as_ref() {
            chat.last_message = m.sent.clone();
        }
    }
    for chat in &mut chats {
        for member in &mut chat.members {
            member.name = names.get(&member.id).cloned();
        }
        // A conversation of two has no topic: it is named after the other one.
        if chat.name.is_none() && chat.kind == ChatKind::Direct {
            chat.name = messages
                .iter()
                .filter(|m| m.chat == chat.key && !m.from_me)
                .find_map(|m| m.sender_name.clone().or_else(|| m.sender.clone()));
        }
    }

    let mut contacts = std::mem::take(&mut found.contacts);
    let known: HashSet<&str> = contacts.iter().map(|c| c.id.as_str()).collect();
    let extra: Vec<Contact> = own_names
        .iter()
        .filter(|(id, _)| !known.contains(id.as_str()))
        .map(|(id, name)| Contact {
            id: id.clone(),
            name: Some(name.clone()),
            ..Default::default()
        })
        .collect();
    contacts.extend(extra);
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    contacts.dedup_by(|a, b| a.id == b.id);

    let mut facts = Vec::new();
    if let Some(me) = &me {
        facts.push(Fact {
            key: "username".into(),
            value: me.clone(),
        });
    }
    Store {
        account: Account {
            app: APP,
            id: me.clone(),
            name: me.as_ref().and_then(|m| names.get(m).cloned()),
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
