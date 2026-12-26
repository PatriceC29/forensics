//! What the application's web client keeps in its IndexedDB
//! (`LocalCache/EBWebView/Default/IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb`,
//! [`crate::indexeddb`]) and the encrypted stores do not: the groups' names and
//! members, the address book, the conversations and, for each message, who
//! sent it, when, what kind it is and the description of its file -- its text
//! is encrypted there (`msgRowOpaqueData`, under a key whose salt the
//! application only receives from the server), and read from the message
//! index instead.

use std::collections::HashMap;

use super::when;
use crate::indexeddb::{IndexedDb, Value};
use crate::messenger::{
    reactions_text, Attachment, Chat, ChatKind, Contact, Member, Message, MessageKind,
};

const MODEL: &str = "model-storage";
/// Reactions and receipts kept per message.
const MAX_PER_MESSAGE: usize = 1000;

/// A person or number the client knows.
#[derive(Default, Clone)]
pub(super) struct Person {
    pub id: String,
    pub name: Option<String>,
    pub push_name: Option<String>,
    pub phone: Option<String>,
    pub lid: Option<String>,
    pub address_book: bool,
}

/// A group, with the people in it.
pub(super) struct Group {
    pub subject: Option<String>,
    pub created: Option<String>,
    pub owner: Option<String>,
    pub members: Vec<(String, bool, bool)>,
}

pub(super) struct Web {
    /// The account's own identifiers: its number's (`…@c.us`), its LID.
    pub own: Vec<String>,
    pub people: Vec<Person>,
    /// A person by every identifier (number's or LID).
    pub by_id: HashMap<String, usize>,
    pub groups: HashMap<String, Group>,
    pub chats: Vec<WebChat>,
    pub messages: Vec<Message>,
    /// The hashes of a message's file (its content's, its encrypted form's),
    /// by the message's row.
    pub hashes: HashMap<i64, Vec<String>>,
    /// The `mediaKey` of a message's file (32 bytes), by the message's row.
    pub media_keys: HashMap<i64, Vec<u8>>,
    /// The edits of messages, in the order the client keeps them.
    pub edits: Vec<Edit>,
    /// The messages that answer another.
    pub replies: Vec<Reply>,
    /// The account's own name.
    pub me: Option<String>,
}

/// A message that answers another of its conversation.
pub(super) struct Reply {
    pub row: i64,
    pub chat: String,
    /// The stanza id of the message it answers.
    pub target: String,
}

/// A message edited: its own record (the new text is in the index, when it is),
/// and the stanza id of the message it changes.
pub(super) struct Edit {
    pub row: i64,
    pub from_me: bool,
    pub chat: String,
    pub target: String,
    /// The direction of the message it changes (its key's first word).
    pub target_from_me: bool,
    pub sent: Option<String>,
}

pub(super) struct WebChat {
    pub id: String,
    pub name: Option<String>,
    pub archived: bool,
    pub unread: u32,
    pub last: Option<String>,
}

fn user_value(db: &IndexedDb, key: &str) -> Option<String> {
    let (values, _) = db.store("wawc", "user");
    values.iter().find_map(|v| {
        (v.str_of("key") == Some(key))
            .then(|| v.str_of("value").map(|t| t.trim_matches('"').to_string()))
            .flatten()
    })
}

/// `33600000001:81@c.us` -> `33600000001@c.us` (the device number dropped).
fn without_device(jid: &str) -> String {
    match jid.split_once('@') {
        Some((user, server)) => format!("{}@{server}", user.split(':').next().unwrap_or(user)),
        None => jid.to_string(),
    }
}

/// A serialized JID: text, or an object that holds it (`_serialized`).
fn jid_of(v: Option<&Value>) -> Option<String> {
    let v = v?;
    v.as_str()
        .or_else(|| v.str_of("_serialized"))
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn kind_of(m: &Value) -> MessageKind {
    let subtype = m.str_of("subtype");
    match m.str_of("type").unwrap_or_default() {
        "chat" if subtype == Some("url") => MessageKind::Link,
        "chat" | "poll_creation" | "interactive" | "template" => MessageKind::Text,
        "image" => MessageKind::Image,
        "video" => {
            if m.get("isGif").and_then(Value::as_bool) == Some(true) {
                MessageKind::Gif
            } else {
                MessageKind::Video
            }
        }
        "ptt" | "audio" => MessageKind::Audio,
        "document" => MessageKind::Document,
        "sticker" => MessageKind::Sticker,
        "location" | "live_location" => MessageKind::Location,
        "vcard" | "multi_vcard" => MessageKind::Contact,
        "revoked" => MessageKind::Deleted,
        "call_log" => MessageKind::Call,
        "gp2"
        | "notification"
        | "notification_template"
        | "e2e_notification"
        | "message_history_notice"
        | "protocol"
        | "pinned_message" => MessageKind::System,
        _ => MessageKind::Other(0),
    }
}

/// The extension of a media type the application names (`image/jpeg`).
fn extension_of(mime: &str) -> &'static str {
    match mime.split(';').next().unwrap_or_default().trim() {
        "image/jpeg" => ".jpg",
        "image/png" => ".png",
        "image/webp" => ".webp",
        "image/gif" => ".gif",
        "video/mp4" => ".mp4",
        "video/3gpp" => ".3gp",
        "audio/ogg" => ".ogg",
        "audio/mpeg" => ".mp3",
        "audio/mp4" | "audio/aac" => ".m4a",
        "application/pdf" => ".pdf",
        _ => "",
    }
}

fn attachment_of(m: &Value, kind: MessageKind, stanza: &str) -> Option<Attachment> {
    if !matches!(
        kind,
        MessageKind::Image
            | MessageKind::Video
            | MessageKind::Gif
            | MessageKind::Audio
            | MessageKind::Document
            | MessageKind::Sticker
    ) {
        return None;
    }
    // The duration is written as text (`"95"`).
    let duration = m.get("duration").and_then(|d| {
        d.as_i64()
            .or_else(|| d.as_str().and_then(|s| s.trim().parse().ok()))
    });
    Some(Attachment {
        // The file's own name, else one made of the message's (the application
        // keeps none for a picture), with the extension its type gives.
        title: m.str_of("filename").map(String::from).or_else(|| {
            let mime = m.str_of("mimetype")?;
            Some(format!(
                "{}-{stanza}{}",
                m.str_of("type").unwrap_or("media"),
                extension_of(mime)
            ))
        }),
        url: m.str_of("directPath").map(String::from),
        size: m
            .get("size")
            .and_then(Value::as_f64)
            .filter(|s| *s > 0.0)
            .map(|s| s as u64),
        duration_s: duration.filter(|d| *d > 0).map(|d| d as u64),
        ..Default::default()
    })
}

/// The parts of a message's key: `false_<chat>_<stanza>[_<author>]`.
fn split_key(id: &str) -> Option<(bool, &str, &str, Option<&str>)> {
    let mut parts = id.splitn(4, '_');
    let from_me = match parts.next()? {
        "true" => true,
        "false" => false,
        _ => return None,
    };
    Some((from_me, parts.next()?, parts.next()?, parts.next()))
}

pub(super) fn read(db: &IndexedDb) -> Web {
    let mut own = Vec::new();
    for key in ["last-wid-md", "WALid"] {
        if let Some(jid) = user_value(db, key) {
            own.push(without_device(&jid));
        }
    }

    // The address book, by every identifier.
    let mut people: Vec<Person> = Vec::new();
    let mut by_id: HashMap<String, usize> = HashMap::new();
    let (contacts, _) = db.store(MODEL, "contact");
    for c in &contacts {
        let Some(id) = c.str_of("id") else {
            continue;
        };
        let phone = c.str_of("phoneNumber").map(String::from);
        let (lid, number) = if id.ends_with("@lid") {
            (Some(id.to_string()), phone.clone())
        } else {
            (None, Some(id.to_string()))
        };
        let index = people.len();
        people.push(Person {
            id: number.clone().unwrap_or_else(|| id.to_string()),
            name: c
                .str_of("name")
                .or_else(|| c.str_of("shortName"))
                .map(String::from),
            push_name: c.str_of("pushname").map(String::from),
            phone: number
                .as_deref()
                .and_then(|n| n.strip_suffix("@c.us"))
                .map(|n| format!("+{n}")),
            lid: lid.clone(),
            address_book: c.get("isAddressBookContact").and_then(Value::as_i64) == Some(1),
        });
        by_id.insert(id.to_string(), index);
        if let Some(p) = phone {
            by_id.insert(p, index);
        }
        if let Some(l) = lid {
            by_id.insert(l, index);
        }
    }

    // Groups: subject, creation, owner, members.
    let mut groups: HashMap<String, Group> = HashMap::new();
    let (metadata, _) = db.store(MODEL, "group-metadata");
    for g in &metadata {
        let Some(id) = g.str_of("id") else {
            continue;
        };
        groups.insert(
            id.to_string(),
            Group {
                subject: g.str_of("subject").map(String::from),
                created: g
                    .get("creation")
                    .and_then(Value::as_f64)
                    .and_then(|t| when(Some(t as i64))),
                owner: g.str_of("owner").map(String::from),
                members: Vec::new(),
            },
        );
    }
    let (participants, _) = db.store(MODEL, "participant");
    for p in &participants {
        let Some(group) = p.str_of("groupId").and_then(|id| groups.get_mut(id)) else {
            continue;
        };
        let jids = |key: &str| -> Vec<String> {
            p.get(key)
                .map(|v| {
                    v.items()
                        .into_iter()
                        .filter_map(|j| jid_of(Some(j)))
                        .collect()
                })
                .unwrap_or_default()
        };
        let admins: Vec<String> = [jids("admins"), jids("superAdmins")].concat();
        for jid in jids("participants") {
            let admin = admins.contains(&jid);
            group.members.push((jid, admin, true));
        }
        for jid in jids("pastParticipants") {
            group.members.push((jid, false, false));
        }
    }

    // Conversations.
    let (chat_rows, _) = db.store(MODEL, "chat");
    let chats = chat_rows
        .iter()
        .filter_map(|c| {
            Some(WebChat {
                id: c.str_of("id")?.to_string(),
                name: c.str_of("name").map(String::from),
                archived: c.get("archive").and_then(Value::as_bool) == Some(true),
                unread: c
                    .get("unreadCount")
                    .and_then(Value::as_i64)
                    .filter(|n| *n > 0)
                    .map_or(0, |n| n as u32),
                last: c
                    .get("t")
                    .and_then(Value::as_f64)
                    .and_then(|t| when(Some(t as i64))),
            })
        })
        .collect();

    // Reactions and receipts, by the key of the message they belong to.
    let name_of = |jid: &str| -> String {
        by_id
            .get(jid)
            .and_then(|i| {
                let p = &people[*i];
                p.name.clone().or_else(|| p.push_name.clone())
            })
            .unwrap_or_else(|| jid.to_string())
    };
    let mut reacted: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let (reaction_rows, _) = db.store(MODEL, "reactions");
    let mut ordered: Vec<&Value> = reaction_rows.iter().collect();
    ordered.sort_by(|a, b| {
        let t = |v: &Value| v.get("timestamp").and_then(Value::as_f64).unwrap_or(0.0);
        t(a).total_cmp(&t(b))
    });
    for r in ordered {
        let (Some(parent), Some(text)) = (r.str_of("parentMsgKey"), r.str_of("reactionText"))
        else {
            continue;
        };
        let who = r.str_of("senderUserJid").map_or_else(String::new, &name_of);
        let list = reacted.entry(parent.to_string()).or_default();
        if list.len() < MAX_PER_MESSAGE {
            list.push((text.to_string(), who));
        }
    }
    let mut receipted: HashMap<String, Vec<(f64, String)>> = HashMap::new();
    let (info_rows, _) = db.store(MODEL, "message-info");
    for r in &info_rows {
        let (Some(key), Some(who)) = (r.str_of("msgKey"), r.str_of("receiverUserJid")) else {
            continue;
        };
        let time = |k: &str| r.get(k).and_then(Value::as_f64).filter(|t| *t > 0.0);
        let (state, at) = if let Some(t) = time("read") {
            ("Read", t)
        } else if let Some(t) = time("played") {
            ("Played", t)
        } else if let Some(t) = time("delivery") {
            ("Delivered", t)
        } else {
            continue;
        };
        let Some(date) = when(Some(at as i64)) else {
            continue;
        };
        let list = receipted.entry(key.to_string()).or_default();
        if list.len() < MAX_PER_MESSAGE {
            list.push((at, format!("{}: {state} {date} UTC", name_of(who))));
        }
    }

    // Messages.
    let (rows, _) = db.store(MODEL, "message");
    let mut messages = Vec::with_capacity(rows.len());
    let mut hashes: HashMap<i64, Vec<String>> = HashMap::new();
    let mut media_keys: HashMap<i64, Vec<u8>> = HashMap::new();
    let mut edits: Vec<Edit> = Vec::new();
    let mut replies: Vec<Reply> = Vec::new();
    for m in &rows {
        let (Some(id), Some(row)) = (
            m.str_of("id"),
            m.get("rowId").and_then(Value::as_i64).filter(|r| *r > 0),
        ) else {
            continue;
        };
        let Some((from_me, chat, stanza, key_author)) = split_key(id) else {
            continue;
        };
        // An edit is no message of its own: a note on the message it changes.
        if m.str_of("type") == Some("message_edit_encrypted") {
            if let Some(target) = m.str_of("protocolMessageKey").and_then(split_key) {
                edits.push(Edit {
                    row,
                    from_me,
                    chat: chat.to_string(),
                    target: target.2.to_string(),
                    target_from_me: target.0,
                    sent: m
                        .get("t")
                        .and_then(Value::as_f64)
                        .and_then(|t| when(Some(t as i64))),
                });
            }
            continue;
        }
        let kind = kind_of(m);
        let sender = if from_me {
            None
        } else {
            jid_of(m.get("author"))
                .or_else(|| key_author.map(String::from))
                .or_else(|| jid_of(m.get("from")))
        };
        let type_text = m.str_of("type").unwrap_or_default();
        let words =
            (kind == MessageKind::System || matches!(kind, MessageKind::Other(_))).then(|| match m
                .str_of("subtype")
            {
                Some(s) => format!("{type_text}: {s}"),
                None => type_text.to_string(),
            });
        let file_hashes: Vec<String> = ["filehash", "encFilehash"]
            .iter()
            .filter_map(|k| m.str_of(k).map(String::from))
            .collect();
        if !file_hashes.is_empty() {
            hashes.insert(row, file_hashes);
        }
        if let Some(key) = m.str_of("mediaKey").and_then(|k| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.decode(k).ok()
        }) {
            if key.len() == 32 {
                media_keys.insert(row, key);
            }
        }
        if let Some(target) = m.str_of("quotedStanzaID") {
            replies.push(Reply {
                row,
                chat: chat.to_string(),
                target: target.to_string(),
            });
        }
        messages.push(Message {
            chat: chat.to_string(),
            row,
            id: Some(stanza.to_string()),
            from_me,
            sender_name: sender
                .as_deref()
                .map(&name_of)
                .filter(|n| Some(n.as_str()) != sender.as_deref()),
            sender,
            sent: m
                .get("t")
                .and_then(Value::as_f64)
                .and_then(|t| when(Some(t as i64))),
            kind,
            text: words,
            status: m.get("ack").and_then(Value::as_i64),
            starred: m.get("isStarred").and_then(Value::as_bool) == Some(true),
            event: None,
            attachment: attachment_of(m, kind, stanza),
            quote: None,
            reactions: reacted.get(id).and_then(|r| reactions_text(r)),
            edits: None,
            receipts: receipted.get(id).map(|r| {
                let mut r = r.clone();
                r.sort_by(|a, b| a.0.total_cmp(&b.0));
                r.into_iter().map(|(_, l)| l).collect::<Vec<_>>().join("\n")
            }),
            // `isForwarded`, with its score (`forwardingScore`: 1 when it is absent).
            forwarded: (m.get("isForwarded").and_then(Value::as_bool) == Some(true)).then(|| {
                m.get("forwardingScore")
                    .and_then(Value::as_i64)
                    .filter(|n| *n > 0)
                    .unwrap_or(1)
            }),
        });
    }
    // Who the account is, by name: the replies say who said what is answered
    // (resolved with the texts, once the index has joined them).
    let me = own.iter().find_map(|j| {
        let p = &people[*by_id.get(j)?];
        p.name.clone().or_else(|| p.push_name.clone())
    });

    Web {
        own,
        people,
        by_id,
        groups,
        chats,
        messages,
        hashes,
        media_keys,
        edits,
        replies,
        me,
    }
}

impl Web {
    /// The name of a person or number, when the client has one.
    pub(super) fn name_of(&self, jid: &str) -> Option<String> {
        let p = &self.people[*self.by_id.get(jid)?];
        p.name.clone().or_else(|| p.push_name.clone())
    }

    /// A conversation as the store shows it: a group by its subject and
    /// members, a person by their name.
    pub(super) fn chat(&self, key: &str) -> Chat {
        let group = self.groups.get(key);
        let kind = if key == "status@broadcast" {
            ChatKind::Status
        } else if key.ends_with("@g.us") {
            ChatKind::Group
        } else if key.ends_with("@broadcast") {
            ChatKind::Broadcast
        } else {
            ChatKind::Direct
        };
        let web = self.chats.iter().find(|c| c.id == key);
        let name = group
            .and_then(|g| g.subject.clone())
            .or_else(|| web.and_then(|c| c.name.clone()))
            .or_else(|| {
                (kind == ChatKind::Direct)
                    .then(|| self.name_of(key))
                    .flatten()
            });
        let mut chat = Chat::new(key.to_string(), kind, name);
        if let Some(w) = web {
            chat.archived = w.archived;
            chat.unread = w.unread;
            chat.last_message = w.last.clone();
        }
        if let Some(g) = group {
            chat.created = g.created.clone();
            chat.creator = g
                .owner
                .as_deref()
                .map(|o| self.name_of(o).unwrap_or_else(|| o.to_string()));
            chat.members = g
                .members
                .iter()
                .map(|(jid, admin, active)| Member {
                    id: jid.clone(),
                    name: self.name_of(jid),
                    admin: *admin,
                    active: *active,
                })
                .collect();
        }
        chat
    }

    /// The address book as the store lists it.
    pub(super) fn contacts(&self) -> Vec<Contact> {
        self.people
            .iter()
            .map(|p| Contact {
                id: p.id.clone(),
                name: p.name.clone(),
                push_name: p.push_name.clone(),
                phone: p.phone.clone(),
                lid: p.lid.clone(),
                address_book: p.address_book,
                ..Default::default()
            })
            .collect()
    }
}
