//! Kik on Android (`kik.android`): `…/databases/<account uuid>.kikDatabase.db`, a plain SQLite store.
//!
//! - `messagesTable`: `_id` (an `INTEGER PRIMARY KEY`, stored NULL: read as the rowid), `body`,
//!   `partner_jid` (the conversation: a person's, or a group's), `was_me` (1 sent), `uid` (the message's
//!   own identifier), `timestamp` (milliseconds since 1970 UTC), `sys_msg` / `stat_msg` (notices),
//!   `content_id` + `app_id` (an attachment: `com.kik.ext.gallery` a picture);
//! - `KIKContentTable`: what each content says of itself, one `content_name` / `content_string` row per
//!   property -- `file-name`, `file-size`, `file-url` (the server's, signed), `int-file-url-local` (the
//!   phone's path of the file the application staged);
//! - `KIKcontactsTable`: `jid`, `display_name`, `user_name`, `is_group`;
//! - `KikFriendAttributionTableName` (`body`): how a conversation began (`You started chatting with …`):
//!   the message that carries its `_id` in `friend_attr_id` has no words of its own, this is its notice.
//!
//! The account is not in the store: `shared_prefs/<uuid>.KikPreferences.xml` holds it
//! (`CredentialData.jid`, `user_profile_username`). A message the user deleted is gone from the table: the
//! rows SQLite left in the file are read too, as `Deleted` messages.

use std::collections::{HashMap, HashSet};

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{deleted_rows, int, text, text_of, Row};
use crate::sqlite::Database;

pub const APP: &str = "kik";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Kik's message store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.contains("/kik.android/databases/") && lower.ends_with(".kikdatabase.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The account's preferences file for the store at `path`: `<app>/shared_prefs/<uuid>.KikPreferences.xml`.
pub fn preferences_path(path: &str) -> Option<String> {
    let app = app_folder(path)?;
    let name = path.rsplit('/').next()?.strip_suffix(".kikDatabase.db")?;
    Some(format!("{app}/shared_prefs/{name}.KikPreferences.xml"))
}

/// The account `(jid, user name)` the preferences file says.
pub fn owner_of(prefs: &str) -> (Option<String>, Option<String>) {
    let value = |name: &str| {
        let at = prefs.find(&format!("name=\"{name}\""))?;
        let rest = &prefs[at..];
        let from = rest.find('>')? + 1;
        let to = rest[from..].find('<')?;
        Some(rest[from..from + to].trim().to_string()).filter(|v| !v.is_empty())
    };
    (
        value("CredentialData.jid")
            // `chloe_abc@talk.kik.com/null`: the resource after the slash is not part of it.
            .map(|j| j.split('/').next().unwrap_or_default().to_string()),
        value("user_profile_username"),
    )
}

/// The conversations and messages of `db`. `owner` is the account's `(jid, user name)`
/// ([`owner_of`]); `files` are the paths of the application's staged files that exist (a picture is
/// `files/staging/…/<content id>.<ext>`, or `cache/<account>/chatPicsBig/<content id>.<ext>` in an older version).
pub fn read(db: &Database, owner: (Option<String>, Option<String>), files: &[String]) -> Store {
    let by_name: HashMap<String, &String> = files
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_lowercase(), p)))
        .collect();
    let contacts_rows = super::store_rows(db, "KIKcontactsTable", Some("_id"));
    let names: HashMap<String, String> = contacts_rows
        .iter()
        .filter_map(|r| {
            let jid = text(r, "jid")?;
            let n = text(r, "display_name")
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .or_else(|| text(r, "user_name"))?;
            Some((jid, n))
        })
        .collect();
    // What each content says of itself.
    let mut content: HashMap<String, HashMap<String, String>> = HashMap::new();
    for r in super::store_rows(db, "KIKContentTable", Some("_id")) {
        if let (Some(id), Some(name), Some(v)) = (
            text(&r, "content_id"),
            text(&r, "content_name"),
            text(&r, "content_string"),
        ) {
            content.entry(id).or_default().insert(name, v);
        }
    }

    // How a conversation began: the notice a message with no words of its own stands for.
    let attributions: HashMap<i64, String> =
        super::store_rows(db, "KikFriendAttributionTableName", Some("_id"))
            .into_iter()
            .filter_map(|r| Some((int(&r, "_id")?, text(&r, "body").filter(|b| !b.is_empty())?)))
            .collect();
    // Live messages first, then what was deleted and left in the file.
    let live = super::store_rows(db, "messagesTable", Some("_id"));
    let live_keys: HashSet<String> = live.iter().filter_map(|r| text(r, "uid")).collect();
    let mut seen: HashSet<String> = HashSet::new();
    let carved: Vec<Row> = deleted_rows(db, "messagesTable", Some("_id"), super::MAX_STORE_ROWS)
        .into_iter()
        .map(|(r, _)| r)
        // An earlier version of a live message, or a second copy: not a deleted message.
        .filter(|r| text(r, "uid").is_some_and(|u| !live_keys.contains(&u) && seen.insert(u)))
        .collect();

    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    let (mut contents, mut linked) = (0usize, 0usize);
    for (n, (r, is_carved)) in live
        .iter()
        .map(|r| (r, false))
        .chain(carved.iter().map(|r| (r, true)))
        .enumerate()
    {
        let Some(partner) = text(r, "partner_jid") else {
            continue;
        };
        let row = match (int(r, "_id"), is_carved) {
            (Some(id), _) if id > 0 => id,
            // A carved cell that lost its key: one made from its place, below zero.
            (_, true) => -(n as i64) - 1,
            _ => continue,
        };
        if !at.contains_key(&partner) {
            at.insert(partner.clone(), chats.len());
            let group = partner.contains("@groups.")
                || contacts_rows.iter().any(|c| {
                    text(c, "jid").as_deref() == Some(&partner) && int(c, "is_group") == Some(1)
                });
            chats.push(Chat::new(
                partner.clone(),
                if group {
                    ChatKind::Group
                } else {
                    ChatKind::Direct
                },
                names.get(&partner).cloned(),
            ));
        }
        let from_me = int(r, "was_me") == Some(1);
        let notice = text(r, "sys_msg")
            .or_else(|| text(r, "stat_msg"))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                int(r, "friend_attr_id")
                    .and_then(|id| attributions.get(&id))
                    .cloned()
            });
        let sender = (!from_me)
            .then(|| text(r, "stat_user_jid").filter(|j| !j.is_empty()))
            .flatten()
            .or_else(|| (!from_me).then(|| partner.clone()));
        let mut m = Message {
            chat: partner.clone(),
            row,
            id: text(r, "uid"),
            from_me,
            sender_name: sender.as_ref().and_then(|j| names.get(j).cloned()),
            sender,
            sent: super::utc_millis(int(r, "timestamp").filter(|t| *t > 0)),
            kind: MessageKind::Text,
            text: text_of(r.get("body"), MAX_TEXT),
            status: int(r, "read_state"),
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if m.text.is_none() {
            if let Some(n) = notice {
                m.kind = MessageKind::System;
                m.text = Some(n);
            }
        }
        if let Some(id) =
            text(r, "content_id").filter(|c| !c.is_empty() && !c.contains(['/', '\\']))
        {
            contents += 1;
            let props = content.get(&id);
            let get = |k: &str| props.and_then(|p| p.get(k)).cloned();
            m.kind = if text(r, "app_id").as_deref() == Some("com.kik.ext.gallery")
                || get("layout").as_deref() == Some("photo")
            {
                MessageKind::Image
            } else {
                MessageKind::Document
            };
            // The file the application staged, when it is in the volume: found by its name, which is the
            // content's identifier.
            let file = ["jpg", "jpeg", "png", "gif", "mp4"]
                .iter()
                .find_map(|e| by_name.get(&format!("{id}.{e}")).map(|p| (*p).clone()));
            if file.is_some() {
                linked += 1;
            }
            m.attachment = Some(Attachment {
                path: file,
                title: get("file-name"),
                size: get("file-size").and_then(|s| s.parse().ok()),
                url: get("file-url"),
                ..Default::default()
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
    let (jid, username) = owner;
    let mut facts = Vec::new();
    if let Some(u) = &username {
        facts.push(Fact {
            key: "username".into(),
            value: u.clone(),
        });
    }
    if contents > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{linked} of {contents} with a file the application staged"),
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
    let mut contacts: Vec<Contact> = contacts_rows
        .iter()
        .filter_map(|r| {
            let id = text(r, "jid")?;
            (Some(&id) != jid.as_ref() && !id.starts_with('@')).then(|| Contact {
                name: names.get(&id).cloned(),
                push_name: text(r, "user_name"),
                address_book: int(r, "in_roster") == Some(1),
                id,
                ..Default::default()
            })
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            id: jid,
            name: username,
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
