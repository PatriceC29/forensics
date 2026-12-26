//! Facebook Messenger on iOS: the "msys" mailbox the application (and the
//! Facebook application, which carries a copy) keeps in a SQLite store.
//!
//! - `<Messenger group>/lightspeed-userDatabases/<account>.db` and
//!   `<Facebook container>/Documents/cask/<account>/FBMessagingMailboxCaskStore/<n>/fb-msys-<account>.db`
//!   are the same mailbox;
//! - `client_messages` (`thread_pk`, `display_ts_ms`, `sender_contact_pk`, `text`,
//!   `message_content_type`), its files in `client_attachments` (`message_pk`,
//!   `filename`, `filesize`); `secure_messages` (`thread_key`, `timestamp_ms`,
//!   `sender_id`, `text`) are the end-to-end encrypted conversations;
//! - `contacts` (`id`, `name`), `fb_transport_contacts` (the server's id of a
//!   contact: `client_contact_pk` to `server_contact_id`), `_user_info`
//!   (`facebook_user_id`: the account);
//! - `threads` and `thread_participant_detail` (`thread_key`, `name`) say whom a
//!   conversation is with, when the store has them.
//!
//! The newer mailbox (the Facebook application's copy on iOS, 2026-11-26) keeps
//! them in other tables: `messages` (`thread_key`, `timestamp_ms`, `message_id`,
//! `sender_id`, `text`, `is_admin_message`, `is_unsent`, `reply_snippet`,
//! `is_forwarded`), `attachments` (`message_id`, `filename`, `filesize`,
//! `title_text`, `preview_url`, `playable_url`, `has_media`), `participants`
//! (`thread_key`, `contact_id`, `is_admin`) -- `client_messages` is empty there.
//!
//! Reactions: `reactions` and `secure_reactions` (`thread_key`, `message_id`,
//! `actor_id`, `reaction` an emoji), and the older `client_reactions` (`message_pk`,
//! `reactor_contact_pk`, `authoritative_reaction`).
//!
//! The mailbox's `thread_messages`, `thread_participant_detail` and calls are
//! views over other tables: the readers here take the tables a message is kept
//! in (never a view), and a store that lacks one of them gives what the others do.

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Member, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "facebook_messenger";

/// A secure conversation's messages come after the others' rows.
const SECURE_ROW_BASE: i64 = 1 << 50;

/// The newer mailbox's `messages` come between the two.
const MESSAGES_ROW_BASE: i64 = 1 << 49;

/// Whether `path` is a mailbox store: `lightspeed-userDatabases/<id>.db`,
/// `FBMessagingMailboxCaskStore/<n>/fb-msys-*.db` or, on Android, `com.facebook.orca/databases/
/// msys_database_<id>` (a `-wal`, `-shm` or `-journal` beside it is not, nor the application's
/// other bases beside the mailbox: `crypto_db_<id>.db`, `search_db_<id>.db`, `reverb_db_<id>.db`,
/// `encrypted_backups_db_<id>.db` -- each with its own `_user_info`, read as empty accounts).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    let digits = |id: &str| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit());
    (lower.contains("/lightspeed-userdatabases/") && name.strip_suffix(".db").is_some_and(digits))
        || (lower.contains("/fbmessagingmailboxcaskstore/")
            && name.starts_with("fb-msys-")
            && name.ends_with(".db"))
        || (lower.contains("/com.facebook.orca/databases/")
            && name.strip_prefix("msys_database_").is_some_and(digits))
}

/// Whether `path` is a mailbox the application keeps encrypted: `lightspeed-userDatabases/<id>.db.enc`
/// (an iPhone, 2025: the second account of one; its key is presumably the keychain's
/// `com.facebook.lightspeed.deviceencryptionkey` of the account, kept for this device only, whose
/// secret the extraction seen did not hold -- the format itself is not known).
pub fn is_encrypted(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    lower.contains("/lightspeed-userdatabases/")
        && name
            .strip_suffix(".db.enc")
            .is_some_and(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()))
}

/// What an encrypted mailbox ([`is_encrypted`]) gives: its account, by the file's name, saying it
/// is closed -- never nothing, which would hide that the account was there.
pub fn locked(path: &str) -> Store {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    Store {
        account: Account {
            app: APP,
            id: name.strip_suffix(".db.enc").map(str::to_string),
            facts: vec![
                super::Fact {
                    key: "locked".into(),
                    value: "messengerEncrypted".into(),
                },
                super::Fact {
                    key: "store".into(),
                    value: "Messenger".into(),
                },
            ],
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The account a mailbox file is of (`<id>.db`, `fb-msys-<id>.db`), and whether
/// it is the Facebook application's copy.
fn account_of(path: &str) -> Option<(&str, bool)> {
    let name = path.rsplit(['/', '\\']).next()?;
    // Android: `msys_database_<id>`, no extension.
    if let Some(id) = name.strip_prefix("msys_database_") {
        return Some((id, false));
    }
    let stem = name.strip_suffix(".db")?;
    match stem.strip_prefix("fb-msys-") {
        Some(id) => Some((id, true)),
        None => Some((stem, false)),
    }
}

/// What an attachment is, by its file's extension (the message's content
/// type 2 is a picture).
fn file_kind(name: Option<&str>, content_type: Option<i64>) -> MessageKind {
    // A voice message is saved as `audioclip-<time>-<length>.mp4`.
    if name.is_some_and(|n| n.to_ascii_lowercase().starts_with("audioclip-")) {
        return MessageKind::Audio;
    }
    let ext = name
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "gif" => MessageKind::Gif,
        "jpg" | "jpeg" | "png" | "heic" | "heif" | "webp" | "bmp" | "tif" | "tiff" => {
            MessageKind::Image
        }
        "mp4" | "mov" | "m4v" | "3gp" | "webm" => MessageKind::Video,
        "m4a" | "mp3" | "aac" | "wav" | "opus" | "ogg" | "amr" | "caf" => MessageKind::Audio,
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "rtf" | "csv"
        | "zip" | "pages" | "numbers" | "key" => MessageKind::Document,
        // Not an extension known (a dot in a title): the message's own type.
        _ if content_type == Some(2) => MessageKind::Image,
        _ => MessageKind::Document,
    }
}

/// [`read`], the account saying which application's copy of the mailbox the
/// file is: Messenger's own, or the Facebook application's (`fb-msys-<id>.db`,
/// the same conversations when both are there -- both are read, each says what
/// it is, rather than one dropped on its name alone).
pub fn read_at(db: &Database, path: &str) -> Store {
    let mut store = read_in(db, tam_storage(path).as_deref());
    if let Some((_, copy)) = account_of(path) {
        store.account.facts.push(super::Fact {
            key: "store".into(),
            value: if copy {
                "Facebook application's copy".into()
            } else {
                "Messenger".into()
            },
        });
    }
    store
}

/// The folder Messenger keeps the files it shows in: on an iPhone `Library/Application Support/
/// lightspeed-TAMStorage` (beside the `lightspeed-userDatabases` the mailbox is in), on Android
/// `files/bankAndEcho` of the application.
fn tam_storage(store: &str) -> Option<String> {
    let lower = store.to_ascii_lowercase().replace('\\', "/");
    if let Some(at) = lower.find("/lightspeed-userdatabases/") {
        return Some(format!("{}/lightspeed-TAMStorage", &store[..at]));
    }
    // Android: `com.facebook.orca/databases/msys_database_<id>`, the files in `files/bankAndEcho`.
    let at = lower.find("/com.facebook.orca/databases/")?;
    Some(format!(
        "{}/com.facebook.orca/files/bankAndEcho",
        &store[..at]
    ))
}

/// The conversations and messages of a mailbox.
pub fn read(db: &Database) -> Store {
    read_in(db, None)
}

/// [`read`], with the folder (`lightspeed-TAMStorage`) the files of the attachments are in: the
/// mailbox's `client_attachment_store_keys` names each by its content token.
fn read_in(db: &Database, tam: Option<&str>) -> Store {
    let mut store = Store {
        account: Account {
            app: APP,
            ..Default::default()
        },
        ..Default::default()
    };
    let own = super::store_rows(db, "_user_info", None)
        .iter()
        .find_map(|r| text(r, "facebook_user_id"));
    store.account.id = own.clone();

    // The people: by their id, and by the key a message's row points to.
    let mut names: HashMap<String, String> = HashMap::new();
    for r in super::store_rows(db, "contacts", None) {
        let Some(id) = text(&r, "id") else { continue };
        let name = text(&r, "name").filter(|n| !n.is_empty());
        if let Some(n) = &name {
            names.insert(id.clone(), n.clone());
        }
        store.contacts.push(Contact {
            id: id.clone(),
            name,
            ..Default::default()
        });
    }
    store.account.name = own.as_ref().and_then(|o| names.get(o).cloned());
    let mut server_id: HashMap<i64, String> = HashMap::new();
    for r in super::store_rows(db, "fb_transport_contacts", None) {
        if let (Some(pk), Some(id)) = (int(&r, "client_contact_pk"), text(&r, "server_contact_id"))
        {
            server_id.insert(pk, id);
        }
    }

    // The conversations' names, and who is in them.
    let mut thread_name: HashMap<String, String> = HashMap::new();
    let mut last: HashMap<String, Option<String>> = HashMap::new();
    for r in super::store_rows(db, "threads", None) {
        let key = text(&r, "thread_key").or_else(|| text(&r, "pk"));
        let Some(key) = key else { continue };
        if let Some(n) = text(&r, "thread_name").filter(|n| !n.is_empty()) {
            thread_name.insert(key.clone(), n);
        }
        last.insert(
            key,
            super::utc_millis(int(&r, "last_activity_timestamp_ms").filter(|t| *t > 0)),
        );
    }
    let mut people: HashMap<String, Vec<Member>> = HashMap::new();
    for r in super::store_rows(db, "thread_participant_detail", None) {
        let (Some(key), Some(id)) = (text(&r, "thread_key"), text(&r, "contact_id")) else {
            continue;
        };
        let name = text(&r, "name").filter(|n| !n.is_empty());
        people.entry(key).or_default().push(Member {
            id,
            name,
            active: true,
            ..Default::default()
        });
    }

    // The newer mailbox's own table (the view above is not read).
    if people.is_empty() {
        for r in super::store_rows(db, "participants", None) {
            let (Some(key), Some(id)) = (text(&r, "thread_key"), text(&r, "contact_id")) else {
                continue;
            };
            people.entry(key).or_default().push(Member {
                name: names.get(&id).cloned(),
                admin: int(&r, "is_admin").is_some_and(|a| a != 0),
                id,
                active: true,
            });
        }
    }

    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut chat_of = |key: &str, chats: &mut Vec<Chat>| -> usize {
        *at.entry(key.to_string()).or_insert_with(|| {
            let members = people.get(key).cloned().unwrap_or_default();
            let kind = if members.len() > 2 {
                ChatKind::Group
            } else {
                ChatKind::Direct
            };
            let mut chat = Chat::new(key.to_string(), kind, thread_name.get(key).cloned());
            chat.last_message = last.get(key).cloned().flatten();
            chat.members = members;
            chats.push(chat);
            chats.len() - 1
        })
    };

    // The reactions: by message (its key in the newer tables, its row in the
    // older), each as the emoji and who gave it.
    let who = |id: String| names.get(&id).cloned().unwrap_or(id);
    let mut said: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
    for table in ["reactions", "secure_reactions"] {
        for r in super::store_rows(db, table, None) {
            if let (Some(thread), Some(id), Some(emoji)) = (
                text(&r, "thread_key"),
                text(&r, "message_id"),
                text(&r, "reaction"),
            ) {
                let actor = text(&r, "actor_id").map(who).unwrap_or_default();
                said.entry((thread, id)).or_default().push((emoji, actor));
            }
        }
    }
    let mut said_by_row: HashMap<i64, Vec<(String, String)>> = HashMap::new();
    for r in super::store_rows(db, "client_reactions", None) {
        let (Some(pk), Some(emoji)) = (
            int(&r, "message_pk"),
            text(&r, "authoritative_reaction").or_else(|| text(&r, "reaction")),
        ) else {
            continue;
        };
        let actor = int(&r, "reactor_contact_pk")
            .map(|c| server_id.get(&c).cloned().unwrap_or_else(|| c.to_string()))
            .map(who)
            .unwrap_or_default();
        said_by_row.entry(pk).or_default().push((emoji, actor));
    }

    // The attachments of each message.
    // The files the application keeps (`persisted_path` is under `lightspeed-TAMStorage`: `att.<hash>`
    // is the picture, `prev.<hash>` its preview), by the token a client attachment names them by.
    let stored: HashMap<String, String> =
        super::store_rows(db, "client_attachment_store_keys", None)
            .into_iter()
            .filter_map(|r| {
                let path = text(&r, "persisted_path")?;
                // A name: nothing that could leave the folder.
                (!path.split('/').any(|p| p == ".." || p.is_empty()))
                    .then(|| Some((text(&r, "content_token")?, format!("{}/{path}", tam?))))
                    .flatten()
            })
            .collect();
    let mut files: HashMap<i64, Attachment> = HashMap::new();
    let mut pictures: std::collections::HashSet<i64> = std::collections::HashSet::new();
    for r in super::store_rows(db, "client_attachments", None) {
        let Some(pk) = int(&r, "message_pk") else {
            continue;
        };
        let full = text(&r, "content_token").and_then(|t| stored.get(&t).cloned());
        let preview = text(&r, "preview_content_token").and_then(|t| stored.get(&t).cloned());
        // Only the preview was kept: it is the picture the application has.
        let (path, thumbnail) = match (full, preview) {
            (None, Some(p)) => (Some(p), None),
            both => both,
        };
        if text(&r, "mime_type").is_some_and(|m| m.starts_with("image/")) {
            pictures.insert(pk);
        }
        files.entry(pk).or_insert_with(|| Attachment {
            title: text(&r, "filename"),
            size: int(&r, "filesize").and_then(|s| u64::try_from(s).ok()),
            path,
            thumbnail,
            ..Default::default()
        });
    }

    for (i, r) in super::store_rows(db, "client_messages", Some("pk"))
        .into_iter()
        .enumerate()
    {
        let Some(thread) = int(&r, "thread_pk").map(|t| t.to_string()) else {
            continue;
        };
        let sender_pk = int(&r, "sender_contact_pk");
        // The server's id of the sender, else the row's own.
        let sender = sender_pk.map(|pk| {
            server_id
                .get(&pk)
                .cloned()
                .unwrap_or_else(|| pk.to_string())
        });
        let from_me = sender.is_some() && sender == own;
        let sent = super::utc_millis(int(&r, "display_ts_ms").filter(|t| *t > 0));
        let idx = chat_of(&thread, &mut chats);
        if sent > chats[idx].last_message {
            chats[idx].last_message = sent.clone();
        }
        let attachment = int(&r, "pk").and_then(|pk| files.get(&pk).cloned());
        let words = text(&r, "text").filter(|t| !t.is_empty());
        let content_type = int(&r, "message_content_type");
        let kind = match &attachment {
            Some(_) if int(&r, "pk").is_some_and(|pk| pictures.contains(&pk)) => MessageKind::Image,
            Some(a) => file_kind(a.title.as_deref(), content_type),
            None if content_type == Some(2) => MessageKind::Image,
            None if words.is_some() => MessageKind::Text,
            None => MessageKind::Other(content_type.unwrap_or(0)),
        };
        store.messages.push(Message {
            chat: thread,
            row: int(&r, "pk").unwrap_or(i as i64 + 1),
            id: int(&r, "pk").map(|p| p.to_string()),
            from_me,
            sender_name: sender.as_ref().and_then(|s| names.get(s).cloned()),
            sender,
            sent,
            kind,
            text: words,
            status: None,
            starred: false,
            event: None,
            attachment,
            quote: None,
            reactions: int(&r, "pk")
                .and_then(|pk| said_by_row.get(&pk))
                .and_then(|s| super::reactions_text(s)),
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }

    // The newer mailbox's messages, with their attachments by message.
    let mut attached: HashMap<(String, String), (Attachment, Option<MessageKind>)> = HashMap::new();
    for r in super::store_rows(db, "attachments", None) {
        let (Some(thread), Some(id)) = (text(&r, "thread_key"), text(&r, "message_id")) else {
            continue;
        };
        let name = text(&r, "filename");
        let mime = text(&r, "playable_url_mime_type")
            .or_else(|| text(&r, "preview_url_mime_type"))
            .or_else(|| text(&r, "image_url_mime_type"))
            .unwrap_or_default();
        let kind = if name.is_some() {
            Some(file_kind(name.as_deref(), None))
        } else if mime.starts_with("video/") {
            Some(MessageKind::Video)
        } else if mime.starts_with("image/") {
            Some(MessageKind::Image)
        } else if mime.starts_with("audio/") {
            Some(MessageKind::Audio)
        } else if text(&r, "title_text").is_some() {
            Some(MessageKind::Link)
        } else {
            None
        };
        attached.entry((thread, id)).or_insert_with(|| {
            (
                Attachment {
                    title: name.or_else(|| text(&r, "title_text")),
                    size: int(&r, "filesize")
                        .filter(|s| *s > 0)
                        .and_then(|s| u64::try_from(s).ok()),
                    url: text(&r, "playable_url").or_else(|| text(&r, "preview_url")),
                    duration_s: int(&r, "playable_duration_ms")
                        .filter(|d| *d > 0)
                        .map(|d| d as u64 / 1000),
                    ..Default::default()
                },
                kind,
            )
        });
    }
    let mut mailbox = super::store_rows(db, "messages", None);
    mailbox.sort_by_key(|r| (int(r, "timestamp_ms").unwrap_or(0), text(r, "message_id")));
    for (i, r) in mailbox.iter().enumerate() {
        let Some(thread) = text(r, "thread_key") else {
            continue;
        };
        let sender = text(r, "sender_id");
        let from_me = sender.is_some() && sender == own;
        let sent = super::utc_millis(int(r, "timestamp_ms").filter(|t| *t > 0));
        let idx = chat_of(&thread, &mut chats);
        if sent > chats[idx].last_message {
            chats[idx].last_message = sent.clone();
        }
        let id = text(r, "message_id");
        let (attachment, file_kind) = id
            .as_ref()
            .and_then(|id| attached.get(&(thread.clone(), id.clone())).cloned())
            .unzip();
        let reactions = id
            .as_ref()
            .and_then(|id| said.get(&(thread.clone(), id.clone())))
            .and_then(|s| super::reactions_text(s));
        let words = text(r, "text").filter(|t| !t.is_empty());
        let kind = if int(r, "is_unsent").is_some_and(|u| u != 0) {
            MessageKind::Deleted
        } else if int(r, "is_admin_message").is_some_and(|a| a != 0) {
            MessageKind::System
        } else if let Some(k) = file_kind.flatten() {
            k
        } else if words.is_some() {
            MessageKind::Text
        } else if text(r, "sticker_id").is_some() {
            MessageKind::Sticker
        } else {
            MessageKind::Other(0)
        };
        store.messages.push(Message {
            chat: thread,
            row: MESSAGES_ROW_BASE + i as i64,
            id,
            from_me,
            sender_name: sender.as_ref().and_then(|s| names.get(s).cloned()),
            sender,
            sent,
            kind,
            text: words,
            status: None,
            starred: false,
            event: None,
            attachment,
            quote: text(r, "reply_snippet").or_else(|| text(r, "reply_message_text")),
            reactions,
            edits: None,
            receipts: None,
            forwarded: int(r, "is_forwarded").filter(|f| *f != 0).map(|_| 1),
        });
    }

    // The end-to-end encrypted conversations.
    for (i, r) in super::store_rows(db, "secure_messages", None)
        .into_iter()
        .enumerate()
    {
        let Some(thread) = text(&r, "thread_key") else {
            continue;
        };
        let sender = text(&r, "sender_id");
        let from_me = sender.is_some() && sender == own;
        let sent = super::utc_millis(int(&r, "timestamp_ms").filter(|t| *t > 0));
        let idx = chat_of(&thread, &mut chats);
        if sent > chats[idx].last_message {
            chats[idx].last_message = sent.clone();
        }
        let id = text(&r, "message_id");
        let reactions = id
            .as_ref()
            .and_then(|id| said.get(&(thread.clone(), id.clone())))
            .and_then(|s| super::reactions_text(s));
        let words = text(&r, "text").filter(|t| !t.is_empty());
        store.messages.push(Message {
            chat: thread,
            row: SECURE_ROW_BASE + i as i64,
            id,
            from_me,
            sender_name: sender.as_ref().and_then(|s| names.get(s).cloned()),
            sender,
            sent,
            kind: if words.is_some() {
                MessageKind::Text
            } else {
                MessageKind::Other(0)
            },
            text: words,
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions,
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }

    // A direct conversation without a name is named by the other person.
    for c in &mut chats {
        if c.name.is_none() && c.kind == ChatKind::Direct {
            c.name = c
                .members
                .iter()
                .find(|m| Some(&m.id) != own.as_ref())
                .and_then(|m| m.name.clone());
        }
    }
    store.chats = chats;
    store
}

#[cfg(test)]
mod tests;
