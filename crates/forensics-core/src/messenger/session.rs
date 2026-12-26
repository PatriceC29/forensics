//! Session on iOS (`com.loki-project.loki-messenger`, GRDB over SQLCipher): the app group's
//! `database/Session.sqlite`, whose first 32 bytes are in the clear, opened with the key spec
//! the phone's keychain keeps (`GRDBDatabaseCipherKeySpec`, [`super::ios_keychain`]).
//!
//! There are no phone numbers: a person is a *Session ID*, `05` and the 64 hexadecimal digits of
//! their X25519 public key, which is also the `threadId` of a one-to-one conversation.
//!
//! - `thread` (`variant`: 0 a contact, 1 a closed group, 2 a community, 3 a group), `contact`,
//!   `profile` (the name a person gave, `nickname` what the owner called them), `closedGroup`,
//!   `groupMember`, `openGroup` (a community: server, room, name, `isActive`);
//! - `interaction`: a message (`variant` 0 incoming, 1 outgoing, 2 deleted; from 1000 the
//!   application's own notices -- 4000 "message request accepted"), `timestampMs`, `state` of an
//!   outgoing one, `recipientReadTimestampMs`, `linkPreviewUrl`;
//! - `quote`, `reaction`, `linkPreview`, `attachment` with `interactionAttachment`;
//! - `identity`: the account's keys -- only the public one is read, for the account's Session ID.

use std::collections::HashMap;
use std::sync::Arc;

use super::signal::Locked;
use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, PictureOwner,
    PictureSource, ProfilePicture, Store,
};
use crate::datasource::DataSource;
use crate::sqlite::cipher::{Cipher, CipherError};
use crate::sqlite::rows::{blob, int, real, text, text_of};
use crate::sqlite::Database;

pub const APP: &str = "session";
/// Bytes of the plain header SQLCipher leaves in the clear.
const PLAIN_HEADER: usize = 32;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is the database of Session on iOS.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/database/session.sqlite")
}

/// The app group's folder a database path is in.
pub fn app_folder(db_path: &str) -> Option<&str> {
    db_path.get(..db_path.rfind("/database/")?)
}

/// The database in `db` (and its `-wal`) as plain SQLite, opened with the keychain's key `spec`.
pub fn open(
    db: Arc<dyn DataSource>,
    wal: Option<&dyn DataSource>,
    spec: &[u8],
) -> Result<Database, Locked> {
    let cipher = Cipher::open_keyspec(db.as_ref(), spec, PLAIN_HEADER).map_err(|e| match e {
        CipherError::WrongKey | CipherError::NotSqlCipher => Locked::WrongKey,
    })?;
    let wal = wal
        .and_then(|w| cipher.wal_source(w))
        .map(|w| Arc::new(crate::datasource::memory::BytesSource::new(w)) as Arc<dyn DataSource>);
    Database::open(cipher.source(db), wal).map_err(|_| Locked::WrongKey)
}

/// What a store that did not open gives: its account, saying why.
pub fn locked(why: Locked) -> Store {
    Store {
        account: Account {
            app: APP,
            facts: vec![Fact {
                key: "locked".into(),
                value: why.code().into(),
            }],
            ..Default::default()
        },
        ..Default::default()
    }
}

fn when(ms: Option<i64>) -> Option<String> {
    super::utc_millis(ms)
}

/// The kind of a file by its type.
fn kind_of(mime: &str) -> MessageKind {
    match mime {
        "image/gif" => MessageKind::Gif,
        m if m.starts_with("image/") => MessageKind::Image,
        m if m.starts_with("video/") => MessageKind::Video,
        m if m.starts_with("audio/") => MessageKind::Audio,
        _ => MessageKind::Document,
    }
}

/// A file name of the application's folders: nothing that could leave them.
fn safe_name(n: &str) -> bool {
    !n.is_empty() && !n.contains(['/', '\\']) && !n.contains("..")
}

/// The conversations, people and messages of `db` (`database/Session.sqlite`, plain).
pub fn read(db: &Database) -> Store {
    // The account: its Session ID is `05` and the public key of its identity.
    let own = super::store_rows(db, "identity", None)
        .into_iter()
        .find(|r| text(r, "variant").as_deref() == Some("x25519PublicKey"))
        .and_then(|r| {
            let key = blob(&r, "data")?;
            (key.len() == 32).then(|| {
                let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
                format!("05{hex}")
            })
        });

    // Names: what the owner called a person, else what they call themselves.
    let mut names: HashMap<String, String> = HashMap::new();
    for r in super::store_rows(db, "profile", None) {
        let Some(id) = text(&r, "id") else { continue };
        if let Some(n) = text(&r, "nickname")
            .filter(|n| !n.trim().is_empty())
            .or_else(|| text(&r, "name").filter(|n| !n.trim().is_empty()))
        {
            names.insert(id, n);
        }
    }
    let name_of = |id: &str| names.get(id).cloned().unwrap_or_else(|| id.to_string());
    // The profile pictures: `ProfileAvatars/<profilePictureFileName>` of the group's folder.
    let mut pictures: Vec<ProfilePicture> = Vec::new();
    for r in super::store_rows(db, "profile", None) {
        let (Some(id), Some(file)) = (
            text(&r, "id"),
            text(&r, "profilePictureFileName").filter(|n| safe_name(n)),
        ) else {
            continue;
        };
        pictures.push(ProfilePicture {
            owner: if Some(&id) == own.as_ref() {
                PictureOwner::Account
            } else {
                PictureOwner::Contact
            },
            key: if Some(&id) == own.as_ref() {
                String::new()
            } else {
                id
            },
            source: PictureSource::Path(vec![format!("ProfileAvatars/{file}")]),
        });
    }

    let mut chats: Vec<Chat> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let groups: HashMap<String, crate::sqlite::rows::Row> =
        super::store_rows(db, "closedGroup", None)
            .into_iter()
            .filter_map(|r| Some((text(&r, "threadId")?, r)))
            .collect();
    let communities: HashMap<String, crate::sqlite::rows::Row> =
        super::store_rows(db, "openGroup", None)
            .into_iter()
            .filter_map(|r| Some((text(&r, "threadId")?, r)))
            .collect();
    let mut members: HashMap<String, Vec<Member>> = HashMap::new();
    for r in super::store_rows(db, "groupMember", None) {
        let (Some(group), Some(id)) = (text(&r, "groupId"), text(&r, "profileId")) else {
            continue;
        };
        members.entry(group).or_default().push(Member {
            name: names.get(&id).cloned(),
            admin: int(&r, "role").is_some_and(|role| role == 1),
            id,
            active: true,
        });
    }
    for r in super::store_rows(db, "thread", Some("id")) {
        let Some(id) = text(&r, "id") else { continue };
        let variant = int(&r, "variant").unwrap_or(0);
        let (kind, shown) = match variant {
            0 => (ChatKind::Direct, Some(name_of(&id))),
            2 => (
                ChatKind::Group,
                communities
                    .get(&id)
                    .and_then(|c| text(c, "name"))
                    .map(|n| format!("#{n}")),
            ),
            _ => (
                ChatKind::Group,
                groups.get(&id).and_then(|g| text(g, "name")),
            ),
        };
        let mut chat = Chat::new(id.clone(), kind, shown);
        chat.hidden = int(&r, "shouldBeVisible") == Some(0);
        chat.created = real(&r, "creationDateTimestamp")
            .filter(|t| *t > 0.0)
            .and_then(|t| when(Some((t * 1000.0) as i64)));
        if let Some(g) = groups.get(&id) {
            chat.removed = int(g, "expired").is_some_and(|e| e != 0);
        }
        chat.members = members.remove(&id).unwrap_or_default();
        by_key.insert(id, chats.len());
        chats.push(chat);
    }

    // The reactions, the quotes, the link previews and the files of each message.
    let mut reactions: HashMap<i64, Vec<(String, String)>> = HashMap::new();
    for r in super::store_rows(db, "reaction", None) {
        if let (Some(m), Some(emoji)) = (int(&r, "interactionId"), text(&r, "emoji")) {
            let who = text(&r, "authorId")
                .map(|a| name_of(&a))
                .unwrap_or_default();
            reactions.entry(m).or_default().push((emoji, who));
        }
    }
    let mut rows = super::store_rows(db, "interaction", Some("id"));
    rows.sort_by_key(|r| int(r, "id").unwrap_or(0));
    // A quote names a message by its author and its time, not by its row.
    let said: HashMap<(String, i64), String> = rows
        .iter()
        .filter_map(|r| {
            Some((
                (text(r, "authorId")?, int(r, "timestampMs")?),
                text_of(r.get("body"), 200)?,
            ))
        })
        .collect();
    let mut quotes: HashMap<i64, String> = HashMap::new();
    for r in super::store_rows(db, "quote", None) {
        let (Some(m), Some(author), Some(at)) = (
            int(&r, "interactionId"),
            text(&r, "authorId"),
            int(&r, "timestampMs"),
        ) else {
            continue;
        };
        let body = said.get(&(author.clone(), at)).cloned().unwrap_or_default();
        quotes.insert(
            m,
            if body.is_empty() {
                name_of(&author)
            } else {
                format!("{}: {body}", name_of(&author))
            },
        );
    }
    let previews: HashMap<String, Option<String>> = super::store_rows(db, "linkPreview", None)
        .into_iter()
        .filter_map(|r| Some((text(&r, "url")?, text(&r, "title"))))
        .collect();
    // An attachment's id is a number in the older stores, a UUID (text) in the newer.
    let id_of = |r: &crate::sqlite::rows::Row, col: &str| -> Option<String> {
        text(r, col).or_else(|| int(r, col).map(|n| n.to_string()))
    };
    let files: HashMap<String, crate::sqlite::rows::Row> =
        super::store_rows(db, "attachment", Some("id"))
            .into_iter()
            .filter_map(|r| Some((id_of(&r, "id")?, r)))
            .collect();
    let mut attached: HashMap<i64, Vec<String>> = HashMap::new();
    let mut linked_files = 0usize;
    let mut refs = super::store_rows(db, "interactionAttachment", None);
    refs.sort_by_key(|r| (int(r, "interactionId"), int(r, "albumIndex")));
    for r in refs {
        if let (Some(m), Some(a)) = (int(&r, "interactionId"), id_of(&r, "attachmentId")) {
            if files.contains_key(&a) {
                attached.entry(m).or_default().push(a);
                linked_files += 1;
            }
        }
    }

    let mut messages: Vec<Message> = Vec::new();
    for r in &rows {
        let (Some(row), Some(chat)) = (int(r, "id"), text(r, "threadId")) else {
            continue;
        };
        let variant = int(r, "variant").unwrap_or(0);
        let author = text(r, "authorId");
        let from_me = variant == 1;
        let sender = (variant == 0 || variant == 2)
            .then(|| author.clone())
            .flatten();
        let sender_name = sender
            .as_deref()
            .map(&name_of)
            .filter(|n| Some(n) != sender.as_ref());
        let sent = when(int(r, "timestampMs"));
        let body = text_of(r.get("body"), MAX_TEXT);
        let mut m = Message {
            chat: chat.clone(),
            row,
            id: text(r, "messageUuid").or_else(|| text(r, "serverHash")),
            from_me,
            sender,
            sender_name,
            sent,
            kind: MessageKind::Text,
            text: body,
            status: from_me.then(|| int(r, "state")).flatten(),
            starred: false,
            event: None,
            attachment: None,
            quote: quotes.remove(&row),
            reactions: reactions
                .remove(&row)
                .and_then(|s| super::reactions_text(&s)),
            edits: None,
            receipts: None,
            forwarded: None,
        };
        match variant {
            0 | 1 => {}
            2 => m.kind = MessageKind::Deleted,
            v => {
                m.kind = MessageKind::System;
                m.event = Some(v);
            }
        }
        // When the other person read it.
        if from_me {
            if let Some(at) = int(r, "recipientReadTimestampMs").filter(|t| *t > 0) {
                let who = name_of(&chat);
                m.receipts = when(Some(at)).map(|d| format!("{who}: Read {d} UTC"));
            }
        }
        if let Some(url) = text(r, "linkPreviewUrl") {
            m.kind = MessageKind::Link;
            m.attachment = Some(Attachment {
                title: previews.get(&url).cloned().flatten(),
                url: Some(url),
                ..Default::default()
            });
        }
        let list = attached.remove(&row).unwrap_or_default();
        if list.is_empty() || variant > 2 {
            messages.push(m);
            continue;
        }
        for (i, f) in list.iter().filter_map(|a| files.get(a)).enumerate() {
            let mut one = m.clone();
            if i > 0 {
                one.row = row + ((i as i64) << 40);
                one.id = one.id.as_ref().map(|id| format!("{id}#{i}"));
                one.text = None;
                one.quote = None;
                one.reactions = None;
                one.receipts = None;
            }
            one.kind = kind_of(&text(f, "contentType").unwrap_or_default());
            one.attachment = Some(Attachment {
                title: text(f, "sourceFilename").or_else(|| text(f, "caption")),
                size: int(f, "byteCount").and_then(|s| u64::try_from(s).ok()),
                duration_s: int(f, "duration").and_then(|d| u64::try_from(d).ok()),
                url: text(f, "downloadUrl"),
                // The file the application keeps (plain, `byteCount` long) under the group's
                // `Attachments/`, named by `localRelativeFilePath`.
                path: text(f, "localRelativeFilePath")
                    .filter(|n| safe_name(n))
                    .map(|n| format!("Attachments/{n}")),
                ..Default::default()
            });
            messages.push(one);
        }
    }
    for m in &messages {
        if let Some(c) = by_key.get(&m.chat).map(|c| &mut chats[*c]) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }
    for r in &rows {
        if int(r, "variant") == Some(0) && int(r, "wasRead") == Some(0) {
            if let Some(c) = text(r, "threadId").and_then(|t| by_key.get(&t).copied()) {
                chats[c].unread += 1;
            }
        }
    }

    // The people the owner approved, and those who approved them.
    let contacts: Vec<Contact> = super::store_rows(db, "profile", None)
        .into_iter()
        .filter_map(|r| {
            let id = text(&r, "id")?;
            Some(Contact {
                name: text(&r, "nickname").filter(|n| !n.is_empty()),
                push_name: text(&r, "name").filter(|n| !n.is_empty()),
                address_book: false,
                id,
                ..Default::default()
            })
        })
        .collect();

    let mut facts = Vec::new();
    if let Some(id) = &own {
        facts.push(Fact {
            key: "sessionId".into(),
            value: id.clone(),
        });
    }
    // The communities the application knows (joined or offered by default).
    let known: Vec<String> = communities
        .values()
        .filter_map(|c| text(c, "name"))
        .collect();
    if !known.is_empty() {
        let mut known = known;
        known.sort();
        facts.push(Fact {
            key: "communities".into(),
            value: known.join(", "),
        });
    }
    // Media: the files the store names, and how many belong to a message.
    let total = files.len();
    if total > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{linked_files} of {total} linked to a message"),
        });
    }
    let name = own.as_ref().and_then(|o| names.get(o)).cloned();
    Store {
        account: Account {
            app: APP,
            id: own,
            name,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures,
    }
}

#[cfg(test)]
mod tests;
