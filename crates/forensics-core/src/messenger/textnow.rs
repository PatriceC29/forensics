//! TextNow on Android (`com.enflick.android.TextNow`): `…/databases/textnow_data.db`, a plain SQLite
//! store.
//!
//! - `messages`: `_id` (an `INTEGER PRIMARY KEY`, stored NULL: read as the rowid), `contact_value` (the
//!   other person's number, the conversation's key), `message_direction` (1 received, 2 sent),
//!   `message_type`, `message_text`, `date` (milliseconds since 1970 UTC), `attach`;
//!   - type 1 a text -- **a call nobody answered is one too**: "Missed call from +1…" --;
//!   - type 2 a picture: `message_text` is the address of the server's copy (a signed link),
//!     **`attach` the path on the phone of the file sent or saved** (`/storage/emulated/0/Pictures/…`
//!     for one sent, `…/TextNow/TextNow Images/image-<date>.jpg` for one received and saved);
//!   - type 102 a call placed from the application (`message_text` is `0`: the store keeps **no
//!     duration**), followed by a type 201 row of the same instant that says nothing more;
//! - `contacts` (`contact_value`, `contact_name`, `contact_type`: 2 a number, 1 a user name, 3 an
//!   e-mail address).
//!
//! The account is not in the store: `shared_prefs/com.enflick.android.TextNow_preferences.xml` holds it
//! (`userinfo_phone`, `userinfo_username`, `userinfo_email`).

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{int, text};
use crate::sqlite::Database;

pub const APP: &str = "textnow";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is TextNow's message store on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/com.enflick.android.textnow/databases/textnow_data.db")
}

/// The application's folder (above `databases/`).
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The preferences file of the account of the store at `path`.
pub fn preferences_path(path: &str) -> Option<String> {
    Some(format!(
        "{}/shared_prefs/com.enflick.android.TextNow_preferences.xml",
        app_folder(path)?
    ))
}

/// The account `(phone, user name, e-mail)` the preferences file says.
pub fn owner_of(prefs: &str) -> (Option<String>, Option<String>, Option<String>) {
    let value = |name: &str| super::pref_value(prefs, name);
    (
        value("userinfo_phone"),
        value("userinfo_username"),
        value("userinfo_email"),
    )
}

/// A name that is only the number written another way (`919-364-1420`, `+1(984) 203-2223`) is not a name.
fn is_the_number(name: &str, number: &str) -> bool {
    let digits = |s: &str| s.chars().filter(char::is_ascii_digit).collect::<String>();
    let (a, b) = (digits(name), digits(number));
    !a.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_digit() || "+-(). ".contains(c))
        && b.ends_with(&a)
}

/// The conversations and messages of `db`; `owner` is the account ([`owner_of`]).
pub fn read(db: &Database, owner: (Option<String>, Option<String>, Option<String>)) -> Store {
    let contact_rows = super::store_rows(db, "contacts", Some("_id"));
    let mut names: HashMap<String, String> = HashMap::new();
    for r in &contact_rows {
        if let (Some(v), Some(n)) = (text(r, "contact_value"), text(r, "contact_name")) {
            if !n.trim().is_empty() && !is_the_number(&n, &v) {
                names.insert(v, n.trim().to_string());
            }
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    let (mut media, mut media_found) = (0usize, 0usize);
    for r in super::store_rows(db, "messages", Some("_id")) {
        let (Some(row), Some(contact)) = (int(&r, "_id"), text(&r, "contact_value")) else {
            continue;
        };
        if !at.contains_key(&contact) {
            at.insert(contact.clone(), chats.len());
            chats.push(Chat::new(
                contact.clone(),
                ChatKind::Direct,
                names.get(&contact).cloned(),
            ));
        }
        let from_me = int(&r, "message_direction") == Some(2);
        let code = int(&r, "message_type");
        let words = text(&r, "message_text").filter(|t| !t.is_empty());
        let mut m = Message {
            chat: contact.clone(),
            row,
            id: text(&r, "message_id"),
            from_me,
            sender: (!from_me).then(|| contact.clone()),
            sender_name: (!from_me).then(|| names.get(&contact).cloned()).flatten(),
            sent: super::utc_millis(int(&r, "date").filter(|t| *t > 0)),
            kind: MessageKind::Text,
            text: None,
            status: None,
            starred: false,
            event: code,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        let path = text(&r, "attach").filter(|p| !p.is_empty());
        match code {
            Some(1) => m.text = words.map(|t| t.chars().take(MAX_TEXT).collect()),
            // A call: its `0` is not a length.
            Some(102) => {
                m.kind = MessageKind::Call;
                m.text = Some("call: outgoing".into());
            }
            Some(c) if path.is_some() || c == 2 => {
                media += 1;
                let name = path.as_deref().and_then(|p| p.rsplit('/').next());
                let lower = name.unwrap_or_default().to_ascii_lowercase();
                m.kind = if [".mp4", ".3gp", ".mov"].iter().any(|e| lower.ends_with(e)) {
                    MessageKind::Video
                } else if [".mp3", ".m4a", ".amr", ".aac", ".wav"]
                    .iter()
                    .any(|e| lower.ends_with(e))
                {
                    MessageKind::Audio
                } else {
                    MessageKind::Image
                };
                if path.is_some() {
                    media_found += 1;
                }
                m.attachment = Some(Attachment {
                    title: name.map(str::to_string),
                    path,
                    url: words.filter(|w| w.starts_with("http")),
                    ..Default::default()
                });
            }
            // Another record of the application: kept with its code, never guessed at.
            _ => {
                m.kind = MessageKind::System;
                m.text = Some(match (code, words) {
                    (Some(c), Some(w)) => format!("type {c}: {w}"),
                    (Some(c), None) => format!("type {c}"),
                    (None, w) => w.unwrap_or_default(),
                });
            }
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
    let (phone, username, email) = owner;
    let mut facts = Vec::new();
    if let Some(e) = email {
        facts.push(Fact {
            key: "email".into(),
            value: e,
        });
    }
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media_found} of {media} with a file path the application keeps"),
        });
    }
    let mut contacts: Vec<Contact> = contact_rows
        .iter()
        .filter_map(|r| {
            let id = text(r, "contact_value")?;
            Some(Contact {
                name: names.get(&id).cloned(),
                phone: (int(r, "contact_type") == Some(2)).then(|| id.clone()),
                id,
                ..Default::default()
            })
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Store {
        account: Account {
            app: APP,
            id: phone,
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
