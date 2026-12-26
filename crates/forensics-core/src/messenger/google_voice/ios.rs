//! Google Voice on iPhone (`com.google.GVDialer`): `…/AppGroup/<id>/Library/Application Support/<account>/
//! threadingStore.sqlite`, a plain SQLite store (Core Data's cousin: the application's own tables).
//!
//! - `Thread` (`threadKey`: `t.<number>` a text thread, `c.<id>` a call conversation; `groupName`),
//!   `ThreadParticipant` (who is in it), `ThreadItem` (`itemType` `SmsIn`/`SmsOut`, `IncomingCall`/
//!   `OutgoingCall`/`MissedCall`, `Voicemail`; `messageText`; `timestamp` **seconds since 1970**, a real;
//!   `duration` seconds; `senderPhoneNumber` -- the account's own number on what it sent --;
//!   `sendingState`, `isDeleted`), `Transcript` (a voicemail's text);
//! - **a picture**: `MMSAttachmentInfo` (`attachmentKey` `<item key>-1`, `mediaType` 1 an image); its file is
//!   `Library/Caches/<account>/<attachmentKey>-original.jpeg` when the application kept it, else the
//!   `-large.jpeg` -- the key is in the name, nothing else is compared.

use std::collections::HashMap;

use crate::messenger::{
    store_rows, utc_millis, Account, Attachment, Chat, ChatKind, Contact, Fact, Message,
    MessageKind, Store,
};
use crate::sqlite::rows::{int, real, text};
use crate::sqlite::Database;

/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// Whether `path` is Google Voice's store on an iPhone.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/threadingstore.sqlite") && lower.contains("/library/application support/")
}

/// The account's folder of cached pictures, for the store at `path`
/// (`…/Library/Application Support/<account>/threadingStore.sqlite` -> `…/Library/Caches/<account>`).
pub fn caches_folder(path: &str) -> Option<String> {
    let (dir, _) = path.rsplit_once('/')?;
    let (support, account) = dir.rsplit_once('/')?;
    let (library, _) = support.rsplit_once('/')?;
    // `<library>/Application Support` -> `<library>/Caches`: the case of "Library" is the path's own.
    Some(format!("{library}/Caches/{account}"))
}

/// The conversations and messages of `db`; `files` are the paths of the account's cache folder that exist.
pub fn read(db: &Database, files: &[String]) -> Store {
    let by_name: HashMap<String, &String> = files
        .iter()
        .filter_map(|p| Some((p.rsplit('/').next()?.to_lowercase(), p)))
        .collect();
    let items = store_rows(db, "ThreadItem", None);
    // The account's own number: what it sent carries it.
    let mut sent: HashMap<String, usize> = HashMap::new();
    for r in &items {
        if matches!(
            text(r, "itemType").as_deref(),
            Some("SmsOut" | "OutgoingCall")
        ) {
            if let Some(n) = text(r, "senderPhoneNumber") {
                *sent.entry(n).or_default() += 1;
            }
        }
    }
    let own = sent
        .into_iter()
        .max_by_key(|(n, c)| (*c, n.clone()))
        .map(|(n, _)| n);
    let mut people: HashMap<String, Vec<String>> = HashMap::new();
    for r in store_rows(db, "ThreadParticipant", None) {
        if let (Some(t), Some(n)) = (text(&r, "threadKey"), text(&r, "phoneNumberE164")) {
            if Some(&n) != own.as_ref() {
                people.entry(t).or_default().push(n);
            }
        }
    }
    for v in people.values_mut() {
        v.sort();
        v.dedup();
    }
    let transcripts: HashMap<String, String> = store_rows(db, "Transcript", None)
        .into_iter()
        .filter_map(|r| Some((text(&r, "threadItemKey")?, text(&r, "text")?)))
        .collect();
    let mut media: HashMap<String, Vec<(String, Option<i64>)>> = HashMap::new();
    for r in store_rows(db, "MMSAttachmentInfo", None) {
        if let (Some(i), Some(k)) = (text(&r, "threadItemKey"), text(&r, "attachmentKey")) {
            media.entry(i).or_default().push((k, int(&r, "mediaType")));
        }
    }

    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut group_names: HashMap<String, String> = HashMap::new();
    for r in store_rows(db, "Thread", None) {
        if let (Some(k), Some(g)) = (text(&r, "threadKey"), text(&r, "groupName")) {
            if !g.is_empty() {
                group_names.insert(k, g);
            }
        }
    }
    let mut messages: Vec<Message> = Vec::new();
    let (mut found, mut total) = (0usize, 0usize);
    for (n, r) in items.iter().enumerate() {
        let Some(thread) = text(r, "threadKey") else {
            continue;
        };
        let kind = text(r, "itemType").unwrap_or_default();
        let from_me = matches!(kind.as_str(), "SmsOut" | "OutgoingCall");
        let sender = text(r, "senderPhoneNumber");
        // The conversation: the other person (a thread's number, or its other participant).
        let other = thread
            .strip_prefix("t.")
            .map(str::to_string)
            .or_else(|| people.get(&thread).and_then(|v| v.first().cloned()))
            .or_else(|| sender.clone().filter(|s| Some(s) != own.as_ref()));
        let group = group_names.get(&thread);
        let chat_key = other.unwrap_or_else(|| thread.clone());
        if !at.contains_key(&chat_key) {
            at.insert(chat_key.clone(), chats.len());
            let mut chat = Chat::new(
                chat_key.clone(),
                if group.is_some() {
                    ChatKind::Group
                } else {
                    ChatKind::Direct
                },
                group.cloned(),
            );
            chat.last_message = None;
            chats.push(chat);
        }
        let seconds = real(r, "timestamp").filter(|t| t.is_finite() && t.abs() < 1e12);
        let key = text(r, "threadItemKey");
        let words = text(r, "messageText")
            .filter(|t| !t.is_empty())
            .map(|t| t.chars().take(MAX_TEXT).collect::<String>());
        let mut m = Message {
            chat: chat_key.clone(),
            row: int(r, "sortID").unwrap_or(n as i64 + 1),
            id: key.clone(),
            from_me,
            sender: (!from_me).then(|| sender.clone().unwrap_or_else(|| chat_key.clone())),
            sender_name: None,
            sent: utc_millis(
                seconds.and_then(|s| (s * 1000.0).is_finite().then_some((s * 1000.0) as i64)),
            ),
            kind: MessageKind::Text,
            text: words,
            status: int(r, "sendingState"),
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        let duration = real(r, "duration").filter(|d| d.is_finite() && *d > 0.0);
        match kind.as_str() {
            "IncomingCall" | "OutgoingCall" | "MissedCall" | "Voicemail" => {
                m.kind = MessageKind::Call;
                let mut line = match kind.as_str() {
                    "IncomingCall" => "call: incoming".to_string(),
                    "OutgoingCall" => "call: outgoing".to_string(),
                    "MissedCall" => "call: missed".to_string(),
                    _ => "voicemail".to_string(),
                };
                // A missed call's duration is how long it rang or was left: shown as the application says.
                if let Some(d) = duration {
                    line.push_str(&format!(", {} s", d.round() as u64));
                }
                if let Some(t) = key.as_ref().and_then(|k| transcripts.get(k)) {
                    line.push('\n');
                    line.push_str(&t.chars().take(MAX_TEXT).collect::<String>());
                }
                m.text = Some(line);
            }
            _ => {
                if let Some((attachment, kind)) = key
                    .as_ref()
                    .and_then(|k| media.get(k))
                    .and_then(|v| v.first())
                {
                    total += 1;
                    let file = ["original", "large"].iter().find_map(|v| {
                        by_name.get(&format!("{attachment}-{v}.jpeg").to_lowercase())
                    });
                    if file.is_some() {
                        found += 1;
                    }
                    m.kind = if *kind == Some(1) {
                        MessageKind::Image
                    } else {
                        MessageKind::Document
                    };
                    m.attachment = Some(Attachment {
                        path: file.map(|p| (*p).clone()),
                        ..Default::default()
                    });
                }
            }
        }
        if int(r, "isDeleted") == Some(1) {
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
    let mut contacts: Vec<Contact> = store_rows(db, "Participant", None)
        .iter()
        .filter_map(|r| text(r, "phoneNumberE164"))
        .filter(|n| Some(n) != own.as_ref())
        .map(|n| Contact {
            phone: Some(n.clone()),
            id: n,
            ..Default::default()
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut facts = Vec::new();
    if total > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{found} of {total} with a file the application keeps in its cache"),
        });
    }
    Store {
        account: Account {
            app: super::APP,
            id: own,
            name: None,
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
