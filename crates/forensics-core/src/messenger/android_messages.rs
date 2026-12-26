//! Messages by Google on Android (`com.google.android.apps.messaging`): the
//! phone's SMS, MMS and RCS conversations. Since Android 8 the application
//! keeps its own copy in `databases/bugle_db`, and on a phone that uses it
//! the system's `mmssms.db` is empty.
//!
//! - `conversations`: a conversation (`name`, `participant_count`,
//!   `archive_status`, `sort_timestamp`); `conversation_participants` and
//!   `participants` say who is in it (`normalized_destination` is the number
//!   in international form, `full_name` the name the address book gave).
//! - `messages`: a message (`sent_timestamp` in milliseconds, `sender_id`, a
//!   `self_participants` row when the owner sent it, `message_status` the
//!   application's delivery code, `mms_subject`), its content in `parts` (a
//!   text part, or a file: `content_type`, `local_cache_path`).
//!
//! The write-ahead log is applied by the SQLite reader, so what shows is the
//! store as it was when seized.

use std::collections::{HashMap, HashSet};

use super::{Account, Attachment, Chat, ChatKind, Contact, Member, Message, MessageKind, Store};
use crate::sqlite::rows::{each_row, int, real, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "android_messages";

/// A file beyond a message's first is a message of its own, above any row.
const PART_ROW_BASE: i64 = 1 << 51;

/// The rows of `table`, keyed by `_id` ([`super::store_rows`]).
fn rows_of(db: &Database, table: &str) -> Vec<Row> {
    super::store_rows(db, table, Some("_id"))
}

/// Whether `path` is Messages' conversation store.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/com.google.android.apps.messaging/databases/bugle_db")
}

/// The application's folder (above `databases/`), which a file's path is
/// relative to.
pub fn app_folder(path: &str) -> Option<&str> {
    super::split_databases(path).map(|(folder, _)| folder)
}

/// The folders of the telephony provider where Android keeps the files of the
/// MMS it received (`PART_<time>[_<name>]`), for the store at `path` -- in the
/// same `data` partition, whichever way the extraction names it.
pub fn mms_part_folders(path: &str) -> Vec<String> {
    let Some(data) = app_folder(path).map(super::AndroidData::of_app) else {
        return Vec::new();
    };
    // The telephony provider is the system's, user 0's whoever the store's user
    // is, in both layouts an extraction may have (`data/`, `user/0/`), the
    // store's own first.
    let own = super::AndroidData { user: 0, ..data };
    let other = super::AndroidData {
        by_user: !own.by_user,
        ..own
    };
    [own.apps_de(), own.apps(), other.apps()]
        .iter()
        .map(|d| format!("{d}/com.android.providers.telephony/app_parts"))
        .collect()
}

/// A file of the provider's `app_parts` folder: its path in the volume and size.
#[derive(Debug, Clone, PartialEq)]
pub struct PartFile {
    pub path: String,
    pub size: u64,
}

/// How far a part file's own time (`PART_<ms>`) is from its message's at most:
/// the provider writes it a second or two after the message arrives.
const PART_SLACK_MS: i64 = 600_000;

/// The provider's files by size, each with the time its name gives
/// (`PART_<ms>`), indexed once for every part of the store.
struct PartIndex<'a> {
    by_size: HashMap<u64, Vec<(i64, &'a PartFile)>>,
}

/// A part looking for its file: `(message, part row, size, message's time)`.
type Want = (i64, i64, i64, i64);

impl<'a> PartIndex<'a> {
    fn new(files: &'a [PartFile]) -> Self {
        let mut by_size: HashMap<u64, Vec<(i64, &PartFile)>> = HashMap::new();
        for f in files {
            let ms = f
                .path
                .rsplit('/')
                .next()
                .and_then(|n| n.strip_prefix("PART_"))
                .and_then(|n| n.split('_').next())
                .and_then(|n| n.parse().ok());
            if let Some(ms) = ms {
                by_size.entry(f.size).or_default().push((ms, f));
            }
        }
        PartIndex { by_size }
    }

    /// The files of `size` bytes written within [`PART_SLACK_MS`] of `time`.
    fn candidates(&self, size: i64, time: i64) -> Vec<&'a PartFile> {
        let Some(files) = u64::try_from(size).ok().and_then(|s| self.by_size.get(&s)) else {
            return Vec::new();
        };
        files
            .iter()
            .filter(|(ms, _)| ms.abs_diff(time) <= PART_SLACK_MS as u64)
            .map(|(_, f)| *f)
            .collect()
    }

    /// The file of each part **only where there can be no confusion**: one
    /// file only of its size near its message's time, and that file near no
    /// other part of that size (the provider keeps no table of them here, it
    /// names each file by when it wrote it). Otherwise the part keeps the
    /// application's path, never a guess.
    fn unambiguous(&self, wants: &[Want]) -> HashMap<(i64, i64), &'a PartFile> {
        let found: Vec<Vec<&PartFile>> = wants.iter().map(|w| self.candidates(w.2, w.3)).collect();
        let mut wanted_by: HashMap<&str, usize> = HashMap::new();
        for files in &found {
            for f in files {
                *wanted_by.entry(f.path.as_str()).or_default() += 1;
            }
        }
        wants
            .iter()
            .zip(found)
            .filter_map(|(w, files)| match files.as_slice() {
                [only] if wanted_by.get(only.path.as_str()) == Some(&1) => {
                    Some(((w.0, w.1), *only))
                }
                _ => None,
            })
            .collect()
    }
}

use super::utc_millis as when;

/// `content_type` is lower-cased by the caller (Android writes `text/x-vCard`).
fn kind_of_file(content_type: &str) -> MessageKind {
    let main = content_type.split('/').next().unwrap_or_default();
    match main {
        "image" => MessageKind::Image,
        "video" => MessageKind::Video,
        "audio" => MessageKind::Audio,
        _ if content_type.contains("vcard") => MessageKind::Contact,
        _ if content_type.contains("location") => MessageKind::Location,
        _ => MessageKind::Document,
    }
}

/// A file's path as the application's folder holds it: a path of its private
/// folder (`/data/user/<n>/<package>/cache/...`, `/data/data/<package>/...`)
/// cut at the package. Any other one (the shared storage's
/// `.../Android/data/<package>/...`) stays as the phone wrote it, for the
/// treatment to find in the extraction.
fn relative(path: &str, package: &str) -> String {
    let private = path
        .strip_prefix("/data/data/")
        .or_else(|| {
            let rest = path.strip_prefix("/data/user/")?;
            let (n, rest) = rest.split_once('/')?;
            n.parse::<u32>().ok().map(|_| rest)
        })
        .and_then(|rest| rest.strip_prefix(package)?.strip_prefix('/'));
    private.unwrap_or(path).to_string()
}

struct Person {
    id: String,
    name: Option<String>,
    display: Option<String>,
    in_address_book: bool,
}

/// The conversations and messages of `db` (`bugle_db`).
pub fn read(db: &Database) -> Store {
    read_with_parts(db, &[])
}

/// [`read`], with the files of the MMS found in the provider's `app_parts`
/// folder (`files`). A part's file there comes first: the path the application
/// names (`local_cache_path`, a cache Android empties) is often gone, the
/// provider's copy is the one an extraction keeps.
pub fn read_with_parts(db: &Database, files: &[PartFile]) -> Store {
    let package = "com.google.android.apps.messaging";
    let selves = rows_of(db, "self_participants");
    let participants = rows_of(db, "participants");
    let mut owners: HashSet<i64> = selves
        .iter()
        .filter_map(|r| int(r, "participant_id"))
        .collect();
    // An older store, or one whose table is empty: the owner's rows are those
    // of a SIM subscription (every other person's `sub_id` is -2).
    if owners.is_empty() {
        owners = participants
            .iter()
            .filter(|r| int(r, "sub_id").is_some_and(|s| s != -2))
            .filter_map(|r| int(r, "_id"))
            .collect();
    }
    let own_number = selves
        .iter()
        .find_map(|r| text(r, "phone_number").filter(|n| !n.is_empty()));

    let mut people: HashMap<i64, Person> = HashMap::new();
    for r in participants {
        let Some(pk) = int(&r, "_id") else {
            continue;
        };
        let name = ["full_name", "first_name", "alias"]
            .into_iter()
            .find_map(|c| text(&r, c).filter(|n| !n.trim().is_empty()));
        let display = text(&r, "display_destination").filter(|n| !n.is_empty());
        let id = text(&r, "normalized_destination")
            .filter(|n| !n.is_empty())
            .or_else(|| display.clone())
            .unwrap_or_else(|| format!("participant:{pk}"));
        people.insert(
            pk,
            Person {
                id,
                // A row of the phone's address book: a name alone may be a
                // service's own (an RCS business) or an alias.
                in_address_book: int(&r, "contact_id").unwrap_or(-1) > 0,
                name,
                display,
            },
        );
    }
    let label = |pk: i64| {
        people.get(&pk).map(|p| {
            p.name
                .clone()
                .or_else(|| p.display.clone())
                .unwrap_or_else(|| p.id.clone())
        })
    };

    // Who is in each conversation (the owner is not a member of their own).
    let mut in_chat: HashMap<i64, Vec<i64>> = HashMap::new();
    for r in rows_of(db, "conversation_participants") {
        if let (Some(chat), Some(p)) = (int(&r, "conversation_id"), int(&r, "participant_id")) {
            if !owners.contains(&p) && people.contains_key(&p) {
                let list = in_chat.entry(chat).or_default();
                if !list.contains(&p) {
                    list.push(p);
                }
            }
        }
    }

    let mut chats = Vec::new();
    let mut key_of: HashMap<i64, (String, ChatKind)> = HashMap::new();
    let mut counts: HashMap<String, u32> = HashMap::new();
    for r in rows_of(db, "conversations") {
        let Some(pk) = int(&r, "_id") else {
            continue;
        };
        let others = in_chat.remove(&pk).unwrap_or_default();
        let kind = if int(&r, "participant_count").unwrap_or(0) > 1 || others.len() > 1 {
            ChatKind::Group
        } else {
            ChatKind::Direct
        };
        let key = format!("conversation:{pk}");
        key_of.insert(pk, (key.clone(), kind));
        // Unnamed, a group is named by its people, as the application lists
        // it -- never by its first one, which would read as a conversation
        // with them alone.
        let name = text(&r, "name")
            .filter(|n| !n.trim().is_empty())
            .or_else(|| match kind {
                ChatKind::Group => {
                    let names: Vec<String> = others.iter().filter_map(|p| label(*p)).collect();
                    (!names.is_empty()).then(|| names.join(", "))
                }
                _ => others.first().and_then(|p| label(*p)),
            });
        let mut chat = Chat::new(key, kind, name);
        chat.archived = int(&r, "archive_status") == Some(1);
        chat.unread = int(&r, "unread_count")
            .unwrap_or(0)
            .clamp(0, i64::from(u32::MAX)) as u32;
        chat.last_message = when(int(&r, "sort_timestamp"));
        chat.created = when(int(&r, "creation_timestamp"));
        for p in &others {
            *counts.entry(people[p].id.clone()).or_default() += 1;
        }
        // A conversation's people, a direct one's included: how a contact finds
        // the conversations it is in (its key names none of them).
        chat.members = others
            .iter()
            .map(|p| Member {
                id: people[p].id.clone(),
                name: people[p].name.clone(),
                admin: false,
                active: true,
            })
            .collect();
        chats.push(chat);
    }

    // What each message holds: its text, and its files.
    let mut texts: HashMap<i64, Vec<String>> = HashMap::new();
    let mut attachments: HashMap<i64, Vec<(i64, String, Attachment)>> = HashMap::new();
    // The messages' times, for the files the provider wrote: a first pass over
    // the table (read a row at a time, never held whole).
    let mut times: HashMap<i64, i64> = HashMap::new();
    // Only when there are provider files to tell apart.
    if !files.is_empty() {
        each_row(
            db,
            "messages",
            Some("_id"),
            super::MAX_STORE_ROWS,
            &mut |r| {
                let t = int(&r, "received_timestamp")
                    .filter(|t| *t > 0)
                    .or_else(|| int(&r, "sent_timestamp"));
                if let (Some(id), Some(t)) = (int(&r, "_id"), t) {
                    times.insert(id, t);
                }
            },
        );
    }
    let provider_files = PartIndex::new(files);
    let mut wants: Vec<Want> = Vec::new();
    each_row(db, "parts", Some("_id"), super::MAX_STORE_ROWS, &mut |r| {
        let (Some(pk), Some(message)) = (int(&r, "_id"), int(&r, "message_id")) else {
            return;
        };
        let content_type = text(&r, "content_type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if content_type.starts_with("text/") && !content_type.contains("vcard") {
            if let Some(t) = text(&r, "text").filter(|t| !t.trim().is_empty()) {
                texts.entry(message).or_default().push(t);
            }
        } else if content_type == "application/smil" {
            // An MMS's layout (where its picture and its text sit): no file.
        } else if content_type.starts_with("application/vnd.gsma.botmessage") {
            // An RCS business message: its card, as the application sent it.
            if let Some(t) = text(&r, "text").filter(|t| !t.trim().is_empty()) {
                texts.entry(message).or_default().push(t);
            }
        } else {
            let uri = text(&r, "uri");
            // A part that names its own file (an RCS file, `file://...`; a URI's
            // path is percent-encoded: `My%20Photo.jpg`) is that file.
            let own = uri.as_deref().and_then(|u| {
                let path = crate::util::percent_decode(u.strip_prefix("file://")?, false);
                Some(relative(&path, package))
            });
            // An MMS part (`content://mms/part/<n>`): the file the provider kept,
            // told among the `PART_` files by the part's size and its message's
            // time -- before the application's cache, which Android empties.
            let mms = uri
                .as_deref()
                .is_none_or(|u| u.starts_with("content://mms"));
            // Its provider's file is chosen once every part is known (see
            // `PartIndex::unambiguous`): it then replaces the cache's path.
            if own.is_none() && mms {
                if let (Some(size), Some(&time)) = (
                    int(&r, "file_size_bytes").filter(|s| *s > 0),
                    times.get(&message),
                ) {
                    wants.push((message, pk, size, time));
                }
            }
            // A path, never an address (`content://...` names no file): the
            // application's own relative to its folder, another one of the phone
            // as written (the treatment finds it in the extraction).
            let path = own
                .or_else(|| text(&r, "local_cache_path").map(|p| relative(&p, package)))
                .or_else(|| {
                    text(&r, "storage_uri")
                        .filter(|u| !u.contains("://"))
                        .map(|p| relative(&p, package))
                });
            let (lat, lon) = (real(&r, "latitude"), real(&r, "longitude"));
            attachments.entry(message).or_default().push((
                pk,
                content_type,
                Attachment {
                    path,
                    title: text(&r, "file_name").or_else(|| text(&r, "content_description")),
                    size: int(&r, "file_size_bytes")
                        .filter(|s| *s > 0)
                        .map(|s| s as u64),
                    duration_s: int(&r, "duration")
                        .filter(|d| *d > 0)
                        .map(|d| (d / 1000) as u64),
                    latitude: lat.filter(|v| *v != 0.0),
                    longitude: lon.filter(|v| *v != 0.0),
                    ..Attachment::default()
                },
            ));
        }
    });
    let chosen = provider_files.unambiguous(&wants);
    for (message, parts) in attachments.iter_mut() {
        for (pk, _, a) in parts.iter_mut() {
            if let Some(f) = chosen.get(&(*message, *pk)) {
                a.path = Some(f.path.clone());
            }
        }
    }

    let mut messages = Vec::new();
    each_row(
        db,
        "messages",
        Some("_id"),
        super::MAX_STORE_ROWS,
        &mut |r| {
            // A row id from the evidence at or above the extra parts' (a damaged
            // row) would pass for one of them: skipped.
            let (Some(row), Some((chat, _))) = (
                int(&r, "_id").filter(|id| (0..PART_ROW_BASE).contains(id)),
                int(&r, "conversation_id").and_then(|c| key_of.get(&c)),
            ) else {
                return;
            };
            let sender_row = int(&r, "sender_id");
            let from_me = sender_row.is_some_and(|s| owners.contains(&s));
            let sender = (!from_me)
                .then(|| sender_row.and_then(|s| people.get(&s)))
                .flatten();
            let mut said: Vec<String> = text(&r, "mms_subject")
                .filter(|s| !s.trim().is_empty())
                .into_iter()
                .collect();
            said.extend(texts.remove(&row).unwrap_or_default());
            let mut parts = attachments.remove(&row).unwrap_or_default().into_iter();
            let first = parts.next();
            let sent =
                when(int(&r, "sent_timestamp")).or_else(|| when(int(&r, "received_timestamp")));
            let message_kind = first.as_ref().map_or(MessageKind::Text, |(_, ct, a)| {
                if a.latitude.is_some() {
                    MessageKind::Location
                } else {
                    kind_of_file(ct)
                }
            });
            let make = |row: i64, kind: MessageKind, text: Option<String>, attachment| Message {
                chat: chat.clone(),
                row,
                id: None,
                from_me,
                sender: sender.map(|p| p.id.clone()),
                sender_name: sender.and_then(|p| p.name.clone().or_else(|| p.display.clone())),
                sent: sent.clone(),
                kind,
                text,
                status: int(&r, "message_status"),
                starred: false,
                event: None,
                attachment,
                quote: None,
                reactions: None,
                edits: None,
                receipts: None,
                forwarded: None,
            };
            let mut head = make(
                row,
                message_kind,
                (!said.is_empty()).then(|| said.join("\n")),
                first.map(|(_, _, a)| a),
            );
            head.id = text(&r, "rcs_message_id")
                .or_else(|| text(&r, "sms_message_uri"))
                .or_else(|| text(&r, "cloud_sync_id"));
            messages.push(head);
            for (part, content_type, attachment) in parts {
                // A row id from the evidence that cannot sit above the messages' and
                // below 2^53 (what the view's numbers hold exactly) is a damaged
                // part, skipped (never an overflow).
                let Some(part_row) = Some(part)
                    .filter(|p| (0..(1 << 53) - PART_ROW_BASE).contains(p))
                    .map(|p| PART_ROW_BASE + p)
                else {
                    continue;
                };
                messages.push(make(
                    part_row,
                    kind_of_file(&content_type),
                    None,
                    Some(attachment),
                ));
            }
        },
    );

    let mut contacts: Vec<Contact> = people
        .values()
        .filter(|p| counts.contains_key(&p.id))
        .map(|p| Contact {
            id: p.id.clone(),
            name: p.name.clone().filter(|_| p.in_address_book),
            push_name: p.name.clone().filter(|_| !p.in_address_book),
            // Never the identifier made up for one without a number.
            phone: p
                .display
                .clone()
                .or_else(|| Some(p.id.clone()).filter(|id| !id.starts_with("participant:"))),
            address_book: p.in_address_book,
            chats: counts.get(&p.id).copied().unwrap_or(0),
            ..Contact::default()
        })
        .collect();
    // One per number: the address book's entry with a name first, the same one
    // from run to run (`dedup_by` keeps the first).
    contacts.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then(b.address_book.cmp(&a.address_book))
            .then(b.name.is_some().cmp(&a.name.is_some()))
            .then(a.name.cmp(&b.name))
            .then(a.phone.cmp(&b.phone))
    });
    contacts.dedup_by(|a, b| a.id == b.id);

    Store {
        account: Account {
            app: APP,
            id: own_number,
            name: None,
            facts: Vec::new(),
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
