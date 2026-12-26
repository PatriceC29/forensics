//! Life360 on iOS (`com.life360.safetymap`): the messages of its circles, `Library/Application Support/
//! Messaging.sqlite` of its data container, a Core Data store (its write-ahead log beside it).
//!
//! - `ZCHATCIRCLE` (`ZCIRCLEID`, `ZNAME`, `ZCREATEDAT`): a circle -- the group the people share their
//!   places with;
//! - `ZCHATMEMBER` (one row per person and circle: `ZMEMBERID`, `ZFIRSTNAME`, `ZLASTNAME`, `ZEMAIL`, `ZPHONE`,
//!   `ZISLOGGEDINUSER` the account's own, `ZISADMIN`, `ZCIRCLE`);
//! - `ZCHATMESSAGETHREAD` (`ZTHREADID`, `ZCIRCLE`) and `Z_2MESSAGETHREADS` (its participants);
//! - `ZCHATMESSAGE` (`ZTHREAD`, `ZSENDER` a member's key, `ZDATE` seconds since 2001 UTC, `ZMESSAGETEXT`,
//!   `ZPHOTO`, `ZLOCATION`, **`ZISLOCALLYDELETED`** -- a message the user deleted stays, words and all);
//! - `ZCHATMESSAGEPHOTO` (`ZREMOTEURL`, `ZWIDTH`, `ZHEIGHT`): **the picture is on the server**; the
//!   application keeps no copy of it here (only the people's avatars are in its image cache);
//! - `ZCHATMESSAGELOCATION` (`ZLATITUDE`, `ZLONGITUDE`, `ZNAME`, `ZADDRESS1`, `ZADDRESS2`).
//!
//! The text of a picture's message is the application's placeholder ("… sent a photo. Update app to view
//! photo."): it is replaced by the picture.
//!
//! **Check-ins** are not in the store: the application's HTTP cache (`Library/Caches/com.life360.safetymap/
//! Cache.db`) keeps the server's replies to `…/circles/<circle>/allplaces` and `…/checkin` -- each place
//! with its circle, `owner_id` (who checked in), `name`, `address`, `latitude`, `longitude` and `source_id`
//! (`<venue>:<object id>`: **the 12-byte object id begins with the check-in's time**, seconds since 1970;
//! checked on both check-ins of the reference image). They are shown as places sent to the circle's
//! conversation.

use std::collections::HashMap;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::sqlite::rows::{int, real, text};
use crate::sqlite::Database;

pub const APP: &str = "life360";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
const COCOA: f64 = 978_307_200.0;

/// Whether `path` may be Life360's message store (the name is common: [`is_store`] tells by its tables).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.ends_with("/library/application support/messaging.sqlite")
}

/// Whether `db` is Life360's (its circles' tables).
pub fn is_store(db: &Database) -> bool {
    matches!(db.table("ZCHATCIRCLE"), Ok(Some(_)))
        && matches!(db.table("ZCHATMESSAGE"), Ok(Some(_)))
}

/// The data container (above `Library/`).
pub fn container_of(path: &str) -> Option<&str> {
    let lower = path.to_ascii_lowercase();
    lower
        .rfind("/library/application support/")
        .map(|i| &path[..i])
}

fn when(secs: Option<f64>) -> Option<String> {
    let s = secs.filter(|s| s.is_finite() && *s != 0.0)?;
    super::utc_millis(Some(((s + COCOA) * 1000.0) as i64))
}

fn full_name(first: Option<String>, last: Option<String>) -> Option<String> {
    let name = [first, last]
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    (!name.is_empty()).then_some(name)
}

/// A check-in the HTTP cache keeps.
#[derive(Debug, Clone, PartialEq)]
pub struct Checkin {
    pub id: String,
    pub circle: String,
    pub owner: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// The time the place's object id holds.
    pub time: Option<String>,
}

/// Whether a cached address is a reply that lists check-ins.
pub fn is_checkin_url(url: &str) -> bool {
    url.contains("life360.com/")
        && url.contains("/circles/")
        && ["/allplaces", "/checkin", "/membercheckin"]
            .iter()
            .any(|e| url.split('?').next().is_some_and(|u| u.ends_with(e)))
}

/// The time at the start of an object id (24 hexadecimal digits: 4 bytes of seconds since 1970).
fn object_id_time(id: &str) -> Option<String> {
    let id = id.trim();
    (id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(())?;
    let secs = i64::from_str_radix(&id[..8], 16).ok()?;
    super::utc_millis(Some(secs.checked_mul(1000)?))
}

/// The check-ins of the cached replies (`bodies`: one JSON reply each), once per place.
pub fn checkins(bodies: &[&[u8]]) -> Vec<Checkin> {
    let mut out: Vec<Checkin> = Vec::new();
    for body in bodies {
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else {
            continue;
        };
        let places: Vec<&serde_json::Value> = match json.get("places") {
            Some(serde_json::Value::Array(a)) => a.iter().collect(),
            _ => vec![&json],
        };
        for p in places {
            let s = |k: &str| {
                p.get(k)
                    .and_then(|v| v.as_str())
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            };
            let (Some(id), Some(circle)) = (s("id"), s("circle_id")) else {
                continue;
            };
            if out.iter().any(|c| c.id == id) {
                continue;
            }
            out.push(Checkin {
                time: s("source_id").and_then(|v| v.rsplit(':').next().and_then(object_id_time)),
                id,
                circle,
                owner: s("owner_id"),
                name: s("name"),
                address: s("address"),
                latitude: p.get("latitude").and_then(|v| v.as_f64()),
                longitude: p.get("longitude").and_then(|v| v.as_f64()),
            });
        }
    }
    out
}

pub fn read(db: &Database, places: &[Checkin]) -> Store {
    let rows = |t: &str| super::store_rows(db, t, Some("Z_PK"));
    // The circles.
    let mut circles: HashMap<i64, (String, Option<String>, Option<String>)> = HashMap::new();
    for r in rows("ZCHATCIRCLE") {
        if let (Some(pk), Some(id)) = (int(&r, "Z_PK"), text(&r, "ZCIRCLEID")) {
            circles.insert(pk, (id, text(&r, "ZNAME"), when(real(&r, "ZCREATEDAT"))));
        }
    }
    // The people: one row per person and circle, the member id their identity.
    struct Person {
        id: String,
        name: Option<String>,
        me: bool,
        admin: bool,
        circle: Option<i64>,
        email: Option<String>,
        phone: Option<String>,
    }
    let mut people: HashMap<i64, Person> = HashMap::new();
    for r in rows("ZCHATMEMBER") {
        let (Some(pk), Some(id)) = (int(&r, "Z_PK"), text(&r, "ZMEMBERID")) else {
            continue;
        };
        people.insert(
            pk,
            Person {
                id,
                name: full_name(text(&r, "ZFIRSTNAME"), text(&r, "ZLASTNAME")),
                me: int(&r, "ZISLOGGEDINUSER") == Some(1),
                admin: int(&r, "ZISADMIN") == Some(1),
                circle: int(&r, "ZCIRCLE"),
                email: text(&r, "ZEMAIL"),
                phone: text(&r, "ZPHONE"),
            },
        );
    }
    let owner = people.values().find(|p| p.me);
    // The threads, by key: a thread is its circle's conversation.
    let mut participants: HashMap<i64, Vec<i64>> = HashMap::new();
    for r in super::store_rows(db, "Z_2MESSAGETHREADS", None) {
        if let (Some(p), Some(t)) = (int(&r, "Z_2PARTICIPANTS"), int(&r, "Z_7MESSAGETHREADS")) {
            participants.entry(t).or_default().push(p);
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut chat_of: HashMap<i64, String> = HashMap::new();
    // The conversation of each circle (by its server id), for its check-ins.
    let mut chat_of_circle: HashMap<String, String> = HashMap::new();
    for r in rows("ZCHATMESSAGETHREAD") {
        let (Some(pk), Some(id)) = (int(&r, "Z_PK"), text(&r, "ZTHREADID")) else {
            continue;
        };
        let circle = int(&r, "ZCIRCLE").and_then(|c| circles.get(&c));
        let mut chat = Chat::new(
            id.clone(),
            ChatKind::Group,
            circle.and_then(|c| c.1.clone()),
        );
        chat.created = circle.and_then(|c| c.2.clone());
        chat.removed = int(&r, "ZISLOCALLYDELETED") == Some(1);
        let mut members: Vec<&Person> = participants
            .get(&pk)
            .into_iter()
            .flatten()
            .filter_map(|p| people.get(p))
            .collect();
        // Without the link table, the circle's people.
        if members.is_empty() {
            let c = int(&r, "ZCIRCLE");
            members = people.values().filter(|p| p.circle == c).collect();
        }
        chat.members = members
            .iter()
            .map(|p| Member {
                id: p.id.clone(),
                name: p.name.clone(),
                admin: p.admin,
                active: true,
            })
            .collect();
        if let Some(c) = circle {
            chat_of_circle.insert(c.0.clone(), id.clone());
        }
        chat_of.insert(pk, id);
        chats.push(chat);
    }
    // The pictures and places, by message key.
    // The picture's address, width and height.
    type Photo = (Option<String>, Option<f64>, Option<f64>);
    let mut photos: HashMap<i64, Photo> = HashMap::new();
    for r in rows("ZCHATMESSAGEPHOTO") {
        if let Some(m) = int(&r, "ZMESSAGE") {
            photos.insert(
                m,
                (
                    text(&r, "ZREMOTEURL"),
                    real(&r, "ZWIDTH"),
                    real(&r, "ZHEIGHT"),
                ),
            );
        }
    }
    let mut locations: HashMap<i64, crate::sqlite::rows::Row> = HashMap::new();
    for r in rows("ZCHATMESSAGELOCATION") {
        if let Some(m) = int(&r, "ZMESSAGE") {
            locations.insert(m, r);
        }
    }
    let mut messages: Vec<Message> = Vec::new();
    let (mut pictures, mut deleted) = (0usize, 0usize);
    for r in rows("ZCHATMESSAGE") {
        let (Some(row), Some(chat)) = (
            int(&r, "Z_PK"),
            int(&r, "ZTHREAD").and_then(|t| chat_of.get(&t)),
        ) else {
            continue;
        };
        let sender = int(&r, "ZSENDER").and_then(|s| people.get(&s));
        let from_me = sender.is_some_and(|p| p.me);
        let words = text(&r, "ZMESSAGETEXT")
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .map(|t| t.chars().take(MAX_TEXT).collect::<String>());
        let mut m = Message {
            chat: chat.clone(),
            row,
            id: text(&r, "ZMESSAGEID").or_else(|| text(&r, "ZCLIENTMESSAGEID")),
            from_me,
            sender: (!from_me).then(|| sender.map(|p| p.id.clone())).flatten(),
            sender_name: (!from_me)
                .then(|| sender.and_then(|p| p.name.clone()))
                .flatten(),
            sent: when(real(&r, "ZDATE")),
            kind: MessageKind::Text,
            text: words.clone(),
            status: int(&r, "ZSENTSTATUSASINTEGER"),
            starred: int(&r, "ZISLIKED") == Some(1),
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        };
        if let Some((url, w, h)) = int(&r, "ZPHOTO").and(photos.get(&row)) {
            pictures += 1;
            m.kind = MessageKind::Image;
            // The words are the application's placeholder for an older version: not the user's.
            m.text = match (w, h) {
                (Some(w), Some(h)) if *w > 0.0 && *h > 0.0 => Some(format!(
                    "{} x {} (kept on the server)",
                    *w as i64, *h as i64
                )),
                _ => Some("(kept on the server)".into()),
            };
            m.attachment = Some(Attachment {
                url: url.clone(),
                title: url
                    .as_deref()
                    .and_then(|u| u.rsplit('/').next())
                    .map(str::to_string),
                ..Default::default()
            });
        } else if let Some(p) = int(&r, "ZLOCATION").and(locations.get(&row)) {
            m.kind = MessageKind::Location;
            let label = [text(p, "ZNAME"), text(p, "ZADDRESS1"), text(p, "ZADDRESS2")]
                .into_iter()
                .flatten()
                .filter(|s| !s.trim().is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            m.attachment = Some(Attachment {
                latitude: real(p, "ZLATITUDE"),
                longitude: real(p, "ZLONGITUDE"),
                title: (!label.is_empty()).then_some(label),
                ..Default::default()
            });
        }
        // Deleted by the user on the phone: the row and its words are still here.
        if int(&r, "ZISLOCALLYDELETED") == Some(1) {
            deleted += 1;
            m.kind = MessageKind::Deleted;
        }
        messages.push(m);
    }
    let mut facts = Vec::new();
    // The check-ins, as places sent to the circle's conversation (a circle without one gets its own).
    let me = owner.map(|o| o.id.clone());
    for (n, c) in places.iter().enumerate() {
        let chat = match chat_of_circle.get(&c.circle) {
            Some(k) => k.clone(),
            None => {
                let name = circles
                    .values()
                    .find(|x| x.0 == c.circle)
                    .and_then(|x| x.1.clone());
                chats.push(Chat::new(c.circle.clone(), ChatKind::Group, name));
                chat_of_circle.insert(c.circle.clone(), c.circle.clone());
                c.circle.clone()
            }
        };
        let from_me = c.owner.is_some() && c.owner == me;
        let who = c
            .owner
            .as_ref()
            .and_then(|o| people.values().find(|p| &p.id == o));
        let label = [c.name.clone(), c.address.clone()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ");
        messages.push(Message {
            chat,
            // After the store's own rows: a check-in has no row of its own.
            row: 1_000_000_000 + n as i64,
            id: Some(c.id.clone()),
            from_me,
            sender: (!from_me).then(|| c.owner.clone()).flatten(),
            sender_name: (!from_me)
                .then(|| who.and_then(|p| p.name.clone()))
                .flatten(),
            sent: c.time.clone(),
            kind: MessageKind::Location,
            text: Some(format!("Checked in: {label}")),
            status: None,
            starred: false,
            event: None,
            attachment: Some(Attachment {
                latitude: c.latitude,
                longitude: c.longitude,
                title: (!label.is_empty()).then_some(label),
                ..Default::default()
            }),
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }
    if !places.is_empty() {
        facts.push(Fact {
            key: "check-ins".into(),
            value: format!("{} from the application's HTTP cache", places.len()),
        });
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    let mut last: HashMap<&str, &str> = HashMap::new();
    for m in &messages {
        if let Some(s) = m.sent.as_deref() {
            last.insert(&m.chat, s);
        }
    }
    for c in &mut chats {
        c.last_message = last.get(c.key.as_str()).map(|s| s.to_string());
    }
    // The people, once each (a person is in several circles).
    let mut contacts: Vec<Contact> = Vec::new();
    for p in people.values() {
        if p.me || contacts.iter().any(|c| c.id == p.id) {
            continue;
        }
        contacts.push(Contact {
            id: p.id.clone(),
            name: p.name.clone(),
            phone: p.phone.clone(),
            ..Default::default()
        });
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    if let Some(e) = owner.and_then(|o| o.email.clone()) {
        facts.push(Fact {
            key: "email".into(),
            value: e,
        });
    }
    if let Some(p) = owner.and_then(|o| o.phone.clone()) {
        facts.push(Fact {
            key: "phone".into(),
            value: p,
        });
    }
    let mut names: Vec<String> = circles.values().filter_map(|c| c.1.clone()).collect();
    names.sort();
    if !names.is_empty() {
        facts.push(Fact {
            key: "circles".into(),
            value: names.join(", "),
        });
    }
    if pictures > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{pictures} pictures, kept on the server (no copy in the application)"),
        });
    }
    if deleted > 0 {
        facts.push(Fact {
            key: "deleted".into(),
            value: format!("{deleted} deleted by the user, still in the store"),
        });
    }
    Store {
        account: Account {
            app: APP,
            id: owner.map(|o| o.id.clone()),
            name: owner.and_then(|o| o.name.clone()),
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
