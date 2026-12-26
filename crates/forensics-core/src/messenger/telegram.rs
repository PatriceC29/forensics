//! Telegram on a Mac (and in an iOS backup): the account's `Postbox`,
//! `<Group Container>/account-<id>/postbox/db/db_sqlite`, a plain SQLite
//! database of numbered tables whose values are Telegram's own binary encoding
//! (`postbox`). The ones read:
//!
//! - `t2`: the peers, by peer id (big-endian i64); a user has `fn`/`ln` (names),
//!   `un` (user name), `p` (phone), a group or channel `t` (title).
//! - `t7`: the messages, by `peer id | timestamp | namespace | message id`
//!   (big-endian i64, i32, i32, i32); the value is the flags, the author, the
//!   text, the attributes and the media embedded in it or referenced in `t6`.
//! - `t6`: media shared by several messages, by `namespace (i32) | id (i64)`.
//!
//! The files the messages name are in `postbox/media/`, named after their
//! resource (`telegram-cloud-document-<dc>-<id>`, a download not finished has
//! `_partial` added). The write-ahead log is applied by the SQLite reader.

mod postbox;

use std::collections::HashMap;

use super::{
    author_label, quote_line, words_of, Account, Attachment, Chat, ChatKind, Contact, Fact,
    Message, MessageKind, PictureOwner, PictureSource, ProfilePicture, Store,
};
use crate::sqlite::{Database, Value};
use postbox::{decode_root, root_kind, type_hash, Object, Value as Postbox};

pub const APP: &str = "telegram";

/// Messages read at most.
const MAX_MESSAGES: usize = 3_000_000;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Participants kept of one group's cached list.
const MAX_PARTICIPANTS: usize = 100_000;
/// A group participant's kind (`GroupParticipant.v`): the others are members.
const PARTICIPANT_CREATOR: i32 = 1;
const PARTICIPANT_ADMIN: i32 = 2;
/// `MessageFlags.Incoming`.
const INCOMING: u32 = 4;

/// Whether `path` is a Postbox database.
pub fn is_database(path: &str) -> bool {
    path.to_lowercase()
        .replace('\\', "/")
        .ends_with("/postbox/db/db_sqlite")
}

/// The account's `postbox` folder, the one the media folder is in.
pub fn postbox_folder(db_path: &str) -> Option<&str> {
    db_path.get(..db_path.to_lowercase().rfind("/db/")?)
}

/// A peer id's namespace (0 user, 1 group, 2 channel, 3 secret chat) and number.
fn split(peer: i64) -> (i64, i64) {
    ((peer >> 32) & 0x7, peer & 0xffff_ffff)
}

struct Types {
    image: i32,
    file: i32,
    webpage: i32,
    action: i32,
    map: i32,
    contact: i32,
    reply: i32,
    reactions: i32,
    group_data: i32,
}

impl Types {
    fn new() -> Self {
        Types {
            image: type_hash("TelegramMediaImage"),
            file: type_hash("TelegramMediaFile"),
            webpage: type_hash("TelegramMediaWebpage"),
            action: type_hash("TelegramMediaAction"),
            map: type_hash("TelegramMediaMap"),
            contact: type_hash("TelegramMediaContact"),
            reply: type_hash("ReplyMessageAttribute"),
            reactions: type_hash("ReactionsMessageAttribute"),
            group_data: type_hash("CachedGroupData"),
        }
    }
}

/// `TelegramMediaActionType`, by its raw value: what a service message is.
const ACTIONS: &[&str] = &[
    "unknown",
    "groupCreated",
    "addedMembers",
    "removedMembers",
    "photoUpdated",
    "titleUpdated",
    "pinnedMessageUpdated",
    "joinedByLink",
    "channelMigratedFromGroup",
    "groupMigratedToChannel",
    "historyCleared",
    "historyScreenshot",
    "messageAutoremoveTimeoutUpdated",
    "gameScore",
    "phoneCall",
    "paymentSent",
    "customText",
    "botDomainAccessGranted",
    "botSentSecureValues",
    "peerJoined",
    "phoneNumberRequest",
    "geoProximityReached",
    "groupPhoneCall",
    "inviteToGroupPhoneCall",
    "setChatTheme",
    "joinedByRequest",
    "webViewData",
    "giftPremium",
    "topicCreated",
    "topicEdited",
    "suggestedProfilePhoto",
    "attachMenuBotAllowed",
    "requestedPeer",
    "setChatWallpaper",
    "setSameChatWallpaper",
    "botAppAccessGranted",
    "giftCode",
    "giveawayLaunched",
    "joinedChannel",
    "giveawayResults",
    "boostsApplied",
    "paymentRefunded",
    "giftStars",
    "prizeStars",
    "starGift",
    "starGiftUnique",
    "paidMessagesRefunded",
    "paidMessagesPriceEdited",
    "conferenceCall",
    "todoCompletions",
    "todoAppendTasks",
    "suggestedPostApprovalStatus",
    "giftTon",
    "suggestedPostSuccess",
    "suggestedPostRefund",
    "suggestedBirthday",
    "starGiftPurchaseOffer",
    "starGiftPurchaseOfferDeclined",
    "unknown",
    "groupCreatorChange",
    "copyProtectionToggle",
    "copyProtectionRequest",
    "managedBotCreated",
    "pollOptionAppended",
];

/// The people a service message names: a list of ids, or a blob of a count and
/// as many ids (8 bytes each).
fn peer_ids(m: &Object) -> Vec<i64> {
    match m.get("peerIds") {
        Some(Postbox::Int64Array(ids)) => ids.clone(),
        Some(Postbox::Bytes(b)) => b
            .get(4..)
            .unwrap_or_default()
            .chunks_exact(8)
            .map(|c| i64::from_le_bytes(c.try_into().unwrap()))
            .collect(),
        _ => Vec::new(),
    }
}

/// A service message as `action: detail`: the word is Telegram's own, the detail
/// the members it names, the title, the length of a call and how it ended.
fn action_text(m: &Object, name_of: &dyn Fn(i64) -> String) -> String {
    let code = m.int("_rawValue").unwrap_or(0);
    let word = usize::try_from(code)
        .ok()
        .and_then(|c| ACTIONS.get(c))
        .map_or_else(|| format!("action {code}"), |w| (*w).to_string());
    let mut details: Vec<String> = Vec::new();
    let ids = peer_ids(m);
    if !ids.is_empty() {
        details.push(
            ids.iter()
                .map(|id| name_of(*id))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if let Some(t) = m.string("title") {
        details.push(t.to_string());
    }
    if let Some(d) = m.int("dur").or(m.int("d")).filter(|d| *d > 0) {
        details.push(format!("{d} s"));
    }
    if let Some(r) = m.int("dr") {
        details.push(
            match r {
                0 => "missed",
                1 => "disconnected",
                2 => "hung up",
                3 => "busy",
                _ => "ended",
            }
            .to_string(),
        );
    }
    if let Some(t) = m.int("t").filter(|t| *t > 0) {
        details.push(format!("{t} s"));
    }
    if details.is_empty() {
        word
    } else {
        format!("{word}: {}", details.join("; "))
    }
}

struct Peer {
    name: Option<String>,
    username: Option<String>,
    phone: Option<String>,
    /// The files of its photo (`ph`: a picture in each size), the largest first.
    photo: Vec<String>,
}

fn blob(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Blob(b) => Some(b),
        _ => None,
    }
}

fn be_i64(b: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn be_i32(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The timestamp and the namespace of a message key, from its two middle fields. The macOS
/// client writes `peer | timestamp | namespace | id`; recent iOS builds (Telegram 10.x, 2024)
/// write `peer | namespace | timestamp | id`. A namespace is a small number (0 cloud, 1 secret,
/// 2 local, 3 scheduled...), a timestamp is not: told apart by that.
fn key_times(first: i32, second: i32) -> (i32, i32) {
    if (0..=15).contains(&first) && second > 100_000_000 {
        (second, first)
    } else {
        (first, second)
    }
}

fn when(seconds: i32) -> Option<String> {
    crate::dates::text(i64::from(seconds)).filter(|_| seconds > 0)
}

fn peer_of(o: &Object) -> Peer {
    let name = match (o.string("fn"), o.string("ln")) {
        (Some(f), Some(l)) => Some(format!("{f} {l}")),
        (Some(n), None) | (None, Some(n)) => Some(n.to_string()),
        (None, None) => o.string("t").map(String::from),
    };
    let mut sizes: Vec<(i64, String)> = o
        .objects("ph")
        .iter()
        .filter_map(|rep| {
            let r = rep.object("r")?;
            let file = format!(
                "telegram-cloud-file-{}-{}-{}-{}",
                r.int("d")?,
                r.int("v")?,
                r.int("l")?,
                r.int("s")?
            );
            Some((rep.int("dx")?.checked_mul(rep.int("dy")?)?, file))
        })
        .collect();
    sizes.sort_by_key(|(area, _)| std::cmp::Reverse(*area));
    Peer {
        name,
        username: o.string("un").map(String::from),
        phone: o.string("p").map(String::from),
        photo: sizes.into_iter().map(|(_, file)| file).collect(),
    }
}

/// The rows `(rowid, key, value)` of a two-column table.
fn rows(db: &Database, table: &str, max: usize) -> Vec<(i64, Vec<u8>, Vec<u8>)> {
    let Ok(Some(t)) = db.table(table) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    db.read(&t, &mut |rowid, values| {
        if let (Some(rowid), [k, v, ..]) = (rowid, values.as_slice()) {
            // A peer's key is the id as an integer -- the table's rowid, which
            // the record leaves NULL -- the others' are blobs.
            let key = match k {
                Value::Null => Some(rowid.to_be_bytes().to_vec()),
                Value::Int(i) => Some(i.to_be_bytes().to_vec()),
                other => blob(other).map(<[u8]>::to_vec),
            };
            if let (Some(k), Some(v)) = (key, blob(v)) {
                out.push((rowid, k, v.to_vec()));
            }
        }
        crate::job::room(out.len(), max, table)
    });
    out
}

/// What a message carries, from its embedded media.
struct Carried {
    kind: MessageKind,
    text: Option<String>,
    attachment: Option<Attachment>,
    /// A call: whether it was a video call, its seconds, how it ended (`dr`).
    call: Option<(bool, Option<i64>, Option<i64>)>,
}

fn carried(media: &[Object], types: &Types, name_of: &dyn Fn(i64) -> String) -> Carried {
    let mut out = Carried {
        kind: MessageKind::Text,
        text: None,
        attachment: None,
        call: None,
    };
    let Some(m) = media.first() else {
        return out;
    };
    if m.kind == types.file {
        let res = m.object("r");
        let id = res.and_then(|r| r.int("f"));
        let dc = res.and_then(|r| r.int("d"));
        let mime = m.string("mt").unwrap_or_default();
        out.kind = if mime.starts_with("image/") {
            MessageKind::Image
        } else if mime.starts_with("video/") {
            MessageKind::Video
        } else if mime.starts_with("audio/") {
            MessageKind::Audio
        } else {
            MessageKind::Document
        };
        out.attachment = Some(Attachment {
            path: dc
                .zip(id)
                .map(|(d, f)| format!("telegram-cloud-document-{d}-{f}")),
            title: res.and_then(|r| r.string("fn")).map(String::from),
            size: m.int("s").filter(|s| *s > 0).map(|s| s as u64),
            ..Default::default()
        });
    } else if m.kind == types.image {
        out.kind = MessageKind::Image;
        // The largest size the message names; the device keeps the ones it downloaded.
        let best = m
            .objects("r")
            .iter()
            .max_by_key(|r| r.int("dx").unwrap_or(0) * r.int("dy").unwrap_or(0));
        let res = best.and_then(|r| r.object("r"));
        // A photo's size (`telegram-cloud-photo-size`) or a file location
        // (`telegram-cloud-file`: data centre, volume, local id, secret).
        out.attachment = Some(Attachment {
            path: res.and_then(|r| {
                if let (Some(i), Some(spec)) = (r.int("i"), r.string("s")) {
                    return Some(format!(
                        "telegram-cloud-photo-size-{}-{i}-{spec}",
                        r.int("d")?
                    ));
                }
                Some(format!(
                    "telegram-cloud-file-{}-{}-{}-{}",
                    r.int("d")?,
                    r.int("v")?,
                    r.int("l")?,
                    r.int("s")?
                ))
            }),
            size: res
                .and_then(|r| r.int("n"))
                .filter(|s| *s > 0)
                .map(|s| s as u64),
            ..Default::default()
        });
    } else if m.kind == types.webpage {
        out.kind = MessageKind::Link;
        out.attachment = Some(Attachment {
            url: m.string("u").or(m.string("pendingUrl")).map(String::from),
            ..Default::default()
        });
    } else if m.kind == types.map {
        out.kind = MessageKind::Location;
        let (la, lo) = (m.double("la"), m.double("lo"));
        out.attachment = Some(Attachment {
            // The picture of the map the application kept: `map-<latitude>-<longitude>-300x150`
            // in `postbox/media`, the coordinates written as the shortest text that reads back.
            path: la
                .zip(lo)
                .filter(|(a, o)| a.is_finite() && o.is_finite())
                .map(|(a, o)| map_file(a, o)),
            latitude: la,
            longitude: lo,
            title: m
                .object("ve")
                .and_then(|v| v.string("ti"))
                .map(String::from),
            ..Default::default()
        });
    } else if m.kind == types.contact {
        out.kind = MessageKind::Contact;
        let name = [m.string("fn"), m.string("ln")]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        out.attachment = Some(Attachment {
            contact: Some(name).filter(|n| !n.is_empty()),
            ..Default::default()
        });
    } else if m.kind == types.action {
        out.kind = MessageKind::System;
        out.text = Some(action_text(m, name_of));
        if ACTIONS.get(m.int("_rawValue").unwrap_or(-1) as usize) == Some(&"phoneCall") {
            out.kind = MessageKind::Call;
            out.call = Some((
                m.int("vc") == Some(1),
                m.int("d").filter(|d| *d > 0),
                m.int("dr"),
            ));
        }
    } else {
        out.kind = MessageKind::Other(i64::from(m.kind));
    }
    out
}

/// What a call says: its direction, its kind, its length, how it ended (`dr`: 0 missed, 1
/// disconnected, 2 hung up, 3 busy).
fn call_words(video: bool, outgoing: bool, seconds: Option<i64>, reason: Option<i64>) -> String {
    let way = match (reason, outgoing) {
        (Some(0), false) => "missed",
        (Some(0), true) => "unanswered",
        (Some(3), _) => "busy",
        (_, true) => "outgoing",
        (_, false) => "incoming",
    };
    let kind = if video { "video" } else { "audio" };
    match seconds {
        Some(s) => format!("{way} {kind} call ({}:{:02})", s / 60, s % 60),
        None => format!("{way} {kind} call"),
    }
}

/// The reactions of a message (`ReactionsMessageAttribute`): `rp` says who gave each (`p`, `v`), `r`
/// how many of each there are (`v`, `c`) -- the second when the first is empty.
fn reactions_text(a: &Object, name_of: &dyn Fn(i64) -> Option<String>) -> Option<String> {
    let list = |key: &str| match a.get(key) {
        Some(postbox::Value::ObjectArray(v)) => v.clone(),
        _ => Vec::new(),
    };
    let mut parts: Vec<String> = list("rp")
        .iter()
        .filter_map(|r| {
            let emoji = r.string("v")?;
            Some(match r.int("p").and_then(name_of) {
                Some(who) => format!("{emoji} {who}"),
                None => emoji.to_string(),
            })
        })
        .collect();
    if parts.is_empty() {
        parts = list("r")
            .iter()
            .filter_map(|r| {
                let emoji = r.string("v")?;
                Some(match r.int("c").filter(|c| *c > 1) {
                    Some(n) => format!("{emoji} x{n}"),
                    None => emoji.to_string(),
                })
            })
            .collect();
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// The file of a place's map picture in `postbox/media`: the coordinates as the shortest text that
/// reads back (what Swift prints), a negative longitude giving the `--` of the real names.
fn map_file(latitude: f64, longitude: f64) -> String {
    format!("map-{latitude}-{longitude}-300x150")
}

/// The conversations, people and messages of `db` (`postbox/db/db_sqlite`).
pub fn read(db: &Database) -> Store {
    let types = Types::new();
    let mut peers: HashMap<i64, Peer> = HashMap::new();
    for (_, key, value) in rows(db, "t2", MAX_MESSAGES) {
        if let (Some(id), Some(o)) = (be_i64(&key, 0), decode_root(&value)) {
            peers.insert(id, peer_of(&o));
        }
    }
    // The participants Telegram last gave for each group (`t18`, cached peer
    // data): `(user, role)`, the role being the participant's kind -- 0 member,
    // 1 creator, 2 administrator.
    let mut listed: HashMap<i64, HashMap<i64, i32>> = HashMap::new();
    for (_, key, value) in rows(db, "t18", MAX_MESSAGES) {
        let (Some(group), Some(o)) = (be_i64(&key, 0), decode_root(&value)) else {
            continue;
        };
        if o.kind != types.group_data {
            continue;
        }
        let people = o
            .object("p")
            .map(|p| p.objects("p"))
            .unwrap_or_default()
            .iter()
            .take(MAX_PARTICIPANTS)
            .filter_map(|p| Some((p.int("i")?, p.int("v").and_then(|v| i32::try_from(v).ok())?)));
        listed.insert(group, people.collect());
    }
    let peer_name = |id: i64| peers.get(&id).and_then(|p| p.name.clone());
    // Media several messages share, by (namespace, id).
    let mut shared: HashMap<(i32, i64), Object> = HashMap::new();
    for (_, key, value) in rows(db, "t6", MAX_MESSAGES) {
        let (Some(ns), Some(id)) = (be_i32(&key, 0), be_i64(&key, 4)) else {
            continue;
        };
        // `0`, then the object's length and bytes; `1` refers to a message.
        if value.first() == Some(&0) {
            if let Some(len) = value
                .get(1..5)
                .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
                .and_then(|n| usize::try_from(n).ok())
            {
                if let Some(o) = value.get(5..5 + len).and_then(decode_root) {
                    shared.insert((ns, id), o);
                }
            }
        }
    }

    let mut chats: HashMap<i64, Chat> = HashMap::new();
    // The people each group is seen to have: who wrote in it, who was added, who left.
    let mut members: HashMap<i64, std::collections::BTreeMap<i64, bool>> = HashMap::new();
    let mut messages = Vec::new();
    let mut own: HashMap<i64, u32> = HashMap::new();
    // Replies: the message's place in `messages`, and the identifier of what it answers.
    let mut replies: Vec<(usize, String)> = Vec::new();
    for (rowid, key, value) in rows(db, "t7", MAX_MESSAGES) {
        let (Some(peer), Some(first), Some(second), Some(mid)) = (
            be_i64(&key, 0),
            be_i32(&key, 8),
            be_i32(&key, 12),
            be_i32(&key, 16),
        ) else {
            continue;
        };
        let (ts, ns) = key_times(first, second);
        let Some(m) = parse_message(&value, types.reply, types.reactions) else {
            continue;
        };
        let incoming = m.flags & INCOMING != 0;
        if let (false, Some(author)) = (incoming, m.author) {
            *own.entry(author).or_default() += 1;
        }
        let mut media = m.media;
        for (rns, rid) in &m.referenced {
            if let Some(o) = shared.get(&(*rns, *rid)) {
                media.push(o.clone());
            }
        }
        if matches!(split(peer).0, 1 | 2) {
            let seen = members.entry(peer).or_default();
            if let (true, Some(author)) = (incoming, m.author) {
                seen.entry(author).or_insert(true);
            }
            for a in media.iter().filter(|a| a.kind == types.action) {
                // Created (1) and added (2) put people in, removed (3) takes them out.
                let live = match a.int("_rawValue") {
                    Some(1 | 2) => Some(true),
                    Some(3) => Some(false),
                    _ => None,
                };
                if let Some(live) = live {
                    for id in peer_ids(a) {
                        seen.insert(id, live);
                    }
                }
            }
        }
        let c = carried(&media, &types, &|id| {
            peers
                .get(&id)
                .and_then(|p| p.name.clone())
                .unwrap_or_else(|| id.to_string())
        });
        let (namespace, number) = split(peer);
        let chat = chats.entry(peer).or_insert_with(|| {
            let kind = match namespace {
                0 | 3 => ChatKind::Direct,
                1 => ChatKind::Group,
                2 => ChatKind::Broadcast,
                n => ChatKind::Other(n),
            };
            let name = peer_name(peer).or_else(|| Some(format!("{namespace}:{number}")));
            Chat::new(peer.to_string(), kind, name)
        });
        let sent = when(ts);
        if sent > chat.last_message {
            chat.last_message = sent.clone();
        }
        let sender = if incoming {
            m.author.map(|a| a.to_string())
        } else {
            None
        };
        // The message a reply answers: its peer (`p`), and `i`, its identifier
        // in the high 32 bits and its namespace in the low ones.
        if let Some((p, i)) = m
            .attributes
            .iter()
            .find(|a| a.kind == types.reply)
            .and_then(|a| Some((a.int("p")?, a.int("i")?)))
        {
            replies.push((
                messages.len(),
                format!("{p}:{}:{}", i & 0xffff_ffff, i >> 32),
            ));
        }
        messages.push(Message {
            chat: peer.to_string(),
            row: rowid,
            id: Some(format!("{peer}:{ns}:{mid}")),
            from_me: !incoming,
            sender_name: m
                .author
                .and_then(|a| peers.get(&a))
                .and_then(|p| p.name.clone()),
            sender,
            sent,
            kind: c.kind,
            text: Some(m.text)
                .filter(|t| !t.is_empty())
                .or_else(|| match c.call {
                    Some((video, seconds, reason)) => {
                        Some(call_words(video, !incoming, seconds, reason))
                    }
                    None => c.text.clone(),
                }),
            status: None,
            starred: false,
            event: None,
            attachment: c.attachment,
            quote: None,
            reactions: m
                .attributes
                .iter()
                .find(|a| a.kind == types.reactions)
                .and_then(|a| reactions_text(a, &|id| peers.get(&id).and_then(|p| p.name.clone()))),
            edits: None,
            receipts: None,
            forwarded: m.forwarded.then_some(1),
        });
    }

    // The photo of each person, group or channel, and the account's own.
    let mut pictures = Vec::new();
    for (id, p) in &peers {
        if p.photo.is_empty() {
            continue;
        }
        let owner = if split(*id).0 == 0 {
            PictureOwner::Contact
        } else {
            PictureOwner::Chat
        };
        pictures.push(ProfilePicture {
            owner,
            key: id.to_string(),
            source: PictureSource::Path(p.photo.clone()),
        });
    }
    pictures.sort_by(|a, b| a.key.cmp(&b.key));
    let mut contacts = Vec::new();
    for (id, p) in &peers {
        if split(*id).0 == 0 {
            contacts.push(Contact {
                id: id.to_string(),
                name: p.name.clone(),
                phone: p.phone.clone(),
                chats: u32::from(chats.contains_key(id)),
                ..Default::default()
            });
        }
    }
    contacts.sort_by(|a, b| a.id.cmp(&b.id));

    // The owner is who wrote the messages that are not incoming.
    let own_id = own.into_iter().max_by_key(|(_, n)| *n).map(|(a, _)| a);
    let me = own_id.map(|id| peer_name(id).unwrap_or_else(|| id.to_string()));
    let index: HashMap<&str, usize> = if replies.is_empty() {
        HashMap::new()
    } else {
        messages
            .iter()
            .enumerate()
            .filter_map(|(i, m)| Some((m.id.as_deref()?, i)))
            .collect()
    };
    let quotes: Vec<(usize, Option<String>)> = replies
        .iter()
        .map(|(i, target)| {
            let original = index.get(target.as_str()).map(|&o| &messages[o]);
            let who = original.and_then(|o| author_label(o, me.as_deref()));
            (*i, quote_line(who, original.map(words_of)))
        })
        .collect();
    for (i, quote) in quotes {
        messages[i].quote = quote;
    }
    let mut facts = Vec::new();
    if let Some(p) = own_id.and_then(|id| peers.get(&id)) {
        if !p.photo.is_empty() {
            pictures.push(ProfilePicture {
                owner: PictureOwner::Account,
                key: String::new(),
                source: PictureSource::Path(p.photo.clone()),
            });
        }
        for (key, value) in [("phone", &p.phone), ("username", &p.username)] {
            if let Some(v) = value {
                facts.push(Fact {
                    key: key.into(),
                    value: v.clone(),
                });
            }
        }
    }
    // Those seen in a group, then those Telegram lists: the list says who is in
    // it now, and who is its creator or an administrator.
    for (peer, mut seen) in members {
        let roles = listed.remove(&peer).unwrap_or_default();
        for id in roles.keys() {
            seen.insert(*id, true);
        }
        if let Some(chat) = chats.get_mut(&peer) {
            chat.creator = roles
                .iter()
                .find(|(_, role)| **role == PARTICIPANT_CREATOR)
                .map(|(id, _)| peer_name(*id).unwrap_or_else(|| id.to_string()));
            chat.members = seen
                .into_iter()
                .map(|(id, active)| super::Member {
                    id: id.to_string(),
                    name: peer_name(id),
                    admin: matches!(
                        roles.get(&id),
                        Some(&(PARTICIPANT_CREATOR | PARTICIPANT_ADMIN))
                    ),
                    active,
                })
                .collect();
        }
    }
    let mut chats: Vec<Chat> = chats.into_values().collect();
    chats.sort_by(|a, b| a.key.cmp(&b.key));
    Store {
        account: Account {
            app: APP,
            id: own_id.map(|id| id.to_string()),
            name: own_id
                .and_then(|id| peers.get(&id))
                .and_then(|p| p.name.clone()),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures,
    }
}

struct Parsed {
    flags: u32,
    author: Option<i64>,
    text: String,
    attributes: Vec<Object>,
    media: Vec<Object>,
    referenced: Vec<(i32, i64)>,
    /// The message carries forward info (it was forwarded).
    forwarded: bool,
}

/// A `t7` value: type 0, stable ids, flags, forward info, author, text,
/// attributes, embedded media, referenced media.
fn parse_message(v: &[u8], reply: i32, reactions: i32) -> Option<Parsed> {
    let mut at = 0usize;
    let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
        let s = v.get(*at..at.checked_add(n)?)?;
        *at += n;
        Some(s)
    };
    let i32_ =
        |at: &mut usize| -> Option<i32> { Some(i32::from_le_bytes(take(at, 4)?.try_into().ok()?)) };
    let i64_ =
        |at: &mut usize| -> Option<i64> { Some(i64::from_le_bytes(take(at, 8)?.try_into().ok()?)) };
    if take(&mut at, 1)?[0] != 0 {
        return None;
    }
    take(&mut at, 8)?; // stable id and version
    let data_flags = take(&mut at, 1)?[0];
    for (bit, size) in [(0u8, 8usize), (1, 4), (2, 8), (3, 4), (4, 4), (5, 8)] {
        if data_flags & (1 << bit) != 0 {
            take(&mut at, size)?;
        }
    }
    let flags = u32::from_le_bytes(take(&mut at, 4)?.try_into().ok()?);
    take(&mut at, 4)?; // tags
                       // Forward info: a flags byte, then what the flags say.
    let fwd = take(&mut at, 1)?[0];
    if fwd != 0 {
        take(&mut at, 12)?;
        for (bit, size) in [(1u8, 8usize), (2, 16)] {
            if fwd & (1 << bit) != 0 {
                take(&mut at, size)?;
            }
        }
        for bit in [3u8, 4] {
            if fwd & (1 << bit) != 0 {
                let n = usize::try_from(i32_(&mut at)?).ok()?;
                take(&mut at, n)?;
            }
        }
        if fwd & (1 << 5) != 0 {
            take(&mut at, 4)?;
        }
    }
    let author = (take(&mut at, 1)?[0] == 1).then(|| i64_(&mut at)).flatten();
    let n = usize::try_from(i32_(&mut at)?).ok()?;
    let text: String = String::from_utf8_lossy(take(&mut at, n)?)
        .chars()
        .take(MAX_TEXT)
        .collect();
    // Attributes (read past), embedded media (decoded), referenced media ids.
    let count = usize::try_from(i32_(&mut at)?).ok()?;
    let mut attributes = Vec::new();
    for _ in 0..count.min(v.len()) {
        let n = usize::try_from(i32_(&mut at)?).ok()?;
        // Only a reply's attribute is used: the others are read past.
        let bytes = take(&mut at, n)?;
        if root_kind(bytes).is_none_or(|kind| kind == reply || kind == reactions) {
            attributes.extend(decode_root(bytes));
        }
    }
    let embedded = usize::try_from(i32_(&mut at)?).ok()?;
    let mut media = Vec::new();
    for _ in 0..embedded.min(v.len()) {
        let n = usize::try_from(i32_(&mut at)?).ok()?;
        let bytes = take(&mut at, n)?;
        if let Some(o) = decode_root(bytes) {
            media.push(o);
        }
    }
    let count = usize::try_from(i32_(&mut at)?).ok()?;
    let mut referenced = Vec::new();
    for _ in 0..count.min(v.len() / 12) {
        referenced.push((i32_(&mut at)?, i64_(&mut at)?));
    }
    Some(Parsed {
        forwarded: fwd != 0,
        flags,
        author,
        text,
        attributes,
        media,
        referenced,
    })
}

#[cfg(test)]
mod tests;
