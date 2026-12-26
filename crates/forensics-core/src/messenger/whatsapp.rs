//! WhatsApp's own store on a Mac (and, with the same schema, in an iOS
//! backup): the shared application-group container
//! `Group Containers/group.net.whatsapp.WhatsApp.shared/`, whose
//! `ChatStorage.sqlite` is a Core Data store.
//!
//! - `ZWACHATSESSION`: a conversation (`ZCONTACTJID` is its key, `ZPARTNERNAME`
//!   its name, `ZSESSIONTYPE` its kind); a group's creator and date are in
//!   `ZWAGROUPINFO`, its people in `ZWAGROUPMEMBER`.
//! - `ZWAMESSAGE`: a message, `ZCHATSESSION` its conversation; `ZISFROMME`,
//!   `ZFROMJID`/`ZTOJID` or, in a group, `ZGROUPMEMBER` say who. `ZMESSAGEDATE`
//!   is Core Data's time (seconds since 2001), `ZMESSAGETYPE` the kind.
//! - `ZWAMEDIAITEM`: what a message carries -- the file's path (relative to
//!   the container's `Message/` folder), its size, a location, a shared
//!   contact.
//! - `ZWAPROFILEPUSHNAME` (names people give themselves) and the address book
//!   `ContactsV2.sqlite` (names the owner gave) name the identifiers.
//!
//! The write-ahead log is applied by the SQLite reader, so what shows is the
//! store as it was when seized.

mod events;

use std::collections::HashMap;

use super::address_book::AddressBook;
use super::{
    author_label, call_text, quote_line, reactions_text, words_of, Account, Attachment, Chat,
    ChatKind, Contact, Fact, Member, Message, MessageKind, PictureOwner, PictureSource,
    ProfilePicture, Store,
};
use crate::protobuf::varint;
use crate::sqlite::rows::{blob, int, real, table_rows_keyed, table_rows_up_to, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "whatsapp";

/// Rows read of the biggest table at most.
const MAX_MESSAGES: usize = 3_000_000;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// Bytes of a media item's record that are decoded for what it says.
const MAX_RECORD: usize = 64 * 1024;

/// Whether `path` is in WhatsApp's folder: named for it (a backup's `AppDomainGroup-group.net.whatsapp…`,
/// a Mac's group container) or, in a full file system extraction of an iPhone, a bare application
/// group (`Shared/AppGroup/<uuid>/`: the folder carries no name, only its files do).
fn in_whatsapp_folder(lower: &str) -> bool {
    lower.contains("whatsapp") || lower.contains("/shared/appgroup/")
}

/// Whether `path` is WhatsApp's conversation store.
pub fn is_chat_storage(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/chatstorage.sqlite") && in_whatsapp_folder(&lower)
}

/// Whether `path` is WhatsApp's address book.
pub fn is_contacts(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/contactsv2.sqlite") && in_whatsapp_folder(&lower)
}

/// Core Data's seconds since 2001 as a UTC time.
fn when(seconds: Option<f64>) -> Option<String> {
    let t = crate::util::apple_to_unix(seconds?).filter(|t| *t > 0)?;
    crate::dates::text(t)
}

fn long_text(r: &Row, col: &str) -> Option<String> {
    crate::sqlite::rows::text_of(r.get(col), MAX_TEXT)
}

fn kind_of(code: i64) -> MessageKind {
    match code {
        0 => MessageKind::Text,
        1 => MessageKind::Image,
        2 => MessageKind::Video,
        3 => MessageKind::Audio,
        4 => MessageKind::Contact,
        5 => MessageKind::Location,
        6 => MessageKind::System,
        7 => MessageKind::Link,
        8 => MessageKind::Document,
        11 => MessageKind::Gif,
        14 => MessageKind::Deleted,
        15 => MessageKind::Sticker,
        // A photo or a video to be seen once.
        38 => MessageKind::Image,
        39 => MessageKind::Video,
        // ... a voice message to be heard once, and an instant (round) video.
        53 => MessageKind::Audio,
        54 => MessageKind::Video,
        other => MessageKind::Other(other),
    }
}

fn chat_kind(code: i64, key: &str) -> ChatKind {
    if key.ends_with("@status") || key == "status@broadcast" {
        return ChatKind::Status;
    }
    if key.ends_with("@newsletter") {
        return ChatKind::Channel;
    }
    match code {
        0 => ChatKind::Direct,
        1 => ChatKind::Group,
        2 => ChatKind::Broadcast,
        3 => ChatKind::Status,
        // A group of a community: a group with the community's own session type.
        4 if key.ends_with("@g.us") => ChatKind::Group,
        other => ChatKind::Other(other),
    }
}

/// Whether a conversation's name is only the number it is with (`+33 7 83 …`).
fn looks_like_a_number(name: &str) -> bool {
    let kept: String = name
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '\u{202a}'..='\u{202e}' | '-' | '(' | ')'))
        .collect();
    let digits = kept.strip_prefix('+').unwrap_or(&kept);
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

/// The names the address books and the profile push names give identifiers.
fn names(
    db: &Database,
    contacts: Option<&Database>,
    book: &AddressBook,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for r in table_rows_keyed(db, "ZWAPROFILEPUSHNAME", Some("Z_PK")) {
        if let (Some(jid), Some(name)) = (
            text(&r, "ZJID"),
            text(&r, "ZPUSHNAME").and_then(|n| display_name(&n)),
        ) {
            out.insert(jid, name);
        }
    }
    // The owner's own address book (the system's, on a phone) beats the names
    // people give themselves, for every number the store knows.
    if !book.is_empty() {
        let mut jids: Vec<String> = Vec::new();
        for (table, column) in [
            ("ZWACHATSESSION", "ZCONTACTJID"),
            ("ZWAGROUPMEMBER", "ZMEMBERJID"),
            ("ZWAPROFILEPUSHNAME", "ZJID"),
        ] {
            jids.extend(
                table_rows_keyed(db, table, None)
                    .iter()
                    .filter_map(|r| text(r, column)),
            );
        }
        for jid in jids {
            if let Some(name) = book.name_of_whatsapp(&jid) {
                out.insert(jid, name.clone());
            }
        }
    }
    // The address book wins: the owner's own name for the person.
    if let Some(c) = contacts {
        for r in table_rows_keyed(c, "ZWAADDRESSBOOKCONTACT", Some("Z_PK")) {
            let name = text(&r, "ZFULLNAME")
                .or_else(|| text(&r, "ZGIVENNAME"))
                .or_else(|| text(&r, "ZBUSINESSNAME"));
            if let Some(name) = name {
                for id in ["ZWHATSAPPID", "ZLID"] {
                    if let Some(id) = text(&r, id) {
                        out.insert(id, name.clone());
                    }
                }
            }
        }
    }
    out
}

/// The identifiers (`33612345678@s.whatsapp.net`, `1000000000001@lid`) written
/// in `bytes`: a message's `ZPUSHNAME` is a small encoded record that holds the
/// sender's own, which a message sent from this account carries.
fn jids_in(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for domain in ["@s.whatsapp.net", "@lid"] {
        let needle = domain.as_bytes();
        let mut at = 0;
        while let Some(found) = bytes[at..].windows(needle.len()).position(|w| w == needle) {
            let end = at + found;
            let start = bytes[..end]
                .iter()
                .rposition(|b| !b.is_ascii_digit())
                .map_or(0, |i| i + 1);
            // The device suffix of a multi-device identifier (`:70`) is not
            // part of the number: digits then a colon is cut there.
            if end - start >= 6 {
                out.push(String::from_utf8_lossy(&bytes[start..end + needle.len()]).into_owned());
            }
            at = end + needle.len();
        }
    }
    out
}

/// `bytes` read as a protobuf record from end to end: its length-delimited
/// fields (text or nested records) as `(number, bytes)`, in order; numbers are
/// skipped. `None` when `bytes` is not such a record.
fn fields(bytes: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let mut at = 0;
    let mut out = Vec::new();
    let skip = |at: usize, n: usize| at.checked_add(n).filter(|end| *end <= bytes.len());
    while at < bytes.len() {
        let tag = varint(bytes, &mut at)?;
        let (field, wire) = (tag >> 3, tag & 7);
        if field == 0 {
            return None;
        }
        match wire {
            0 => {
                varint(bytes, &mut at)?;
            }
            1 => at = skip(at, 8)?,
            5 => at = skip(at, 4)?,
            2 => {
                let len = usize::try_from(varint(bytes, &mut at)?).ok()?;
                let end = skip(at, len)?;
                out.push((field, &bytes[at..end]));
                at = end;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// The text of `bytes`, when it is one line of text.
fn plain_text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes)
        .ok()
        .map(str::trim)
        .filter(|n| !n.is_empty() && !n.chars().any(char::is_control))
}

/// `bytes` read as a protobuf record from end to end: its first field (the
/// name) when that is text. `None` when `bytes` is not such a record (a plain
/// name that happens to be valid base64 is not), `Some(None)` when it is one
/// with no name.
fn protobuf_name(bytes: &[u8]) -> Option<Option<String>> {
    let name = fields(bytes)?
        .into_iter()
        .find_map(|(field, b)| plain_text(b).filter(|_| field == 1).map(String::from));
    Some(name)
}

/// The message a reply answers, as its media item's `ZMETADATA` records it
/// (WhatsApp's "context": field 5 is the quoted message's identifier, 6 its
/// author, 19 a copy of its content -- a message record, whose field 1 is the
/// text, or field 6 an extended text whose field 1 is the text).
struct Reply {
    stanza: String,
    author: Option<String>,
    text: Option<String>,
}

fn reply_in(metadata: &[u8]) -> Option<Reply> {
    let (mut stanza, mut author, mut quoted) = (None, None, None);
    for (field, b) in fields(metadata)? {
        match field {
            5 => stanza = plain_text(b),
            6 => author = plain_text(b),
            19 => quoted = Some(b),
            _ => {}
        }
    }
    let text = quoted.and_then(fields).and_then(|inner| {
        inner.into_iter().find_map(|(field, b)| match field {
            1 => long_text_of(b),
            6 => fields(b)?
                .into_iter()
                .find_map(|(f, b)| (f == 1).then(|| long_text_of(b)).flatten()),
            _ => None,
        })
    });
    Some(Reply {
        stanza: stanza?.to_string(),
        author: author.map(String::from),
        text,
    })
}

/// A quoted text, which may run over several lines.
fn long_text_of(bytes: &[u8]) -> Option<String> {
    let t = std::str::from_utf8(bytes).ok()?.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// `(emoji, who)` of the reactions a message's `ZRECEIPTINFO` keeps (field 7,
/// a list of entries: field 2 the reactor, absent for the account's own, field
/// 3 the emoji).
fn reactions_in(receipt: &[u8]) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for (_, list) in fields(receipt)
        .unwrap_or_default()
        .into_iter()
        .filter(|(f, _)| *f == 7)
    {
        for (_, entry) in fields(list)
            .unwrap_or_default()
            .into_iter()
            .filter(|(f, _)| *f == 1)
        {
            let (mut emoji, mut who) = (None, None);
            for (f, b) in fields(entry).unwrap_or_default() {
                match f {
                    2 => who = plain_text(b).map(String::from),
                    3 => emoji = plain_text(b).map(String::from),
                    _ => {}
                }
            }
            if let Some(emoji) = emoji {
                out.push((emoji, who));
            }
        }
    }
    out
}

/// A name as WhatsApp stores it: plain text, or -- in a message's `ZPUSHNAME`
/// and in a group member's names -- a small protobuf record in base64
/// (`CgxHcmFuZCBnb3Vyb3U…`: the name, then when it was set; a member's carries
/// a `+` in front), which may hold no name at all (then `None`).
fn display_name(raw: &str) -> Option<String> {
    let t = raw.trim();
    let base64_like = |s: &str| {
        s.len() >= 4
            && s.len().is_multiple_of(4)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    };
    // As it is, or without the `+` that marks a member's record: either must
    // be a record from end to end, else it is a plain name (`+33 6 60…`).
    let record = std::iter::once(t)
        .chain(t.strip_prefix('+'))
        .filter(|candidate| base64_like(candidate))
        .find_map(|candidate| base64_bytes(candidate).and_then(|bytes| protobuf_name(&bytes)));
    match record {
        Some(found) => found,
        None => (!t.is_empty()).then(|| t.to_string()),
    }
}

/// The profile pictures `ZWAPROFILEPICTUREITEM` names: for each JID the most
/// recent (`Media/Profile/<number>-<time>`, the file with `.thumb` or `.jpg`
/// added), of a group (`@g.us`) or a person; the account's own is its number's.
fn profile_pictures(db: &Database, own: Option<&str>) -> Vec<ProfilePicture> {
    let mut latest: HashMap<String, (i64, String)> = HashMap::new();
    for r in table_rows_keyed(db, "ZWAPROFILEPICTUREITEM", Some("Z_PK")) {
        let (Some(jid), Some(path)) = (text(&r, "ZJID"), text(&r, "ZPATH")) else {
            continue;
        };
        if jid.starts_with("a_") || !path.starts_with("Media/Profile/") {
            continue;
        }
        // The files are `<path>.thumb` and `<path>.jpg`: the path has neither.
        let path = path
            .strip_suffix(".thumb")
            .or_else(|| path.strip_suffix(".jpg"))
            .unwrap_or(&path)
            .to_string();
        // `…/<number>-<time>`: the later one is the picture the app shows.
        let time = path
            .rsplit_once('-')
            .and_then(|(_, t)| t.parse::<i64>().ok())
            .unwrap_or(0);
        let entry = latest.entry(jid).or_insert((i64::MIN, String::new()));
        if time > entry.0 {
            *entry = (time, path);
        }
    }
    let mut out: Vec<ProfilePicture> = latest
        .into_iter()
        .map(|(jid, (_, path))| ProfilePicture {
            owner: if jid.ends_with("@g.us") {
                PictureOwner::Chat
            } else if Some(jid.as_str()) == own {
                PictureOwner::Account
            } else {
                PictureOwner::Contact
            },
            key: if Some(jid.as_str()) == own {
                String::new()
            } else {
                jid
            },
            source: PictureSource::Path(vec![format!("{path}.thumb"), format!("{path}.jpg")]),
        })
        .collect();
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

fn base64_bytes(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
}

/// The most frequent of `counts`' keys that ends with `suffix`.
fn most_frequent(counts: &HashMap<String, u32>, suffix: &str) -> Option<String> {
    counts
        .iter()
        .filter(|(k, _)| k.ends_with(suffix))
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        .map(|(k, _)| k.clone())
}

/// What the store says about its owner: their identifier and second
/// identifier (read in the messages they sent), their profile picture, the
/// device numbers of their account and how many people they blocked.
fn account_facts(
    db: &Database,
    sent_by_me: &HashMap<String, u32>,
    received_at: &HashMap<String, u32>,
) -> (Option<String>, Vec<Fact>) {
    let jid = most_frequent(sent_by_me, "@s.whatsapp.net")
        .or_else(|| most_frequent(received_at, "@s.whatsapp.net"));
    let lid = most_frequent(sent_by_me, "@lid");
    let mut facts = Vec::new();
    let mut fact = |key: &str, value: String| {
        facts.push(Fact {
            key: key.into(),
            value,
        });
    };
    if let Some(jid) = &jid {
        fact("jid", jid.clone());
        if let Some((number, _)) = jid.split_once('@') {
            fact("phone", format!("+{number}"));
        }
    }
    if let Some(lid) = &lid {
        fact("lid", lid.clone());
    }
    let number = jid
        .as_deref()
        .and_then(|j| j.split_once('@'))
        .map(|(n, _)| n);
    if let Some(number) = number {
        let pictures = table_rows_keyed(db, "ZWAPROFILEPICTUREITEM", Some("Z_PK"));
        let prefix = format!("Media/Profile/{number}");
        if let Some(path) = pictures
            .iter()
            .filter_map(|r| text(r, "ZPATH"))
            .find(|p| p.starts_with(&prefix))
        {
            fact("profilePicture", path);
        }
        // The account's own record (`a_<number>@s.whatsapp.net`): its path
        // column holds an encoded list of the account's devices (`number:device`).
        let record = format!("a_{number}@s.whatsapp.net");
        let mut devices: Vec<u32> = pictures
            .iter()
            .filter(|r| text(r, "ZJID").as_deref() == Some(record.as_str()))
            .filter_map(|r| base64_bytes(&text(r, "ZPATH")?))
            .flat_map(|b| devices_in(&b, number))
            .collect();
        devices.sort_unstable();
        devices.dedup();
        if !devices.is_empty() {
            fact(
                "devices",
                devices
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
    }
    let blocked = table_rows_keyed(db, "ZWABLACKLISTITEM", Some("Z_PK")).len();
    if blocked > 0 {
        fact("blocked", blocked.to_string());
    }
    (jid, facts)
}

/// The device numbers of `number` written in `bytes` (`33612345678:70@s.whatsapp.net`).
fn devices_in(bytes: &[u8], number: &str) -> Vec<u32> {
    let marker = format!("{number}:");
    let marker = marker.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(found) = bytes[at..].windows(marker.len()).position(|w| w == marker) {
        let start = at + found + marker.len();
        let digits: String = bytes[start..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .map(|b| *b as char)
            .collect();
        if let Ok(n) = digits.parse() {
            out.push(n);
        }
        at = start;
    }
    out
}

/// The people: the address book's entries first, then whoever else has a name
/// of their own (push names), is in a group or has a conversation. One person,
/// one entry, whichever of their two identifiers (phone number, `@lid`) a
/// place uses.
fn people(
    db: &Database,
    contacts: Option<&Database>,
    chats: &[Chat],
    pushed: &HashMap<String, String>,
) -> Vec<Contact> {
    let mut out: Vec<Contact> = Vec::new();
    // An identifier to its entry.
    let mut index: HashMap<String, usize> = HashMap::new();
    // The entry of `id`, created (named after its identifier's kind) if new.
    fn entry(out: &mut Vec<Contact>, index: &mut HashMap<String, usize>, id: &str) -> usize {
        if let Some(&i) = index.get(id) {
            return i;
        }
        let mut c = Contact {
            id: id.to_string(),
            ..Default::default()
        };
        match id.split_once('@') {
            Some((number, "s.whatsapp.net")) => c.phone = Some(format!("+{number}")),
            Some((_, "lid")) => c.lid = Some(id.to_string()),
            _ => {}
        }
        out.push(c);
        index.insert(id.to_string(), out.len() - 1);
        out.len() - 1
    }
    if let Some(book) = contacts {
        for r in table_rows_keyed(book, "ZWAADDRESSBOOKCONTACT", Some("Z_PK")) {
            let jid = text(&r, "ZWHATSAPPID");
            let lid = text(&r, "ZLID");
            let Some(id) = jid.clone().or_else(|| lid.clone()) else {
                continue;
            };
            let i = entry(&mut out, &mut index, &id);
            if let Some(lid) = &lid {
                index.insert(lid.clone(), i);
            }
            let c = &mut out[i];
            c.address_book = true;
            c.name = text(&r, "ZFULLNAME")
                .or_else(|| text(&r, "ZGIVENNAME"))
                .or_else(|| text(&r, "ZBUSINESSNAME"));
            c.lid = lid;
            c.phone = text(&r, "ZPHONENUMBER").or(c.phone.take());
            c.phone_label = text(&r, "ZPHONENUMBERLABEL")
                .map(|l| l.replace("_$!<", "").replace(">!$_", ""))
                .filter(|l| !l.is_empty());
            c.about = text(&r, "ZABOUTTEXT").filter(|a| !a.trim().is_empty());
            c.about_date = c
                .about
                .as_ref()
                .and_then(|_| when(real(&r, "ZABOUTTIMESTAMP")));
        }
    }
    for r in table_rows_keyed(db, "ZWAPROFILEPUSHNAME", Some("Z_PK")) {
        if let (Some(jid), Some(name)) = (
            text(&r, "ZJID"),
            text(&r, "ZPUSHNAME").and_then(|n| display_name(&n)),
        ) {
            let i = entry(&mut out, &mut index, &jid);
            out[i].push_name = Some(name);
        }
    }
    // The name a person gave themselves that only their messages tell.
    for (jid, name) in pushed {
        let i = entry(&mut out, &mut index, jid);
        out[i].push_name.get_or_insert_with(|| name.clone());
    }
    // The conversations each person is in: their own, and their groups.
    let mut seen_in: HashMap<usize, u32> = HashMap::new();
    for chat in chats {
        let mut ids: Vec<&str> = chat.members.iter().map(|m| m.id.as_str()).collect();
        if chat.kind == ChatKind::Direct {
            ids.push(&chat.key);
        }
        let mut people_here: Vec<usize> = ids
            .into_iter()
            .map(|id| entry(&mut out, &mut index, id))
            .collect();
        people_here.sort_unstable();
        people_here.dedup();
        for i in people_here {
            *seen_in.entry(i).or_default() += 1;
        }
    }
    for (i, n) in seen_in {
        out[i].chats = n;
    }
    out
}

/// A call's row in the account, above any message's (a message of its own is
/// never a call row, and a call row never a message's).
const CALL_ROW_BASE: i64 = 1 << 52;

/// The calls of `calls` (`CallHistory.sqlite`) as messages of the conversation
/// they were made in (a group's, else the other person's; one the store has no
/// conversation for gets one). The log is the only place an answered call is
/// kept; a missed one the store also noted as a message (type 59) is that
/// message, not a second line. Each call is in the log twice or more (the
/// aggregate and its events): one line per call identifier.
fn add_calls(
    calls: &Database,
    names: &HashMap<String, String>,
    chats: &mut Vec<Chat>,
    messages: &mut Vec<Message>,
) {
    let aggregates: HashMap<i64, Row> =
        table_rows_keyed(calls, "ZWAAGGREGATECALLEVENT", Some("Z_PK"))
            .into_iter()
            .filter_map(|r| Some((int(&r, "Z_PK")?, r)))
            .collect();
    let mut participants: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows_keyed(calls, "ZWACDCALLEVENTPARTICIPANT", Some("Z_PK")) {
        if let (Some(event), Some(jid)) = (int(&r, "Z1PARTICIPANTS"), text(&r, "ZJIDSTRING")) {
            participants.entry(event).or_default().push(jid);
        }
    }
    let mut seen = std::collections::HashSet::new();
    // The missed calls the store noted itself, by their time.
    let mut noted: HashMap<String, usize> = messages
        .iter()
        .enumerate()
        .filter(|(_, m)| matches!(m.kind, MessageKind::Other(59) | MessageKind::Call))
        .filter_map(|(i, m)| Some((m.sent.clone()?, i)))
        .collect();
    let mut keys: std::collections::HashSet<String> = chats.iter().map(|c| c.key.clone()).collect();
    for r in table_rows_keyed(calls, "ZWACDCALLEVENT", Some("Z_PK")) {
        let (Some(pk), Some(call)) = (int(&r, "Z_PK"), text(&r, "ZCALLIDSTRING")) else {
            continue;
        };
        if !seen.insert(call.clone()) {
            continue;
        }
        let aggregate = int(&r, "Z1CALLEVENTS").and_then(|a| aggregates.get(&a));
        let flag = |col: &str| aggregate.and_then(|a| int(a, col)) == Some(1);
        let (incoming, missed, video) = (flag("ZINCOMING"), flag("ZMISSED"), flag("ZVIDEO"));
        let group = text(&r, "ZGROUPJIDSTRING");
        let others = participants.get(&pk).map(Vec::as_slice).unwrap_or_default();
        // The creator of a call is who started it: the caller of an incoming
        // call, the account itself for one it made. The participants are whom
        // it was made to -- for an incoming call, other people it also rang.
        let creator = text(&r, "ZGROUPCALLCREATORUSERJIDSTRING");
        let caller = if incoming {
            creator.or_else(|| others.first().cloned())
        } else {
            None
        };
        let sent = when(real(&r, "ZDATE"));
        let seconds = real(&r, "ZDURATION").map(|s| s.round() as i64);
        let outcome = int(&r, "ZOUTCOME").unwrap_or(0);
        let mut parts = vec![if video { "video" } else { "voice" }.to_string()];
        parts.push(if incoming { "incoming" } else { "outgoing" }.into());
        if group.is_some() || others.len() > 1 {
            parts.push("group".into());
        }
        if missed {
            parts.push("missed".into());
        } else if outcome != 0 && seconds.unwrap_or(0) < 1 {
            parts.push("not connected".into());
        }
        // 0 connected, 1 not; the others (4, 2...) are not told apart, so the
        // application's own code is kept.
        if !matches!(outcome, 0 | 1) {
            parts.push(format!("outcome {outcome}"));
        }
        let words = call_text(parts, seconds);
        // A group's call is in the group; any other in the conversation with
        // the person on the other side.
        let chat = group
            .clone()
            .or_else(|| caller.clone())
            .or_else(|| others.first().cloned());
        // The call the store noted itself at that time, going the same way (the
        // log names a person by their LID where the store has their number:
        // the conversation is no proof).
        let hit = sent
            .as_ref()
            .and_then(|s| noted.get(s).copied())
            .filter(|&i| messages[i].from_me != incoming);
        if let Some(i) = hit {
            noted.remove(sent.as_deref().unwrap_or_default());
            // One the store described itself keeps its words.
            let m = &mut messages[i];
            if m.kind != MessageKind::Call {
                m.kind = MessageKind::Call;
                m.text = Some(words);
            }
            continue;
        }
        let Some(chat) = chat else {
            continue;
        };
        if keys.insert(chat.clone()) {
            let kind = if group.is_some() {
                ChatKind::Group
            } else {
                ChatKind::Direct
            };
            chats.push(Chat::new(chat.clone(), kind, names.get(&chat).cloned()));
        }
        let sender = if incoming { caller } else { None };
        messages.push(Message {
            chat,
            row: CALL_ROW_BASE + pk,
            id: Some(call),
            from_me: !incoming,
            sender_name: sender.as_ref().and_then(|s| names.get(s).cloned()),
            sender,
            sent,
            kind: MessageKind::Call,
            text: Some(words),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }
}

/// The conversations and messages of `db` (`ChatStorage.sqlite`), the people
/// named from `contacts` (`ContactsV2.sqlite`) when there is one and the calls
/// from `calls` (`CallHistory.sqlite`).
pub fn read(db: &Database, contacts: Option<&Database>, calls: Option<&Database>) -> Store {
    read_with_book(db, contacts, calls, None)
}

/// [`read`] with the phone's own address book (`AddressBook.sqlitedb` of an
/// iPhone), which names the numbers WhatsApp's own `ContactsV2.sqlite` does not.
pub fn read_with_book(
    db: &Database,
    contacts: Option<&Database>,
    calls: Option<&Database>,
    system_book: Option<&Database>,
) -> Store {
    let book = system_book.map(AddressBook::read).unwrap_or_default();
    let mut names = names(db, contacts, &book);

    let groups: HashMap<i64, Row> = table_rows_keyed(db, "ZWAGROUPINFO", Some("Z_PK"))
        .into_iter()
        .filter_map(|r| Some((int(&r, "ZCHATSESSION")?, r)))
        .collect();

    let mut members: HashMap<i64, Vec<Member>> = HashMap::new();
    // A message's group member row, to name who sent it.
    let mut member_of: HashMap<i64, (String, Option<String>)> = HashMap::new();
    for r in table_rows_keyed(db, "ZWAGROUPMEMBER", Some("Z_PK")) {
        let (Some(pk), Some(jid)) = (int(&r, "Z_PK"), text(&r, "ZMEMBERJID")) else {
            continue;
        };
        // The owner's name for them, else the name they use now (the address
        // book's, their push name), else the one the member's row kept.
        let name = text(&r, "ZCONTACTNAME")
            .and_then(|n| display_name(&n))
            .or_else(|| names.get(&jid).cloned())
            .or_else(|| text(&r, "ZFIRSTNAME").and_then(|n| display_name(&n)));
        member_of.insert(pk, (jid.clone(), name.clone()));
        if let Some(chat) = int(&r, "ZCHATSESSION") {
            members.entry(chat).or_default().push(Member {
                id: jid,
                name,
                admin: int(&r, "ZISADMIN") == Some(1),
                active: int(&r, "ZISACTIVE") != Some(0),
            });
        }
    }

    let mut chats = Vec::new();
    // A chat's key by its row, for the messages.
    let mut key_of: HashMap<i64, String> = HashMap::new();
    for r in table_rows_keyed(db, "ZWACHATSESSION", Some("Z_PK")) {
        let (Some(pk), Some(key)) = (int(&r, "Z_PK"), text(&r, "ZCONTACTJID")) else {
            continue;
        };
        key_of.insert(pk, key.clone());
        let group = groups.get(&pk);
        chats.push(Chat {
            kind: chat_kind(int(&r, "ZSESSIONTYPE").unwrap_or(0), &key),
            // A chat named only by its number takes the owner's name for it.
            name: text(&r, "ZPARTNERNAME")
                .filter(|n| !(looks_like_a_number(n) && book.name_of_whatsapp(&key).is_some()))
                .or_else(|| names.get(&key).cloned()),
            archived: int(&r, "ZARCHIVED") == Some(1),
            hidden: int(&r, "ZHIDDEN") == Some(1),
            removed: int(&r, "ZREMOVED") == Some(1),
            unread: int(&r, "ZUNREADCOUNT")
                .unwrap_or(0)
                .clamp(0, i64::from(u32::MAX)) as u32,
            last_message: when(real(&r, "ZLASTMESSAGEDATE")),
            created: group.and_then(|g| when(real(g, "ZCREATIONDATE"))),
            creator: group.and_then(|g| text(g, "ZCREATORJID")),
            members: members.remove(&pk).unwrap_or_default(),
            key,
        });
    }

    // What the messages carry, by message row.
    let mut media: HashMap<i64, Attachment> = HashMap::new();
    // The message each reply answers, and who reacted to each message.
    let mut replies: HashMap<i64, Reply> = HashMap::new();
    let mut reacted: HashMap<i64, Vec<(String, Option<String>)>> = HashMap::new();
    let mut polls: HashMap<i64, String> = HashMap::new();
    let rows = table_rows_up_to(db, "ZWAMESSAGE", Some("Z_PK"), MAX_MESSAGES);
    // What each message is, to read only the records that are asked for.
    let type_of: HashMap<i64, i64> = rows
        .iter()
        .filter_map(|r| Some((int(r, "Z_PK")?, int(r, "ZMESSAGETYPE")?)))
        .collect();
    // The records of the media items, for the messages that say what they are
    // there (a call, an invitation, a template): decoded when the message is.
    let mut metadata: HashMap<i64, Vec<u8>> = HashMap::new();
    for r in table_rows_up_to(db, "ZWAMESSAGEINFO", Some("Z_PK"), MAX_MESSAGES) {
        if let (Some(message), Some(receipt)) = (int(&r, "ZMESSAGE"), blob(&r, "ZRECEIPTINFO")) {
            let said = reactions_in(receipt);
            if !said.is_empty() {
                reacted.insert(message, said);
            }
            if type_of.get(&message) == Some(&46) {
                if let Some(poll) = events::poll_in(receipt) {
                    polls.insert(message, poll);
                }
            }
        }
    }
    for r in table_rows_up_to(db, "ZWAMEDIAITEM", Some("Z_PK"), MAX_MESSAGES) {
        let Some(message) = int(&r, "ZMESSAGE") else {
            continue;
        };
        if let Some(reply) = blob(&r, "ZMETADATA").and_then(reply_in) {
            replies.insert(message, reply);
        }
        if let Some(record) = blob(&r, "ZMETADATA")
            .filter(|b| b.len() <= MAX_RECORD)
            .filter(|_| {
                matches!(
                    type_of.get(&message),
                    Some(19 | 20 | 23 | 24 | 27 | 30 | 32 | 41 | 42 | 59)
                )
            })
        {
            metadata.insert(message, record.to_vec());
        }
        media.insert(
            message,
            Attachment {
                path: text(&r, "ZMEDIALOCALPATH"),
                thumbnail: text(&r, "ZTHUMBNAILLOCALPATH").or_else(|| text(&r, "ZXMPPTHUMBPATH")),
                url: text(&r, "ZMEDIAURL"),
                title: text(&r, "ZTITLE"),
                size: int(&r, "ZFILESIZE").filter(|s| *s > 0).map(|s| s as u64),
                duration_s: int(&r, "ZMOVIEDURATION")
                    .filter(|s| *s > 0)
                    .map(|s| s as u64),
                latitude: real(&r, "ZLATITUDE").filter(|v| *v != 0.0),
                longitude: real(&r, "ZLONGITUDE").filter(|v| *v != 0.0),
                contact: text(&r, "ZVCARDNAME"),
                key: None,
                thumbnail_data: None,
            },
        );
    }

    // The names people gave themselves are in the messages they sent
    // (`ZPUSHNAME`): one for a person nothing else names, the latest.
    let mut pushed: HashMap<String, String> = HashMap::new();
    for r in &rows {
        if int(r, "ZISFROMME") == Some(1) {
            continue;
        }
        let sender = int(r, "ZGROUPMEMBER")
            .and_then(|m| member_of.get(&m).map(|(jid, _)| jid.clone()))
            .or_else(|| text(r, "ZFROMJID"));
        if let (Some(jid), Some(name)) =
            (sender, text(r, "ZPUSHNAME").and_then(|n| display_name(&n)))
        {
            pushed.insert(jid, name);
        }
    }
    for (jid, name) in &pushed {
        names.entry(jid.clone()).or_insert_with(|| name.clone());
    }
    // Whoever had no name is named now.
    for chat in &mut chats {
        for m in chat.members.iter_mut().filter(|m| m.name.is_none()) {
            m.name = names.get(&m.id).cloned();
        }
    }
    for (jid, name) in member_of.values_mut() {
        if name.is_none() {
            *name = names.get(jid.as_str()).cloned();
        }
    }
    // What a group's members are called there, for who has no other name.
    let member_names: HashMap<&str, String> = member_of
        .values()
        .filter_map(|(jid, name)| Some((jid.as_str(), name.clone()?)))
        .collect();
    let mut messages = Vec::new();
    // The identifiers written in the messages this account sent (their
    // `ZPUSHNAME`), and those messages were received at.
    let mut sent_by_me: HashMap<String, u32> = HashMap::new();
    let mut received_at: HashMap<String, u32> = HashMap::new();
    for r in rows {
        let (Some(row), Some(chat)) = (
            int(&r, "Z_PK"),
            int(&r, "ZCHATSESSION").and_then(|c| key_of.get(&c)),
        ) else {
            continue;
        };
        let from_me = int(&r, "ZISFROMME") == Some(1);
        if from_me {
            if let Some(bytes) = text(&r, "ZPUSHNAME").and_then(|t| base64_bytes(&t)) {
                for jid in jids_in(&bytes) {
                    *sent_by_me.entry(jid).or_default() += 1;
                }
            }
        } else if let Some(to) = text(&r, "ZTOJID") {
            *received_at.entry(to).or_default() += 1;
        }
        let (sender, mut sender_name) = if from_me {
            (None, None)
        } else if let Some((jid, name)) = int(&r, "ZGROUPMEMBER").and_then(|m| member_of.get(&m)) {
            (Some(jid.clone()), name.clone())
        } else {
            (text(&r, "ZFROMJID"), None)
        };
        if sender_name.is_none() {
            sender_name = sender
                .as_ref()
                .and_then(|s| names.get(s).cloned())
                .or_else(|| text(&r, "ZPUSHNAME").and_then(|n| display_name(&n)));
        }
        let code = int(&r, "ZMESSAGETYPE").unwrap_or(0);
        let mut kind = kind_of(code);
        let mut said = long_text(&r, "ZTEXT");
        let label = |jid: &str| {
            names
                .get(jid)
                .or_else(|| member_names.get(jid))
                .cloned()
                .unwrap_or_else(|| jid.to_string())
        };
        let record = metadata.get(&row).map(Vec::as_slice);
        match code {
            // A call the store noted in the conversation.
            59 => {
                if let Some(log) = record.and_then(events::call_log) {
                    kind = MessageKind::Call;
                    said = Some(events::call_words(&log, !from_me, &label));
                }
            }
            38 | 39 | 53 => said = said.or_else(|| Some("view once".into())),
            // A poll: the question and the options are in the message's record.
            46 => said = said.or_else(|| polls.get(&row).cloned()),
            // A technical record that links the messages around it (an album).
            66 => {
                said = said.or_else(|| {
                    Some("message association (technical record, e.g. an album)".into())
                })
            }
            12 => said = said.or_else(|| Some("waiting for this message".into())),
            28 => said = said.or_else(|| Some("default disappearing messages timer set".into())),
            55 => {
                kind = MessageKind::System;
                said = said.or_else(|| {
                    Some(events::channel_event_text(
                        int(&r, "ZGROUPEVENTTYPE").unwrap_or(0),
                    ))
                });
            }
            27 => {
                if let Some(invite) = record.and_then(events::group_invite) {
                    said = Some(events::invite_words(&invite));
                }
            }
            // A group event, or the application's own notice.
            6 | 10 => {
                kind = MessageKind::System;
                let actor = int(&r, "ZGROUPMEMBER")
                    .and_then(|m| member_of.get(&m))
                    .map(|(jid, name)| name.clone().unwrap_or_else(|| jid.clone()));
                let event = int(&r, "ZGROUPEVENTTYPE").unwrap_or(0);
                // A plain system message with its own words keeps them.
                if code == 10 || event != 0 {
                    said = Some(events::group_event_text(
                        code,
                        event,
                        actor.as_deref(),
                        said.as_deref(),
                        &label,
                    ));
                }
            }
            // A business template (the codes IPED gives as templates) says its
            // words in the record when the row has none.
            19 | 20 | 23 | 24 | 30 | 32 | 41 | 42 if said.is_none() => {
                said = record.and_then(events::template_text);
            }
            _ => {}
        }
        // Forwarded: the 8th bit of the flags with the 9th (a message) or the 10th
        // (a channel's) but not both (IPED, issue 2687).
        let flags = int(&r, "ZFLAGS").unwrap_or(0);
        let forwarded = flags & 0x80 != 0 && (flags & 0x100 != 0) != (flags & 0x200 != 0);
        let mut attachment = media.remove(&row);
        // `ZLATITUDE`/`ZLONGITUDE` hold a position only for a location
        // message: an image, a video or a GIF has its own size there (1560 and
        // 720), which is no place (iLEAPP reads them for type 5 only).
        if kind != MessageKind::Location {
            if let Some(a) = attachment.as_mut() {
                a.latitude = None;
                a.longitude = None;
            }
        }
        messages.push(Message {
            chat: chat.clone(),
            row,
            id: text(&r, "ZSTANZAID"),
            from_me,
            sender,
            sender_name,
            sent: when(real(&r, "ZMESSAGEDATE")),
            kind,
            text: said,
            status: int(&r, "ZMESSAGESTATUS"),
            starred: int(&r, "ZSTARRED") == Some(1),
            event: (kind == MessageKind::System)
                .then(|| int(&r, "ZGROUPEVENTTYPE"))
                .flatten(),
            attachment,
            quote: None,
            reactions: None,
            edits: None,
            receipts: None,
            forwarded: forwarded.then_some(1),
        });
    }
    if let Some(calls) = calls {
        add_calls(calls, &names, &mut chats, &mut messages);
    }
    let (own, facts) = account_facts(db, &sent_by_me, &received_at);
    let name_of = |jid: &str| names.get(jid).cloned().unwrap_or_else(|| jid.to_string());
    let me = own.as_deref().map_or_else(|| "?".to_string(), name_of);
    // A reply's quoted message, found by its identifier in the same chat.
    let index: HashMap<(&str, &str), usize> = if replies.is_empty() {
        HashMap::new()
    } else {
        messages
            .iter()
            .enumerate()
            .filter_map(|(i, m)| Some(((m.chat.as_str(), m.id.as_deref()?), i)))
            .collect()
    };
    let quotes: Vec<(usize, Option<String>)> = messages
        .iter()
        .enumerate()
        .filter_map(|(i, m)| {
            let reply = replies.get(&m.row)?;
            let original = index
                .get(&(m.chat.as_str(), reply.stanza.as_str()))
                .map(|&o| &messages[o]);
            let who = match (&reply.author, original) {
                (Some(jid), _) => Some(name_of(jid)),
                (None, Some(o)) => author_label(o, Some(&me)),
                (None, None) => None,
            };
            let words = reply.text.clone().or_else(|| original.map(words_of));
            Some((i, quote_line(who, words)))
        })
        .collect();
    for (i, quote) in quotes {
        messages[i].quote = quote;
    }
    for m in &mut messages {
        if let Some(said) = reacted.get(&m.row) {
            let said: Vec<(String, String)> = said
                .iter()
                .map(|(e, jid)| {
                    (
                        e.clone(),
                        jid.as_deref().map_or_else(|| me.clone(), name_of),
                    )
                })
                .collect();
            m.reactions = reactions_text(&said);
        }
    }

    let mut contacts = people(db, contacts, &chats, &pushed);
    // The people the phone's own address book names and WhatsApp's does not.
    for c in contacts.iter_mut().filter(|c| c.name.is_none()) {
        if let Some(name) = book.name_of_whatsapp(&c.id) {
            c.name = Some(name.clone());
            c.address_book = true;
        }
    }
    let pictures = profile_pictures(db, own.as_deref());
    Store {
        account: Account {
            app: APP,
            id: own,
            name: None,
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
