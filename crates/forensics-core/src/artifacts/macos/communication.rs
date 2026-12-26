//! What the user wrote and who they wrote to: the Messages database
//! (`chat.db`), Notes (`NoteStore.sqlite`), Contacts (`AddressBook-v22.abcddb`)
//! Calendar (`Calendar Cache`, `Calendar.sqlitedb`) and the call history
//! (`CallHistory.storedata`), and Reminders (`Data-*.sqlite`).
//!
//! Notes, Contacts and Calendar are Core Data stores: one table per entity
//! (`ZICCLOUDSYNCINGOBJECT`, `ZABCDRECORD`, `ZCALENDARITEM`...) whose rows are told
//! apart by `Z_ENT`, a number that changes from one macOS version to the next --
//! the entity's name is read from `Z_PRIMARYKEY` instead.

use std::collections::{HashMap, HashSet};
use std::io::Read;

use super::*;

/// A note's compressed text read at most this big once inflated.
const MAX_NOTE: u64 = 64 << 20;

/// The `Z_ENT` of the entities named, in a Core Data store.
fn entities(db: &Database, names: &[&str]) -> HashSet<i64> {
    table_rows(db, "Z_PRIMARYKEY", Some("z_ent"))
        .iter()
        .filter(|r| text_of(r, "z_name").is_some_and(|n| names.contains(&n.as_str())))
        .filter_map(|r| int_of(r, "z_ent"))
        .collect()
}

/// The rows of a table by their primary key.
pub(super) fn by_key(
    db: &Database,
    table: &str,
    key: &str,
) -> HashMap<i64, BTreeMap<String, Value>> {
    table_rows(db, table, Some(key))
        .into_iter()
        .filter_map(|r| Some((int_of(&r, key)?, r)))
        .collect()
}

/// A Core Data date: seconds since 2001 (as a real).
pub(super) fn core_date(r: &BTreeMap<String, Value>, col: &str) -> Option<String> {
    cocoa(real_of(r, col)?)
}

// --- Messages ----------------------------------------------------------------------

/// A date of `chat.db`: seconds since 2001 up to macOS 10.12, nanoseconds since.
fn message_date(v: Option<i64>) -> Option<String> {
    let v = v.filter(|v| *v > 0)?;
    cocoa(if v > 100_000_000_000 {
        (v / 1_000_000_000) as f64
    } else {
        v as f64
    })
}

/// The text of a message that only has `attributedBody`: an `NSAttributedString`
/// archived as a typedstream, whose `NSString` is `+`, a length (one byte, or
/// `0x81` and two bytes, or `0x82` and four) and the text in UTF-8.
fn attributed_text(blob: &[u8]) -> Option<String> {
    let at = blob.windows(8).position(|w| w == b"NSString")? + 8;
    let plus = blob.get(at..at + 16)?.iter().position(|b| *b == b'+')? + at + 1;
    let (len, start) = match *blob.get(plus)? {
        0x81 => (
            u16::from_le_bytes(blob.get(plus + 1..plus + 3)?.try_into().ok()?) as usize,
            plus + 3,
        ),
        0x82 => (
            u32::from_le_bytes(blob.get(plus + 1..plus + 5)?.try_into().ok()?) as usize,
            plus + 5,
        ),
        n => (n as usize, plus + 1),
    };
    let text = String::from_utf8_lossy(blob.get(start..start.checked_add(len)?)?).into_owned();
    Some(text).filter(|t| !t.is_empty())
}

pub(super) fn messages(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let handles = by_key(&db, "handle", "rowid");
    let chats = by_key(&db, "chat", "rowid");
    let attachments = by_key(&db, "attachment", "rowid");
    let mut chat_of: HashMap<i64, i64> = HashMap::new();
    for r in table_rows(&db, "chat_message_join", None) {
        if let (Some(c), Some(m)) = (int_of(&r, "chat_id"), int_of(&r, "message_id")) {
            chat_of.entry(m).or_insert(c);
        }
    }
    let mut files_of: HashMap<i64, Vec<i64>> = HashMap::new();
    for r in table_rows(&db, "message_attachment_join", None) {
        if let (Some(m), Some(f)) = (int_of(&r, "message_id"), int_of(&r, "attachment_id")) {
            files_of.entry(m).or_default().push(f);
        }
    }
    let mut rows = Vec::new();
    for m in table_rows(&db, "message", Some("rowid")) {
        let id = int_of(&m, "rowid").unwrap_or(0);
        let mut a = row("macos.messages");
        let when = message_date(int_of(&m, "date"));
        a.occurred = when.clone();
        let text = text_of(&m, "text").or_else(|| match m.get("attributedbody") {
            Some(Value::Blob(b)) => attributed_text(b),
            _ => None,
        });
        let handle = int_of(&m, "handle_id")
            .and_then(|h| handles.get(&h))
            .and_then(|h| text_of(h, "id"));
        let chat = chat_of.get(&id).and_then(|c| chats.get(c));
        let chat_id = chat.and_then(|c| text_of(c, "chat_identifier"));
        let sent = int_of(&m, "is_from_me") == Some(1);
        let kind = match (
            int_of(&m, "associated_message_type"),
            int_of(&m, "item_type"),
        ) {
            (Some(2000..=3999), _) => "reaction",
            (_, Some(t)) if t != 0 => "group event",
            _ if int_of(&m, "is_audio_message") == Some(1) => "audio message",
            _ => "message",
        };
        let names: Vec<String> = files_of
            .get(&id)
            .into_iter()
            .flatten()
            .filter_map(|f| attachments.get(f))
            .filter_map(|f| text_of(f, "transfer_name").or_else(|| text_of(f, "filename")))
            .collect();
        a.title = text.clone().or_else(|| names.first().cloned());
        put(&mut a, "timestamp", when);
        put(
            &mut a,
            "direction",
            Some(if sent { "sent" } else { "received" }.into()),
        );
        put(&mut a, "service", text_of(&m, "service"));
        put(&mut a, "contact", handle.or_else(|| chat_id.clone()));
        put(&mut a, "chat", chat_id);
        put(
            &mut a,
            "chat_name",
            chat.and_then(|c| text_of(c, "display_name")),
        );
        put(&mut a, "kind", Some(kind.into()));
        put(&mut a, "text", text);
        put(&mut a, "subject", text_of(&m, "subject"));
        if !names.is_empty() {
            a.data.insert("attachments".into(), names.into());
        }
        put(&mut a, "read", message_date(int_of(&m, "date_read")));
        put(
            &mut a,
            "delivered",
            message_date(int_of(&m, "date_delivered")),
        );
        put(&mut a, "edited", message_date(int_of(&m, "date_edited")));
        put(
            &mut a,
            "retracted",
            message_date(int_of(&m, "date_retracted")),
        );
        put_number(&mut a, "error", int_of(&m, "error").filter(|e| *e != 0));
        put(&mut a, "guid", text_of(&m, "guid"));
        rows.push(a);
    }
    Ok(rows)
}

// --- Notes -------------------------------------------------------------------------

/// The first length-delimited field `num` of a protobuf message.
fn proto_field(mut buf: &[u8], num: u64) -> Option<&[u8]> {
    fn varint(buf: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..70).step_by(7) {
            let (&b, rest) = buf.split_first()?;
            *buf = rest;
            v |= u64::from(b & 0x7f).checked_shl(shift)?;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    while !buf.is_empty() {
        let tag = varint(&mut buf)?;
        match tag & 7 {
            0 => {
                varint(&mut buf)?;
            }
            1 => buf = buf.get(8..)?,
            5 => buf = buf.get(4..)?,
            2 => {
                let len = usize::try_from(varint(&mut buf)?).ok()?;
                let (field, rest) = (buf.get(..len)?, buf.get(len..)?);
                if tag >> 3 == num {
                    return Some(field);
                }
                buf = rest;
            }
            _ => return None,
        }
    }
    None
}

/// A note's text: `ZICNOTEDATA.ZDATA` is gzip of a protobuf (`document` 2, `note`
/// 3, `text` 2); an object replaced by an attachment is U+FFFC.
fn note_text(data: &[u8]) -> Option<String> {
    if data.get(..2)? != [0x1f, 0x8b] {
        return None;
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(MAX_NOTE)
        .read_to_end(&mut out)
        .ok()?;
    let text = proto_field(proto_field(proto_field(&out, 2)?, 3)?, 2)?;
    let text = String::from_utf8_lossy(text).replace('\u{fffc}', "[attachment]");
    Some(text).filter(|t| !t.trim().is_empty())
}

pub(super) fn notes(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let note_ents = entities(&db, &["ICNote"]);
    let objects = by_key(&db, "ZICCLOUDSYNCINGOBJECT", "z_pk");
    let mut data_of: HashMap<i64, Vec<u8>> = HashMap::new();
    for r in table_rows(&db, "ZICNOTEDATA", None) {
        if let (Some(n), Some(Value::Blob(b))) = (int_of(&r, "znote"), r.get("zdata")) {
            data_of.insert(n, b.clone());
        }
    }
    let mut rows = Vec::new();
    for (pk, n) in &objects {
        if !int_of(n, "z_ent").is_some_and(|e| note_ents.contains(&e)) {
            continue;
        }
        let mut a = row("macos.notes");
        let created = core_date(n, "zcreationdate1").or_else(|| core_date(n, "zcreationdate"));
        let modified =
            core_date(n, "zmodificationdate1").or_else(|| core_date(n, "zmodificationdate"));
        a.occurred = modified.clone().or_else(|| created.clone());
        let protected = int_of(n, "zispasswordprotected") == Some(1);
        let title = text_of(n, "ztitle1");
        a.title = title.clone();
        let folder = int_of(n, "zfolder")
            .and_then(|f| objects.get(&f))
            .and_then(|f| text_of(f, "ztitle2"));
        put(&mut a, "title", title);
        put(&mut a, "folder", folder);
        put(&mut a, "created", created);
        put(&mut a, "modified", modified);
        put(
            &mut a,
            "snippet",
            text_of(n, "zsnippet").filter(|_| !protected),
        );
        put(&mut a, "text", data_of.get(pk).and_then(|d| note_text(d)));
        put(
            &mut a,
            "locked",
            Some(if protected { "yes" } else { "no" }.into()),
        );
        put(&mut a, "password_hint", text_of(n, "zpasswordhint"));
        put(&mut a, "deleted", yes(int_of(n, "zmarkedfordeletion")));
        put(&mut a, "pinned", yes(int_of(n, "zispinned")));
        put(&mut a, "identifier", text_of(n, "zidentifier"));
        rows.push(a);
    }
    rows.sort_by(|a, b| b.occurred.cmp(&a.occurred));
    Ok(rows)
}

// --- Contacts ------------------------------------------------------------------------

/// The values of a contact's child table (`ZABCDEMAILADDRESS`...), by owner, as
/// `label: value` (the label of the Address Book is `_$!<Home>!$_`).
fn children(db: &Database, table: &str, value: &[&str]) -> HashMap<i64, Vec<String>> {
    let mut out: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows(db, table, None) {
        let Some(owner) = int_of(&r, "zowner").or_else(|| {
            r.iter()
                .find(|(k, _)| k.starts_with('z') && k.ends_with("_owner"))
                .and_then(|(_, v)| v.as_int())
        }) else {
            continue;
        };
        let text: Vec<String> = value.iter().filter_map(|c| text_of(&r, c)).collect();
        if text.is_empty() {
            continue;
        }
        let label = text_of(&r, "zlabel")
            .map(|l| {
                l.trim_start_matches("_$!<")
                    .trim_end_matches(">!$_")
                    .to_string()
            })
            .filter(|l| !l.is_empty());
        let text = text.join(" ");
        out.entry(owner).or_default().push(match label {
            Some(l) => format!("{l}: {text}"),
            None => text,
        });
    }
    out
}

/// A birthday: `YYYY-MM-DD`, or `--MM-DD` when it has no year (stored in 1604);
/// it falls before 2001 more often than not, so a negative Apple time is fine.
fn birthday(r: &BTreeMap<String, Value>) -> Option<String> {
    let secs = real_of(r, "zbirthday")?;
    let at =
        (secs.is_finite() && secs.abs() < 1e11).then(|| crate::util::apple_to_unix(secs))??;
    let date = crate::dates::text(at)?;
    let day = date.split(' ').next()?;
    Some(match day.strip_prefix("1604") {
        Some(day) => format!("-{day}"),
        None => day.to_string(),
    })
}

pub(super) fn contacts(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    // An iPhone's `AddressBook.sqlitedb` is not Core Data: its own tables.
    if matches!(db.table("ABPerson"), Ok(Some(_))) {
        return Ok(ios_contacts(&db));
    }
    let contact_ents = entities(&db, &["ABCDContact", "ABCDSubscribedContact"]);
    let emails = children(&db, "ZABCDEMAILADDRESS", &["zaddress"]);
    let phones = children(&db, "ZABCDPHONENUMBER", &["zfullnumber"]);
    let urls = children(&db, "ZABCDURLADDRESS", &["zurl"]);
    let messaging = children(&db, "ZABCDMESSAGINGADDRESS", &["zservice", "zaddress"]);
    let social = children(&db, "ZABCDSOCIALPROFILE", &["zservicename", "zusername"]);
    let addresses = children(
        &db,
        "ZABCDPOSTALADDRESS",
        &["zstreet", "zzipcode", "zcity", "zcountryname"],
    );
    let mut notes: HashMap<i64, String> = HashMap::new();
    for r in table_rows(&db, "ZABCDNOTE", None) {
        let owner = int_of(&r, "zcontact").or_else(|| int_of(&r, "z21_contact"));
        if let (Some(o), Some(t)) = (owner, text_of(&r, "ztext")) {
            notes.insert(o, t);
        }
    }
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZABCDRECORD", Some("z_pk")) {
        if !int_of(&r, "z_ent").is_some_and(|e| contact_ents.contains(&e)) {
            continue;
        }
        let pk = int_of(&r, "z_pk").unwrap_or(0);
        let mut a = row("macos.contacts");
        let name: Vec<String> = ["zfirstname", "zmiddlename", "zlastname"]
            .iter()
            .filter_map(|c| text_of(&r, c))
            .collect();
        let name = (!name.is_empty())
            .then(|| name.join(" "))
            .or_else(|| text_of(&r, "zorganization"))
            .or_else(|| text_of(&r, "znickname"));
        a.title = name.clone();
        let modified = core_date(&r, "zmodificationdate");
        a.occurred = modified.clone();
        put(&mut a, "name", name);
        put(&mut a, "nickname", text_of(&r, "znickname"));
        put(&mut a, "organization", text_of(&r, "zorganization"));
        put(&mut a, "job_title", text_of(&r, "zjobtitle"));
        put(&mut a, "department", text_of(&r, "zdepartment"));
        put(&mut a, "birthday", birthday(&r));
        for (key, map) in [
            ("emails", &emails),
            ("phones", &phones),
            ("addresses", &addresses),
            ("urls", &urls),
            ("messaging", &messaging),
            ("social", &social),
        ] {
            if let Some(list) = map.get(&pk) {
                a.data.insert(key.into(), list.clone().into());
            }
        }
        put(&mut a, "note", notes.get(&pk).cloned());
        put(&mut a, "created", core_date(&r, "zcreationdate"));
        put(&mut a, "modified", modified);
        put(&mut a, "identifier", text_of(&r, "zuniqueid"));
        rows.push(a);
    }
    Ok(rows)
}

// --- Calendar ------------------------------------------------------------------------

pub(super) fn calendar(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    // An iPhone's `Calendar.sqlitedb` (`CalendarItem`): not Core Data.
    if matches!(db.table("CalendarItem"), Ok(Some(_))) {
        return Ok(ios_calendar(&db));
    }
    let event_ents = entities(&db, &["Event", "Task"]);
    let nodes = by_key(&db, "ZNODE", "z_pk");
    let places = by_key(&db, "ZLOCATION", "z_pk");
    let mut attendees: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows(&db, "ZATTENDEE", None) {
        let Some(event) = int_of(&r, "zevent") else {
            continue;
        };
        let who = text_of(&r, "zcommonname")
            .into_iter()
            .chain(text_of(&r, "zemail").map(|e| format!("<{e}>")))
            .collect::<Vec<_>>()
            .join(" ");
        if !who.is_empty() {
            attendees.entry(event).or_default().push(who);
        }
    }
    let mut location_of: HashMap<i64, String> = HashMap::new();
    for r in places.values() {
        let item = int_of(r, "zitemforlocation").or_else(|| int_of(r, "z4_itemforlocation"));
        let text = text_of(r, "ztitle").or_else(|| text_of(r, "zaddress"));
        if let (Some(i), Some(t)) = (item, text) {
            location_of.entry(i).or_insert(t);
        }
    }
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZCALENDARITEM", Some("z_pk")) {
        if !int_of(&r, "z_ent").is_some_and(|e| event_ents.contains(&e)) {
            continue;
        }
        let pk = int_of(&r, "z_pk").unwrap_or(0);
        let mut a = row("macos.calendar");
        let start = core_date(&r, "zstartdate");
        let title = text_of(&r, "ztitle");
        a.occurred = start.clone().or_else(|| core_date(&r, "zduedate"));
        a.title = title.clone();
        let calendar = int_of(&r, "zcalendar")
            .and_then(|c| nodes.get(&c))
            .and_then(|c| text_of(c, "ztitle"));
        put(&mut a, "start", start);
        put(&mut a, "end", core_date(&r, "zenddate"));
        put(&mut a, "all_day", yes(int_of(&r, "zisallday")));
        put(&mut a, "title", title);
        put(&mut a, "calendar", calendar);
        put(&mut a, "location", location_of.get(&pk).cloned());
        put(
            &mut a,
            "organizer",
            text_of(&r, "zorganizercommonname").or_else(|| text_of(&r, "zorganizeremailaddress")),
        );
        if let Some(list) = attendees.get(&pk) {
            a.data.insert("attendees".into(), list.clone().into());
        }
        put(&mut a, "notes", text_of(&r, "znotes"));
        put(&mut a, "url", text_of(&r, "zurlstring"));
        put(&mut a, "time_zone", text_of(&r, "ztimezone"));
        put(&mut a, "created", core_date(&r, "zcreationdate"));
        put(&mut a, "modified", core_date(&r, "zlastmodifieddate"));
        put(
            &mut a,
            "identifier",
            text_of(&r, "zuniversalidentifier").or_else(|| text_of(&r, "zlocaluid")),
        );
        rows.push(a);
    }
    Ok(rows)
}

/// The people of an iPhone's address book (`AddressBook.sqlitedb`: `ABPerson`,
/// its numbers and addresses in `ABMultiValue`, property 3 and 4).
fn ios_contacts(db: &Database) -> Vec<NewArtifact> {
    let mut phones: HashMap<i64, Vec<String>> = HashMap::new();
    let mut emails: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows(db, "ABMultiValue", Some("uid")) {
        let (Some(owner), Some(value)) = (int_of(&r, "record_id"), text_of(&r, "value")) else {
            continue;
        };
        match int_of(&r, "property") {
            Some(3) => phones.entry(owner).or_default().push(value),
            Some(4) => emails.entry(owner).or_default().push(value),
            _ => {}
        }
    }
    let mut rows = Vec::new();
    for r in table_rows(db, "ABPerson", Some("rowid")) {
        let pk = int_of(&r, "rowid").unwrap_or(0);
        let mut a = row("macos.contacts");
        let name: Vec<String> = ["first", "middle", "last"]
            .iter()
            .filter_map(|c| text_of(&r, c))
            .collect();
        let name = (!name.is_empty())
            .then(|| name.join(" "))
            .or_else(|| text_of(&r, "organization"))
            .or_else(|| text_of(&r, "nickname"));
        a.title = name.clone();
        let modified = core_date(&r, "modificationdate");
        a.occurred = modified.clone();
        put(&mut a, "name", name);
        put(&mut a, "nickname", text_of(&r, "nickname"));
        put(&mut a, "organization", text_of(&r, "organization"));
        put(&mut a, "job_title", text_of(&r, "jobtitle"));
        put(&mut a, "department", text_of(&r, "department"));
        put(&mut a, "birthday", core_date(&r, "birthday"));
        if let Some(list) = emails.get(&pk) {
            a.data.insert("emails".into(), list.clone().into());
        }
        if let Some(list) = phones.get(&pk) {
            a.data.insert("phones".into(), list.clone().into());
        }
        put(&mut a, "note", text_of(&r, "note"));
        put(&mut a, "created", core_date(&r, "creationdate"));
        put(&mut a, "modified", modified);
        put(&mut a, "identifier", text_of(&r, "guid"));
        rows.push(a);
    }
    rows
}

/// The events of an iPhone's calendar (`Calendar.sqlitedb`: `CalendarItem`,
/// `entity_type` 2 an event; its calendar, places and people in tables of
/// their own).
fn ios_calendar(db: &Database) -> Vec<NewArtifact> {
    let calendars: HashMap<i64, String> = table_rows(db, "Calendar", Some("rowid"))
        .iter()
        .filter_map(|r| Some((int_of(r, "rowid")?, text_of(r, "title")?)))
        .collect();
    let mut places: HashMap<i64, String> = HashMap::new();
    for r in table_rows(db, "Location", Some("rowid")) {
        if let (Some(item), Some(t)) = (
            int_of(&r, "item_owner_id"),
            text_of(&r, "title").or_else(|| text_of(&r, "address")),
        ) {
            places.entry(item).or_insert(t);
        }
    }
    let mut attendees: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows(db, "Participant", Some("rowid")) {
        let who = [text_of(&r, "email"), text_of(&r, "phone_number")]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        if let (Some(owner), false) = (int_of(&r, "owner_id"), who.is_empty()) {
            attendees.entry(owner).or_default().push(who);
        }
    }
    let mut rows = Vec::new();
    for r in table_rows(db, "CalendarItem", Some("rowid")) {
        if int_of(&r, "entity_type") != Some(2) {
            continue;
        }
        let pk = int_of(&r, "rowid").unwrap_or(0);
        let mut a = row("macos.calendar");
        let start = core_date(&r, "start_date");
        let title = text_of(&r, "summary");
        a.occurred = start.clone();
        a.title = title.clone();
        put(&mut a, "start", start);
        put(&mut a, "end", core_date(&r, "end_date"));
        put(&mut a, "all_day", yes(int_of(&r, "all_day")));
        put(&mut a, "title", title);
        put(
            &mut a,
            "calendar",
            int_of(&r, "calendar_id").and_then(|c| calendars.get(&c).cloned()),
        );
        put(&mut a, "location", places.get(&pk).cloned());
        if let Some(list) = attendees.get(&pk) {
            a.data.insert("attendees".into(), list.clone().into());
        }
        put(&mut a, "notes", text_of(&r, "description"));
        put(&mut a, "url", text_of(&r, "url"));
        put(&mut a, "time_zone", text_of(&r, "start_tz"));
        put(&mut a, "created", core_date(&r, "creation_date"));
        put(&mut a, "modified", core_date(&r, "last_modified"));
        put(
            &mut a,
            "identifier",
            text_of(&r, "uuid").or_else(|| text_of(&r, "unique_identifier")),
        );
        rows.push(a);
    }
    rows
}

// --- Call history ----------------------------------------------------------------

/// An address stored as plain text (`ZADDRESS` of older systems); anything else is
/// the sealed form of recent ones, whose key the user's keychain holds.
fn plain_address(blob: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(blob).ok()?;
    (!text.is_empty() && text.chars().all(|c| !c.is_control())).then(|| text.to_string())
}

pub(super) fn call_history(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZCALLRECORD", Some("z_pk")) {
        let mut a = row("macos.call_history");
        let when = core_date(&r, "zdate");
        let (originated, answered) = (
            int_of(&r, "zoriginated") == Some(1),
            int_of(&r, "zanswered") == Some(1),
        );
        let (address, sealed) = match r.get("zaddress") {
            Some(Value::Blob(b)) => match plain_address(b) {
                Some(t) => (Some(t), false),
                None => (None, true),
            },
            Some(Value::Text(t)) if !t.is_empty() => (Some(t.clone()), false),
            _ => (None, false),
        };
        let name = text_of(&r, "zname");
        a.occurred = when.clone();
        a.title = name.clone().or_else(|| address.clone());
        put(&mut a, "timestamp", when);
        put(
            &mut a,
            "direction",
            Some(
                if originated {
                    "outgoing"
                } else if answered {
                    "incoming"
                } else {
                    "missed"
                }
                .into(),
            ),
        );
        put(
            &mut a,
            "kind",
            int_of(&r, "zcalltype").map(|t| match t {
                1 => "phone".to_string(),
                8 => "facetime_audio".to_string(),
                16 => "facetime_video".to_string(),
                n => format!("type {n}"),
            }),
        );
        put_number(
            &mut a,
            "duration",
            real_of(&r, "zduration").map(|d| d.round() as i64),
        );
        put(&mut a, "contact", name);
        put(&mut a, "address", address);
        put(&mut a, "address_sealed", sealed.then(|| "yes".into()));
        put(&mut a, "service", text_of(&r, "zservice_provider"));
        put(&mut a, "country", text_of(&r, "ziso_country_code"));
        put(&mut a, "place", text_of(&r, "zlocation"));
        put(
            &mut a,
            "unread",
            (int_of(&r, "zread") == Some(0)).then(|| "yes".into()),
        );
        put(&mut a, "guid", text_of(&r, "zunique_id"));
        rows.push(a);
    }
    Ok(rows)
}

// --- Reminders -------------------------------------------------------------------

/// A store of Reminders (`Container_v1/Stores/Data-<account>.sqlite`): every entity
/// (accounts, lists, reminders, alarms...) is a row of the one table
/// `ZREMCDOBJECT`, told apart by `Z_ENT` and with columns numbered when two
/// entities share a name (`ZNAME`, `ZNAME1`, `ZTITLE1`...). **iOS 26 splits the
/// store** (seen on a real iPhone): the reminders are the rows of `ZREMCDREMINDER`
/// and the lists those of `ZREMCDBASELIST` (columns not numbered), only the
/// accounts and the alarms staying in `ZREMCDOBJECT`; both layouts are read.
pub(super) fn reminders(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let kinds = |name: &str| entities(&db, &[name]);
    let (reminder, list, account, alarm) = (
        kinds("REMCDReminder"),
        kinds("REMCDList"),
        kinds("REMCDAccount"),
        kinds("REMCDAlarm"),
    );
    let mut lists: HashMap<i64, String> = HashMap::new();
    let mut accounts: HashMap<i64, String> = HashMap::new();
    let mut alarms: HashMap<i64, i64> = HashMap::new();
    let all = table_rows(&db, "ZREMCDOBJECT", Some("z_pk"));
    let own = table_rows(&db, "ZREMCDREMINDER", Some("z_pk"));
    for r in table_rows(&db, "ZREMCDBASELIST", Some("z_pk")) {
        if let (Some(pk), Some(n)) = (
            int_of(&r, "z_pk"),
            ["zname1", "zname2", "zname"]
                .iter()
                .find_map(|c| text_of(&r, c)),
        ) {
            lists.insert(pk, n);
        }
    }
    for r in &all {
        let (Some(ent), Some(pk)) = (int_of(r, "z_ent"), int_of(r, "z_pk")) else {
            continue;
        };
        if list.contains(&ent) {
            if let Some(n) = ["zname1", "zname2", "zname"]
                .iter()
                .find_map(|c| text_of(r, c))
            {
                lists.insert(pk, n);
            }
        } else if account.contains(&ent) {
            if let Some(n) = text_of(r, "zname") {
                accounts.insert(pk, n);
            }
        } else if alarm.contains(&ent) {
            if let Some(rem) = int_of(r, "zreminder") {
                *alarms.entry(rem).or_default() += 1;
            }
        }
    }
    let mut rows = Vec::new();
    let in_object = all
        .iter()
        .filter(|r| int_of(r, "z_ent").is_some_and(|e| reminder.contains(&e)));
    for r in own.iter().chain(in_object) {
        let pk = int_of(r, "z_pk").unwrap_or(0);
        let mut a = row("macos.reminders");
        let title = ["ztitle1", "ztitle"].iter().find_map(|c| text_of(r, c));
        let due = core_date(r, "zduedate");
        let created = ["zcreationdate", "zcreationdate1"]
            .iter()
            .find_map(|c| core_date(r, c));
        a.occurred = due.clone().or_else(|| created.clone());
        a.title = title.clone();
        put(&mut a, "title", title);
        put(&mut a, "notes", text_of(r, "znotes"));
        put(
            &mut a,
            "list",
            int_of(r, "zlist").and_then(|l| lists.get(&l).cloned()),
        );
        put(
            &mut a,
            "account",
            int_of(r, "zaccount").and_then(|l| accounts.get(&l).cloned()),
        );
        put(&mut a, "due", due);
        put(&mut a, "all_day", yes(int_of(r, "zallday")));
        put(&mut a, "completed", yes(int_of(r, "zcompleted")));
        put(&mut a, "completed_at", core_date(r, "zcompletiondate"));
        put(&mut a, "created", created);
        put(&mut a, "modified", core_date(r, "zlastmodifieddate"));
        put(&mut a, "flagged", yes(int_of(r, "zflagged")));
        put_number(
            &mut a,
            "priority",
            int_of(r, "zpriority").filter(|p| *p > 0),
        );
        put_number(&mut a, "alarms", alarms.get(&pk).copied());
        put(&mut a, "deleted", yes(int_of(r, "zmarkedfordeletion")));
        put(&mut a, "time_zone", text_of(r, "ztimezone"));
        put(
            &mut a,
            "guid",
            text_of(r, "zdacalendaritemuniqueidentifier"),
        );
        rows.push(a);
    }
    Ok(rows)
}
