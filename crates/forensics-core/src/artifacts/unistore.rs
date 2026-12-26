//! The Windows 10 Mail, People and Calendar database (`Comms\UnistoreDB\
//! store.vol`, ESE) as artefacts: what its tables hold beyond the messages
//! the Mail treatment reads -- the contacts (Skype's included), the calendar,
//! the tasks, the notes, the call history, and every folder of every account
//! with what the app recorded of it. Its layout is described in
//! [`crate::mail::windows_mail`]; the contact and call tables are checked on a
//! real database, the calendar, task and note tables had no row
//! there: their columns are the app's own property ids, shown by tag.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{json, Value as Json};

use crate::case::windows_artifacts::NewArtifact;
use crate::ese::{Database, Value};
use crate::mail::windows_mail::{filetime, folder_paths, int, prop_type, rows, text, Row};

/// Rows read at most per table.
const MAX_ROWS: usize = 200_000;

/// An appointment's start (FILETIME) and length (minutes).
const START: &str = "10420040";
const DURATION: &str = "10400013";
/// The longest an event is taken to last: a year (a wrong value is no end).
const MAX_MINUTES: i64 = 366 * 24 * 60;

/// A binary property that is UTF-16 text (a Skype identifier).
fn utf16_text(b: &[u8]) -> Option<String> {
    if b.len() < 4 || !b.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16(&units).ok()?;
    let s = s.trim_end_matches('\0');
    (!s.is_empty() && s.chars().all(|c| !c.is_control())).then(|| s.to_string())
}

/// The first non-empty text among `tags`.
fn first_text(r: &Row, tags: &[&str]) -> Option<String> {
    tags.iter().map(|t| text(r, t)).find(|s| !s.is_empty())
}

/// What a row holds beyond the columns shown: its texts, times and UTF-16
/// binaries as `TAG: value`, the ones equal to `name` left out (the app keeps
/// the display name in a dozen properties).
fn properties(r: &Row, name: &str, skip: &[&str]) -> Vec<String> {
    let mut tags: Vec<&String> = r.keys().collect();
    tags.sort();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for tag in tags {
        if skip.contains(&tag.as_str()) || tag == "00010003" || tag == "00020003" {
            continue;
        }
        let value = match (&r[tag], prop_type(tag)) {
            (Value::Text(t), _) => t.trim().to_string(),
            (Value::Int(t), 0x40) => match filetime(*t) {
                Some(d) => format!("{d} UTC"),
                None => continue,
            },
            (Value::Bytes(b), _) => match utf16_text(b) {
                Some(t) => t,
                None => continue,
            },
            _ => continue,
        };
        if value.is_empty() || value == name || !seen.insert(value.clone()) {
            continue;
        }
        out.push(format!("{}: {value}", tag.to_ascii_uppercase()));
    }
    out
}

fn put(d: &mut BTreeMap<String, Json>, key: &str, value: Option<String>) {
    if let Some(v) = value.filter(|v| !v.is_empty()) {
        d.insert(key.into(), Json::String(v));
    }
}

fn put_list(d: &mut BTreeMap<String, Json>, key: &str, values: Vec<String>) {
    if !values.is_empty() {
        d.insert(key.into(), json!(values));
    }
}

pub fn read(db: &Database, wanted: &HashSet<&str>) -> Vec<NewArtifact> {
    let stores: HashMap<i64, String> = rows(db, "Store")
        .iter()
        .filter_map(|r| Some((int(r, "00010003")?, text(r, "3001001f"))))
        .collect();
    let account = |r: &Row| int(r, "00020003").and_then(|s| stores.get(&s).cloned());
    let mut out = Vec::new();
    let row_of = |kind: &str, label: &str, r: &Row| NewArtifact {
        kind: kind.into(),
        origin_locator: int(r, "00010003").map(|id| format!("{label} row {id}")),
        ..Default::default()
    };

    if wanted.contains("windows_mail.contacts") {
        for r in rows(db, "Contact").iter().take(MAX_ROWS) {
            let Some(name) = first_text(r, &["01d0001f", "0112001f", "3001001f", "0113001f"])
            else {
                continue;
            };
            let mut a = row_of("windows_mail.contacts", "Contact", r);
            a.title = Some(name.clone());
            let identifier = match r.get("010a0041") {
                Some(Value::Bytes(b)) => utf16_text(b),
                _ => None,
            };
            let email = r
                .values()
                .filter_map(Value::as_text)
                .find(|t| t.contains('@') && !t.contains(char::is_whitespace))
                .map(str::to_string);
            let d = &mut a.data;
            put(d, "name", Some(name.clone()));
            put(d, "identifier", identifier.clone());
            put(d, "email", email);
            put(
                d,
                "phone",
                first_text(r, &["3a08001f", "3a1c001f", "3a09001f", "3a1a001f"]),
            );
            put(d, "account", account(r));
            let skip = ["010a0041"];
            put_list(d, "properties", properties(r, &name, &skip));
            out.push(a);
        }
    }

    // The calendar, the tasks and the notes: the app's own property ids, so
    // a title, the text and every other text or time by tag.
    for (kind, table, label, title, body) in [
        (
            "windows_mail.calendar",
            "Appointment",
            "Appointment",
            &["0020001f"][..],
            &[][..],
        ),
        (
            "windows_mail.tasks",
            "Task",
            "Task",
            &["0020001f"][..],
            &["101f001f"][..],
        ),
        (
            "windows_mail.notes",
            "Note",
            "Note",
            &["0020001f", "004b001f"][..],
            &["101f001f", "2011001f"][..],
        ),
    ] {
        if !wanted.contains(kind) {
            continue;
        }
        for r in rows(db, table).iter().take(MAX_ROWS) {
            let name = first_text(r, title).unwrap_or_default();
            let mut a = row_of(kind, label, r);
            a.title = Some(name.clone());
            let mut skip: Vec<&str> = title.iter().chain(body).copied().collect();
            if kind == "windows_mail.calendar" {
                // The event's start (`10420040`, a FILETIME in UTC: an all-day
                // event begins at the local midnight) and its length in
                // minutes (`10400013`; 1 440 a whole day): its end is the sum.
                // Seen on a real database (all-day events).
                let start = int(r, START);
                let end = start
                    .zip(int(r, DURATION).filter(|m| (0..=MAX_MINUTES).contains(m)))
                    .and_then(|(s, m)| s.checked_add(m * 60 * 10_000_000));
                a.occurred = start.and_then(filetime);
                put(&mut a.data, "start", a.occurred.clone());
                put(&mut a.data, "end", end.and_then(filetime));
                skip.extend([START, DURATION]);
            }
            let d = &mut a.data;
            put(d, "title", Some(name.clone()));
            if kind != "windows_mail.calendar" {
                put(d, "text", first_text(r, body));
            }
            put(d, "account", account(r));
            put_list(d, "properties", properties(r, &name, &skip));
            out.push(a);
        }
    }

    if wanted.contains("windows_mail.calls") {
        for r in rows(db, "CallHistory").iter().take(MAX_ROWS) {
            let mut a = row_of("windows_mail.calls", "Call", r);
            a.origin_locator = int(r, "id").map(|id| format!("Call row {id}"));
            let start = int(r, "starttime").and_then(filetime);
            a.occurred = start.clone();
            let name = first_text(r, &["resolvedname", "rawcallerid"]);
            a.title = name
                .clone()
                .or_else(|| first_text(r, &["rawnumber", "resolvednumber"]));
            let d = &mut a.data;
            put(d, "start", start);
            put(d, "end", int(r, "endtime").and_then(filetime));
            put(d, "name", name);
            put(d, "number", first_text(r, &["rawnumber", "resolvednumber"]));
            put(d, "caller_id", first_text(r, &["rawcallerid"]));
            put(d, "line", first_text(r, &["line", "linename"]));
            if let Some(t) = int(r, "type") {
                d.insert("call_type".into(), t.into());
            }
            let skip = [
                "resolvedname",
                "rawcallerid",
                "rawnumber",
                "resolvednumber",
                "line",
                "linename",
            ];
            put_list(d, "properties", properties(r, "", &skip));
            out.push(a);
        }
    }

    if wanted.contains("windows_mail.folders") {
        let paths = folder_paths(db);
        let mut counts: HashMap<i64, i64> = HashMap::new();
        for m in rows(db, "Message") {
            if let Some(f) = int(&m, "0e090013") {
                *counts.entry(f).or_default() += 1;
            }
        }
        for r in rows(db, "Folders").iter().take(MAX_ROWS) {
            let Some(id) = int(r, "00010003") else {
                continue;
            };
            let path = paths.get(&id).cloned().unwrap_or_default();
            if path.is_empty() {
                continue;
            }
            let mut a = row_of("windows_mail.folders", "Folder", r);
            a.title = Some(path.clone());
            let d = &mut a.data;
            put(d, "account", account(r));
            put(d, "path", Some(path.clone()));
            d.insert(
                "messages".into(),
                counts.get(&id).copied().unwrap_or(0).into(),
            );
            put_list(d, "properties", properties(r, &path, &["3001001f"]));
            out.push(a);
        }
    }
    out
}
