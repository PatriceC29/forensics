//! Thunderbird's calendar (Lightning, built in since Thunderbird 78):
//! `calendar-data/local.sqlite` (the local calendar), `cache.sqlite` (the
//! offline copy of the network calendars) and the backups Thunderbird keeps
//! beside them (`calendar-data/backup/`). SQLite databases read by the
//! hand-written reader -- never the C library on evidence -- whose tables
//! `cal_events` and `cal_todos` hold one row an item, with the text
//! properties (`cal_properties`), the people (`cal_attendees`), the alarms,
//! the recurrence rules and the attachments in tables of their own, tied to
//! an item by its calendar, id and recurrence id.
//!
//! `calendar-data/deleted.sqlite` keeps what the user deleted: one row
//! `cal_deleted_items` an item -- its calendar, its id and when it was
//! deleted, nothing of its content (the same id may still be in a backup).
//!
//! Times are `PRTime`: microseconds since 1970, UTC, with the item's zone
//! beside them (`UTC`, `floating`, an Olson name) -- shown as stored, the
//! zone in its own column.

use std::collections::{BTreeMap, HashMap};

use serde_json::{json, Value as Json};

use crate::case::windows_artifacts::NewArtifact;
use crate::sqlite::rows::{int, table_rows, text, Row};
use crate::sqlite::Database;

/// The artefact kinds this reads.
pub const KINDS: &[&str] = &[
    "thunderbird.calendar",
    "thunderbird.tasks",
    "thunderbird.deleted",
];

/// An item: calendar, id, recurrence id (0 for the item itself).
type Key = (String, String, i64);

/// A `PRTime` as `YYYY-MM-DD HH:MM:SS`; 0 and the "no date" marker (the
/// smallest integer) are no time.
fn when(us: Option<i64>) -> Option<String> {
    let us = us.filter(|&u| u != 0 && u != i64::MIN)?;
    crate::dates::text(us.div_euclid(1_000_000))
}

fn key(r: &Row, id: &str) -> Option<Key> {
    Some((
        text(r, "cal_id").unwrap_or_default(),
        text(r, id)?,
        int(r, "recurrence_id").unwrap_or(0),
    ))
}

/// The rows of a child table by the item they belong to.
fn by_item(db: &Database, table: &str) -> HashMap<Key, Vec<Row>> {
    let mut out: HashMap<Key, Vec<Row>> = HashMap::new();
    for r in table_rows(db, table) {
        if let Some(k) = key(&r, "item_id") {
            out.entry(k).or_default().push(r);
        }
    }
    out
}

/// `ATTENDEE;CN="Ada L";PARTSTAT=ACCEPTED:mailto:ada@x.org` as
/// `Ada L <ada@x.org> (ACCEPTED)`.
fn person(ical: &str) -> String {
    let line = ical.replace("\r\n ", "").replace(['\r', '\n'], "");
    let (params, value) = line.split_once(':').unwrap_or(("", &line));
    let param = |name: &str| {
        params.split(';').skip(1).find_map(|p| {
            let (k, v) = p.split_once('=')?;
            k.eq_ignore_ascii_case(name)
                .then(|| v.trim_matches('"').to_string())
        })
    };
    let address = value
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("mailto:"))
        .map_or(value, |_| &value[7..])
        .to_string();
    let who = match param("CN").filter(|n| !n.is_empty()) {
        Some(name) if name != address => format!("{name} <{address}>"),
        _ => address,
    };
    match param("PARTSTAT") {
        Some(state) => format!("{who} ({state})"),
        None => who,
    }
}

fn single_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn put(d: &mut BTreeMap<String, Json>, k: &str, v: Option<String>) {
    if let Some(v) = v.filter(|v| !v.is_empty()) {
        d.insert(k.into(), Json::String(v));
    }
}

fn put_list(d: &mut BTreeMap<String, Json>, k: &str, v: Vec<String>) {
    if !v.is_empty() {
        d.insert(k.into(), json!(v));
    }
}

/// The calendar items of `db` (one of `copy`: `local`, `cache`, `backup`).
pub fn read(db: &Database, copy: &str) -> Vec<NewArtifact> {
    let mut props = by_item(db, "cal_properties");
    let mut people = by_item(db, "cal_attendees");
    let mut alarms = by_item(db, "cal_alarms");
    let mut attachments = by_item(db, "cal_attachments");
    let mut rules: HashMap<(String, String), Vec<String>> = HashMap::new();
    for r in table_rows(db, "cal_recurrence") {
        if let (Some(id), Some(rule)) = (text(&r, "item_id"), text(&r, "icalString")) {
            rules
                .entry((text(&r, "cal_id").unwrap_or_default(), id))
                .or_default()
                .push(single_line(&rule));
        }
    }
    let mut out = Vec::new();
    for (table, kind) in [
        ("cal_events", "thunderbird.calendar"),
        ("cal_todos", "thunderbird.tasks"),
    ] {
        let event = table == "cal_events";
        for r in table_rows(db, table) {
            let Some(k) = key(&r, "id") else { continue };
            let mut a = NewArtifact {
                kind: kind.into(),
                origin_locator: Some(format!("{table} {}", k.1)),
                ..Default::default()
            };
            let title = text(&r, "title");
            a.title = title.clone().or_else(|| Some(k.1.clone()));
            let d = &mut a.data;
            put(d, "title", title);
            let flags = int(&r, "flags").unwrap_or(0);
            let (start, end, zone) = if event {
                (
                    when(int(&r, "event_start")),
                    when(int(&r, "event_end")),
                    text(&r, "event_start_tz"),
                )
            } else {
                (
                    when(int(&r, "todo_entry")),
                    when(int(&r, "todo_due")),
                    text(&r, "todo_entry_tz").or_else(|| text(&r, "todo_due_tz")),
                )
            };
            a.occurred = start.clone().or_else(|| end.clone());
            put(d, "start", start);
            put(d, if event { "end" } else { "due" }, end);
            put(d, "timezone", zone);
            if event && flags & 8 != 0 {
                put(d, "all_day", Some("yes".into()));
            }
            if flags & 1 != 0 {
                put(d, "private", Some("yes".into()));
            }
            if !event {
                put(d, "completed", when(int(&r, "todo_completed")));
                if let Some(p) = int(&r, "todo_complete") {
                    put(d, "percent", Some(format!("{p} %")));
                }
            }
            put(d, "status", text(&r, "ical_status"));
            put(
                d,
                "priority",
                int(&r, "priority")
                    .filter(|p| *p > 0)
                    .map(|p| p.to_string()),
            );
            put(d, "calendar", Some(k.0.clone()).filter(|c| !c.is_empty()));
            put(d, "created", when(int(&r, "time_created")));
            put(d, "modified", when(int(&r, "last_modified")));
            put(d, "database", Some(copy.to_string()));
            if k.2 != 0 {
                put(d, "exception_of", when(Some(k.2)));
            }

            let mut extra = Vec::new();
            for p in props.remove(&k).unwrap_or_default() {
                let (Some(name), Some(value)) = (text(&p, "key"), text(&p, "value")) else {
                    continue;
                };
                match name.to_ascii_uppercase().as_str() {
                    "DESCRIPTION" => put(d, "description", Some(value)),
                    "LOCATION" => put(d, "location", Some(value)),
                    "CATEGORIES" => put(d, "categories", Some(value)),
                    "URL" => put(d, "url", Some(value)),
                    _ => extra.push(format!("{name}: {}", single_line(&value))),
                }
            }
            put_list(d, "properties", extra);

            let mut attendees = Vec::new();
            for p in people.remove(&k).unwrap_or_default() {
                let Some(ical) = text(&p, "icalString") else {
                    continue;
                };
                if ical.to_ascii_uppercase().starts_with("ORGANIZER") {
                    put(d, "organizer", Some(person(&ical)));
                } else {
                    attendees.push(person(&ical));
                }
            }
            put_list(d, "attendees", attendees);
            put_list(
                d,
                "alarms",
                alarms
                    .remove(&k)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|r| text(r, "icalString").map(|s| single_line(&s)))
                    .collect(),
            );
            put_list(
                d,
                "attachments",
                attachments
                    .remove(&k)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|r| text(r, "icalString").map(|s| single_line(&s)))
                    .collect(),
            );
            if k.2 == 0 {
                put_list(
                    d,
                    "recurrence",
                    rules
                        .get(&(k.0.clone(), k.1.clone()))
                        .cloned()
                        .unwrap_or_default(),
                );
            }
            out.push(a);
        }
    }
    // What was deleted: the identity and the time, no more is kept.
    for r in table_rows(db, "cal_deleted_items") {
        let Some(k) = key(&r, "id") else { continue };
        let deleted = when(int(&r, "time_deleted"));
        let mut a = NewArtifact {
            kind: "thunderbird.deleted".into(),
            occurred: deleted.clone(),
            title: Some(k.1.clone()),
            origin_locator: Some(format!("cal_deleted_items {}", k.1)),
            ..Default::default()
        };
        let d = &mut a.data;
        put(d, "item_id", Some(k.1.clone()));
        put(d, "deleted", deleted);
        put(d, "calendar", Some(k.0.clone()).filter(|c| !c.is_empty()));
        if k.2 != 0 {
            put(d, "exception_of", when(Some(k.2)));
        }
        put(d, "database", Some(copy.to_string()));
        out.push(a);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::datasource::file_source::FileDataSource;

    /// Thunderbird's own table layout (trimmed to what is read), with one
    /// event (an all-day one with people, an alarm and a rule), a task and
    /// an exception of the event.
    fn database() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.sqlite");
        let con = rusqlite::Connection::open(&path).unwrap();
        con.execute_batch(
            "CREATE TABLE cal_events (cal_id TEXT, id TEXT, time_created INTEGER, last_modified INTEGER,
               title TEXT, priority INTEGER, privacy TEXT, ical_status TEXT, flags INTEGER,
               event_start INTEGER, event_end INTEGER, event_stamp INTEGER, event_start_tz TEXT,
               event_end_tz TEXT, recurrence_id INTEGER, recurrence_id_tz TEXT, alarm_last_ack INTEGER,
               offline_journal INTEGER);
             CREATE TABLE cal_todos (cal_id TEXT, id TEXT, time_created INTEGER, last_modified INTEGER,
               title TEXT, priority INTEGER, privacy TEXT, ical_status TEXT, flags INTEGER,
               todo_entry INTEGER, todo_due INTEGER, todo_completed INTEGER, todo_complete INTEGER,
               todo_entry_tz TEXT, todo_due_tz TEXT, todo_completed_tz TEXT, recurrence_id INTEGER,
               recurrence_id_tz TEXT, alarm_last_ack INTEGER, todo_stamp INTEGER, offline_journal INTEGER);
             CREATE TABLE cal_properties (item_id TEXT, key TEXT, value BLOB, recurrence_id INTEGER,
               recurrence_id_tz TEXT, cal_id TEXT);
             CREATE TABLE cal_attendees (item_id TEXT, recurrence_id INTEGER, recurrence_id_tz TEXT,
               cal_id TEXT, icalString TEXT);
             CREATE TABLE cal_alarms (cal_id TEXT, item_id TEXT, recurrence_id INTEGER,
               recurrence_id_tz TEXT, icalString TEXT);
             CREATE TABLE cal_recurrence (item_id TEXT, cal_id TEXT, icalString TEXT);
             CREATE TABLE cal_attachments (item_id TEXT, cal_id TEXT, recurrence_id INTEGER,
               recurrence_id_tz TEXT, icalString TEXT);

             INSERT INTO cal_events VALUES ('cal1','ev1',1700000000000000,1700000100000000,
               'Réunion', 5, 'PUBLIC', 'CONFIRMED', 8+1, 1700006400000000, 1700010000000000, 0,
               'Europe/Paris','Europe/Paris', NULL, NULL, NULL, 0);
             INSERT INTO cal_events VALUES ('cal1','ev1',1700000000000000,1700000100000000,
               'Réunion déplacée', 5, 'PUBLIC', 'CONFIRMED', 0, 1700092800000000, 1700096400000000, 0,
               'UTC','UTC', 1700006400000000, 'UTC', NULL, 0);
             INSERT INTO cal_todos (cal_id, id, title, ical_status, flags, todo_entry, todo_due,
               todo_completed, todo_complete, todo_entry_tz, priority)
               VALUES ('cal1','td1','Payer','NEEDS-ACTION', 0, 1700006400000000, -9223372036854775808, 0, 40, 'floating', 0);
             INSERT INTO cal_properties VALUES ('ev1','DESCRIPTION', CAST('Salle 3' || char(10) || 'apporter les plans' AS BLOB), 0, NULL, 'cal1');
             INSERT INTO cal_properties VALUES ('ev1','LOCATION', 'Paris', 0, NULL, 'cal1');
             INSERT INTO cal_properties VALUES ('ev1','X-MOZ-GENERATION', '3', 0, NULL, 'cal1');
             INSERT INTO cal_attendees VALUES ('ev1', 0, NULL, 'cal1',
               'ATTENDEE;CN=\"Ada L\";PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT:mailto:ada@x.org');
             INSERT INTO cal_attendees VALUES ('ev1', 0, NULL, 'cal1', 'ORGANIZER;CN=Bob:mailto:bob@x.org');
             INSERT INTO cal_alarms VALUES ('cal1','ev1', 0, NULL, 'BEGIN:VALARM
TRIGGER:-PT15M
ACTION:DISPLAY
END:VALARM');
             INSERT INTO cal_recurrence VALUES ('ev1','cal1','RRULE:FREQ=WEEKLY;COUNT=4');",
        )
        .unwrap();
        drop(con);
        (dir, path)
    }

    fn items() -> Vec<NewArtifact> {
        let (_dir, path) = database();
        let src = Arc::new(FileDataSource::open(&path).unwrap());
        let db = Database::open(src, None).unwrap();
        read(&db, "local")
    }

    fn data<'a>(a: &'a NewArtifact, k: &str) -> Option<&'a str> {
        a.data.get(k).and_then(Json::as_str)
    }

    #[test]
    fn an_event_gathers_its_properties_people_alarms_and_rule() {
        let items = items();
        let ev = items
            .iter()
            .find(|a| a.kind == "thunderbird.calendar" && data(a, "title") == Some("Réunion"))
            .unwrap();
        assert_eq!(data(ev, "start"), Some("2023-11-15 00:00:00"));
        assert_eq!(data(ev, "end"), Some("2023-11-15 01:00:00"));
        assert_eq!(data(ev, "timezone"), Some("Europe/Paris"));
        assert_eq!(data(ev, "all_day"), Some("yes"));
        assert_eq!(data(ev, "private"), Some("yes"));
        assert_eq!(data(ev, "location"), Some("Paris"));
        assert_eq!(data(ev, "description"), Some("Salle 3\napporter les plans"));
        assert_eq!(data(ev, "organizer"), Some("Bob <bob@x.org>"));
        assert_eq!(
            ev.data["attendees"],
            json!(["Ada L <ada@x.org> (ACCEPTED)"])
        );
        assert_eq!(
            ev.data["alarms"],
            json!(["BEGIN:VALARM TRIGGER:-PT15M ACTION:DISPLAY END:VALARM"])
        );
        assert_eq!(ev.data["recurrence"], json!(["RRULE:FREQ=WEEKLY;COUNT=4"]));
        assert_eq!(ev.data["properties"], json!(["X-MOZ-GENERATION: 3"]));
        assert_eq!(data(ev, "database"), Some("local"));
        assert_eq!(ev.occurred.as_deref(), Some("2023-11-15 00:00:00"));
    }

    #[test]
    fn an_exception_is_its_own_row_and_keeps_no_rule() {
        let items = items();
        let moved = items
            .iter()
            .find(|a| data(a, "title") == Some("Réunion déplacée"))
            .unwrap();
        assert_eq!(data(moved, "exception_of"), Some("2023-11-15 00:00:00"));
        assert!(!moved.data.contains_key("recurrence"));
        assert!(!moved.data.contains_key("all_day"));
    }

    #[test]
    fn a_task_has_its_dates_and_no_due_date_marker_is_no_date() {
        let items = items();
        let task = items
            .iter()
            .find(|a| a.kind == "thunderbird.tasks")
            .unwrap();
        assert_eq!(data(task, "title"), Some("Payer"));
        assert_eq!(data(task, "start"), Some("2023-11-15 00:00:00"));
        assert!(!task.data.contains_key("due"));
        assert!(!task.data.contains_key("completed"));
        assert_eq!(data(task, "percent"), Some("40 %"));
        assert_eq!(data(task, "timezone"), Some("floating"));
        assert_eq!(data(task, "status"), Some("NEEDS-ACTION"));
    }

    #[test]
    fn what_was_deleted_keeps_its_identity_and_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deleted.sqlite");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE cal_deleted_items (cal_id TEXT, id TEXT, time_deleted INTEGER, recurrence_id INTEGER);
                 INSERT INTO cal_deleted_items VALUES ('cal1', 'ev9', 1700006400000000, NULL);
                 INSERT INTO cal_deleted_items VALUES ('cal1', 'ev8', 1700092800000000, 1700006400000000);",
            )
            .unwrap();
        let src = Arc::new(FileDataSource::open(&path).unwrap());
        let items = read(&Database::open(src, None).unwrap(), "deleted");
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|a| a.kind == "thunderbird.deleted"));
        let first = &items[0];
        assert_eq!(data(first, "item_id"), Some("ev9"));
        assert_eq!(data(first, "deleted"), Some("2023-11-15 00:00:00"));
        assert_eq!(first.occurred.as_deref(), Some("2023-11-15 00:00:00"));
        assert_eq!(data(&items[1], "exception_of"), Some("2023-11-15 00:00:00"));
    }

    #[test]
    fn a_database_without_the_tables_gives_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.sqlite");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE t (a)")
            .unwrap();
        let src = Arc::new(FileDataSource::open(&path).unwrap());
        assert!(read(&Database::open(src, None).unwrap(), "cache").is_empty());
    }

    /// `FORENSICS_CALENDAR=<a calendar .sqlite>`: what is read of a real one.
    #[test]
    #[ignore]
    fn real_calendar_reads() {
        let Ok(path) = std::env::var("FORENSICS_CALENDAR") else {
            return;
        };
        let src = Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap());
        let db = Database::open(src, None).unwrap();
        let items = read(&db, "local");
        let events = items
            .iter()
            .filter(|a| a.kind == "thunderbird.calendar")
            .count();
        println!("EVENTS {events} TASKS {}", items.len() - events);
        let show: usize = std::env::var("CALENDAR_SHOW")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3);
        for a in items.iter().take(show) {
            println!(
                "{} {:?} {}",
                a.kind,
                a.occurred,
                serde_json::to_string(&a.data).unwrap()
            );
        }
    }
}
