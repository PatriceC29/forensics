//! `knowledgeC.db`, the "knowledge store" (CoreDuet): the system's record of
//! what the user did, by stream -- which application was in front and for how
//! long (`/app/usage`), which sites it showed (`/app/webUsage`), the screen
//! being lit, notifications, media played... One row for each event, with the
//! metadata the store keeps beside it.

use std::collections::HashMap;

use super::battery::{self, Charge, Level};
use super::*;

pub(super) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    Ok(events(input)?.0)
}

/// An iPhone's store: the same events, and what is drawn from them -- the times it was unlocked,
/// its battery's level and charges (iOS 15 and before).
pub(crate) fn read_phone(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let (mut rows, states) = events(input)?;
    for r in &mut rows {
        r.kind = "ios.knowledgec".into();
    }
    rows.extend(unlocks(states.locked, states.lit));
    rows.extend(battery::rows(states.levels, states.charges));
    Ok(rows)
}

/// What the store kept of the device itself, apart from its other events.
#[derive(Default)]
struct States {
    locked: Vec<Interval>,
    lit: Vec<Interval>,
    levels: Vec<Level>,
    charges: Vec<Charge>,
}

/// A state the store kept from one moment to another (Cocoa seconds).
struct Interval {
    start: f64,
    end: f64,
    on: bool,
    utc_offset: Option<i64>,
}

/// Two moments of the store are the same one within this (seconds).
const SAME_MOMENT: f64 = 1.0;

/// One row for each time the phone was unlocked (`/device/isLocked` at 0), with when the
/// screen came on before it and since when it was locked; and one for each time the screen
/// was lit (`/display/isBacklit` at 1) while the phone stayed locked. The end is the
/// recorded interval's: the store has holes, what follows one is not guessed.
fn unlocks(mut locked: Vec<Interval>, mut lit: Vec<Interval>) -> Vec<NewArtifact> {
    lit.retain(|i| i.on);
    for list in [&mut locked, &mut lit] {
        list.sort_by(|a, b| a.start.total_cmp(&b.start).then(a.end.total_cmp(&b.end)));
        // The store has some events twice.
        list.dedup_by(|a, b| a.start == b.start && a.end == b.end && a.on == b.on);
    }
    let line = |i: &Interval, state: &str| {
        let mut a = row("ios.unlocks");
        a.occurred = cocoa(i.start);
        a.title = Some(state.to_string());
        put(&mut a, "start", cocoa(i.start));
        put(&mut a, "end", cocoa(i.end));
        put_number(&mut a, "seconds", Some((i.end - i.start).round() as i64));
        put(&mut a, "state", Some(state.to_string()));
        put_number(&mut a, "utc_offset", i.utc_offset);
        a
    };
    let mut rows = Vec::new();
    for (n, i) in locked.iter().enumerate().filter(|(_, i)| !i.on) {
        let mut a = line(i, "unlocked");
        let before = lit.partition_point(|l| l.start <= i.start + SAME_MOMENT);
        let screen = before.checked_sub(1).map(|k| &lit[k]);
        put(
            &mut a,
            "screen_on",
            screen
                .filter(|l| l.end >= i.start - SAME_MOMENT)
                .and_then(|l| cocoa(l.start)),
        );
        let previous = n.checked_sub(1).map(|k| &locked[k]);
        put(
            &mut a,
            "locked_since",
            previous
                .filter(|p| p.on && (i.start - p.end).abs() <= SAME_MOMENT)
                .and_then(|p| cocoa(p.start)),
        );
        rows.push(a);
    }
    for l in &lit {
        let before = locked.partition_point(|i| i.start <= l.start);
        let holder = before.checked_sub(1).map(|k| &locked[k]);
        if let Some(i) = holder.filter(|i| i.on && i.end >= l.end) {
            let mut a = line(l, "screen lit, still locked");
            put(&mut a, "locked_since", cocoa(i.start));
            rows.push(a);
        }
    }
    rows
}

/// The store's events, and the device's states among them.
fn events(input: &Input) -> Result<(Vec<NewArtifact>, States), String> {
    let mut states = States::default();
    let file = std::sync::Arc::from(input.path);
    let db = open_db(input)?;
    let meta: HashMap<i64, BTreeMap<String, Value>> =
        table_rows(&db, "ZSTRUCTUREDMETADATA", Some("Z_PK"))
            .into_iter()
            .filter_map(|r| Some((int_of(&r, "z_pk")?, r)))
            .collect();
    // The metadata's columns are `Z_DK<KIND>METADATAKEY__<FIELD>`: what each field is.
    let field = |m: &BTreeMap<String, Value>, ends: &[&str]| -> Option<String> {
        m.iter().find_map(|(k, v)| {
            let name = k.rsplit("__").next().unwrap_or(k);
            (ends.iter().any(|e| name.eq_ignore_ascii_case(e)))
                .then(|| v.as_text().filter(|s| !s.is_empty()).map(String::from))
                .flatten()
        })
    };
    let mut rows = Vec::new();
    for o in table_rows(&db, "ZOBJECT", Some("Z_PK")) {
        let Some(stream) = text_of(&o, "zstreamname") else {
            continue;
        };
        let start = real_of(&o, "zstartdate").and_then(cocoa);
        let end = real_of(&o, "zenddate").and_then(cocoa);
        let seconds = match (real_of(&o, "zstartdate"), real_of(&o, "zenddate")) {
            (Some(s), Some(e)) if e >= s => Some((e - s).round() as i64),
            _ => None,
        };
        let value = text_of(&o, "zvaluestring");
        let m = int_of(&o, "zstructuredmetadata").and_then(|k| meta.get(&k));
        if let (Some(from), Some(to), Some(number)) = (
            real_of(&o, "zstartdate"),
            real_of(&o, "zenddate").filter(|to| to.is_finite()),
            int_of(&o, "zvalueinteger"),
        ) {
            let known = |name: &str| m.and_then(|m| int_of(m, name));
            let list = match stream.as_str() {
                "/device/isLocked" => Some(&mut states.locked),
                "/display/isBacklit" => Some(&mut states.lit),
                _ => None,
            };
            if let Some(list) = list.filter(|_| to >= from && matches!(number, 0 | 1)) {
                list.push(Interval {
                    start: from,
                    end: to,
                    on: number == 1,
                    utc_offset: int_of(&o, "zsecondsfromgmt"),
                });
            }
            match stream.as_str() {
                "/device/batteryPercentage" => states.levels.extend(Level::new(
                    from,
                    number as f64,
                    known("z_dkdevicebatterypercentagemetadatakey__fullycharged") == Some(1),
                    "/device/batteryPercentage",
                    &file,
                )),
                "/device/isPluggedIn" if number == 1 => states.charges.push(Charge::between(
                    from,
                    to,
                    known("z_dkdeviceispluggedinmetadatakey__adaptertype"),
                    known("z_dkdeviceispluggedinmetadatakey__adapteriswireless") == Some(1),
                    "/device/isPluggedIn",
                    &file,
                )),
                _ => {}
            }
        }
        let mut a = row("macos.knowledgec");
        a.occurred = start.clone();
        a.title = value.clone().or_else(|| Some(stream.clone()));
        put(&mut a, "stream", Some(stream.clone()));
        put(&mut a, "start", start);
        put(&mut a, "end", end);
        put_number(&mut a, "seconds", seconds);
        put(
            &mut a,
            "recorded",
            real_of(&o, "zcreationdate").and_then(cocoa),
        );
        put(&mut a, "value", value.clone());
        // The streams whose value is a number: the screen lit, the device locked.
        if value.is_none() && (stream.starts_with("/display/") || stream.starts_with("/device/")) {
            put(
                &mut a,
                "value",
                int_of(&o, "zvalueinteger").map(|n| n.to_string()),
            );
        }
        let state = match (stream.as_str(), int_of(&o, "zvalueinteger")) {
            ("/device/isLocked", Some(1)) => Some("locked"),
            ("/device/isLocked", Some(0)) => Some("unlocked"),
            ("/display/isBacklit", Some(1)) => Some("screen lit"),
            ("/display/isBacklit", Some(0)) => Some("screen off"),
            _ => None,
        };
        put(&mut a, "state", state.map(String::from));
        if let Some(m) = m {
            put(
                &mut a,
                "url",
                field(m, &["WEBPAGEURL", "URL", "FULLURL", "MEDIAURL"]),
            );
            put(&mut a, "domain", field(m, &["WEBDOMAIN", "DOMAIN"]));
            put(&mut a, "title", field(m, &["TITLE", "WEBPAGETITLE"]));
            put(&mut a, "activity", field(m, &["ACTIVITYTYPE"]));
        }
        put_number(&mut a, "utc_offset", int_of(&o, "zsecondsfromgmt"));
        rows.push(a);
    }
    Ok((rows, states))
}
