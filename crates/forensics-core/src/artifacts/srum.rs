//! SRUM, the System Resource Usage Monitor (`SRUDB.dat`, an ESE database of
//! Windows 8 and later, in `Windows\System32\sru`): what each application of
//! each user used -- processor cycles, disk and network bytes, time connected,
//! notifications, battery -- by hour, for about a month and often longer.
//! Tables and columns: `docs/artefacts-windows.md`.
//!
//! Each usage table is named by a provider's GUID and holds, per row, the
//! time (an OLE date, UTC), an `AppId` and a `UserId` that `SruDbIdMapTable`
//! turns into an application (an executable, a service, a package name) and a
//! user (a SID), then the provider's own measures.

use std::collections::{HashMap, HashSet};

use serde_json::Value as Json;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::ese::{Column, Database, Value};
use crate::job::room;
use crate::viewer::xml;

const WLAN_INTERFACES: &str = "Microsoft\\WlanSvc\\Interfaces";

/// Rows read at most from a database.
const MAX_ROWS: usize = 2_000_000;

/// The tables of the catalogue's SRUM artefacts, by provider GUID.
const TABLES: &[(&str, &str)] = &[
    (
        "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}",
        "srum.application_usage",
    ),
    (
        "{973F5D5C-1D90-4944-BE8E-24B94231A174}",
        "srum.network_usage",
    ),
    (
        "{DD6636C4-8929-4683-974E-22C046A43763}",
        "srum.network_connections",
    ),
    (
        "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}",
        "srum.energy_usage",
    ),
    (
        "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT",
        "srum.energy_usage",
    ),
    (
        "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}",
        "srum.push_notifications",
    ),
];

/// Columns that are a Windows FILETIME (100 ns since 1601), not a number.
const FILETIMES: &[&str] = &["ConnectStartTime", "EventTimestamp"];

/// `ForegroundNumReadOperations` to `foreground_num_read_operations`.
fn snake(name: &str) -> String {
    let mut out = String::new();
    let mut prev: Option<char> = None;
    for c in name.chars() {
        if c.is_ascii_uppercase()
            && prev.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit())
        {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
        prev = Some(c);
    }
    out
}

/// The kind of network interface a `NET_LUID` names: its top 16 bits are
/// the interface's IANA `ifType` (Win8.1 SRUM: `0x0006...` an Ethernet card).
fn interface_type(luid: i64) -> Option<String> {
    let kind = (luid as u64 >> 48) as u16;
    let name = match kind {
        0 => return None,
        6 => "Ethernet",
        23 => "PPP",
        24 => "loopback",
        53 => "virtual",
        71 => "Wi-Fi (IEEE 802.11)",
        131 => "tunnel",
        144 => "IEEE 1394",
        237 => "WiMAX (IEEE 802.16)",
        243 => "mobile broadband (3GPP)",
        244 => "mobile broadband (3GPP2)",
        _ => return Some(format!("ifType {kind}")),
    };
    Some(format!("{name} ({kind})"))
}

/// An OLE automation date (days since 1899-12-30) as `YYYY-MM-DD HH:MM:SS`.
fn ole_date(days: f64) -> Option<String> {
    if !days.is_finite() || !(1.0..2_958_466.0).contains(&days) {
        return None;
    }
    let ms = ((days - 25_569.0) * 86_400_000.0).round() as i64;
    crate::dates::text_of_millis(ms)
}

/// A Windows FILETIME as `YYYY-MM-DD HH:MM:SS`.
fn filetime(ticks: i64) -> Option<String> {
    if ticks <= 0 {
        return None;
    }
    let secs = ticks / 10_000_000 - 11_644_473_600;
    crate::dates::text(secs)
}

/// A binary SID as `S-1-5-21-...`.
pub(super) fn sid(b: &[u8]) -> Option<String> {
    let (&rev, rest) = b.split_first()?;
    let (&count, rest) = rest.split_first()?;
    let authority = rest
        .get(..6)?
        .iter()
        .fold(0u64, |v, &x| (v << 8) | u64::from(x));
    let mut out = format!("S-{rev}-{authority}");
    for i in 0..usize::from(count).min(15) {
        let part = rest.get(6 + 4 * i..10 + 4 * i)?;
        out.push_str(&format!("-{}", u32::from_le_bytes(part.try_into().ok()?)));
    }
    Some(out)
}

/// UTF-16LE text of an id map's blob (what ends in NULs is trimmed).
fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

/// `SruDbIdMapTable`: index to what it names -- an application (types 0, 1
/// and 2: a path, a service, a package) or a user (type 3: a SID).
fn id_map(db: &Database) -> HashMap<i64, String> {
    let mut map = HashMap::new();
    let Some(t) = db.table("SruDbIdMapTable") else {
        return map;
    };
    let (ty, idx, blob) = (t.column("IdType"), t.column("IdIndex"), t.column("IdBlob"));
    db.read(t, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        if let (Some(ty), Some(idx)) = (
            get(ty).and_then(Value::as_int),
            get(idx).and_then(Value::as_int),
        ) {
            // An entry with no blob is SRUM's "nobody": ids 1 and 2 on every
            // database, what a table with no application or user points at.
            // It is kept, with no text, so it is not taken for an unknown id.
            let text = match get(blob) {
                Some(Value::Bytes(b)) if ty == 3 => sid(b),
                Some(Value::Bytes(b)) => Some(utf16(b)),
                _ => None,
            };
            map.insert(idx, text.unwrap_or_default());
        }
        map.len() < 1_000_000
    });
    map
}

/// The Wi-Fi profiles the volume still has, by `ProfileIndex` -- the number a
/// network row's `L2ProfileId` holds (both are `0x10000000 + n`) -- named by
/// the SSID of the profile's XML (`ProgramData\Microsoft\Wlansvc\Profiles`),
/// else by the profile's name. A network Windows has forgotten is gone from
/// the registry and the disk: its rows keep the number. The key material in
/// the XML is not read. The equality of the two numbers was not checked on a
/// real database that has both (the one at hand lost its profiles).
pub(super) fn wifi_profiles(input: &Input) -> HashMap<i64, String> {
    let mut out = HashMap::new();
    let Some(hive) = super::hives::open_sibling_hive(input, "/Windows/System32/config/SOFTWARE")
    else {
        return out;
    };
    let Some(root) = hive.key(WLAN_INTERFACES) else {
        return out;
    };
    for iface in hive.subkeys(&root) {
        let Some(profiles) = hive.key(&format!("{WLAN_INTERFACES}\\{}\\Profiles", iface.name))
        else {
            continue;
        };
        for profile in hive.subkeys(&profiles) {
            let Some(index) = hive
                .value(&profile, "ProfileIndex")
                .and_then(|v| v.as_u32())
            else {
                continue;
            };
            let path = format!(
                "/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{}/{}.xml",
                iface.name, profile.name
            );
            let Some(file) = (input.sibling)(&path) else {
                continue;
            };
            let Ok(bytes) = file.read_range(0..file.len().min(1 << 20)) else {
                continue;
            };
            let Ok(doc) = xml::parse(&bytes) else {
                continue;
            };
            let text = |e: Option<&xml::El>| {
                e.map(|e| e.text().trim().to_string())
                    .filter(|t| !t.is_empty())
            };
            let name = text(doc.find("SSID").and_then(|s| s.child("name")))
                .or_else(|| text(doc.child("name")));
            if let Some(name) = name {
                out.insert(i64::from(index), name);
            }
        }
    }
    out
}

pub fn read(input: &Input, wanted: &HashSet<&str>) -> Result<Vec<NewArtifact>, String> {
    let db =
        Database::open_with_logs(input.source.clone(), input.sibling).map_err(|e| e.to_string())?;
    let names = id_map(&db);
    let wifi =
        if wanted.contains("srum.network_usage") || wanted.contains("srum.network_connections") {
            wifi_profiles(input)
        } else {
            HashMap::new()
        };
    let mut rows = Vec::new();
    for (table, kind) in TABLES {
        if !wanted.contains(kind) {
            continue;
        }
        let Some(t) = db.table(table) else { continue };
        let at = |name: &str| t.column(name);
        let (time, app, user, auto) = (at("TimeStamp"), at("AppId"), at("UserId"), at("AutoIncId"));
        // Every other column, under its snake-case name.
        let others: Vec<(usize, &Column, String)> = t
            .columns
            .iter()
            .enumerate()
            .filter(|(i, _)| ![time, app, user, auto].contains(&Some(*i)))
            .map(|(i, c)| (i, c, snake(&c.name)))
            .collect();
        db.read(t, &mut |row| {
            let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
            let when = get(time).and_then(|v| match v {
                Value::Real(r) => ole_date(*r),
                _ => None,
            });
            let mut r = NewArtifact {
                kind: (*kind).into(),
                occurred: when.clone(),
                origin_locator: get(auto)
                    .and_then(Value::as_int)
                    .map(|n| format!("{table} row {n}")),
                ..Default::default()
            };
            let name_of = |id: Option<&Value>| {
                id.and_then(Value::as_int)
                    .and_then(|i| names.get(&i))
                    .cloned()
            };
            let application = name_of(get(app));
            let who = name_of(get(user));
            let d = &mut r.data;
            if let Some(w) = when {
                d.insert("time".into(), w.into());
            }
            // An id the map does not know is shown as it is (`#12`).
            for (key, v, found) in [
                ("application", get(app), application.clone()),
                ("user", get(user), who),
            ] {
                // Known but empty: the table has no such application or user.
                if found.as_deref() == Some("") {
                    continue;
                }
                let text = found.or_else(|| v.and_then(Value::as_int).map(|i| format!("#{i}")));
                if let Some(t) = text {
                    d.insert(key.into(), t.into());
                }
            }
            for (i, col, key) in &others {
                let Some(v) = row.get(*i).and_then(Option::as_ref) else {
                    continue;
                };
                let json: Json = match v {
                    Value::Int(n) if FILETIMES.contains(&col.name.as_str()) => match filetime(*n) {
                        Some(s) => s.into(),
                        None => continue,
                    },
                    Value::Int(n) => (*n).into(),
                    Value::Real(f) => (*f).into(),
                    Value::Text(s) => s.clone().into(),
                    Value::Bytes(_) | Value::List(_) => continue,
                };
                d.insert(key.clone(), json);
            }
            if let Some(kind) = d
                .get("interface_luid")
                .and_then(Json::as_i64)
                .and_then(interface_type)
            {
                d.insert("interface_type".into(), kind.into());
            }
            if let Some(name) = d
                .get("l2_profile_id")
                .and_then(Json::as_i64)
                .and_then(|id| wifi.get(&id))
            {
                d.insert("wifi_profile".into(), name.clone().into());
            }
            r.title = application;
            rows.push(r);
            room(rows.len(), MAX_ROWS, "rows")
        });
    }
    super::mark_db_state(&mut rows, &super::ese_state(&db));
    Ok(rows)
}
