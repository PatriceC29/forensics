//! Two Android stores of protobuf records: the usage statistics of the system
//! (`usagestats/<user>/<interval>/<begin>`, how long and when each application
//! ran, and the events it raised) and the on-device location history of Google
//! Play services (`odlh-storage.db`: visits, movements and paths).
//!
//! The statistics are read in both layouts (Android 9 and 10: a string pool in
//! the file, packages named by their index; Android 11 and later: tokens, named
//! by the `mappings` file), the location store as observed in Google's. Untrusted bytes: `protobuf::wire` checks every length, a damaged
//! record gives no rows, nothing panics.

use std::collections::HashMap;

use super::{millis, put, put_number, row, seconds, whole_file, Input, MAX_ROWS, ROWS_PER_PART};
use crate::case::windows_artifacts::NewArtifact;
use crate::protobuf::{bytes_of, fixed32_of, int_of, wire, Wire};
use crate::sqlite::rows::{blob, each_row, int};

/// Bytes of a statistics file read at most.
const MAX_USAGE: u64 = 64 << 20;
/// Bytes of the `mappings` file read at most.
const MAX_MAPPINGS: u64 = 16 << 20;
/// A time before this (2000-01-01) is the system's "never": it writes a time as
/// the offset from the interval's beginning, so an unset one is minus that.
const EARLIEST_MS: i64 = 946_684_800_000;

/// The name of an event the system raises (`UsageEvents.Event`'s constants).
fn event_name(code: u64) -> String {
    match code {
        1 => "activity resumed",
        2 => "activity paused",
        5 => "configuration change",
        6 => "system interaction",
        7 => "user interaction",
        8 => "shortcut invocation",
        9 => "chooser action",
        10 => "notification seen",
        11 => "standby bucket changed",
        12 => "notification interruption",
        15 => "screen interactive",
        16 => "screen non-interactive",
        17 => "keyguard shown",
        18 => "keyguard hidden",
        19 => "foreground service start",
        20 => "foreground service stop",
        23 => "activity stopped",
        24 => "activity destroyed",
        26 => "device shutdown",
        27 => "device startup",
        other => return format!("event {other}"),
    }
    .to_string()
}

/// A standby bucket (`UsageStatsManager`'s constants); the value stored holds
/// the bucket in its high half and the reason of the change in its low half.
fn bucket_name(stored: u64) -> String {
    match stored >> 16 {
        5 => "exempted",
        10 => "active",
        20 => "working set",
        30 => "frequent",
        40 => "rare",
        45 => "restricted",
        50 => "never",
        other => return other.to_string(),
    }
    .to_string()
}

/// The names of the packages of the `mappings` file of the statistics' folder
/// (`ObfuscatedPackagesProto`): for each package token, the package's name
/// followed by the names its events use (classes, channels...), indexed by token.
fn token_names(input: &Input) -> HashMap<u64, Vec<String>> {
    // ASCII lower-casing keeps every byte where it is: the index found in
    // `lower` is the same in `norm`.
    let norm = input.path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let Some(at) = lower.rfind("/usagestats/") else {
        return HashMap::new();
    };
    let path = format!("{}/usagestats/mappings", &norm[..at]);
    let Some(source) = (input.sibling)(&path) else {
        return HashMap::new();
    };
    let len = source.len();
    if len > MAX_MAPPINGS {
        return HashMap::new();
    }
    let Some(bytes) = source.read_range(0..len).ok() else {
        return HashMap::new();
    };
    let mut names = HashMap::new();
    for entry in wire(&bytes)
        .unwrap_or_default()
        .iter()
        .filter_map(|(f, v)| match v {
            Wire::Bytes(b) if *f == 2 => wire(b),
            _ => None,
        })
    {
        let Some(token) = int_of(&entry, 1) else {
            continue;
        };
        let strings = entry
            .iter()
            .filter_map(|(f, v)| match v {
                Wire::Bytes(b) if *f == 2 => Some(String::from_utf8_lossy(b).into_owned()),
                _ => None,
            })
            .collect();
        names.insert(token, strings);
    }
    names
}

/// `usagestats/<user>/<daily|weekly|monthly|yearly>/<begin>`: a row per
/// application that ran in the interval, a row per event. Times in the file
/// are offsets from `begin`, the file's name.
pub(super) fn usage_stats(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let Some(bytes) = whole_file(input, MAX_USAGE) else {
        return Ok(Vec::new());
    };
    let mut names = input.path.rsplit(['/', '\\']);
    let begin: i64 = names.next().and_then(|n| n.parse().ok()).unwrap_or(0);
    let interval = names.next().unwrap_or("").to_lowercase();
    let Some(top) = wire(&bytes) else {
        return Ok(Vec::new());
    };
    // Android 9 and 10 name the packages in a string pool of the file (field
    // 2); Android 11 and later write the version number there and name them
    // by tokens, resolved by the `mappings` file beside the intervals' folders.
    let pool: Option<Vec<String>> = bytes_of(&top, 2).and_then(wire).map(|pool| {
        pool.iter()
            .filter_map(|(f, v)| match v {
                Wire::Bytes(b) if *f == 2 => Some(String::from_utf8_lossy(b).into_owned()),
                _ => None,
            })
            .collect()
    });
    let tokens = if pool.is_none() {
        if int_of(&top, 2).is_none() {
            return Ok(Vec::new());
        }
        Some(token_names(input))
    } else {
        None
    };
    // The numbers of the fields that differ between the layouts: the event's
    // time, type and standby bucket.
    let (time_field, type_field, bucket_field) = if tokens.is_some() {
        (3, 5, 8)
    } else {
        (5, 7, 11)
    };
    let pool = pool.unwrap_or_default();
    // A package: the string itself, else its 1-based place in the pool, else
    // its token.
    let package_of = |fields: &[(u64, Wire<'_>)]| -> Option<String> {
        if let Some(names) = &tokens {
            let token = int_of(fields, 1)?;
            return Some(match names.get(&token).and_then(|n| n.first()) {
                Some(name) => name.clone(),
                None => format!("(token {token})"),
            });
        }
        bytes_of(fields, 1)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .or_else(|| {
                let at = usize::try_from(int_of(fields, 2)?).ok()?.checked_sub(1)?;
                pool.get(at).cloned()
            })
    };
    // A class: as a package, or the token's place among its package's names.
    let class_of = |fields: &[(u64, Wire<'_>)]| -> Option<String> {
        if let Some(names) = &tokens {
            let at = usize::try_from(int_of(fields, 2)?).ok()?;
            return names.get(&int_of(fields, 1)?)?.get(at).cloned();
        }
        bytes_of(fields, 3)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .or_else(|| {
                let at = usize::try_from(int_of(fields, 4)?).ok()?.checked_sub(1)?;
                pool.get(at).cloned()
            })
    };
    // A time stored as the offset from the interval's beginning.
    let time_of = |stored: Option<u64>| -> Option<String> {
        let at = begin.checked_add(stored? as i64)?;
        (at >= EARLIEST_MS).then(|| millis(at)).flatten()
    };
    let duration = |stored: Option<u64>| -> Option<i64> {
        stored
            .and_then(|v| i64::try_from(v).ok())
            .filter(|v| *v > 0)
    };
    let interval_start = millis(begin);
    let mut rows = Vec::new();
    for record in top.iter().filter_map(|(f, v)| match v {
        Wire::Bytes(b) if *f == 20 => wire(b),
        _ => None,
    }) {
        let Some(package) = package_of(&record) else {
            continue;
        };
        let last_active = time_of(int_of(&record, 3));
        let last_visible = time_of(int_of(&record, 10));
        let last_service = time_of(int_of(&record, 8));
        let (active, visible, service) = (
            duration(int_of(&record, 4)),
            duration(int_of(&record, 11)),
            duration(int_of(&record, 9)),
        );
        let launches = int_of(&record, 6).filter(|n| *n > 0 && *n < i32::MAX as u64);
        // Most applications listed did not run in the interval.
        if last_active.is_none()
            && last_visible.is_none()
            && last_service.is_none()
            && active.is_none()
            && visible.is_none()
            && service.is_none()
            && launches.is_none()
        {
            continue;
        }
        let mut a = row("android.app_usage");
        a.occurred = last_active
            .clone()
            .or_else(|| last_visible.clone())
            .or_else(|| last_service.clone());
        a.title = Some(package.clone());
        put(&mut a, "package", Some(package));
        put(&mut a, "usage_interval", Some(interval.clone()));
        put(&mut a, "interval_start", interval_start.clone());
        put(&mut a, "last_active", last_active);
        put_number(&mut a, "time_active_ms", active);
        put_number(&mut a, "app_launches", launches.map(|n| n as i64));
        put(&mut a, "last_visible", last_visible);
        put_number(&mut a, "time_visible_ms", visible);
        put(&mut a, "last_service", last_service);
        put_number(&mut a, "time_service_ms", service);
        rows.push(a);
        if rows.len() >= ROWS_PER_PART {
            part(std::mem::take(&mut rows));
        }
    }
    let mut events = 0usize;
    for record in top.iter().filter_map(|(f, v)| match v {
        Wire::Bytes(b) if *f == 22 => wire(b),
        _ => None,
    }) {
        events += 1;
        if events > MAX_ROWS {
            break;
        }
        let mut a = row("android.app_events");
        // Several events of one package share a millisecond; the event's place
        // in the file (stable for the same bytes) is its identity for a tag.
        a.origin_locator = Some(format!("event {events}"));
        let when = time_of(int_of(&record, time_field));
        a.occurred = when.clone();
        let package = package_of(&record);
        a.title = package.clone();
        put(&mut a, "event_time", when);
        put(&mut a, "package", package);
        put(&mut a, "class_name", class_of(&record));
        put(
            &mut a,
            "event_type",
            int_of(&record, type_field).map(event_name),
        );
        put(
            &mut a,
            "standby_bucket",
            int_of(&record, bucket_field).map(bucket_name),
        );
        rows.push(a);
        if rows.len() >= ROWS_PER_PART {
            part(std::mem::take(&mut rows));
        }
    }
    Ok(rows)
}

/// A position stored as two signed 32-bit integers in tenths of a microdegree.
fn position(fields: &[(u64, Wire<'_>)]) -> Option<(String, String)> {
    let lat = i32::from_le_bytes(fixed32_of(fields, 1)?.to_le_bytes());
    let lng = i32::from_le_bytes(fixed32_of(fields, 2)?.to_le_bytes());
    // Out of the globe, or the unset pair.
    if lat.unsigned_abs() > 900_000_000 || lng.unsigned_abs() > 1_800_000_000 {
        return None;
    }
    if lat == 0 && lng == 0 {
        return None;
    }
    let degrees = |v: i32| format!("{:.6}", f64::from(v) / 1e7);
    Some((degrees(lat), degrees(lng)))
}

/// A position held by the sub-record `number` of `fields`.
fn position_at(fields: &[(u64, Wire<'_>)], number: u64) -> Option<(String, String)> {
    position(&wire(bytes_of(fields, number)?)?)
}

/// Points of one segment read at most (the file's own size bounds it too).
const MAX_PATH_POINTS: usize = 100_000;

/// The points of a path: latitudes (3.3.4) and longitudes (3.3.5) as packed
/// 32-bit integers, and each point's offset in minutes from the segment's start
/// (3.3.6, packed varints; no offset, no time).
fn path_points(
    path: &[(u64, Wire<'_>)],
    start: Option<i64>,
) -> Vec<(Option<String>, String, String)> {
    let (Some(lats), Some(lngs)) = (bytes_of(path, 4), bytes_of(path, 5)) else {
        return Vec::new();
    };
    let mut offsets = Vec::new();
    let (packed, mut at) = (bytes_of(path, 6).unwrap_or_default(), 0);
    while at < packed.len() && offsets.len() < MAX_PATH_POINTS {
        match crate::protobuf::varint(packed, &mut at) {
            Some(v) => offsets.push(v),
            None => break,
        }
    }
    let word = |b: &[u8], i: usize| {
        i32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
    };
    (0..(lats.len() / 4).min(lngs.len() / 4).min(MAX_PATH_POINTS))
        .filter_map(|i| {
            let (lat, lng) = (word(lats, i), word(lngs, i));
            if lat.unsigned_abs() > 900_000_000 || lng.unsigned_abs() > 1_800_000_000 {
                return None;
            }
            let degrees = |v: i32| format!("{:.6}", f64::from(v) / 1e7);
            let when = start
                .zip(offsets.get(i))
                .and_then(|(s, m)| s.checked_add(i64::try_from(*m).ok()?.checked_mul(60)?))
                .and_then(seconds);
            Some((when, degrees(lat), degrees(lng)))
        })
        .collect()
}

/// `odlh-storage.db`: the segments of the location history Google Play
/// services keeps on the phone. A segment is a visit (a position), a movement
/// (from one position to another) or a path (a series of points, only counted
/// here).
pub(super) fn location_segments(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let db = super::open_sqlite(input)?;
    let mut rows = Vec::new();
    each_row(
        &db,
        "semantic_segment_table",
        Some("_id"),
        MAX_ROWS,
        &mut |r| {
            let start_seconds = int(&r, "start_timestamp_seconds");
            let start = start_seconds.and_then(seconds);
            let end = int(&r, "end_timestamp_seconds").and_then(seconds);
            if start.is_none() && end.is_none() {
                return;
            }
            let mut a = row("android.location_segments");
            a.occurred = start.clone().or_else(|| end.clone());
            put(&mut a, "segment_start", start);
            put(&mut a, "segment_end", end);
            let body = blob(&r, "semantic_segment")
                .and_then(wire)
                .and_then(|top| wire(bytes_of(&top, 3)?));
            let body = body.unwrap_or_default();
            let (kind, from, to) = if let Some(visit) = bytes_of(&body, 1).and_then(wire) {
                // The position of a visit is four levels down.
                let at = bytes_of(&visit, 4)
                    .and_then(wire)
                    .and_then(|v| position_at(&v, 5));
                ("visit", at, None)
            } else if let Some(movement) = bytes_of(&body, 2).and_then(wire) {
                (
                    "activity",
                    position_at(&movement, 1),
                    position_at(&movement, 2),
                )
            } else if let Some(path) = bytes_of(&body, 3).and_then(wire) {
                let points = path_points(&path, start_seconds);
                put_number(&mut a, "path_points", Some(points.len() as i64));
                for (when, lat, lng) in points {
                    let mut p = row("android.location_points");
                    p.occurred = when.clone();
                    p.title = Some(format!("{lat}, {lng}"));
                    put(&mut p, "point_time", when);
                    put(&mut p, "latitude", Some(lat));
                    put(&mut p, "longitude", Some(lng));
                    rows.push(p);
                    if rows.len() >= ROWS_PER_PART {
                        part(std::mem::take(&mut rows));
                    }
                }
                ("path", None, None)
            } else {
                ("other", None, None)
            };
            a.title = Some(kind.to_string());
            put(&mut a, "segment_kind", Some(kind.to_string()));
            if let Some((lat, lng)) = from {
                put(&mut a, "latitude", Some(lat));
                put(&mut a, "longitude", Some(lng));
            }
            if let Some((lat, lng)) = to {
                put(&mut a, "end_latitude", Some(lat));
                put(&mut a, "end_longitude", Some(lng));
            }
            rows.push(a);
        },
    );
    Ok(rows)
}
