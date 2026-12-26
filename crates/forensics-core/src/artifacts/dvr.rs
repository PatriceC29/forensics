//! A video recorder's own log ("Enregistreur vidéo › Journal"): on a Dahua DHFS4.1 disk, the reserved blocks of an
//! area (`docs/dhfs.md`; the volume shows them as `/_DHFS/reserved area <n>.bin`) hold the recorder's events as
//! JSON objects, each after a binary header whose last four bytes are the time it was written (seconds since 1970,
//! big-endian, **the recorder's clock**): `{"EventAction":"Log_EventStart","Log_Code":"appEventVideoBlind",
//! "Log_Index":6,"Log_LinkRec":[5],"Log_LinkRecTime":"2026-01-02 03:04:05",...}`. Besides the events (picture lost or
//! masked, motion, network cut): the logins (`Log_Time`, `LoginUser`, `LoginGroup`, `LoginIPAddr`), the user and
//! address of an action (`Log_UserName`, `Log_IP_Address`), the settings changed (`Log_Name`, `Detail`: each `ID` and
//! its values before and after, `User`, `Group`), the switches from one area of the disk to another
//! (`Log_WorkdirChange`), the disk's SMART values (`info`) and identity (`info_log.logHddInfo*`). The region is read in
//! pieces (it is gigabytes), each record once; between the records, binary tables (not read).

use std::collections::HashSet;

use super::{put, row, Input};
use crate::case::windows_artifacts::NewArtifact;

pub const KIND: &str = "dvr.events";
/// Bytes read at a time, and kept from one piece to the next (a record cut by the piece's end).
const PIECE: u64 = 8 << 20;
const OVERLAP: u64 = 64 << 10;
/// A record's JSON read at most.
const MAX_RECORD: usize = 16 << 10;
/// Records kept at most.
const MAX_ROWS: usize = 2_000_000;

/// Whether `lower` is a reserved region of a recorder's disk.
pub fn is_reserved_area(lower: &str) -> bool {
    lower.contains("/_dhfs/reserved area ") && lower.ends_with(".bin")
}

/// Seconds since 1970 as a naive date.
fn unix(secs: u32) -> Option<String> {
    crate::dates::text(i64::from(secs))
}

/// The JSON object starting at `i` of `b`, when it is one of the recorder's records, and where it ends.
fn record(b: &[u8], i: usize) -> Option<(serde_json::Map<String, serde_json::Value>, usize)> {
    let end = b
        .get(i..)?
        .iter()
        .take(MAX_RECORD)
        .position(|&c| c == b'\n')?
        + i;
    let v: serde_json::Value = serde_json::from_slice(&b[i..end]).ok()?;
    let o = v.as_object()?;
    category(o).map(|_| (o.clone(), end))
}

/// What a record is, by its keys; none for an object that is not one of the recorder's records.
fn category(o: &serde_json::Map<String, serde_json::Value>) -> Option<&'static str> {
    let has = |k: &str| o.contains_key(k);
    Some(if has("EventAction") || has("Log_Code") {
        "event"
    } else if has("LoginUser") || has("LoginIPAddr") {
        "login"
    } else if has("Log_Name") && has("Detail") {
        "setting"
    } else if has("Log_UserName") || has("Log_IP_Address") {
        "user"
    } else if has("Log_WorkdirChange") {
        "disk area"
    } else if o.keys().any(|k| k.starts_with("info_log.logHddInfo")) {
        "disk"
    } else if has("info") && has("serial") {
        "disk health (SMART)"
    } else {
        return None;
    })
}

/// A setting's change as words: `DHCP: Non -> Oui`, one per line.
fn changes(o: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    let list = o.get("Detail")?.as_array()?;
    let lines: Vec<String> = list
        .iter()
        .take(64)
        .filter_map(|d| {
            let id = d.get("ID")?.as_str()?;
            let values: Vec<String> = d
                .get("Value")?
                .as_array()?
                .iter()
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                .collect();
            Some(format!("{id}: {}", values.join(" -> ")))
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

fn text(o: &serde_json::Map<String, serde_json::Value>, k: &str) -> Option<String> {
    match o.get(k)? {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Array(a) if !a.is_empty() => Some(
            a.iter()
                .map(|x| x.to_string().trim_matches('"').to_string())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        _ => None,
    }
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    read_with(input, &|| false, &mut |_| {})
}

/// [`read`], asking `cancelled` between pieces and telling `on_bytes` what each piece read (gigabytes take time).
pub fn read_with(
    input: &Input,
    cancelled: &dyn Fn() -> bool,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<Vec<NewArtifact>, String> {
    let len = input.source.len();
    let mut rows = Vec::new();
    let mut seen: HashSet<(Option<u32>, String)> = HashSet::new();
    let mut at = 0u64;
    while at < len && crate::job::room(rows.len(), MAX_ROWS, "rows") {
        if cancelled() {
            return Err("cancelled".into());
        }
        let want = PIECE.min(len - at);
        let b = input
            .source
            .read_range(at..at + want)
            .map_err(|e| e.to_string())?;
        let mut i = 0;
        while let Some(p) = b[i..].windows(2).position(|w| w == b"{\"") {
            let start = i + p;
            match record(&b, start) {
                Some((o, end)) => {
                    let written = start
                        .checked_sub(4)
                        .and_then(|h| b.get(h..start))
                        .map(|h| u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
                    let raw = String::from_utf8_lossy(&b[start..end]).into_owned();
                    if seen.insert((written, raw.clone())) {
                        rows.push(event(&o, written.and_then(unix), raw));
                    }
                    i = end;
                }
                None => i = start + 2,
            }
        }
        if at + want >= len {
            on_bytes(want);
            break;
        }
        let step = want.saturating_sub(OVERLAP).max(1);
        on_bytes(step);
        at += step;
    }
    Ok(rows)
}

fn event(
    o: &serde_json::Map<String, serde_json::Value>,
    written: Option<String>,
    raw: String,
) -> NewArtifact {
    let mut a = row(KIND);
    let when = [
        "info_log.starttime",
        "info_log.endtime",
        "Log_LinkRecTime",
        "Log_Time",
        "Time",
        "time",
    ]
    .iter()
    .find_map(|k| text(o, k))
    .filter(|t| t.len() >= 19);
    // The recorder's clock, no zone: shown as it is, never the row's (UTC) date.
    let category = category(o).unwrap_or("event");
    a.title = text(o, "Log_Code")
        .or_else(|| text(o, "Log_Name"))
        .or_else(|| text(o, "EventAction"))
        .or_else(|| Some(category.to_string()));
    put(&mut a, "time", when);
    put(&mut a, "logged", written);
    put(&mut a, "category", Some(category.to_string()));
    put(&mut a, "action", text(o, "EventAction"));
    put(
        &mut a,
        "code",
        text(o, "Log_Code").or_else(|| text(o, "Log_Name")),
    );
    put(
        &mut a,
        "user",
        text(o, "LoginUser")
            .or_else(|| text(o, "Log_UserName"))
            .or_else(|| text(o, "User")),
    );
    put(
        &mut a,
        "group",
        text(o, "LoginGroup").or_else(|| text(o, "Group")),
    );
    put(
        &mut a,
        "ip_address",
        text(o, "LoginIPAddr")
            .or_else(|| text(o, "Log_IP_Address"))
            .or_else(|| text(o, "IP")),
    );
    let detail = changes(o)
        .or_else(|| text(o, "Log_WorkdirChange"))
        .or_else(|| {
            let one = text(o, "info_log.logHddInfoone");
            let two = text(o, "info_log.logHddInfotwo");
            (one.is_some() || two.is_some()).then(|| {
                [one, two]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
        })
        .or_else(|| text(o, "serial").map(|s| format!("serial {s}")));
    put(&mut a, "detail", detail);
    put(&mut a, "log_index", text(o, "Log_Index"));
    put(&mut a, "linked", text(o, "Log_LinkRec"));
    put(&mut a, "record", Some(raw));
    a
}

#[cfg(test)]
mod tests;
