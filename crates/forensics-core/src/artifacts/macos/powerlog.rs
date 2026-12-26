//! PowerLog (`/private/var/db/powerlog/Library/BatteryLife/CurrentPowerlog.PLSQL`
//! and its `Archives/`, SQLite, the archives often gzip): the power
//! management daemon's own record of what the machine was doing -- which
//! processes held it awake (and why, in their own words), when the Wi-Fi was
//! switched, its time zone, its battery. Dates are Unix seconds.

use std::sync::Arc;

use super::*;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;

/// A decompressed archive read at most this big.
const MAX_ARCHIVE: u64 = 1 << 30;

/// The database, from the file or from its gzip.
fn open_log(input: &Input) -> Result<Database, String> {
    let head = input
        .source
        .read_range(0..2.min(input.source.len()))
        .unwrap_or_default();
    // A live database is read in place, with its journal; an archive is gzip.
    if head != [0x1f, 0x8b] {
        return open_db(input);
    }
    let out = whole_file(input, MAX_ARCHIVE).ok_or("PowerLog archive too big or unreadable")?;
    Database::open(Arc::new(BytesSource::new(out)) as Arc<dyn DataSource>, None)
        .map_err(|e| e.to_string())
}

/// Unix seconds as a date, for a plausible stamp only (the first row of a
/// table carries a stamp near zero).
fn stamp(r: &BTreeMap<String, Value>) -> Option<String> {
    let t = real_of(r, "timestamp")?;
    (t.is_finite() && t > 1.0e9 && t < 4.0e9)
        .then(|| unix_text(t as i64))
        .flatten()
}

/// The process a pid was at `t`: the last one named at or before, else the first after.
fn process_at(names: &BTreeMap<i64, Vec<(f64, String)>>, pid: i64, t: f64) -> Option<String> {
    let list = names.get(&pid)?;
    let at = list.partition_point(|(ts, _)| *ts <= t);
    list.get(at.saturating_sub(1)).map(|(_, n)| n.clone())
}

fn flag(r: &BTreeMap<String, Value>, col: &str) -> Option<&'static str> {
    int_of(r, col).map(|v| if v != 0 { "yes" } else { "no" })
}

fn offset_text(seconds: i64) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let s = seconds.abs();
    format!("UTC{sign}{:02}:{:02}", s / 3600, s % 3600 / 60)
}

pub(super) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_log(input)?;
    let mut rows = Vec::new();
    let mut add = |source: &str,
                   r: &BTreeMap<String, Value>,
                   event: Option<String>,
                   process: Option<String>,
                   pid: Option<i64>,
                   detail: Option<String>| {
        let Some(when) = stamp(r) else {
            return;
        };
        let mut a = row("macos.powerlog");
        a.occurred = Some(when.clone());
        a.title = event.clone().or_else(|| process.clone());
        put(&mut a, "timestamp", Some(when));
        put(&mut a, "source", Some(source.to_string()));
        put(&mut a, "event", event);
        put(&mut a, "process", process);
        put_number(&mut a, "pid", pid);
        put(&mut a, "detail", detail);
        rows.push(a);
    };

    // Who a pid was: the table of processes the daemon saw.
    let mut names: BTreeMap<i64, Vec<(f64, String)>> = BTreeMap::new();
    let processes = table_rows(
        &db,
        "PLProcessMonitorAgent_EventForward_ProcessID",
        Some("id"),
    );
    for r in &processes {
        if let (Some(pid), Some(name), Some(t)) = (
            int_of(r, "pid"),
            text_of(r, "processname"),
            real_of(r, "timestamp"),
        ) {
            names.entry(pid).or_default().push((t, name));
        }
    }
    for list in names.values_mut() {
        list.sort_by(|a, b| a.0.total_cmp(&b.0));
    }
    for r in &processes {
        add(
            "process",
            r,
            Some("process seen".into()),
            text_of(r, "processname"),
            int_of(r, "pid"),
            text_of(r, "bundleid"),
        );
    }

    // What held the machine awake, with the reason the process gave.
    for r in table_rows(
        &db,
        "PLPowerAssertionAgent_EventForward_Assertion",
        Some("id"),
    ) {
        let pid = int_of(&r, "pid");
        let t = real_of(&r, "timestamp").unwrap_or(0.0);
        let process = pid.and_then(|p| process_at(&names, p, t));
        let detail = format!(
            "action {}, type {}",
            int_of(&r, "action").map_or("?".into(), |v| v.to_string()),
            int_of(&r, "asserttype").map_or("?".into(), |v| v.to_string())
        );
        add(
            "power assertion",
            &r,
            text_of(&r, "assertname"),
            process,
            pid,
            Some(detail),
        );
    }

    // Sleep and wake.
    for r in table_rows(&db, "PLSleepWakeAgent_EventForward_PowerState", Some("id")) {
        let detail = format!(
            "event {}, reason {}",
            int_of(&r, "event").map_or("?".into(), |v| v.to_string()),
            text_of(&r, "reason")
                .or_else(|| int_of(&r, "reason").map(|v| v.to_string()))
                .unwrap_or_else(|| "?".into())
        );
        add(
            "sleep and wake",
            &r,
            int_of(&r, "state").map(|s| format!("power state {s}")),
            None,
            None,
            Some(detail),
        );
    }

    // The Wi-Fi radio.
    for r in table_rows(&db, "PLWifiAgent_EventForward_PowerState", Some("id")) {
        let on = int_of(&r, "poweron").map(|v| v != 0);
        add(
            "Wi-Fi",
            &r,
            on.map(|o| if o { "Wi-Fi on" } else { "Wi-Fi off" }.to_string()),
            None,
            None,
            None,
        );
    }

    // The time zone the machine was in.
    for r in table_rows(&db, "PLLocaleAgent_EventForward_TimeZone", Some("id")) {
        let detail = [
            int_of(&r, "secondsfromgmt").map(offset_text),
            flag(&r, "timezoneisindst")
                .filter(|f| *f == "yes")
                .map(|_| "DST".to_string()),
            text_of(&r, "countrycode").filter(|c| c != "Unavailable"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
        add(
            "time zone",
            &r,
            text_of(&r, "timezonename"),
            None,
            None,
            Some(detail),
        );
    }

    // The battery.
    for r in table_rows(&db, "PLBatteryAgent_EventBackward_Battery", Some("id")) {
        let level = real_of(&r, "level").map(|l| format!("battery {:.0} %", l * 100.0));
        let detail = [
            flag(&r, "ischarging").map(|f| format!("charging: {f}")),
            flag(&r, "externalconnected").map(|f| format!("on AC: {f}")),
            int_of(&r, "cyclecount").map(|c| format!("cycles: {c}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
        add("battery", &r, level, None, None, Some(detail));
    }

    // The screen, when this version records it.
    for r in table_rows(
        &db,
        "PLScreenStateAgent_EventForward_ScreenState",
        Some("id"),
    ) {
        add(
            "screen",
            &r,
            int_of(&r, "display").map(|d| format!("display {d}")),
            text_of(&r, "bundleid"),
            None,
            None,
        );
    }

    rows.sort_by(|a, b| a.occurred.cmp(&b.occurred));
    Ok(first(rows, MAX_ROWS, "events").collect())
}
