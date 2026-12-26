use std::collections::BTreeMap;

use super::super::tests::sqlite;
use super::history::tests::{Writer, EIGHT};
use super::*;
use crate::datasource::memory::BytesSource;

type Files = BTreeMap<String, Vec<u8>>;

/// Every file of a phone read as the treatment does: each on its own, those beside it by their path.
pub(super) fn read_all(files: &Files) -> (Vec<NewArtifact>, Vec<String>) {
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        let bytes = match name.strip_suffix('/') {
            Some(_) => {
                let mut names: Vec<&str> = files
                    .keys()
                    .filter_map(|path| path.strip_prefix(name)?.split('/').next())
                    .collect();
                names.dedup();
                (!names.is_empty()).then(|| names.join("\n").into_bytes())?
            }
            None => files.get(name)?.clone(),
        };
        Some(Arc::new(BytesSource::new(bytes)))
    };
    let (mut rows, mut errors) = (Vec::new(), Vec::new());
    for (path, bytes) in files {
        if is_battery_file(&path.to_lowercase()) {
            let read = read(&Input {
                path,
                source: Arc::new(BytesSource::new(bytes.clone())),
                sibling: &sibling,
            });
            match read {
                Ok(more) => rows.extend(more.into_iter().map(|mut r| {
                    r.origin_path = Some(path.clone());
                    r
                })),
                Err(e) => errors.push(format!("{path}: {e}")),
            }
        }
    }
    rows.sort_by(|a, b| (&a.kind, &a.occurred).cmp(&(&b.kind, &b.occurred)));
    (rows, errors)
}

/// The cells of a row as they are shown.
pub(super) fn texts(a: &NewArtifact, columns: &[&str]) -> Vec<String> {
    let cell = |c: &&str| match a.data.get(*c) {
        None => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
    };
    columns.iter().map(cell).collect()
}

const CHARGE: [&str; 7] = [
    "start",
    "end",
    "seconds",
    "level_start",
    "level_end",
    "power_supply",
    "source",
];

/// The rows of a phone that has these files under `/data`, a line each: when, what, and the file.
fn told(files: &[(&str, Vec<u8>)]) -> (Vec<String>, Vec<String>) {
    told_under("/data", files)
}

fn told_under(root: &str, files: &[(&str, Vec<u8>)]) -> (Vec<String>, Vec<String>) {
    let of = |(path, bytes): &(&str, Vec<u8>)| (format!("{root}/{path}"), bytes.clone());
    let (rows, errors) = read_all(&files.iter().map(of).collect());
    assert_eq!(errors, [""; 0]);
    let lines = |kind: &str, columns: &[&str]| {
        let of = rows.iter().filter(|r| r.kind == kind).map(|r| {
            let file = r.origin_path.as_deref().unwrap_or_default();
            let file = file.rsplit_once('/').map_or("", |(_, name)| name);
            let marks = ["started", "stopped"].into_iter();
            let marks = marks.filter(|m| r.data.contains_key(&format!("phone_{m}")));
            let marks: String = marks.map(|m| format!(" ({m})")).collect();
            let cells = texts(r, columns).join(" | ");
            format!("{cells}{marks} | {file}").replace("2026-03-01 ", "")
        });
        of.collect::<Vec<_>>()
    };
    let levels = ["time", "battery_level", "fully_charged", "power_supply"];
    (
        lines("android.battery_levels", &levels),
        lines("android.charge_periods", &CHARGE),
    )
}

const MINUTE: i64 = 60_000;

/// A charge that goes on from a file to the next is one row, of the file it begins in; what the
/// cycle before left in the folder is not told twice.
#[test]
fn a_charge_over_several_files_is_one() {
    let at = |minutes: i64| EIGHT + minutes * MINUTE;
    let history = |build: &dyn Fn(&mut Writer)| {
        let mut w = Writer::new(210);
        build(&mut w);
        w
    };
    let before = history(&|w| {
        w.clock(at(-180), (90, 3, 0, 250));
        w.step(60 * MINUTE, (80, 3, 0, 250));
    });
    let last = history(&|w| {
        w.clock(at(-120), (80, 2, 1, 250));
        w.step(30 * MINUTE, (95, 2, 1, 250));
        w.step(5 * MINUTE, (95, 3, 0, 250));
    });
    let ninth = history(&|w| {
        w.clock(at(0), (50, 3, 0, 250));
        w.step(10 * MINUTE, (49, 2, 1, 250));
    });
    let tenth = history(&|w| {
        w.clock(at(20), (55, 2, 1, 250));
        w.step(30 * MINUTE, (80, 3, 0, 250));
        w.step(9 * MINUTE, (80, 3, 0, 250));
    });
    let (levels, charges) = told(&[
        ("system/batterystats-checkin.bin", last.summary(&[&before])),
        ("system/battery-history/8.bh", last.file()),
        ("system/battery-history/10.bh", tenth.file()),
        ("system/battery-history/9.bh", ninth.file()),
    ]);
    assert_eq!(
        charges,
        [
            // Plugged in when a new history began, and not a moment before: that is a beginning.
            "06:00:00 | 06:35:00 | 2100 | 80 | 95 | AC charger | batterystats | batterystats-checkin.bin",
            "08:10:00 | 08:50:00 | 2400 | 49 | 80 | AC charger | batterystats | 9.bh",
        ]
    );
    assert_eq!(
        levels,
        [
            "05:00:00 | 90 |  |  | batterystats-checkin.bin",
            "06:00:00 | 80 |  |  | batterystats-checkin.bin",
            "06:30:00 | 95 |  | AC charger | batterystats-checkin.bin",
            "06:35:00 | 95 |  |  | batterystats-checkin.bin",
            "08:00:00 | 50 |  |  | 9.bh",
            "08:10:00 | 49 |  | AC charger | 9.bh",
            "08:20:00 | 55 |  | AC charger | 10.bh",
            "08:50:00 | 80 |  |  | 10.bh",
            "08:59:00 | 80 |  |  | 10.bh",
        ]
    );
}

/// Google's record goes further back than the system's: it says when the charge began that the
/// system's was already in, and the levels before. The Settings', less exact, say no more of it.
#[test]
fn what_the_history_does_not_know_another_store_tells() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (70, 2, 1, 250));
    w.step(30 * MINUTE, (100, 5, 1, 250));
    w.step(10 * MINUTE, (100, 3, 0, 250));
    let turbo = sqlite(&format!(
        "CREATE TABLE battery_event (timestamp_millis INTEGER PRIMARY KEY, battery_level INTEGER, charge_type INTEGER);
         INSERT INTO battery_event VALUES ({}, 20, 0), ({}, 19, 2), ({}, 45, 2), ({}, 70, 1), ({}, 100, 0), (12, 3, 0), ({}, 400, 0);",
        EIGHT - 120 * MINUTE,
        EIGHT - 60 * MINUTE,
        EIGHT - 30 * MINUTE,
        EIGHT + 1_000,
        EIGHT + 40 * MINUTE + 1_000,
        EIGHT + 50 * MINUTE,
    ));
    let settings = sqlite(&format!(
        "CREATE TABLE BatteryEventEntity (id INTEGER PRIMARY KEY, timestamp INTEGER, batteryEventType INTEGER, batteryLevel INTEGER);
         INSERT INTO BatteryEventEntity VALUES (1, {}, 1, 19), (2, {}, 3, 100), (3, {}, 2, 100), (4, {}, 4, 90);",
        EIGHT - 60 * MINUTE + 500,
        EIGHT + 30 * MINUTE,
        EIGHT + 40 * MINUTE,
        EIGHT + 60 * MINUTE,
    ));
    let (levels, charges) = told(&[
        ("system/battery-history/1.bh", w.file()),
        (
            "data/com.google.android.apps.turbo/databases/turbo.db",
            turbo,
        ),
        (
            "user_de/0/com.android.settings/databases/battery-usage-db-v10",
            settings,
        ),
    ]);
    assert_eq!(
        charges,
        ["07:00:00 | 08:40:00 | 6000 | 19 | 100 | AC charger | batterystats | 1.bh"]
    );
    assert_eq!(
        levels,
        [
            "06:00:00 | 20 |  |  | turbo.db",
            "07:00:00 | 19 |  | USB port | turbo.db",
            "07:30:00 | 45 |  | USB port | turbo.db",
            "08:00:00 | 70 |  | AC charger | 1.bh",
            "08:30:00 | 100 | yes | AC charger | 1.bh",
            "08:40:00 | 100 |  |  | 1.bh",
            "09:00:00 | 90 |  |  | battery-usage-db-v10",
        ]
    );
}

/// The clock is put back: the history tells the same hour twice, and both are its own.
#[test]
fn an_hour_the_history_tells_twice_stays_twice() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (50, 3, 0, 250));
    w.step(30 * MINUTE, (49, 3, 0, 250));
    w.clock(EIGHT + 10 * MINUTE, (49, 2, 1, 250));
    w.step(10 * MINUTE, (50, 2, 1, 250));
    let (levels, _) = told(&[("system/battery-history/1.bh", w.file())]);
    assert_eq!(
        levels,
        [
            "08:00:00 | 50 |  |  | 1.bh",
            "08:10:00 | 49 |  | AC charger | 1.bh",
            "08:20:00 | 50 |  | AC charger | 1.bh",
            "08:30:00 | 49 |  |  | 1.bh",
        ]
    );
}

/// The history, ahead of the clock for some hours, comes back to it: the charge under way goes on, half
/// an hour in all, and nothing is told twice. Samsung's log of it says the same.
#[test]
fn a_clock_put_back_by_some_seconds_changes_nothing() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (50, 3, 0, 250));
    w.step(10 * MINUTE, (49, 2, 1, 250));
    w.step(10 * MINUTE, (50, 2, 1, 250));
    w.step(10 * MINUTE, (50, 2, 1, 251));
    w.clock(EIGHT + 30 * MINUTE - 25_000, (50, 2, 1, 251));
    w.step(10 * MINUTE, (55, 3, 0, 250));
    let log = "\
Battery History (0% used, 300 used of 512KB, 5 strings using 310):
                    0 (14) RESET:TIME: 2026-03-01-08-00-00
                    0 (2) 050 status=discharging health=good plug=none temp=250 volt=4209
           +10m0s0ms (2) 049 status=charging plug=ac
           +20m0s0ms (2) 050
           +30m0s0ms (2) 050 temp=251
           +30m0s0ms (14) TIME: 2026-03-01-08-29-35
           +40m0s0ms (2) 055 status=discharging plug=none temp=250
";
    for (path, bytes, store) in [
        ("system/battery-history/1.bin", w.file(), "batterystats"),
        (LOGS[0].0, log.as_bytes().to_vec(), "newbatterystats"),
    ] {
        let files = [
            (path, bytes),
            ("property/persistent_properties", zone("UTC")),
        ];
        let (levels, charges) = told(&files);
        let (_, file) = path.rsplit_once('/').unwrap();
        assert_eq!(
            charges,
            [format!(
                "08:10:00 | 08:39:35 | 1800 | 49 | 55 | AC charger | {store} | {file}"
            )]
        );
        assert_eq!(
            levels,
            [
                format!("08:00:00 | 50 |  |  | {file}"),
                format!("08:10:00 | 49 |  | AC charger | {file}"),
                format!("08:20:00 | 50 |  | AC charger | {file}"),
                format!("08:39:35 | 55 |  |  | {file}"),
            ]
        );
    }
}

/// A history no longer than that, found twice, is not one that goes on.
#[test]
fn a_copy_of_a_short_history_is_told_once() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (50, 3, 0, 250));
    w.step(20_000, (50, 2, 1, 250));
    w.step(20_000, (51, 2, 1, 250)).stop();
    let (levels, charges) = told(&[
        ("system/batterystats-checkin.bin", w.summary(&[])),
        ("system/battery-history/1.bin", w.file()),
    ]);
    assert_eq!(
        (levels.len(), charges.len()),
        (3, 1),
        "{levels:?} {charges:?}"
    );
}

/// The system starts a new history as the phone, full, is unplugged: the one before has a single
/// reading, of that very second, and the charge ends there.
#[test]
fn a_history_of_one_reading_goes_on_in_the_next() {
    let log = |state: &str| {
        let head = "Battery History (0% used, 300 used of 512KB, 5 strings using 310):\n";
        let time = "      0 (14) RESET:TIME: 2026-03-01-08-00-00\n";
        format!("{head}{time}      0 (2) 100 {state}\n").into_bytes()
    };
    let (_, charges) = told(&[
        (LOGS[0].0, log("status=full plug=ac temp=250")),
        (LOGS[1].0, log("status=discharging plug=none temp=250")),
        ("property/persistent_properties", zone("UTC")),
    ]);
    assert_eq!(
        charges,
        [" | 08:00:00 | 0 | 100 | 100 | AC charger | newbatterystats | newbatterystats260301110959"]
    );
}

/// Samsung's own record goes back further than a history just begun, which is ahead of the clock: what
/// both tell is one row. Where what writes it starts, the phone may have been plugged in for long.
#[test]
fn samsungs_own_record_says_what_came_before_the_history() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (75, 3, 0, 250));
    w.step(10 * MINUTE + 20_000, (74, 3, 0, 250));
    let (level, plug, start) = (1, 2, 4);
    let events = [
        (-60 * MINUTE, plug, 0),
        (-60 * MINUTE, level, 30),
        (-50 * MINUTE, plug, 1),
        (-50 * MINUTE, level, 30),
        (-20 * MINUTE, plug, 1),
        (-20 * MINUTE, level, 60),
        (-10 * MINUTE, start, 1),
        (-10 * MINUTE + 1_000, plug, 1),
        (-10 * MINUTE + 1_000, level, 70),
        (-5 * MINUTE, plug, 0),
        (-5 * MINUTE, level, 75),
        (10 * MINUTE, plug, 0),
        (10 * MINUTE, level, 74),
        // Never seen: a level alone, one that is none, a kind not known.
        (50 * MINUTE, level, 73),
        (55 * MINUTE, level, 400),
        (56 * MINUTE, 9, 1),
    ];
    let row = |(at, kind, value): &(i64, i64, i64)| format!("({}, {kind}, {value})", EIGHT + at);
    let events: Vec<String> = events.iter().map(row).collect();
    let db = sqlite(&format!(
        "CREATE TABLE BATTERY_EVENT_HISTORY (id INTEGER PRIMARY KEY, update_time INTEGER, event_type INTEGER, event_value INTEGER);
         INSERT INTO BATTERY_EVENT_HISTORY (update_time, event_type, event_value) VALUES {};",
        events.join(", ")
    ));
    let own = "data/com.sec.android.sdhms/databases/sec_batterystats_history";
    let (levels, charges) = told(&[("system/battery-history/1.bin", w.file()), (own, db)]);
    let short = |line: String| line.replace(" | sec_batterystats_history", " | own");
    let [levels, charges] = [levels, charges].map(|l| l.into_iter().map(short).collect::<Vec<_>>());
    assert_eq!(
        charges,
        [
            "07:10:00 |  | 1800 | 30 | 60 | AC charger | own | own",
            " | 07:55:00 | 299 | 70 | 75 | AC charger | own | own",
        ]
    );
    assert_eq!(
        levels,
        [
            "07:00:00 | 30 |  |  | own",
            "07:40:00 | 60 |  | AC charger | own",
            "07:50:01 | 70 |  | AC charger | own",
            "07:55:00 | 75 |  |  | own",
            "08:00:00 | 75 |  |  | 1.bin",
            "08:10:20 | 74 |  |  | 1.bin",
            "08:50:00 | 73 |  |  | own",
        ]
    );
}

/// The phone goes off in the middle of a charge: the system's history loses its last minutes, which
/// Google's record has. It does not know that the phone was off. Its clock is put back by some seconds
/// once it is on: what is read then is dated before the start, and is none of the first charge.
#[test]
fn a_charge_goes_on_until_the_phone_is_off() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (50, 2, 1, 250));
    w.step(10 * MINUTE, (60, 2, 1, 250));
    w.restart();
    w.clock(EIGHT + 40 * MINUTE, (70, 2, 1, 250));
    w.clock(EIGHT + 40 * MINUTE - 13_000, (70, 2, 1, 250));
    w.step(12_000, (71, 2, 1, 250));
    w.step(10 * MINUTE + 1_000, (80, 3, 0, 250));
    let turbo = sqlite(&format!(
        "CREATE TABLE battery_event (timestamp_millis INTEGER PRIMARY KEY, battery_level INTEGER, charge_type INTEGER);
         INSERT INTO battery_event VALUES ({}, 45, 0), ({}, 45, 1), ({}, 65, 1), ({}, 80, 0);",
        EIGHT - 10 * MINUTE,
        EIGHT - 5 * MINUTE,
        EIGHT + 20 * MINUTE,
        EIGHT + 50 * MINUTE,
    ));
    let (levels, charges) = told(&[
        ("system/battery-history/1.bh", w.file()),
        (
            "data/com.google.android.apps.turbo/databases/turbo.db",
            turbo,
        ),
    ]);
    assert_eq!(
        charges,
        [
            "07:55:00 |  | 1500 | 45 | 65 | AC charger | batterystats | 1.bh",
            " | 08:50:00 | 613 | 70 | 80 | AC charger | batterystats | 1.bh",
        ]
    );
    assert_eq!(
        levels[4..7],
        [
            "08:20:00 | 65 |  | AC charger | turbo.db",
            "08:39:59 | 71 |  | AC charger | 1.bh",
            "08:40:00 | 70 |  | AC charger (started) | 1.bh"
        ]
    );
}

/// The Settings write that the phone is plugged in, never into what; one still open when the next
/// begins was unplugged unseen.
#[test]
fn the_settings_tell_a_charge_by_its_ends() {
    let row = |(i, (minutes, kind, level)): (usize, &(i64, i64, i64))| {
        format!("({i}, {}, {kind}, {level})", EIGHT + minutes * MINUTE)
    };
    let events = [
        (0, 4, 30),
        (10, 1, 29),
        (60, 4, 60),
        (90, 3, 100),
        (120, 2, 100),
        (240, 1, 80),
        (360, 1, 50),
        (420, 4, 90),
        // Written twice, and beside an event.
        (420, 4, 90),
        (360, 4, 50),
    ];
    let rows: Vec<String> = events.iter().enumerate().map(row).collect();
    let db = sqlite(&format!(
        "CREATE TABLE BatteryEventEntity (id INTEGER PRIMARY KEY, timestamp INTEGER, batteryEventType INTEGER, batteryLevel INTEGER);
         INSERT INTO BatteryEventEntity VALUES {};",
        rows.join(", ")
    ));
    let path = "user_de/10/com.android.settings/databases/battery-usage-db-v9";
    let (levels, charges) = told(&[(path, db)]);
    assert_eq!(levels.len(), events.len() - 2);
    assert_eq!(
        charges,
        [
            "08:10:00 | 10:00:00 | 6600 | 29 | 100 | unknown power supply | battery-usage-db | battery-usage-db-v9",
            "12:00:00 |  | 0 | 80 | 80 | unknown power supply | battery-usage-db | battery-usage-db-v9",
            "14:00:00 |  | 3600 | 50 | 90 | unknown power supply | battery-usage-db | battery-usage-db-v9",
        ]
    );
}

const FIRST_LOG: &str = "\
Battery History (0% used, 300 used of 512KB, 5 strings using 310):
                    0 (14) RESET:TIME: 2026-03-01-09-00-00
                    0 (2) 100 status=discharging health=good plug=none temp=253 volt=4209 -tx_share
            +30m0s0ms (2) 099 +job=1000:\"plug=ac status=full\"
           +1h0m0s0ms (2) 098 status=charging plug=ac +plugged
          +1h10m0s5ms (2) 098 temp=300
                          Details: cpu=1050u+1150s
                                   /proc/stat=990 usr, 860 sys, 80 io, 0 irq
         +1h19m58s0ms (12) SHUTDOWN
          +1h20m0s0ms (2) 098 -wifi_running
          +1h20m1s0ms (12) START
          +1h20m1s0ms (14) TIME: 2026-03-01-10-30-00
          +1h20m2s0ms (2) 099 status=charging plug=ac temp=290
           +2h0m0s0ms (2) 100 status=full

Per-PID Stats:
  PID 2504 wake time: +86ms
";

/// Since Android 16; it begins where the other stops.
const SECOND_LOG: &str = "\
Battery History [Format: 2] (2% used, 90KB used of 4096KB, 53 strings using 3267):
  03-01 11:09:59.000 RESET:TIME: 2026-03-01-11-09-59
  03-01 11:09:59.000 100 status=full health=good plug=ac temp=301 volt=4300
  03-01 11:09:59.120 100 stats=0:\"reset\"
  03-01 11:20:00.250 100 status=discharging plug=none
  03-01 12:00:00.000 099 temp=250

Per-PID Stats:
";

/// `persistent_properties` with the zone the phone is in.
pub(super) fn zone(name: &str) -> Vec<u8> {
    let field = |number: u8, bytes: &[u8]| {
        let mut out = vec![number << 3 | 2, bytes.len() as u8];
        out.extend(bytes);
        out
    };
    let property = [field(1, b"persist.sys.timezone"), field(2, name.as_bytes())].concat();
    [
        field(
            1,
            &[field(1, b"persist.sys.locale"), field(2, b"fr-FR")].concat(),
        ),
        field(1, &property),
    ]
    .concat()
}

const LOGS_AT: &str = "/data/log/batterystats/newbatterystats260301110959";
const LOGS: [(&str, &str); 2] = [
    ("log/batterystats/newbatterystats260301110959", FIRST_LOG),
    ("log/batterystats/newbatterystats260301130000", SECOND_LOG),
];

/// Samsung's logs, in the phone's local time. A phone that goes off in the middle of a charge makes
/// two of it: when it was unplugged, or plugged in again, is not known.
#[test]
fn samsungs_logs_are_read_in_the_phones_own_time() {
    let mut files = LOGS
        .map(|(path, text)| (path, text.as_bytes().to_vec()))
        .to_vec();
    files.push(("property/persistent_properties", zone("Europe/Paris")));
    let (levels, charges) = told(&files);
    let (one, two) = ("newbatterystats260301110959", "newbatterystats260301130000");
    assert_eq!(
        charges,
        [
            format!("09:00:00 |  | 1200 | 98 | 98 | AC charger | newbatterystats | {one}"),
            format!(" | 10:20:00 | 2999 | 99 | 100 | AC charger | newbatterystats | {one}"),
        ]
    );
    assert_eq!(
        levels,
        [
            format!("08:00:00 | 100 |  |  | {one}"),
            format!("08:30:00 | 99 |  |  | {one}"),
            format!("09:00:00 | 98 |  | AC charger | {one}"),
            format!("09:19:58 | 98 |  | AC charger (stopped) | {one}"),
            // As it goes off.
            format!("09:20:00 | 98 |  | AC charger | {one}"),
            format!("09:30:01 | 99 |  | AC charger (started) | {one}"),
            format!("10:09:59 | 100 | yes | AC charger | {one}"),
            format!("10:20:00 | 100 |  |  | {two}"),
            format!("11:00:00 | 99 |  |  | {two}"),
        ]
    );
}

#[test]
fn a_log_whose_zone_is_not_known_is_not_dated() {
    let files = LOGS.map(|(path, text)| (format!("/data/{path}"), text.as_bytes().to_vec()));
    let (rows, errors) = read_all(&files.into());
    assert!(rows.is_empty());
    assert_eq!(errors.len(), 2);
    assert!(
        errors[0].ends_with("time zone is not known: this file is in its time"),
        "{}",
        errors[0]
    );
}

/// A `chargeReport` as Huawei's phones write it (what is read of it).
const REPORT: &str = r#"{"bigdata": {"CHINT": "2026-03-01 07:00:00", "CHOUTT": "2026-03-01 07:40:10",
    "CHTP": 9, "SUISOC": 30, "EUISOC": 70}, "id": 1}"#;
const REPORT_FILE: &str = "charge_monitor/chargeReport-E000000000-2026-03-01-07-00-00";

/// What the Phone Manager keeps: charges in local time, a level every half-hour.
fn phone_manager(charges: &str) -> Vec<u8> {
    sqlite(&format!(
        r#"CREATE TABLE "tbl_charge_info_list" ("rowid" INTEGER PRIMARY KEY, "timestamp" TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
             "chcyc" integer, "chint" text, "choutt" text, "chtp" integer, "euisoc" integer, "preds" text, "suisoc" integer);
           INSERT INTO tbl_charge_info_list VALUES {charges};"#
    ))
}

fn half_hours(rows: &str) -> Vec<u8> {
    sqlite(&format!(
        "CREATE TABLE batterystatisticslevel (rowid INTEGER PRIMARY KEY AUTOINCREMENT, date Long, level INTEGER, charge text);
         INSERT INTO batterystatisticslevel (date, level, charge) VALUES {rows};"
    ))
}

const POWER: &str = "user_de/0/com.huawei.systemmanager/files/smart_charge/base/power.db";

/// Huawei's own stores add what the system's history lost, and what is older; what it followed they
/// do not repeat.
#[test]
fn huaweis_stores_say_what_the_history_lost() {
    let at = |minutes: i64| EIGHT + minutes * MINUTE;
    let mut w = Writer::new(210);
    w.clock(EIGHT, (50, 3, 0, 250));
    w.step(10 * MINUTE, (50, 2, 2, 250));
    w.step(10 * MINUTE, (52, 2, 2, 250));
    w.step(10 * MINUTE, (53, 2, 2, 250));
    // Read some seconds late, each twice; it goes on after the history.
    let dubai: Vec<String> = (0..=60)
        .flat_map(|minute| {
            let level = match minute {
                0..20 => 50,
                20..30 => 52,
                30..40 => 53,
                _ => 54,
            };
            let charger = if (10..50).contains(&minute) { 2 } else { 0 };
            [0, 12].map(|ms| format!("({}, {level}, 301, {charger})", at(minute) + 9_000 + ms))
        })
        .collect();
    let dubai = sqlite(&format!(
        "CREATE TABLE raw_battery_state (timestamp INTEGER, level INTEGER, temperature INTEGER, charger INTEGER);
         INSERT INTO raw_battery_state VALUES {};",
        dubai.join(", ")
    ));
    let half = |minutes: i64, level: i64| format!("({}, {level}, 'false')", at(minutes));
    let half = half_hours(&[half(-60, 55), half(0, 52), half(30, 54), half(90, 49)].join(", "));
    let files = [
        ("data/system/battery-history/1.bh", w.file()),
        ("data/log/dubai/dubai.db", dubai),
        (
            "data/user_de/10/com.huawei.systemmanager/databases/smartpowerprovider.db",
            half,
        ),
        ("data/property/persistent_properties", zone("Europe/Paris")),
        (
            &format!("splash2/{REPORT_FILE}"),
            REPORT.as_bytes().to_vec(),
        ),
    ];
    let (levels, charges) = told_under("/Dump", &files);
    assert_eq!(
        charges,
        [
            "06:00:00 | 06:40:10 | 2410 | 30 | 70 | AC charger | chargeReport | chargeReport-E000000000-2026-03-01-07-00-00",
            "08:10:00 | 08:50:09 | 2409 | 50 | 54 | USB port | batterystats | 1.bh",
        ]
    );
    assert_eq!(
        levels,
        [
            "06:00:00 | 30 |  | AC charger | chargeReport-E000000000-2026-03-01-07-00-00",
            "06:40:10 | 70 |  |  | chargeReport-E000000000-2026-03-01-07-00-00",
            "07:00:00 | 55 |  |  | smartpowerprovider.db",
            "08:00:00 | 50 |  |  | 1.bh",
            "08:20:00 | 52 |  | USB port | 1.bh",
            "08:30:00 | 53 |  | USB port | 1.bh",
            "08:40:09 | 54 |  | USB port | dubai.db",
            "09:00:09 | 54 |  |  | dubai.db",
            "09:30:00 | 49 |  |  | smartpowerprovider.db",
        ]
    );
}

/// The Phone Manager's charges are in local time: each says how far that was from UTC as it ended,
/// the zone whether it changed since it began.
#[test]
fn the_phone_managers_charges_are_dated_by_their_own_offset() {
    let charges = phone_manager(
        "(1, '2025-01-10 05:00:00', 0, '2025-01-10 02:00:00', '2025-01-10 06:00:01', 9, 100, '', 90),
         (2, '2025-03-30 05:00:01', 0, '2025-03-29 23:00:00', '2025-03-30 07:00:00', 0, 90, '', 20),
         (3, '2025-07-01 10:00:00', 0, '2025-07-01 18:00:00', '2025-07-01 19:00:00', 11, 60, '', 40),
         (4, '2025-07-02 10:07:00', 0, '2025-07-02 11:00:00', '2025-07-02 12:00:00', 7, 60, '', 40)",
    );
    let told = |files: &[(&str, Vec<u8>)]| {
        let short = |c: String| c.replace(" | power.db | power.db", "").replace("2025-", "");
        told(files).1.into_iter().map(short).collect::<Vec<_>>()
    };
    let paris = ("property/persistent_properties", zone("Europe/Paris"));
    assert_eq!(
        told(&[(POWER, charges.clone()), paris]),
        [
            "01-10 01:00:00 | 01-10 05:00:01 | 14401 | 90 | 100 | AC charger",
            // Seven hours, for the clock went from two to three.
            "03-29 22:00:00 | 03-30 05:00:00 | 25200 | 20 | 90 | USB port",
            // In Tokyo.
            "07-01 09:00:00 | 07-01 10:00:00 | 3600 | 40 | 60 | wireless charger",
            // Not written as it ended.
            "07-02 09:00:00 | 07-02 10:00:00 | 3600 | 40 | 60 | unknown power supply",
        ]
    );
    // Without the zone, only what they say themselves; that one cannot be dated is said.
    let (told, said) = noting_left_out(|| told(&[(POWER, charges)]));
    assert_eq!(
        told,
        [
            "01-10 01:00:00 | 01-10 05:00:01 | 14401 | 90 | 100 | AC charger",
            "03-29 21:00:00 | 03-30 05:00:00 | 28800 | 20 | 90 | USB port",
            "07-01 09:00:00 | 07-01 10:00:00 | 3600 | 40 | 60 | wireless charger",
        ]
    );
    assert_eq!(said, [format!("1 charges: {UNKNOWN_ZONE}")]);
}

/// The partition of the reports opened alone, or one that is not a report: said, never guessed.
#[test]
fn a_charge_report_that_cannot_be_read_says_so() {
    for (path, text, why) in [
        // Nothing beside it: its partition alone.
        (
            format!("/{REPORT_FILE}"),
            REPORT,
            "time zone is not known: this file is in its time",
        ),
        (
            format!("/splash2/{REPORT_FILE}"),
            "{\"bigdata\": 3}",
            "when it began and ended is not found",
        ),
        (
            format!("/splash2/{REPORT_FILE}"),
            &REPORT[..80],
            "charge report: EOF",
        ),
    ] {
        let zone = zone("Europe/Paris");
        let files = [
            (path, text.into()),
            ("/data/property/persistent_properties".into(), zone),
        ];
        let (rows, errors) = read_all(&files.into());
        assert!(rows.is_empty());
        assert!(errors.len() == 1 && errors[0].contains(why), "{errors:?}");
    }
}

#[test]
fn a_damaged_log_never_panics() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    let source = |bytes: Vec<u8>| Arc::new(BytesSource::new(bytes));
    for (path, text) in [LOGS[0], LOGS[1], (REPORT_FILE, REPORT)] {
        for _ in 0..2_000 {
            let mut bad = text.as_bytes().to_vec();
            for _ in 0..1 + random(4) {
                let (at, with) = (random(bad.len()), random(text.len()));
                bad[at] = if random(2) == 0 {
                    text.as_bytes()[with]
                } else {
                    random(256) as u8
                };
            }
            if random(3) == 0 {
                bad.truncate(random(bad.len()));
            }
            let zone = Zone::new(Some("Europe/Paris"));
            if text == REPORT {
                let _ = huawei::report(&bad, &path.into(), zone.as_ref());
            } else {
                let _ = samsung::told(source(bad), &path.into(), || zone);
            }
        }
    }
    let endless = FIRST_LOG.replace("+2h0m0s0ms", "+106751991167d");
    let read = samsung::told(source(endless.into()), &"x".into(), || {
        Zone::new(Some("Europe/Paris"))
    });
    assert_eq!(read.unwrap().runs.len(), 2);
}

#[test]
fn a_file_is_told_by_where_it_is() {
    let settings = "/com.android.settings/databases/battery-usage-db-v";
    for (path, told) in [
        (
            "/d/data/system/battery-history/12.bin",
            Some((Store::History, "/d/data")),
        ),
        (
            "/system/battery-history/1767.bh",
            Some((Store::History, "")),
        ),
        (
            "/data/system/battery-history/temporary/3/9.bh",
            Some((Store::History, "/data")),
        ),
        ("/data/system/battery-history/12.tmp", None),
        (
            "/data/system/batterystats-checkin.bin",
            Some((Store::History, "/data")),
        ),
        ("/data/system/old/batterystats.bin", None),
        (
            "/data/log/batterystats/newbatterystats250101120000",
            Some((Store::Log, "/data")),
        ),
        ("/data/log/batterystats/newbatterystats", None),
        (
            "/data/data/com.sec.android.sdhms/databases/sec_batterystats_history",
            Some((Store::Events, "/data")),
        ),
        (
            "/data/data/com.google.android.apps.turbo/databases/turbo.db",
            Some((Store::Turbo, "/data")),
        ),
        (
            "/data/user/0/com.google.android.apps.turbo/databases/turbo.db",
            Some((Store::Turbo, "/data")),
        ),
        ("/data/data/com.example/databases/turbo.db", None),
        (
            &format!("/data/user_de/0{settings}10"),
            Some((Store::Settings, "/data")),
        ),
        (&format!("/data/user_de/0{settings}10-wal"), None),
        (&format!("/data/user_de/x{settings}10"), None),
        (
            "/d/data/log/dubai/dubai.db",
            Some((Store::Dubai, "/d/data")),
        ),
        ("/data/log/dubai/old/dubai.db", None),
        (
            &format!("/d/splash2/{}", REPORT_FILE.to_lowercase()),
            Some((Store::Report, "/d/splash2")),
        ),
        (
            &format!("/data/vendor/log/{}", REPORT_FILE.to_lowercase()),
            Some((Store::Report, "/data")),
        ),
        (&format!("/data/{POWER}"), Some((Store::Charges, "/data"))),
        ("/data/data/com.example/databases/power.db", None),
        (
            "/data/user_de/10/com.huawei.systemmanager/databases/smartpowerprovider.db",
            Some((Store::HalfHours, "/data")),
        ),
    ] {
        let of = Store::of(path).map(|(store, root)| (store, &path[..root]));
        assert_eq!(of, told, "{path}");
    }
}

/// The clock is put back by some seconds: what it said before is still what it said.
#[test]
fn a_date_is_never_changed() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (50, 3, 0, 250));
    w.step(25_000, (49, 3, 0, 250));
    w.clock(EIGHT + 5_000, (48, 3, 0, 250));
    let (levels, _) = told(&[("system/battery-history/1.bh", w.file())]);
    assert_eq!(
        levels,
        [
            "08:00:00 | 50 |  |  | 1.bh",
            "08:00:05 | 48 |  |  | 1.bh",
            "08:00:25 | 49 |  |  | 1.bh",
        ]
    );
}

/// The clock is moved by a day in the middle of a charge, which still lasted two minutes.
#[test]
fn a_charge_lasts_what_it_lasted() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (30, 3, 0, 250));
    w.step(MINUTE, (29, 2, 1, 250));
    w.step(MINUTE, (30, 2, 1, 250));
    w.clock(EIGHT + 24 * 60 * MINUTE + 2 * MINUTE, (30, 2, 1, 250));
    w.step(MINUTE, (31, 3, 0, 250));
    let (rows, errors) = read_all(&[("/system/battery-history/1.bh".into(), w.file())].into());
    assert_eq!(errors, [""; 0]);
    let charges = rows.iter().filter(|r| r.kind == "android.charge_periods");
    let charges: Vec<_> = charges
        .map(|r| texts(r, &["start", "end", "seconds", "clock_moved"]))
        .collect();
    assert_eq!(
        charges,
        [["2026-03-01 08:01:00", "2026-03-02 08:03:00", "120", "86400"]]
    );
}

/// The clock is put back by half an hour: the phone was twice at eight, and plugged in twice. A copy
/// of that says nothing more, and each row can be tagged alone.
#[test]
fn what_is_read_again_in_the_same_hour_is_no_copy() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (60, 3, 0, 250));
    let half_an_hour = |w: &mut Writer| {
        w.step(10 * MINUTE, (49, 2, 1, 250));
        w.step(20 * MINUTE, (60, 3, 0, 250));
    };
    half_an_hour(&mut w);
    w.set(0, EIGHT);
    half_an_hour(&mut w);
    let own = ("/data/system/battery-history/1.bh".to_string(), w.file());
    let copy = (
        "/data/system/batterystats-checkin.bin".to_string(),
        w.summary(&[]),
    );
    for files in [vec![own.clone()], vec![own, copy]] {
        let (rows, errors) = read_all(&files.into_iter().collect());
        assert_eq!(errors, [""; 0]);
        let of = |r: &NewArtifact| {
            let place = r.origin_locator.clone();
            (r.kind.clone(), r.occurred.clone(), r.title.clone(), place)
        };
        let mut all: Vec<_> = rows.iter().map(of).collect();
        let levels = all.iter().filter(|r| r.0 == "android.battery_levels");
        // Two charges, and what the clock did.
        assert_eq!((levels.count(), all.len()), (6, 9), "{all:?}");
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 9);
    }
}

/// A fragment that cannot be read, or whose number is missing: nobody knows that the phone stayed
/// plugged in while it was written.
#[test]
fn nothing_goes_on_across_a_lost_fragment() {
    let mut first = Writer::new(210);
    first.clock(EIGHT, (30, 3, 0, 250));
    first.step(MINUTE, (29, 2, 1, 250));
    first.step(MINUTE, (35, 2, 1, 250));
    let mut last = Writer::new(210);
    last.clock(EIGHT + 60 * MINUTE, (60, 2, 1, 250));
    last.step(MINUTE, (61, 3, 0, 250));
    for (names, lost, seconds) in [
        (["1.bin", "2.bin"], None, vec!["3600"]),
        (["1.bin", "3.bin"], None, vec!["60", "60"]),
        (["1.bh", "3.bh"], None, vec!["3600"]),
        (["1.bh", "3.bh"], Some("2.bh"), vec!["60", "60"]),
    ] {
        let at = |name: &str| format!("/data/system/battery-history/{name}");
        let mut files = Files::from([(at(names[0]), first.file()), (at(names[1]), last.file())]);
        files.extend(lost.map(|name| (at(name), b"no parcel".to_vec())));
        let (rows, errors) = read_all(&files);
        assert_eq!(errors.len(), usize::from(lost.is_some()));
        let charges = rows.iter().filter(|r| r.kind == "android.charge_periods");
        let lasted: Vec<_> = charges.flat_map(|r| texts(r, &["seconds"])).collect();
        assert_eq!(lasted, seconds, "{names:?} {lost:?}");
    }
}

/// What writes Samsung's record starts again two seconds later: the phone may have been unplugged and
/// plugged in since.
#[test]
fn what_is_cut_is_never_joined_again() {
    let (level, plug, start) = (1, 2, 4);
    let events = [
        (0, plug, 0),
        (0, level, 30),
        (MINUTE, plug, 1),
        (MINUTE, level, 29),
        (2 * MINUTE, plug, 1),
        (2 * MINUTE, level, 35),
        (2 * MINUTE + 1_000, start, 1),
        (2 * MINUTE + 2_000, level, 60),
        (3 * MINUTE, plug, 0),
        (3 * MINUTE, level, 61),
    ];
    let row = |(at, kind, value): &(i64, i64, i64)| format!("({}, {kind}, {value})", EIGHT + at);
    let events: Vec<String> = events.iter().map(row).collect();
    let db = sqlite(&format!(
        "CREATE TABLE BATTERY_EVENT_HISTORY (id INTEGER PRIMARY KEY, update_time INTEGER, event_type INTEGER, event_value INTEGER);
         INSERT INTO BATTERY_EVENT_HISTORY (update_time, event_type, event_value) VALUES {};",
        events.join(", ")
    ));
    let own = "data/com.sec.android.sdhms/databases/sec_batterystats_history";
    let (_, charges) = told(&[(own, db)]);
    assert_eq!(
        charges,
        ["08:01:00 |  | 60 | 29 | 35 | AC charger | sec_batterystats_history | sec_batterystats_history"]
    );
}

/// Plugged in again a second after it was unplugged, when the history had stopped: that is another
/// charge. The same one, told a second later, is not.
#[test]
fn a_charge_just_after_another_is_its_own() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (30, 3, 0, 250));
    w.step(MINUTE, (29, 2, 1, 250));
    w.step(1_000, (29, 3, 0, 250));
    for (from, to, charges) in [(3_500, 5_000, 2), (1_200, 2_400, 1)] {
        let db = sqlite(&format!(
            "CREATE TABLE battery_event (timestamp_millis INTEGER PRIMARY KEY, battery_level INTEGER, charge_type INTEGER);
             INSERT INTO battery_event VALUES ({}, 30, 0), ({}, 29, 1), ({}, 29, 0);",
            EIGHT,
            EIGHT + MINUTE + from,
            EIGHT + MINUTE + to,
        ));
        let turbo = "data/com.google.android.apps.turbo/databases/turbo.db";
        let (_, told) = told(&[("system/battery-history/1.bh", w.file()), (turbo, db)]);
        assert_eq!(told.len(), charges, "{told:?}");
    }
}

/// The night the clocks go back, an hour comes twice: what must be after the rest is in the second.
#[test]
fn the_hour_that_comes_twice_is_the_one_that_fits() {
    let report = r#"{"bigdata": {"CHINT": "2026-10-25 02:50:00", "CHOUTT": "2026-10-25 02:10:00",
        "CHTP": 9, "SUISOC": 30, "EUISOC": 40}}"#;
    let phone_managers = phone_manager(
        "(1, '2026-10-25 01:10:00', 0, '2026-10-25 02:50:00', '2026-10-25 02:10:00', 9, 40, '', 30)",
    );
    let log = "\
Battery History [Format: 2] (2% used, 90KB used of 4096KB, 53 strings using 3267):
  10-25 02:30:00.000 RESET:TIME: 2026-10-25-02-30-00
  10-25 02:30:00.000 050 status=discharging plug=none
  10-25 02:59:00.000 049
  10-25 02:10:00.000 048
  10-25 03:10:00.000 047
";
    let read = |path: &str, bytes: Vec<u8>| {
        let zone = zone("Europe/Paris");
        let files = [
            (path.to_string(), bytes),
            ("/data/property/persistent_properties".into(), zone),
        ];
        let (rows, errors) = read_all(&files.into());
        assert_eq!(errors, [""; 0]);
        rows
    };
    // In local time, but for the one that says when that was in UTC.
    let power = format!("/data/{POWER}");
    for (path, bytes, by) in [
        (format!("/splash2/{REPORT_FILE}"), report.into(), BY_ZONE),
        (power, phone_managers, ""),
    ] {
        let rows = read(&path, bytes);
        let charge = rows.iter().find(|r| r.kind == "android.charge_periods");
        assert_eq!(
            texts(
                charge.unwrap(),
                &["start", "end", "seconds", "level_end", "dated_by"]
            ),
            [
                "2026-10-25 00:50:00",
                "2026-10-25 01:10:00",
                "1200",
                "40",
                by
            ],
            "{path}"
        );
    }
    let rows = read(
        "/data/log/batterystats/newbatterystats261025040000",
        log.into(),
    );
    let times: Vec<_> = rows
        .iter()
        .map(|r| texts(r, &["time", "dated_by"]).join(" "))
        .collect();
    let want = ["00:30", "00:59", "01:10", "02:10"];
    assert_eq!(
        times,
        want.map(|at| format!("2026-10-25 {at}:00 {BY_ZONE}"))
    );
}

/// A phone whose battery was empty starts in 1970: what it reads until it knows the time is dated by
/// that. When it never does, the readings are left out, and said.
#[test]
fn readings_made_before_the_clock_is_set_are_dated_by_it() {
    let mut w = Writer::new(210);
    w.clock(EIGHT - 60 * MINUTE, (1, 3, 0, 250));
    w.restart();
    w.clock(1_000_000, (50, 3, 0, 250));
    w.step(MINUTE, (49, 3, 0, 250));
    let never = w.clone();
    w.clock(EIGHT, (49, 3, 0, 250));
    w.step(MINUTE, (48, 3, 0, 250));
    let log = "\
Battery History (0% used, 300 used of 512KB, 5 strings using 310):
                    0 (14) RESET:TIME: 2026-03-01-07-00-00
                    0 (2) 001 status=discharging plug=none
                 +10s (12) START
                 +10s (14) TIME: 1970-01-01-00-16-40
                 +10s (2) 050 status=discharging plug=none
              +1m10s (2) 049
              +1m10s (14) TIME: 2026-03-01-08-00-00
              +2m10s (2) 048
";
    let read = |path: &str, bytes: Vec<u8>| {
        let zone = zone("UTC");
        let files = [
            (path.to_string(), bytes),
            ("/data/property/persistent_properties".into(), zone),
        ];
        let ((rows, errors), said) = noting_left_out(|| read_all(&files.into()));
        assert_eq!(errors, [""; 0]);
        let columns = ["time", "battery_level", "phone_started", "dated_by"];
        let of = |r: &NewArtifact| texts(r, &columns).join(" | ").replace("2026-03-01 ", "");
        let levels = rows.iter().filter(|r| r.kind == "android.battery_levels");
        (levels.map(of).collect::<Vec<_>>(), said)
    };
    let own = "/data/system/battery-history/1.bh";
    for (path, bytes, by, first) in [
        (own, w.file(), "", BY_NEXT_CLOCK),
        (LOGS_AT, log.into(), BY_ZONE, BY_NEXT_CLOCK),
    ] {
        let (rows, said) = read(path, bytes);
        assert_eq!(
            rows,
            [
                format!("07:00:00 | 1 |  | {by}"),
                format!("07:59:00 | 50 | yes | {first}"),
                format!("08:00:00 | 49 |  | {first}"),
                format!("08:01:00 | 48 |  | {by}"),
            ],
            "{path}"
        );
        assert_eq!(said, [""; 0]);
    }
    let (rows, said) = read(own, never.file());
    assert_eq!(rows, ["07:00:00 | 1 |  | "]);
    assert_eq!(
        said,
        ["2 readings made while the phone's clock was not set"]
    );
}

/// More fragments than are looked at: the one being read is always among them.
#[test]
fn the_file_being_read_is_never_left_out() {
    let files = (0..=MAX_FILES as i64).map(|i| {
        let mut w = Writer::new(210);
        w.clock(EIGHT + i * MINUTE, (40 + i % 50, 3, 0, 250));
        (format!("/data/system/battery-history/{i}.bin"), w.file())
    });
    let (rows, errors) = read_all(&files.collect());
    assert_eq!((rows.len(), errors.len()), (MAX_FILES + 1, 0));
}

/// Fragments made to fill the memory: each is read whole, those beside it up to a limit, and that is
/// said.
#[test]
fn what_is_beside_a_file_is_read_up_to_a_limit() {
    let half = MAX_READINGS as i64 * 3 / 5;
    let long = |days: i64| {
        let mut w = Writer::new(210);
        w.clock(EIGHT + days * 24 * 60 * MINUTE, (50, 3, 0, 250));
        for i in 1..half {
            w.step(10, (50 + i % 2, 3, 0, 250));
        }
        w.file()
    };
    let files = Files::from(
        [1, 2, 3, 4].map(|n| (format!("/data/system/battery-history/{n}.bin"), long(n))),
    );
    let (own, bytes) = files.last_key_value().unwrap();
    let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
        let bytes = if name == "/data/system/battery-history/" {
            b"1.bin\n2.bin\n3.bin\n4.bin".to_vec()
        } else {
            files.get(name)?.clone()
        };
        Some(Arc::new(BytesSource::new(bytes)))
    };
    let (rows, said) = noting_left_out(|| {
        read(&Input {
            path: own,
            source: Arc::new(BytesSource::new(bytes.clone())),
            sibling: &sibling,
        })
    });
    assert_eq!(rows.unwrap().len(), half as usize);
    assert_eq!(
        said,
        [format!(
            "of the files beside it, only {MAX_READINGS} readings were read"
        )]
    );
}

/// The files feed three artefacts: only the one asked for is told, or a second run adds the others again.
#[test]
fn only_what_was_asked_for_is_told() {
    let mut w = Writer::new(210);
    w.clock(EIGHT, (30, 3, 0, 250));
    w.step(MINUTE, (29, 2, 1, 250));
    w.step(MINUTE, (40, 3, 0, 250));
    w.set(MINUTE, EIGHT - 60 * MINUTE);
    let input = Input {
        path: "/data/system/battery-history/1.bh",
        source: Arc::new(BytesSource::new(w.file())),
        sibling: &|_| None,
    };
    let role = crate::artifacts::Role::Android(super::super::Kind::Battery);
    for (kind, count) in [
        ("android.battery_levels", 5),
        ("android.charge_periods", 1),
        ("android.clock_changes", 1),
    ] {
        let read = crate::artifacts::read(role, &input, &[kind].into(), &Default::default());
        let rows = read.unwrap();
        assert_eq!(rows.len(), count);
        assert!(rows.iter().all(|r| r.kind == kind));
    }
}

/// `FORENSICS_ANDROID=<a folder that holds a phone's data/>`: what is read of it.
#[test]
#[ignore = "needs a real Android phone's files"]
fn real_battery() {
    let root = std::path::PathBuf::from(std::env::var("FORENSICS_ANDROID").unwrap());
    let mut files = Files::new();
    let mut folders = vec![root.clone()];
    while let Some(folder) = folders.pop() {
        for e in std::fs::read_dir(folder).unwrap().flatten() {
            let path = format!("/{}", e.path().strip_prefix(&root).unwrap().display());
            if e.path().is_dir() {
                folders.push(e.path());
            } else {
                files.insert(path, std::fs::read(e.path()).unwrap());
            }
        }
    }
    let begun = std::time::Instant::now();
    let (rows, errors) = read_all(&files);
    println!(
        "{} rows in {:?}; errors {errors:#?}",
        rows.len(),
        begun.elapsed()
    );
    for (kind, columns) in [
        ("android.battery_levels", &["source", "power_supply"][..]),
        ("android.charge_periods", &CHARGE),
    ] {
        let mut by: BTreeMap<String, usize> = BTreeMap::new();
        for r in rows.iter().filter(|r| r.kind == kind) {
            *by.entry(texts(r, columns).join(" | ")).or_default() += 1;
        }
        println!("{kind}: {by:#?}");
    }
    assert!(!rows.is_empty());
}
