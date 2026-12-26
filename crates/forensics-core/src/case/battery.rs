//! What the chart of a phone's battery shows, from the case's own rows: the levels and the charges
//! (`ios.` or `android.battery_levels`, `charge_periods`), and beside them when the phone was
//! unlocked, locked, started and stopped (`ios.lock_events`, `ios.unlocks`; `android.app_events`).
//! Seconds since 1970.

use std::collections::BTreeSet;

use rusqlite::{params, Connection, Row};

use super::windows_artifacts::origin_path_sql;
use super::CaseError;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BatteryChart {
    /// When, and how many hundredths were left.
    pub levels: Vec<(i64, i64)>,
    /// The levels (their time) read first after the phone had gone off.
    pub restarts: Vec<i64>,
    pub charges: Vec<ChargePeriod>,
    /// The phone unlocked (`true`) or locked; `None`: one of the two, erased since.
    pub locks: Vec<(i64, Option<bool>)>,
    pub power: Vec<(i64, Power)>,
    /// The times of `power` that are only bounds: it stopped then or later, it was started then or
    /// earlier. An Android phone's, where its battery's history does not have them.
    pub loose: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargePeriod {
    /// When it began, or was first seen where that is not known (`begun`).
    pub start: i64,
    pub begun: bool,
    /// `None`: not known. The phone was plugged in until `seen` at least, or where the record stops.
    pub end: Option<i64>,
    pub seen: Option<i64>,
    /// In the artefact's own words (`power_supply`).
    pub supply: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Power {
    Start,
    /// Its time is known: a stop the system only noted at the next start is left out.
    Stop,
    /// A start or a stop, erased since.
    Either,
}

/// The most rows of one query a chart is made of (a phone has some thousands).
const MAX_ROWS: usize = 500_000;

/// The levels read first after the phone had gone off: from `started`, a start or the first reading
/// after it; and between a stop and the start that follows (each alone, at its own time), unless
/// other levels were read there: when it was off among them isn't known.
fn restarts(levels: &[(i64, i64)], power: &[(i64, Power)], started: &[i64]) -> Vec<i64> {
    let before = |at: i64| levels.partition_point(|l| l.0 < at);
    let mut first: BTreeSet<usize> = started.iter().map(|at| before(*at)).collect();
    for (i, (at, what)) in power.iter().enumerate() {
        let stop = i.checked_sub(1).map(|i| power[i]);
        let (from, to) = match (what, stop, power.get(i + 1)) {
            (Power::Start, Some((stop, Power::Stop)), _) => (stop + 1, *at),
            (Power::Start, ..) => (*at, *at),
            (Power::Stop, _, Some((_, Power::Start))) | (Power::Either, ..) => continue,
            (Power::Stop, ..) => (at + 1, at + 1),
        };
        if before(from) == before(to) {
            first.insert(before(to));
        }
    }
    let read = first.into_iter().filter(|i| *i > 0);
    read.filter_map(|i| Some(levels.get(i)?.0)).collect()
}

/// The phone whose files are under `folder` (`/first phone/`; the root, or "", is the whole source).
pub fn chart(conn: &Connection, source_id: i64, folder: &str) -> Result<BatteryChart, CaseError> {
    fn rows<T>(
        (conn, source_id, folder): (&Connection, i64, &str),
        which: &str,
        columns: &str,
        read: impl FnMut(&Row) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, CaseError> {
        let origin = origin_path_sql("windows_artifact");
        let mut stmt = conn.prepare(&format!(
            "SELECT CAST(strftime('%s', occurred) AS INTEGER) AS at, {columns}
             FROM windows_artifact
             WHERE source_id = ?1 AND {which} AND deleted_on IS NULL AND at IS NOT NULL
               AND (?2 IN ('', '/') OR substr({origin}, 1, length(?2)) = ?2)
             ORDER BY at, id LIMIT {MAX_ROWS} + 1"
        ))?;
        let rows = stmt.query_map(params![source_id, folder], read)?;
        let rows = rows.collect::<Result<Vec<_>, _>>()?;
        if rows.len() > MAX_ROWS {
            return Err(CaseError::TooManyRows(MAX_ROWS));
        }
        Ok(rows)
    }
    let of = (conn, source_id, folder);
    const END: &str = "CAST(strftime('%s', json_extract(data, '$.end')) AS INTEGER)";
    // An Android phone's stops and starts, and whether that is only a bound.
    let mut power: Vec<(i64, Power, bool)> = Vec::new();
    let mut out = BatteryChart {
        levels: rows(
            of,
            "kind IN ('ios.battery_levels', 'android.battery_levels')",
            "json_extract(data, '$.battery_level'), json_extract(data, '$.phone_started') IS NOT NULL,
             json_extract(data, '$.phone_stopped') IS NOT NULL",
            |r| {
                let at = r.get(0)?;
                if r.get(2)? {
                    power.push((at, Power::Start, false));
                }
                if r.get(3)? {
                    power.push((at, Power::Stop, false));
                }
                Ok((at, r.get(1)?))
            },
        )?,
        charges: rows(
            of,
            "kind IN ('ios.charge_periods', 'android.charge_periods')",
            // It lasted so long, and its clock was moved meanwhile.
            &format!(
                "{END}, COALESCE(title, ''), json_extract(data, '$.start') IS NOT NULL,
                 json_extract(data, '$.seconds') + COALESCE(json_extract(data, '$.clock_moved'), 0)"
            ),
            |r| {
                let (start, seconds): (i64, Option<i64>) = (r.get(0)?, r.get(4)?);
                Ok(ChargePeriod {
                    start,
                    begun: r.get(3)?,
                    end: r.get(1)?,
                    seen: seconds.map(|s| start.saturating_add(s)),
                    supply: r.get(2)?,
                })
            },
        )?,
        ..Default::default()
    };
    for (at, event) in rows(of, "kind = 'ios.lock_events'", "COALESCE(title, '')", |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })? {
        match event.as_str() {
            "screen unlocked" => out.locks.push((at, Some(true))),
            "screen locked" => out.locks.push((at, Some(false))),
            "screen lock changed (erased, state unknown)" => out.locks.push((at, None)),
            "started" => out.power.push((at, Power::Start)),
            "session ended" => out.power.push((at, Power::Stop)),
            "started or session ended (erased, state unknown)" => {
                out.power.push((at, Power::Either));
            }
            _ => {}
        }
    }
    // The older record of the same (iOS 15 and before), which the newer one contains.
    if out.locks.iter().all(|(_, state)| state.is_none()) {
        let columns = format!("{END}, title = 'unlocked'");
        for (start, end) in rows(of, "kind = 'ios.unlocks'", &columns, |r| {
            let unlocked: Option<bool> = r.get(2)?;
            let span: (i64, Option<i64>) = (r.get(0)?, r.get(1)?);
            Ok((unlocked == Some(true)).then_some(span))
        })?
        .into_iter()
        .flatten()
        {
            out.locks.push((start, Some(true)));
            out.locks.extend(end.map(|end| (end, Some(false))));
        }
        out.locks.sort_by_key(|(at, _)| *at);
    }
    // An Android phone's are among the events of its applications, once for each of its users.
    const EVENT: &str = "json_extract(data, '$.event_type')";
    for (at, event) in rows(
        of,
        &format!(
            "kind = 'android.app_events' AND {EVENT} IN
             ('keyguard hidden', 'keyguard shown', 'device startup', 'device shutdown')"
        ),
        EVENT,
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
    )? {
        match event.as_str() {
            "keyguard hidden" => out.locks.push((at, Some(true))),
            "keyguard shown" => out.locks.push((at, Some(false))),
            "device startup" => power.push((at, Power::Start, true)),
            _ => power.push((at, Power::Stop, true)),
        }
    }
    out.locks.dedup();
    // There, a stop is the last time each user's record was saved, a start when each was opened. Its
    // battery's history has them to some seconds. Of several in a row, the last stop, the first start,
    // for what it is: a bound may be the nearer one.
    power.sort_by_key(|(at, ..)| *at);
    // Those whose first reading since is known.
    let mut started = Vec::new();
    power.dedup_by(|next, kept| {
        let stop = next.1 == Power::Stop;
        let bound = if stop { kept.2 } else { next.2 };
        let same = next.1 == kept.1 && (bound || next.0 - kept.0 < 120);
        if same && stop {
            *kept = *next;
        } else if same && !next.2 {
            started.push(kept.0);
        }
        same
    });
    for (at, what, loose) in power {
        out.power.push((at, what));
        if loose {
            out.loose.push(at);
        } else if what == Power::Start {
            started.push(at);
        }
    }
    out.restarts = restarts(&out.levels, &out.power, &started);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case::sources::{add_source, NewSource};
    use crate::case::windows_artifacts::{insert, NewArtifact};
    use crate::case::{hosts, Case};

    #[test]
    fn the_chart_takes_each_row_of_the_phone_for_what_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "BATTERY", &Default::default(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "H").unwrap();
        let source = || {
            let new = NewSource {
                host_id,
                display_name: "phone.zip",
                backend_kind: "local_file",
                ..Default::default()
            };
            add_source(conn, &new).unwrap()
        };
        let (one, two) = (source(), source());
        let row = |kind: &str, at: &str, title: &str, data: serde_json::Value| NewArtifact {
            kind: kind.into(),
            occurred: Some(format!("2026-01-02 {at}")),
            title: Some(title.into()),
            data: serde_json::from_value(data).unwrap(),
            ..Default::default()
        };
        let none = || serde_json::json!({});
        let end = |at: &str| serde_json::json!({ "end": format!("2026-01-02 {at}") });
        let mut list = vec![
            row(
                "ios.battery_levels",
                "00:01:00",
                "44 %",
                serde_json::json!({"battery_level": 44}),
            ),
            row(
                "ios.charge_periods",
                "00:00:10",
                "USB charger",
                serde_json::json!({"start": "2026-01-02 00:00:10", "end": "2026-01-02 00:02:00",
                    "seconds": 110}),
            ),
            row(
                "ios.charge_periods",
                "00:03:00",
                "unknown power supply",
                serde_json::json!({"start": "2026-01-02 00:03:00"}),
            ),
            row("ios.unlocks", "00:00:20", "unlocked", end("00:00:30")),
            row(
                "ios.unlocks",
                "00:00:21",
                "screen lit, still locked",
                end("00:00:30"),
            ),
            row("ios.lock_events", "00:00:40", "started", none()),
            row("ios.lock_events", "00:00:35", "session ended", none()),
            row("ios.lock_events", "00:00:36", "screen lit", none()),
        ];
        insert(conn, one, &list).unwrap();
        insert(conn, two, &list[..1]).unwrap();
        let day = 1_767_312_000;
        let c = chart(conn, one, "").unwrap();
        assert_eq!(c.levels, [(day + 60, 44)]);
        assert_eq!(
            c.charges
                .iter()
                .map(|c| (
                    c.start - day,
                    c.begun,
                    c.end.map(|e| e - day),
                    c.supply.as_str()
                ))
                .collect::<Vec<_>>(),
            [
                (10, true, Some(120), "USB charger"),
                (180, true, None, "unknown power supply")
            ]
        );
        assert_eq!(c.locks, [(day + 20, Some(true)), (day + 30, Some(false))]);
        assert_eq!(c.power, [(day + 35, Power::Stop), (day + 40, Power::Start)]);
        // The events of the lock itself, once there are: the older record says the same.
        list = vec![row("ios.lock_events", "00:00:50", "screen locked", none())];
        insert(conn, one, &list).unwrap();
        assert_eq!(
            chart(conn, one, "").unwrap().locks,
            [(day + 50, Some(false))]
        );
        assert_eq!(chart(conn, two, "").unwrap().levels, [(day + 60, 44)]);
        assert!(chart(conn, two + 1, "").unwrap().levels.is_empty());

        // An Android phone: a charge the record is in the middle of, from one end to the other; what
        // each of its two users noted of a lock, of a stop and of the start after it.
        let event = |at: &str, what: &str| {
            let data = serde_json::json!({ "event_type": what });
            row("android.app_events", at, "android", data)
        };
        list = vec![
            row(
                "android.battery_levels",
                "00:01:00",
                "61 %",
                serde_json::json!({"battery_level": 61}),
            ),
            row(
                "android.charge_periods",
                "00:01:10",
                "AC charger",
                serde_json::json!({"seconds": 50}),
            ),
            event("00:00:20", "keyguard hidden"),
            event("00:00:20", "keyguard hidden"),
            event("00:00:25", "activity resumed"),
            event("00:00:30", "keyguard shown"),
            event("00:01:20", "device shutdown"),
            event("00:01:34", "device shutdown"),
            event("00:02:00", "device startup"),
            event("00:02:30", "device startup"),
            event("00:02:40", "keyguard shown"),
        ];
        let three = source();
        insert(conn, three, &list).unwrap();
        let c = chart(conn, three, "").unwrap();
        assert_eq!(c.levels, [(day + 60, 61)]);
        assert_eq!(
            c.charges,
            [ChargePeriod {
                start: day + 70,
                begun: false,
                end: None,
                seen: Some(day + 120),
                supply: "AC charger".into()
            }]
        );
        let (open, shut) = (Some(true), Some(false));
        assert_eq!(
            c.locks,
            [(day + 20, open), (day + 30, shut), (day + 160, shut)]
        );
        assert_eq!(
            c.power,
            [(day + 94, Power::Stop), (day + 120, Power::Start)]
        );
        assert_eq!(c.loose, [day + 94, day + 120]);
        assert!(c.restarts.is_empty());
        // It was still on after its last save, and again before its user opened their data.
        let level = |at: &str, what: &str| {
            let mut data = serde_json::json!({"battery_level": 62});
            if !what.is_empty() {
                data[what] = "yes".into();
            }
            row("android.battery_levels", at, "62 %", data)
        };
        let (started, stopped) = ("phone_started", "phone_stopped");
        list = vec![level("00:01:40", ""), level("00:01:50", "")];
        insert(conn, three, &list).unwrap();
        assert!(chart(conn, three, "").unwrap().restarts.is_empty());
        // Its battery's history knows when it was started; the last is the one before, told twice.
        list = vec![
            level("00:01:45", started),
            level("00:09:00", started),
            level("00:09:20", started),
        ];
        insert(conn, three, &list).unwrap();
        let c = chart(conn, three, "").unwrap();
        assert_eq!(c.restarts, [day + 105, day + 540]);
        let (stop, start) = (Power::Stop, Power::Start);
        assert_eq!(
            c.power,
            [(day + 94, stop), (day + 105, start), (day + 540, start)]
        );
        assert_eq!(c.loose, [day + 94]);
        // And when it stopped: some seconds after that save, then once more, which its user, who
        // did not open their data in between, has no record of. Not the last time.
        list = vec![
            level("00:01:38", stopped),
            level("00:08:00", stopped),
            event("00:20:00", "device shutdown"),
            event("00:21:30", "device startup"),
            level("00:21:35", ""),
            level("00:21:40", started),
        ];
        insert(conn, three, &list).unwrap();
        let c = chart(conn, three, "").unwrap();
        assert_eq!(
            c.power,
            [
                (day + 98, stop),
                (day + 105, start),
                (day + 480, stop),
                (day + 540, start),
                (day + 1200, stop),
                (day + 1290, start)
            ]
        );
        assert_eq!(c.loose, [day + 1200, day + 1290]);
        assert_eq!(c.restarts, [day + 105, day + 540, day + 1295]);
    }

    #[test]
    fn the_phone_was_off_where_no_level_was_read() {
        let levels = [(100, 5), (200, 5), (300, 5), (400, 5)];
        let at = |power: &[(i64, Power)], started: &[i64]| restarts(&levels, power, started);
        use Power::{Either, Start, Stop};
        assert_eq!(
            at(&[(150, Start), (250, Either), (350, Stop)], &[]),
            [200, 400]
        );
        // At the second of a level: a stop comes after it, a start before.
        assert_eq!(at(&[(200, Stop), (300, Start)], &[]), [300]);
        assert!(at(&[(150, Stop), (250, Start)], &[]).is_empty());
        assert_eq!(at(&[(150, Stop), (250, Start)], &[300]), [300]);
        // Before the first level and after the last, nothing is drawn.
        assert!(at(&[(50, Start), (450, Stop)], &[10, 500]).is_empty());
    }

    /// The usage statistics only have bounds, the battery's history some seconds: of the two, the one
    /// that is nearer, for what it is. A charge whose clock was moved goes on until its last reading's
    /// own time.
    #[test]
    fn a_stop_and_a_start_keep_what_is_known_of_their_time() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "BOUNDS", &Default::default(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "H").unwrap();
        let new = NewSource {
            host_id,
            display_name: "phone.zip",
            backend_kind: "local_file",
            ..Default::default()
        };
        let source = add_source(conn, &new).unwrap();
        let row = |kind: &str, at: i64, data: serde_json::Value| NewArtifact {
            kind: format!("android.{kind}"),
            occurred: Some(format!("2026-01-02 00:00:{at:02}")),
            data: serde_json::from_value(data).unwrap(),
            ..Default::default()
        };
        let level = |at, mark: &str| {
            row(
                "battery_levels",
                at,
                serde_json::json!({ "battery_level": 50, mark: "yes" }),
            )
        };
        let event =
            |at, what: &str| row("app_events", at, serde_json::json!({ "event_type": what }));
        let list = [
            event(5, "device shutdown"),
            level(10, "phone_stopped"),
            // On then, or before: the history's first reading came later.
            event(30, "device startup"),
            level(35, "none"),
            level(40, "phone_started"),
            event(50, "device startup"),
            row(
                "charge_periods",
                40,
                serde_json::json!({ "seconds": 5, "clock_moved": 3600 }),
            ),
        ];
        insert(conn, source, &list).unwrap();
        let c = chart(conn, source, "").unwrap();
        let at = |at: i64| 1_767_312_000 + at;
        assert_eq!(c.power, [(at(10), Power::Stop), (at(30), Power::Start)]);
        assert_eq!((c.loose, c.restarts), (vec![at(30)], vec![at(35)]));
        assert_eq!(c.charges[0].seen, Some(at(40) + 3605));
    }

    /// Two phones in one folder added to the case are not one phone.
    #[test]
    fn each_phone_of_a_source_has_its_chart() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "PHONES", &Default::default(), None).unwrap();
        let conn = case.connection();
        let host_id = hosts::create_host(conn, "H").unwrap();
        let new = NewSource {
            host_id,
            display_name: "phones",
            backend_kind: "local_file",
            ..Default::default()
        };
        let source = add_source(conn, &new).unwrap();
        let level = |phone: &str, level: i64| {
            let path = format!("{phone}data/system/battery-history/1.bh");
            // Its path is its file's: the row has none.
            conn.execute(
                "INSERT INTO file_ref (source_id, path) VALUES (?1, ?2)",
                params![source, path],
            )
            .unwrap();
            NewArtifact {
                kind: "android.battery_levels".into(),
                occurred: Some("2026-01-02 00:00:00".into()),
                origin_file_id: Some(conn.last_insert_rowid()),
                origin_path: Some(path),
                data: serde_json::from_value(serde_json::json!({ "battery_level": level }))
                    .unwrap(),
                ..Default::default()
            }
        };
        insert(conn, source, &[level("/A/", 10), level("/A2/", 20)]).unwrap();
        for (folder, levels) in [
            ("/A/", vec![10]),
            ("/A2/", vec![20]),
            ("/", vec![10, 20]),
            ("", vec![10, 20]),
        ] {
            let c = chart(conn, source, folder).unwrap();
            assert_eq!(c.levels.iter().map(|l| l.1).collect::<Vec<_>>(), levels);
        }
    }
}
