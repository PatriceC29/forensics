//! What a Huawei phone keeps of its battery beside the system's history (seen on EMUI 12):
//! - `log/dubai/dubai.db`: a reading every ten seconds, since the phone was started;
//! - `charge_monitor/chargeReport-<product>-<date>`, on a partition of its own (`splash2`): what a
//!   charge was, written as it ends;
//! - `smart_charge/base/power.db`, the Phone Manager's: 120 charges, which may be old ones;
//! - `smartpowerprovider.db`, its other one: a level every half-hour, for each user.
//!
//! Its text logs (`charge_logs`) say no more: some hours of charging, which the history has.

use std::sync::Arc;

use serde_json::Value as Json;

use super::super::MAX_ROWS;
use super::{
    history, in_order, utc, Plug, Reading, Run, Runs, BY_ZONE, MAX_READINGS, UNKNOWN_ZONE,
};
use crate::case::timeline::zones::Zone;
use crate::job::left_out;
use crate::sqlite::rows::{each_row, int, text};
use crate::sqlite::Database;

/// Seconds within which a row says it was written when the phone was unplugged.
const AT_ONCE: i64 = 2;
/// Offsets from UTC are multiples of it.
const QUARTER: i64 = 900;

/// `raw_battery_state`, a row every ten seconds, most of them written twice; the level it says may be
/// that old.
pub(super) fn readings(db: &Database, file: &Arc<str>) -> Vec<Run> {
    let mut out = Runs::default();
    each_row(db, "raw_battery_state", None, MAX_ROWS, &mut |r| {
        let get = |column| int(&r, column);
        let (Some(at), Some(level)) = (get("timestamp"), get("level")) else {
            return;
        };
        let charger = get("charger").and_then(|kind| u32::try_from(kind).ok());
        out.dated(Reading {
            at,
            level,
            plug: charger.and_then(history::plugged),
            temperature: get("temperature"),
            file: file.clone(),
            ..Default::default()
        });
    });
    out.finish().runs
}

/// `batterystatisticslevel`: `date` is the half-hour in which the level was read. Whether it was
/// charging lags behind: that is left out.
pub(super) fn half_hours(db: &Database, file: &Arc<str>) -> Run {
    let mut run = Run::default();
    each_row(db, "batterystatisticslevel", None, MAX_READINGS, &mut |r| {
        if let (Some(at), Some(level)) = (int(&r, "date"), int(&r, "level")) {
            run.readings.push(Reading {
                at,
                level,
                file: file.clone(),
                ..Default::default()
            });
        }
    });
    in_order(run)
}

/// `tbl_charge_info_list`: its times are local, but for `timestamp`, when the row was written, as the
/// phone was unplugged: the two say how far from UTC the phone was then.
pub(super) fn charges(db: &Database, file: &Arc<str>, zone: Option<&Zone>) -> Run {
    let mut run = Run::default();
    let mut undated = 0;
    each_row(
        db,
        "tbl_charge_info_list",
        None,
        MAX_READINGS / 2,
        &mut |r| {
            let time = |column| text(&r, column).and_then(|text| local(&text));
            let (start, Some(end)) = (time("chint"), time("choutt")) else {
                return;
            };
            let ahead = time("timestamp").and_then(|utc| {
                let ahead = (end - utc + QUARTER / 2).div_euclid(QUARTER) * QUARTER;
                ((end - utc - ahead).abs() <= AT_ONCE).then_some(ahead)
            });
            // The zone set now, if it gives that end too, knows of a change of time since the start.
            let zone = zone.filter(|z| {
                let ends = [z.of_local(end).0, z.of_local_again(end)];
                ahead.is_none_or(|ahead| ends.contains(&(end - ahead)))
            });
            let start = start.and_then(|start| match zone {
                Some(zone) => Some(zone.of_local(start).0),
                None => ahead.map(|ahead| start - ahead),
            });
            let end = match (ahead, zone) {
                (Some(ahead), _) => end - ahead,
                (None, Some(zone)) => utc(zone, end, start.unwrap_or(end)),
                (None, None) => return undated += 1,
            };
            let start = start.zip(int(&r, "suisoc"));
            let end = Some(end).zip(int(&r, "euisoc"));
            let by = ahead.is_none().then_some(BY_ZONE);
            let readings = ends(start, end, int(&r, "chtp"), by, file);
            run.readings.extend(readings);
        },
    );
    if undated > 0 {
        left_out(format!("{undated} charges: {UNKNOWN_ZONE}"));
    }
    in_order(run)
}

/// A `chargeReport`, in JSON; its times are local.
pub(super) fn report(bytes: &[u8], file: &Arc<str>, zone: Option<&Zone>) -> Result<Run, String> {
    let report: Json = serde_json::from_slice(bytes).map_err(|e| format!("charge report: {e}"))?;
    let report = &report["bigdata"];
    let (Some(start), Some(end)) = (
        report["CHINT"].as_str().and_then(local),
        report["CHOUTT"].as_str().and_then(local),
    ) else {
        return Err("charge report: when it began and ended is not found".into());
    };
    let zone = zone.ok_or(UNKNOWN_ZONE)?;
    let start = zone.of_local(start).0;
    let end = utc(zone, end, start);
    let level = |of: &str| report[of].as_i64();
    let (start, end) = (
        Some(start).zip(level("SUISOC")),
        Some(end).zip(level("EUISOC")),
    );
    let readings = ends(start, end, level("CHTP"), Some(BY_ZONE), file).collect();
    Ok(in_order(Run {
        readings,
        ..Default::default()
    }))
}

/// `2026-03-01 07:00:00` in seconds, as if it were UTC.
fn local(text: &str) -> Option<i64> {
    crate::dates::secs_of(text)
}

/// The two readings of a charge: when, in seconds, and at what level it was plugged in, unplugged.
fn ends<'a>(
    start: Option<(i64, i64)>,
    end: Option<(i64, i64)>,
    charger: Option<i64>,
    dated_by: Option<&'static str>,
    file: &'a Arc<str>,
) -> impl Iterator<Item = Reading> + 'a {
    // `huawei_usb_charger_type`, in the kernels Huawei publishes: a computer's port (0, 1), chargers
    // by their protocol. As its driver tells Android.
    let plug = match charger {
        Some(0 | 1) => Plug::Usb,
        Some(2..=4 | 8..=10) => Plug::Ac,
        Some(11) => Plug::Wireless,
        _ => Plug::Unknown,
    };
    let reading = move |((at, level), plug): ((i64, i64), Plug)| Reading {
        at: at * 1000,
        level,
        plug: Some(plug),
        began: plug != Plug::Out,
        dated_by,
        file: file.clone(),
        ..Default::default()
    };
    let start = start.map(|start| (start, plug));
    start
        .into_iter()
        .chain(end.map(|end| (end, Plug::Out)))
        .map(reading)
}
