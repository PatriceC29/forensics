//! What a Samsung keeps of its battery beside the system's history: its logs, and the record of its
//! Device Health Manager ([`events`]).
//!
//! The logs (`log/batterystats/newbatterystats<yyMMddHHmmss>`): when the system starts a new history,
//! what it prints of the one that ends. They go back weeks, where the system itself keeps two
//! histories.
//!
//! ```text
//! Battery History (0% used, 300 used of 512KB, 5 strings using 310):
//!                     0 (14) RESET:TIME: 2019-01-01-00-45-17
//!                     0 (2) 100 status=discharging health=good plug=none temp=253 volt=4209 …
//!              +8s289ms (12) SHUTDOWN
//! ```
//!
//! A line says what changed. Since Android 16 (`[Format: 2]`) it begins with its own time, month and
//! day: `12-23 17:26:01.250 100 status=…`. Both are the phone's local time.

use std::io::{BufRead, Read};
use std::sync::Arc;

use super::super::MAX_ROWS;
use super::{
    history, Mark, Plug, Reading, Run, Runs, Told, AHEAD, BY_ZONE, EARLIEST, LATEST, MAX_FILE,
    UNKNOWN_ZONE,
};
use crate::case::timeline::zones::Zone;
use crate::datasource::reader::SourceReader;
use crate::datasource::DataSource;
use crate::dates;
use crate::sqlite::rows::{each_row, int};
use crate::sqlite::Database;

/// Lines before the history at most, and characters of a line read.
const MAX_HEAD: usize = 200;
const MAX_LINE: u64 = 64 << 10;
const TOO_LONG: &str = "log of the battery's history too long";

/// `BATTERY_EVENT_HISTORY` of `sec_batterystats_history`, a week or so: at each change what the phone is
/// plugged into (2), then its level (1), by the phone's clock.
pub(super) fn events(db: &Database, file: &Arc<str>) -> Vec<Run> {
    let mut out = Runs::default();
    let mut plug = None;
    each_row(db, "BATTERY_EVENT_HISTORY", None, MAX_ROWS, &mut |r| {
        let get = |column| int(&r, column);
        let (Some(at), Some(value)) = (get("update_time"), get("event_value")) else {
            return;
        };
        match get("event_type") {
            Some(1) => out.dated(Reading {
                at,
                level: value,
                plug: plug.filter(|(then, _)| *then == at).map(|(_, plug)| plug),
                file: file.clone(),
                ..Default::default()
            }),
            Some(2) => {
                let kind = u32::try_from(value).ok();
                plug = kind.and_then(history::plugged).map(|plug| (at, plug));
            }
            // What writes it starts, minutes after the phone: what came before is not known.
            Some(4) => out.cut(),
            _ => {}
        }
    });
    out.finish().runs
}

/// `+1d2h03m04s005ms` in milliseconds; `None` too beyond what a phone can count.
fn elapsed(text: &str) -> Option<i64> {
    let (sign, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    let mut total = 0i64;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let count: i64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let letters = rest
            .find(|c: char| !c.is_ascii_lowercase())
            .unwrap_or(rest.len());
        let unit = match &rest[..letters] {
            "d" => 86_400_000,
            "h" => 3_600_000,
            "m" => 60_000,
            "s" => 1_000,
            "ms" => 1,
            "" if count == 0 => 0,
            _ => return None,
        };
        rest = &rest[letters..];
        total = total.checked_add(count.checked_mul(unit)?)?;
    }
    (total < LATEST).then_some(sign * total)
}

/// `2025-12-05-14-10-04`, with milliseconds after it or not, as if it were UTC.
fn clock(text: &str) -> Option<i64> {
    let mut parts = text.trim().split('-').map(|p| p.parse::<u32>().ok());
    let mut next = || parts.next().flatten().map(i64::from);
    let at = dates::seconds((next()?, next()?, next()?), (next()?, next()?, next()?))?;
    let ms = next().unwrap_or(0);
    (ms < 1000).then_some(at * 1000 + ms)
}

/// `12-23 17:26:01.250`, in the year that puts it nearest `near`.
fn stamp(day: &str, time: &str, near: i64) -> Option<i64> {
    let (year, ..) = dates::civil(near.div_euclid(1000 * dates::DAY));
    let at = |year: i64| {
        let at = dates::read(&format!("{year:04}-{day} {time}"))?.at;
        Some(at.ts * 1000 + i64::from(at.ns / 1_000_000))
    };
    let years = [year - 1, year, year + 1].into_iter().filter_map(at);
    years.min_by_key(|at| (at - near).abs())
}

/// What a log tells; `zone`: what its times are in.
pub(super) fn told(
    source: Arc<dyn DataSource>,
    file: &Arc<str>,
    zone: impl FnOnce() -> Option<Zone>,
) -> Result<Told, String> {
    let mut lines = SourceReader::new(source).take(MAX_FILE);
    let mut line = Vec::new();
    // False at the end, or where it cannot be read.
    let mut next = |line: &mut Vec<u8>| {
        line.clear();
        let read = (&mut lines).take(MAX_LINE).read_until(b'\n', line);
        read.is_ok_and(|n| n > 0)
    };
    let mut head = 0;
    let dated = loop {
        if head == MAX_HEAD || !next(&mut line) {
            return Ok(Told::default());
        }
        if let Some(rest) = line.strip_prefix(b"Battery History") {
            // The first way to write it has no number.
            break match rest.strip_prefix(b" [Format: ") {
                None => false,
                Some(rest) if rest.starts_with(b"2]") => true,
                Some(_) => return Err("log of the battery's history: format not known".into()),
            };
        }
        head += 1;
    };
    let mut zone = Some(zone);
    let mut here: Option<Zone> = None;
    // The milliseconds since 1970 of a local time, that of the line before known.
    let utc = |zone: &Zone, local: i64, before: i64| {
        let after = (before - AHEAD).div_euclid(1000);
        super::utc(zone, local.div_euclid(1000), after) * 1000 + local.rem_euclid(1000)
    };
    let mut before = 0;
    let mut out = Runs::default();
    // What the clock said when the log's own time was zero; for a dated one, the last time read.
    let mut origin: Option<i64> = None;
    // The last such time that was known.
    let mut known: Option<i64> = None;
    // The same as the log says it, in its local time, and what the clock was then.
    let mut local_origin: Option<(i64, i64)> = None;
    let (mut level, mut status, mut plug, mut temperature) = (None, 0, None, None);
    while next(&mut line) && line.starts_with(b" ") {
        let text = String::from_utf8_lossy(&line);
        // What a name in quotes holds is no state.
        let mut words = text
            .split('"')
            .next()
            .unwrap_or("")
            .split_ascii_whitespace();
        let Some(mut word) = words.next() else { break };
        let time = if dated && word.len() == 5 && word.as_bytes()[2] == b'-' {
            let time = words.next().unwrap_or("");
            let at = origin.and_then(|near| stamp(word, time, near));
            word = words.next().unwrap_or("");
            at
        } else {
            let time = elapsed(word);
            word = words.next().unwrap_or("");
            if word.starts_with('(') {
                word = words.next().unwrap_or("");
            }
            time
        };
        if word == "START" {
            (origin, known, level, status, plug) = (None, None, None, 0, None);
            local_origin = None;
            out.start();
        } else if word.ends_with("TIME:") {
            let Some(local) = words.next().and_then(clock) else {
                return Err("log of the battery's history: a time cannot be read".into());
            };
            if here.is_none() {
                here = zone.take().and_then(|zone| zone());
            }
            let zone = here.as_ref().ok_or(UNKNOWN_ZONE)?;
            let now = utc(zone, local, before);
            let since = if dated { 0 } else { time.unwrap_or(0) };
            let is = now - since;
            // A dated log has no other clock: how far this one moved is not told.
            if !dated {
                // Written in another zone, its hour may change where ours does not, or the reverse.
                let same = local_origin.filter(|(was, _)| (local - since - was).abs() < AHEAD);
                let is = same.map_or(is, |(_, is)| is);
                local_origin = Some((local - since, is));
                out.mark(Mark::Clock {
                    up: since,
                    now: is + since,
                    set: word == "TIME:",
                });
            }
            origin = (now >= EARLIEST).then_some(if dated { local } else { is });
            if origin.is_some() {
                // Less than a second, it was not moved: this time has no milliseconds.
                let moved = known.filter(|was| (is - was).abs() >= 1_000);
                out.moved += moved.map_or(0, |was| is - was);
                known = Some(is).filter(|_| !dated);
                before = now;
                out.clock(now + 999, since + 999).ok_or(TOO_LONG)?;
            }
        } else if let Ok(l) = word.parse::<i64>() {
            if word.len() == 3 && (0..=100).contains(&l) {
                level = Some(l);
            }
            for word in words {
                match word.split_once('=') {
                    Some(("status", "full")) => status = 5,
                    Some(("status", "unknown")) => status = 1,
                    Some(("status", _)) => status = 2,
                    Some(("plug", kind)) => {
                        plug = Some(match kind {
                            "none" => Plug::Out,
                            "ac" => Plug::Ac,
                            "usb" => Plug::Usb,
                            "wireless" => Plug::Wireless,
                            "dock" => Plug::Dock,
                            _ => Plug::Unknown,
                        })
                    }
                    Some(("temp", t)) => temperature = t.parse().ok(),
                    _ => {}
                }
            }
        }
        if let (false, Some(time)) = (dated, time) {
            out.up = time;
        }
        let (Some(level), 1.., Some(time)) = (level, status, time) else {
            continue;
        };
        let at = match (origin, &here) {
            (Some(_), Some(zone)) if dated => {
                origin = Some(time);
                utc(zone, time, before)
            }
            (origin, _) => origin.unwrap_or(0) + time,
        };
        let reading = Reading {
            at,
            level,
            plug,
            stopped: word == "SHUTDOWN",
            full: status == 5,
            temperature,
            dated_by: Some(BY_ZONE),
            file: file.clone(),
            ..Default::default()
        };
        let taken = if origin.is_some() {
            before = at;
            out.push(reading)
        } else {
            out.hold(reading)
        };
        taken.ok_or(TOO_LONG)?;
    }
    Ok(out.finish())
}
