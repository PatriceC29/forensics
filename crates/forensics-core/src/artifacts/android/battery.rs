//! The battery of an Android phone: its level, and when it was charged.
//!
//! Several stores tell it, each for its own time:
//! - the system's history (`system/battery-history`, `batterystats-checkin.bin`), to the
//!   millisecond, since the last full charge or the one before: see [`history`];
//! - Google's Device Health Services (`turbo.db`), about a month, on Pixels;
//! - Samsung's logs of the histories before (`log/batterystats/newbatterystats…`), and its own record
//!   of the last week (`sec_batterystats_history`): see [`samsung`];
//! - the Settings (`battery-usage-db-v…`), ten days or so, a reading an hour, since Android 14;
//! - Huawei's own, four of them: see [`huawei`].
//!
//! What several tell is one row, the better store's, in that order; where its record begins or stops
//! in the middle of a charge, the next one completes it.
//!
//! The history and Samsung's logs tell too when the phone's clock was changed: see [`clock`].

mod clock;
mod history;
mod huawei;
mod samsung;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::{millis, put, put_number, row, Input};
use crate::case::timeline::zones::Zone;
use crate::case::windows_artifacts::NewArtifact;
use crate::datasource::DataSource;
use crate::job::{check_cancelled, left_out, noting_left_out};
use crate::protobuf::{bytes_of, wire, Wire};
use crate::sqlite::rows::{each_row, int};
use crate::sqlite::Database;

/// Bytes of a file read at most, a database apart.
const MAX_FILE: u64 = 64 << 20;
const MAX_REPORT: u64 = 1 << 20;
/// Files of a store read at most (the system keeps 32 fragments, Samsung 40 logs).
const MAX_FILES: usize = 256;
/// Readings kept at most, of a file, then of all those beside it.
const MAX_READINGS: usize = 200_000;
/// Clock marks of a file kept at most: a phone notes some a day.
const MAX_MARKS: usize = 10_000;
/// Milliseconds within which two stores speak of the same moment: some keep whole seconds.
const NEAR: i64 = 2_000;
/// Two histories that follow each other this close are one.
const FOLLOWS: i64 = 3_000;
/// The system's history may run ahead of the phone's clock for some hours, by half a minute at most on
/// a Samsung: a step back by less than this is the end of that, not another period.
const AHEAD: i64 = 60_000;
/// Before this (2008), Android was not: a clock not set yet.
const EARLIEST: i64 = 1_199_145_600_000;
const LATEST: i64 = 4_102_444_800_000;
const UNKNOWN_ZONE: &str = "the phone's time zone is not known: this file is in its time";
/// How a reading was dated, when not by the phone's own clock.
const BY_ZONE: &str = "local time, in the phone's time zone";
const BY_NEXT_CLOCK: &str = "the clock, once it was set";

/// When a local time was, in seconds: the first of the two where that hour came twice, unless it has
/// to be later.
fn utc(zone: &Zone, local: i64, after: i64) -> i64 {
    let at = zone.of_local(local).0;
    if at < after {
        zone.of_local_again(local)
    } else {
        at
    }
}

/// Where a reading comes from, the best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Store {
    History,
    Turbo,
    Dubai,
    Log,
    Events,
    Settings,
    Report,
    Charges,
    HalfHours,
}

impl Store {
    const ALL: [Store; 9] = [
        Store::History,
        Store::Turbo,
        Store::Dubai,
        Store::Log,
        Store::Events,
        Store::Settings,
        Store::Report,
        Store::Charges,
        Store::HalfHours,
    ];

    fn name(self) -> &'static str {
        match self {
            Store::History => "batterystats",
            Store::Turbo => "turbo.db",
            Store::Dubai => "dubai.db",
            Store::Log => "newbatterystats",
            Store::Events => "sec_batterystats_history",
            Store::Settings => "battery-usage-db",
            Store::Report => "chargeReport",
            Store::Charges => "power.db",
            Store::HalfHours => "smartpowerprovider.db",
        }
    }

    /// Between which times what a reading says was so.
    fn around(self, at: i64) -> (i64, i64) {
        match self {
            // One record: the logs are the history, in whole seconds.
            Store::History | Store::Log => (at - NEAR, at + NEAR),
            // The level is asked for every ten seconds.
            Store::Dubai => (at - NEAR - 10_000, at + AHEAD),
            // The time is that of the half-hour, which begins.
            Store::HalfHours => (at - NEAR, at + 30 * 60_000),
            _ => (at - NEAR, at + AHEAD),
        }
    }

    /// The store a file belongs to, and where its partition's root stops in the path (`lower`: in
    /// lower case, with `/`).
    fn of(lower: &str) -> Option<(Store, usize)> {
        let (_, name) = lower.rsplit_once('/')?;
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        // An application's folder: `data/<package>/`, `user/<n>/<package>/`, `user_de/<n>/<package>/`.
        let app = |package: &str| {
            let at = lower.rfind(package)?;
            let above = &lower[..at];
            let user = ["/user/", "/user_de/"].iter().find_map(|folder| {
                let (root, user) = above.rsplit_once(folder)?;
                digits(user).then_some(root.len())
            });
            user.or_else(|| above.strip_suffix("/data").map(str::len))
        };
        if let Some(at) = lower.rfind("/system/battery-history/") {
            let stem = name.strip_suffix(".bin").or(name.strip_suffix(".bh"))?;
            return digits(stem).then_some((Store::History, at));
        }
        match name {
            "batterystats.bin" | "batterystats-checkin.bin" => {
                let (root, _) = lower.rsplit_once("/system/")?;
                (lower.len() == root.len() + "/system/".len() + name.len())
                    .then_some((Store::History, root.len()))
            }
            "turbo.db" => {
                app("/com.google.android.apps.turbo/databases/").map(|root| (Store::Turbo, root))
            }
            "sec_batterystats_history" => {
                app("/com.sec.android.sdhms/databases/").map(|root| (Store::Events, root))
            }
            "dubai.db" => {
                let root = lower.strip_suffix("/log/dubai/dubai.db")?;
                Some((Store::Dubai, root.len()))
            }
            "power.db" => app("/com.huawei.systemmanager/files/smart_charge/")
                .map(|root| (Store::Charges, root)),
            "smartpowerprovider.db" => {
                app("/com.huawei.systemmanager/databases/").map(|root| (Store::HalfHours, root))
            }
            _ if name.starts_with("chargereport-") => {
                let above = lower.strip_suffix(name)?.strip_suffix("/charge_monitor/")?;
                let root = above.strip_suffix("/vendor/log").unwrap_or(above);
                Some((Store::Report, root.len()))
            }
            _ if name.strip_prefix("battery-usage-db-v").is_some_and(digits) => {
                app("/com.android.settings/databases/").map(|root| (Store::Settings, root))
            }
            _ if name.strip_prefix("newbatterystats").is_some_and(digits) => {
                let root = lower.rfind("/log/batterystats/")?;
                Some((Store::Log, root))
            }
            _ => None,
        }
    }

    /// The files of the store in a phone, `own` among them: so many `before` it and `after`, or the
    /// last ones.
    fn files(self, phone: &Phone, before: usize, after: usize) -> Vec<Arc<str>> {
        let root = &phone.root;
        let mut out: Vec<String> = Vec::new();
        let folder = |path: String, out: &mut Vec<String>| {
            let mut names = phone.names(&path);
            // Fragments and logs are numbered in the order of time.
            names.sort_by_key(|n| (n.len(), n.clone()));
            out.extend(names.into_iter().map(|n| format!("{path}{n}")));
        };
        match self {
            Store::History => {
                // The previous cycle, then this one; what Samsung is about to put away.
                out.push(format!("{root}/system/batterystats-checkin.bin"));
                out.push(format!("{root}/system/batterystats.bin"));
                let history = format!("{root}/system/battery-history/");
                folder(history.clone(), &mut out);
                for session in phone.names(&format!("{history}temporary/")) {
                    folder(format!("{history}temporary/{session}/"), &mut out);
                }
            }
            Store::Log => folder(format!("{root}/log/batterystats/"), &mut out),
            Store::Turbo | Store::Events => {
                let db = match self {
                    Store::Turbo => "com.google.android.apps.turbo/databases/turbo.db",
                    _ => "com.sec.android.sdhms/databases/sec_batterystats_history",
                };
                out.push(format!("{root}/data/{db}"));
                let users = phone.names(&format!("{root}/user/"));
                out.extend(users.iter().map(|n| format!("{root}/user/{n}/{db}")));
            }
            Store::Settings => {
                for user in phone.names(&format!("{root}/user_de/")) {
                    let apps = format!("{root}/user_de/{user}");
                    folder(format!("{apps}/com.android.settings/databases/"), &mut out);
                }
            }
            Store::Dubai => out.push(format!("{root}/log/dubai/dubai.db")),
            Store::Report => {
                folder(format!("{root}/vendor/log/charge_monitor/"), &mut out);
                if let Some(above) = root.strip_suffix("/data") {
                    folder(format!("{above}/splash2/charge_monitor/"), &mut out);
                }
            }
            Store::Charges | Store::HalfHours => {
                let db = match self {
                    Store::Charges => "files/smart_charge/base/power.db",
                    _ => "databases/smartpowerprovider.db",
                };
                let users = phone.names(&format!("{root}/user_de/"));
                let of = |n| format!("{root}/user_de/{n}/com.huawei.systemmanager/{db}");
                out.extend(users.iter().map(of));
            }
        }
        if !out.iter().any(|path| path == phone.own) {
            out.push(phone.own.into());
        }
        out.retain(|path| Store::of(&path.to_ascii_lowercase()).is_some_and(|(s, _)| s == self));
        let own = out.iter().position(|path| path == phone.own);
        let own = own.unwrap_or(out.len());
        out.truncate(own + after + 1);
        out.drain(..own.saturating_sub(before));
        out.into_iter().map(Arc::from).collect()
    }
}

pub(super) fn is_battery_file(lower: &str) -> bool {
    Store::of(lower).is_some()
}

/// The phone a file is one of.
struct Phone<'a> {
    input: &'a Input<'a>,
    /// The file being read, and where the data partition is.
    own: &'a str,
    root: String,
}

impl Phone<'_> {
    /// What a folder (its path ends with `/`) holds.
    fn names(&self, folder: &str) -> Vec<String> {
        let list = (self.input.sibling)(folder)
            .and_then(|list| list.read_range(0..list.len().min(1 << 20)).ok())
            .unwrap_or_default();
        let list = String::from_utf8_lossy(&list);
        list.lines().map(String::from).collect()
    }

    fn open(&self, path: &str) -> Option<Arc<dyn DataSource>> {
        if path == self.own {
            Some(self.input.source.clone())
        } else {
            (self.input.sibling)(path)
        }
    }

    /// The zone the phone was set to: Samsung's logs, Huawei's reports are in its local time.
    fn zone(&self) -> Option<Zone> {
        let source = self.open(&format!("{}/property/persistent_properties", self.root))?;
        let bytes = source.read_range(0..source.len().min(4 << 20)).ok()?;
        wire(&bytes)?.iter().find_map(|(_, property)| {
            let Wire::Bytes(property) = property else {
                return None;
            };
            let property = wire(property)?;
            if bytes_of(&property, 1)? != b"persist.sys.timezone" {
                return None;
            }
            // No name is UTC for `Zone`: one that cannot be read is not known.
            Zone::new(Some(std::str::from_utf8(bytes_of(&property, 2)?).ok()?))
        })
    }

    /// What one file tells; `Err`: what kept it from being read.
    fn told(&self, store: Store, path: &Arc<str>) -> Result<Told, String> {
        let source = self.open(path).ok_or("not there")?;
        match store {
            Store::History => {
                let len = source.len();
                if len > MAX_FILE {
                    return Err("battery history too large".into());
                }
                // The phone has just begun it: what it will hold is in memory.
                if len == 0 {
                    return Ok(Told::default());
                }
                let bytes = source.read_range(0..len).map_err(|e| e.to_string())?;
                history::told(&bytes, path)
            }
            Store::Log => samsung::told(source, path, || self.zone()),
            Store::Report => {
                let bytes = source.read_range(0..source.len().min(MAX_REPORT));
                let bytes = bytes.map_err(|e| e.to_string())?;
                Ok(vec![huawei::report(&bytes, path, self.zone().as_ref())?].into())
            }
            _ => {
                let wal = (self.input.sibling)(&format!("{path}-wal"));
                let db = Database::open(source, wal).map_err(|e| e.to_string())?;
                let runs = match store {
                    Store::Dubai => huawei::readings(&db, path),
                    Store::Events => samsung::events(&db, path),
                    Store::Turbo => vec![turbo(&db, path)],
                    Store::Charges => vec![huawei::charges(&db, path, self.zone().as_ref())],
                    Store::HalfHours => vec![huawei::half_hours(&db, path)],
                    _ => vec![settings(&db, path)],
                };
                Ok(runs.into())
            }
        }
    }
}

/// What the phone was plugged into (`BatteryManager.BATTERY_PLUGGED_…`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plug {
    Out,
    Ac,
    Usb,
    Wireless,
    Dock,
    /// Plugged in, into what is not said.
    Unknown,
}

impl Plug {
    fn supply(self) -> &'static str {
        match self {
            Plug::Ac => "AC charger",
            Plug::Usb => "USB port",
            Plug::Wireless => "wireless charger",
            Plug::Dock => "dock",
            Plug::Unknown | Plug::Out => "unknown power supply",
        }
    }
}

/// What a store says of the battery at a moment (milliseconds since 1970).
#[derive(Debug, Default, Clone, PartialEq)]
struct Reading {
    at: i64,
    level: i64,
    /// `None`: not said.
    plug: Option<Plug>,
    /// It was plugged in at that very moment.
    began: bool,
    /// The first since the phone was started.
    started: bool,
    /// The phone was being stopped.
    stopped: bool,
    full: bool,
    /// Tenths of a degree Celsius.
    temperature: Option<i64>,
    /// How far the clock was moved since the reading before, in milliseconds.
    moved: i64,
    dated_by: Option<&'static str>,
    file: Arc<str>,
}

impl Reading {
    /// Whether it says nothing the one before did not, their temperature apart.
    fn repeats(&self, before: &Reading) -> bool {
        !self.stopped
            && (self.level, self.plug, self.full) == (before.level, before.plug, before.full)
    }

    fn row(&self, store: Store) -> NewArtifact {
        let mut a = row("android.battery_levels");
        a.occurred = millis(self.at);
        a.title = Some(format!("{} %", self.level));
        put(&mut a, "time", millis(self.at));
        put_number(&mut a, "battery_level", Some(self.level));
        put(&mut a, "fully_charged", self.full.then(|| "yes".into()));
        let plug = self.plug.filter(|p| *p != Plug::Out);
        put(&mut a, "power_supply", plug.map(|p| p.supply().into()));
        if let Some(t) = self.temperature {
            a.data
                .insert("temperature".into(), (t as f64 / 10.0).into());
        }
        put(&mut a, "phone_started", self.started.then(|| "yes".into()));
        put(&mut a, "phone_stopped", self.stopped.then(|| "yes".into()));
        put(&mut a, "source", Some(store.name().into()));
        put(&mut a, "dated_by", self.dated_by.map(Into::into));
        a
    }
}

/// Readings in the order they were made, nothing missing between two of them.
#[derive(Debug, Default)]
struct Run {
    readings: Vec<Reading>,
    /// It goes on from the run before, a fragment of the same history.
    follows: bool,
    /// It goes on from none, however near: the phone went off before it, its clock was put back.
    apart: bool,
}

/// What a history notes of the phone's clock (milliseconds).
#[derive(Debug, Clone, Copy, PartialEq)]
enum Mark {
    /// The phone is started: its clock is not known until the next one.
    Start,
    /// The clock says `now` when the one that never stops is at `up`. `set`: noted because it was
    /// set, not as a file begins.
    Clock { up: i64, now: i64, set: bool },
    /// The last record before a start, or the end.
    Last(i64),
}

/// What a file tells: its readings, and its clock.
#[derive(Debug, Default)]
struct Told {
    runs: Vec<Run>,
    marks: Vec<Mark>,
}

impl From<Vec<Run>> for Told {
    fn from(runs: Vec<Run>) -> Self {
        let marks = Vec::new();
        Told { runs, marks }
    }
}

/// `battery_event`: a row when the level, or what the phone is plugged into, changes.
fn turbo(db: &Database, path: &Arc<str>) -> Run {
    let mut run = Run::default();
    let key = Some("timestamp_millis");
    each_row(db, "battery_event", key, MAX_READINGS, &mut |r| {
        let get = |column| int(&r, column);
        let (Some(at), Some(level)) = (get("timestamp_millis"), get("battery_level")) else {
            return;
        };
        run.readings.push(Reading {
            at,
            level,
            plug: get("charge_type").map(|kind| match kind {
                0 => Plug::Out,
                1 => Plug::Ac,
                2 => Plug::Usb,
                3 => Plug::Wireless,
                5 => Plug::Dock,
                _ => Plug::Unknown,
            }),
            file: path.clone(),
            ..Default::default()
        });
    });
    in_order(run)
}

/// `BatteryEventEntity`: the phone plugged in (1), unplugged (2), full (3), and each hour (4).
fn settings(db: &Database, path: &Arc<str>) -> Run {
    let mut run = Run::default();
    each_row(db, "BatteryEventEntity", None, MAX_READINGS, &mut |r| {
        let get = |column| int(&r, column);
        let (Some(at), Some(level)) = (get("timestamp"), get("batteryLevel")) else {
            return;
        };
        let kind = get("batteryEventType");
        run.readings.push(Reading {
            at,
            level,
            plug: match kind {
                Some(1) => Some(Plug::Unknown),
                Some(2) => Some(Plug::Out),
                _ => None,
            },
            began: kind == Some(1),
            full: kind == Some(3),
            file: path.clone(),
            ..Default::default()
        });
    });
    in_order(run)
}

/// The readings of a file in the order they were made, only what changes kept, and the last before
/// each cut.
#[derive(Default)]
struct Runs {
    done: Vec<Run>,
    run: Run,
    last: Option<Reading>,
    started: bool,
    kept: usize,
    /// How far the clock was moved since the last reading kept.
    moved: i64,
    /// Readings made before the clock was set, their time (`at`) that of the one that never stops.
    held: Vec<Reading>,
    /// Those never dated, and those over the limit.
    undated: usize,
    over: usize,
    marks: Vec<Mark>,
    /// Where the clock that never stops is.
    up: i64,
}

impl Runs {
    /// The phone is started.
    fn start(&mut self) {
        self.cut();
        self.started = true;
        self.mark(Mark::Last(self.up));
        self.mark(Mark::Start);
    }

    fn mark(&mut self, mark: Mark) {
        if self.marks.len() < MAX_MARKS {
            self.marks.push(mark);
        }
    }

    /// The next reading does not follow: the phone went off, its clock was put back.
    fn cut(&mut self) {
        let kept = self.run.readings.last().map_or(0, |r| r.at);
        // It is there for its time: not when that is the same second.
        let last = self.last.take().filter(|r| r.at - r.moved - kept >= 1_000);
        self.run.readings.extend(last);
        self.moved = 0;
        self.undated += std::mem::take(&mut self.held).len();
        let next = Run {
            apart: true,
            ..Default::default()
        };
        let run = std::mem::replace(&mut self.run, next);
        if !run.readings.is_empty() {
            self.done.push(run);
        }
    }

    /// The clock says `now` when the one that never stops is at `up`: what was read before it was
    /// set is dated. `None`: too many.
    fn clock(&mut self, now: i64, up: i64) -> Option<()> {
        let held = std::mem::take(&mut self.held);
        let next = held.first().map_or(now, |r| r.at + (now - up));
        let before = self.last.as_ref().or(self.run.readings.last());
        // Well before what was read already.
        if before.is_some_and(|r| next + AHEAD < r.at) {
            self.cut();
        }
        for mut r in held {
            (r.at, r.dated_by) = (r.at + (now - up), Some(BY_NEXT_CLOCK));
            self.push(r)?;
        }
        Some(())
    }

    /// A reading made while the clock is not set. `None`: too many.
    fn hold(&mut self, r: Reading) -> Option<()> {
        self.held.push(r);
        (self.held.len() <= MAX_READINGS).then_some(())
    }

    /// A reading that says itself when it was made.
    fn dated(&mut self, r: Reading) {
        if !(0..=100).contains(&r.level) {
            return;
        }
        if !(EARLIEST..LATEST).contains(&r.at) {
            self.undated += 1;
        } else if self.kept == MAX_READINGS {
            self.over += 1;
        } else {
            self.clock(r.at, r.at);
            self.push(r);
        }
    }

    /// `None`: too many.
    fn push(&mut self, mut r: Reading) -> Option<()> {
        r.started = std::mem::take(&mut self.started);
        r.moved = self.moved;
        if self.run.readings.last().is_some_and(|k| r.repeats(k)) {
            self.last = Some(r);
            return Some(());
        }
        (self.last, self.moved) = (None, 0);
        self.run.readings.push(r);
        self.kept += 1;
        (self.kept <= MAX_READINGS).then_some(())
    }

    fn finish(mut self) -> Told {
        self.cut();
        self.mark(Mark::Last(self.up));
        say_undated(self.undated);
        if self.over > 0 {
            left_out(format!("only its first {MAX_READINGS} readings were kept"));
        }
        if self.marks.len() == MAX_MARKS {
            left_out(format!("only its first {MAX_MARKS} clock marks were kept"));
        }
        Told {
            runs: self.done,
            marks: self.marks,
        }
    }
}

fn say_undated(readings: usize) {
    if readings > 0 {
        left_out(format!(
            "{readings} readings made while the phone's clock was not set"
        ));
    }
}

fn in_order(mut run: Run) -> Run {
    run.readings.retain(|r| (0..=100).contains(&r.level));
    let all = run.readings.len();
    run.readings.retain(|r| (EARLIEST..LATEST).contains(&r.at));
    say_undated(all - run.readings.len());
    run.readings.sort_by_key(|r| r.at);
    // An hourly reading made twice, or beside an event, says nothing more.
    let nothing = |r: &Reading| r.plug.is_none() && !r.full;
    run.readings
        .dedup_by(|b, a| (b.at, b.level) == (a.at, a.level) && nothing(b));
    run
}

/// Runs that go on from one another made one: the fragments of a history, two histories without a
/// gap. One that begins well before the other ends does not: the clock was put back, or it is a copy.
fn joined(runs: impl Iterator<Item = Run>) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    for mut run in runs {
        let Some(first) = run.readings.first() else {
            continue;
        };
        let ends = |run: &Run| Some((run.readings.first()?.at, run.readings.last()?.at));
        let last = out.last().filter(|_| !run.apart);
        let goes_on = last.and_then(ends).is_some_and(|(start, end)| {
            let gap = first.at - end;
            // A copy begins where the other does.
            let back = if first.at > start { AHEAD } else { FOLLOWS };
            gap >= -back && (run.follows || gap <= FOLLOWS)
        });
        let Some(before) = out.last_mut().filter(|_| goes_on) else {
            out.push(run);
            continue;
        };
        // The last reading of a run may be there for its time only, the first of the next one too.
        let readings = &mut before.readings;
        if matches!(&readings[..], [.., a, b] if b.repeats(a)) {
            readings.pop();
        }
        if readings.last().is_some_and(|k| run.readings[0].repeats(k)) && run.readings.len() > 1 {
            run.readings.remove(0);
        }
        readings.append(&mut run.readings);
    }
    out
}

/// A time the phone was plugged in.
#[derive(Debug, Clone)]
struct Charge {
    /// Its bounds, with the level: `None` where the record begins, or stops, with the phone plugged in.
    start: Option<(i64, i64)>,
    end: Option<(i64, i64)>,
    /// When it was first and last seen plugged in.
    from: (i64, i64),
    to: (i64, i64),
    /// What it was plugged into, and for how long.
    plugs: Vec<(Plug, i64)>,
    /// How far the clock was moved while it lasted, in milliseconds.
    moved: i64,
    dated_by: Option<&'static str>,
    store: Store,
    /// The file its beginning is in.
    file: Arc<str>,
}

impl Charge {
    fn supply(&self) -> &'static str {
        // What it said for the longest: a charger is a USB port for a moment, until they agree.
        let longest = self.plugs.iter().max_by_key(|(_, ms)| *ms);
        longest.map_or(Plug::Unknown, |(plug, _)| *plug).supply()
    }

    /// Whether two stores tell of the same one: they share half of the shorter.
    fn is(&self, other: &Charge) -> bool {
        let shared = self.to.0.min(other.to.0) - self.from.0.max(other.from.0);
        let whole = |c: &Charge| c.start.is_some() && c.end.is_some();
        if shared < 0 && whole(self) && whole(other) {
            // One after the other: two, unless both their ends are only rounded.
            let near = |a: i64, b: i64| (a - b).abs() <= NEAR;
            return near(self.from.0, other.from.0) && near(self.to.0, other.to.0);
        }
        let shorter = (self.to.0 - self.from.0).min(other.to.0 - other.from.0);
        shared + NEAR >= 0 && 2 * (shared + NEAR) >= shorter
    }

    /// Its beginning, from one that tells of the same charge, where its own record has none. The same
    /// moment, it says itself, and better.
    fn begins(&mut self, other: &Charge) {
        if self.start.is_none() && other.from.0 <= self.from.0 + NEAR {
            self.from = self.from.min(other.from);
            self.start = other.start.map(|_| self.from);
            self.dated_by = self.dated_by.or(other.dated_by);
        }
    }

    fn ends(&mut self, other: &Charge) {
        if self.end.is_none() && other.to.0 + NEAR >= self.to.0 {
            self.to = self.to.max(other.to);
            self.end = other.end.map(|_| self.to);
            self.dated_by = self.dated_by.or(other.dated_by);
        }
    }

    fn row(&self) -> NewArtifact {
        let mut a = row("android.charge_periods");
        let (from, to) = (self.start.unwrap_or(self.from), self.end.unwrap_or(self.to));
        a.occurred = millis(from.0);
        a.title = Some(self.supply().into());
        put(&mut a, "start", self.start.and_then(|(at, _)| millis(at)));
        put(&mut a, "end", self.end.and_then(|(at, _)| millis(at)));
        let lasted = to.0 - from.0 - self.moved;
        put_number(&mut a, "seconds", Some((lasted + 500).max(0) / 1000));
        put_number(&mut a, "level_start", Some(from.1));
        put_number(&mut a, "level_end", Some(to.1));
        put(&mut a, "power_supply", Some(self.supply().into()));
        put(&mut a, "source", Some(self.store.name().into()));
        // Its duration is not what its ends say then.
        let moved = (self.moved + 500).div_euclid(1000);
        put_number(&mut a, "clock_moved", Some(moved).filter(|s| *s != 0));
        put(&mut a, "dated_by", self.dated_by.map(Into::into));
        a
    }
}

/// The charges of a run.
fn charges(run: &Run, store: Store) -> Vec<Charge> {
    let mut out = Vec::new();
    let mut open: Option<Charge> = None;
    let mut unplugged = false;
    for (i, r) in run.readings.iter().enumerate() {
        let here = (r.at, r.level);
        if r.began {
            // One still open was unplugged unseen.
            out.extend(open.take());
            unplugged = true;
        }
        if let Some(c) = &mut open {
            c.to = here;
            c.moved += r.moved;
            c.dated_by = c.dated_by.or(r.dated_by);
        }
        let plug = match r.plug {
            // Not said: as it was.
            None => continue,
            Some(Plug::Out) => {
                if let Some(mut c) = open.take() {
                    c.end = Some(here);
                    out.push(c);
                }
                unplugged = true;
                continue;
            }
            Some(plug) => plug,
        };
        let c = open.get_or_insert_with(|| Charge {
            start: unplugged.then_some(here),
            end: None,
            from: here,
            to: here,
            plugs: Vec::new(),
            moved: 0,
            dated_by: r.dated_by,
            store,
            file: r.file.clone(),
        });
        let next = run.readings.get(i + 1);
        let next = next.map_or(r.at, |next| next.at - next.moved);
        match c.plugs.iter_mut().find(|(p, _)| *p == plug) {
            Some((_, ms)) => *ms += next - r.at,
            None => c.plugs.push((plug, next - r.at)),
        }
    }
    out.extend(open);
    out
}

/// When which level was read already, and the file that says so.
type Read = BTreeMap<(i64, i64), Arc<str>>;

/// Adds what another store, less good, or a copy, tells of the charges (both in order).
fn add(all: &mut Vec<Charge>, more: Vec<Charge>, read: &Read) {
    let known = all.len();
    for c in more {
        // Those it touches: they hardly overlap one another.
        let end = all[..known].partition_point(|a| a.from.0 <= c.to.0 + NEAR);
        let over = all[..end].iter().rposition(|a| a.to.0 + NEAR < c.from.0);
        let mut same = (over.map_or(0, |i| i + 1)..end).filter(|i| all[*i].is(&c));
        let Some(first) = same.next() else {
            all.push(c);
            continue;
        };
        let last = same.next_back().unwrap_or(first);
        all[first].begins(&c);
        all[last].ends(&c);
        // One for it, several for a better store: the phone was off between them. Each lasted until
        // the last reading before the next, at least: not one of the next's own record, whose clock
        // was put back.
        for i in first..last {
            let (seen, next) = (all[i].to, &all[i + 1]);
            if all[i].end.is_none() && seen < next.from {
                let mut before = read.range(seen..next.from);
                let last = before.rfind(|(_, file)| **file != next.file);
                all[i].to = last.map_or(seen, |(last, _)| *last);
            }
        }
    }
    all.sort_by_key(|c| c.from.0);
}

/// The levels, the charges and the changes of the clock that one file tells.
pub(super) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let own = input.path.replace('\\', "/");
    let (store, root) =
        Store::of(&own.to_ascii_lowercase()).ok_or("not a file of the battery's")?;
    let root = &own[..root];
    // Huawei's `splash2` is mounted beside it.
    let beside = root.strip_suffix("/splash2");
    let phone = Phone {
        input,
        own: &own,
        root: beside.map_or(root.into(), |above| format!("{above}/data")),
    };
    let Told { runs, marks } = phone.told(store, &own.as_str().into())?;
    let mut out = clock::changes(&phone, store, marks);
    // Most phones have files with nothing in them.
    if runs.iter().any(|run| !run.readings.is_empty()) {
        out.extend(levels_and_charges(&phone, store, runs));
    }
    // Two of the same second: from the second on, a place of its own, or a tag put on one is on both.
    let mut seen: HashMap<_, usize> = HashMap::new();
    for a in &mut out {
        let count = seen.entry((a.kind.clone(), a.occurred.clone(), a.title.clone()));
        let count = count.or_default();
        *count += 1;
        a.origin_locator = (*count > 1).then(|| format!("occurrence {count}"));
    }
    Ok(out)
}

/// The levels and the charges that begin in one file (`ours`: its readings). A charge goes on from a
/// file to the next, and what another store tells better is that one's: all are read, for each.
fn levels_and_charges(phone: &Phone, store: Store, ours: Vec<Run>) -> Vec<NewArtifact> {
    let own = phone.own;
    let mut ours = Some(ours);
    let mut out = Vec::new();
    let mut all: Vec<Charge> = Vec::new();
    let mut read = Read::new();
    // The times the system's history goes over: it says the level of every moment of them.
    let mut followed: Vec<(i64, i64)> = Vec::new();
    for s in Store::ALL {
        // What is less good only gives the bounds that are missing.
        let known = |c: &Charge| *c.file != *own || (c.start.is_some() && c.end.is_some());
        if s > store && all.iter().all(known) {
            break;
        }
        // The folder of the last run, and the number of the last file.
        let (mut folder, mut last) = (String::new(), None);
        let mut left = MAX_READINGS;
        let (before, after) = match s {
            // A log weighs megabytes: the one before says whether a charge began there, the next
            // ones when it ended.
            // ponytail: three logs of one charge, its end is not known beyond.
            Store::Log if s == store => (1, 2),
            // A report tells the whole of a charge.
            Store::Report if s == store => (0, 0),
            _ => (MAX_FILES / 2, MAX_FILES / 2),
        };
        let files = s.files(phone, before, after).into_iter();
        let runs = files.flat_map(|path| {
            let mut runs = if let Some(ours) = ours.take_if(|_| *path == *own) {
                ours
            } else {
                if left == 0 {
                    left_out(format!(
                        "of the files beside it, only {MAX_READINGS} readings were read"
                    ));
                }
                // What it leaves out, or why it cannot be read, it says when its turn comes.
                let read = (left > 0 && check_cancelled().is_ok())
                    .then(|| noting_left_out(|| phone.told(s, &path)).0);
                let Some(Ok(Told { runs, .. })) = read else {
                    // Nothing goes on across it.
                    folder.clear();
                    return Vec::new();
                };
                let count: usize = runs.iter().map(|run| run.readings.len()).sum();
                left = left.saturating_sub(count);
                runs
            };
            // The first file of a folder follows none, nor one whose number is not the next.
            let (above, name) = path.rsplit_once('/').unwrap_or_default();
            let number = name.strip_suffix(".bin");
            let number = number.and_then(|n| n.parse::<u64>().ok());
            let next = number.zip(last).is_none_or(|(n, last)| n == last + 1);
            if let Some(run) = runs.first_mut() {
                run.follows &= folder == above && next;
                folder = above.into();
            }
            last = number;
            runs
        });
        // One record never tells the same twice, a file or the fragments of the history: what it says
        // again of the same time was read again, the clock put back. Another file that says it is a copy.
        let one = |a: &str, b: &str| {
            let folder = |path: &str| path.rfind('/').map(|at| path[..at].to_string());
            a == b || (s == Store::History && folder(a) == folder(b))
        };
        let mut told: Vec<Charge> = Vec::new();
        for run in joined(runs) {
            let mut fresh = Vec::new();
            let mut before: Option<&Reading> = None;
            for (i, r) in run.readings.iter().enumerate() {
                // A plug pulled is no reading of the level, unless the store has few.
                let same =
                    !r.stopped && before.is_some_and(|b| (b.level, b.full) == (r.level, r.full));
                before = Some(r);
                let few = !matches!(
                    s,
                    Store::History | Store::Dubai | Store::Log | Store::Events
                );
                if same && !few && i + 1 < run.readings.len() {
                    continue;
                }
                let (from, to) = s.around(r.at);
                let around = read.range((from, 0)..=(to, 100));
                let mut spans = followed.iter().filter(|_| s != Store::History);
                let then = spans
                    .any(|(first, last)| (*first..*last).contains(&r.at))
                    .then(|| read.range(..(r.at, 0)).next_back());
                let mut told = around.chain(then.flatten());
                if told.any(|((_, level), file)| *level == r.level && !one(file, &r.file)) {
                    continue;
                }
                if *r.file == *own {
                    out.push(r.row(s));
                }
                fresh.push(((r.at, r.level), r.file.clone()));
            }
            read.extend(fresh);
            if let (Store::History, [first, .., last]) = (s, &run.readings[..]) {
                followed.push((first.at, last.at));
            }
            told.extend(charges(&run, s));
        }
        told.sort_by_key(|c| c.from.0);
        // What two files tell: a history already put away is still in its folder.
        told.dedup_by(|b, a| {
            let again = b.from.0 < a.to.0 && !one(&a.file, &b.file) && a.is(b);
            if again {
                a.begins(b);
                a.ends(b);
            }
            again
        });
        add(&mut all, told, &read);
    }
    out.extend(all.iter().filter(|c| *c.file == *own).map(Charge::row));
    out
}

#[cfg(test)]
mod tests;
