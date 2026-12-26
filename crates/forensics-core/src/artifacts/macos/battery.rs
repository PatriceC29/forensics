//! The battery of an iPhone: its level, and when it was charged.
//!
//! Since iOS 17 two Biome streams (see `biome`) say it: `Device.Power.BatteryLevel`, a record at each
//! point gained or lost, and `Device.Power.PluggedIn`, one when the phone is plugged in, when what it
//! is plugged into calls itself something else, and when it is unplugged. iOS 16 writes both as
//! intervals (`_DKEvent.Device.BatteryPercentage`, `_DKEvent.Device.IsPluggedIn`), later systems too,
//! beside the new ones: they are read for what those do not have. iOS 15 and before have them in
//! `knowledgeC.db`.
//!
//! A stream takes no record older than its last one: a clock that goes back leaves what follows
//! out of it, until it is past that point again. A charge that began then is missing from the newer
//! stream, not from the older one, which writes it when it ends (checked on a real iPhone: four hours).

use std::sync::Arc;

use super::biome::{is_segment_name, records, stream_of, tombstones, MAX_SEGMENT};
use super::*;
use crate::protobuf::{bytes_of, double_of, int_of as field_int, wire, Wire};

const LEVEL: &str = "Device.Power.BatteryLevel";
const PLUGGED: &str = "Device.Power.PluggedIn";
const OLD_LEVEL: &str = "_DKEvent.Device.BatteryPercentage";
const OLD_PLUGGED: &str = "_DKEvent.Device.IsPluggedIn";

/// Segments read of a stream at most (a real one has one to three).
const MAX_SEGMENTS: usize = 64;

/// Seconds within which two records speak of the same charge, one of them known only nearly
/// ([`Charge::near`]).
const SAME_CHARGE: f64 = 3.0;

/// The end of an interval that was still going on: the year 4001 (Cocoa seconds).
const DISTANT_FUTURE: f64 = 6.3e10;

fn battery_stream(lower: &str) -> Option<&'static str> {
    // One folder or the other, by the version. `is_a_mac` tells a Mac's first one; the second is
    // there under its users' names, never `mobile`.
    ["/db/biome/streams/", "/mobile/library/biome/streams/"]
        .iter()
        .find_map(|root| stream_of(lower, root, &[LEVEL, PLUGGED, OLD_LEVEL, OLD_PLUGGED]))
}

pub(crate) fn is_battery_stream(lower: &str) -> bool {
    battery_stream(lower).is_some()
}

/// The battery's level at a moment (Cocoa seconds).
pub(super) struct Level {
    time: f64,
    percent: i64,
    full: bool,
    stream: &'static str,
    file: Arc<str>,
}

impl Level {
    pub(super) fn new(
        time: f64,
        percent: f64,
        full: bool,
        stream: &'static str,
        file: &Arc<str>,
    ) -> Option<Level> {
        (cocoa(time).is_some() && (0.0..=100.0).contains(&percent)).then(|| Level {
            time,
            percent: percent.round() as i64,
            full,
            stream,
            file: file.clone(),
        })
    }

    fn row(&self) -> NewArtifact {
        let mut a = row("ios.battery_levels");
        a.occurred = cocoa(self.time);
        a.title = Some(format!("{} %", self.percent));
        put(&mut a, "time", cocoa(self.time));
        put_number(&mut a, "battery_level", Some(self.percent));
        put(&mut a, "fully_charged", self.full.then(|| "yes".into()));
        put(&mut a, "stream", Some(self.stream.into()));
        a
    }
}

/// A time the phone was plugged in (Cocoa seconds).
pub(super) struct Charge {
    start: f64,
    /// `None`: still plugged in where the record stops.
    end: Option<f64>,
    /// What IOKit called the other end, as it was heard.
    adapters: Vec<u32>,
    wireless: bool,
    /// From records erased since: what they said is gone, their date and size are not.
    erased: bool,
    stream: &'static str,
    /// The file its beginning is in.
    file: Arc<str>,
}

impl Charge {
    fn new(start: f64, stream: &'static str, file: &Arc<str>) -> Charge {
        Charge {
            start,
            end: None,
            adapters: Vec::new(),
            wireless: false,
            erased: false,
            stream,
            file: file.clone(),
        }
    }

    /// An interval the system closed.
    pub(super) fn between(
        start: f64,
        end: f64,
        adapter: Option<i64>,
        wireless: bool,
        stream: &'static str,
        file: &Arc<str>,
    ) -> Charge {
        let mut c = Charge::new(start, stream, file);
        c.end = (end < DISTANT_FUTURE).then_some(end);
        c.heard(adapter, wireless);
        c
    }

    fn heard(&mut self, adapter: Option<i64>, wireless: bool) {
        self.wireless |= wireless;
        // Its low half is IOKit's code; 0, nothing plugged in, comes just before the end.
        let code = adapter.unwrap_or(0) as u32;
        if code != 0 && !self.adapters.contains(&code) && self.adapters.len() < 16 {
            self.adapters.push(code);
        }
    }

    /// Whether its bounds are only near: two of these that touch are one charge.
    fn near(&self) -> bool {
        self.erased || self.stream != PLUGGED
    }

    /// What the phone was plugged into (`kIOPSFamilyCode…`, IOKit's `IOPM.h`): the name changes as
    /// the two ends negotiate, the most telling one of the charge is kept.
    fn supply(&self) -> &'static str {
        let any = |codes: &[u32]| self.adapters.iter().any(|c| codes.contains(c));
        if self.wireless {
            "wireless charger"
        // Host, host suspended, device, downstream port: the other end speaks USB.
        } else if any(&[0xE000_4000, 0xE000_4001, 0xE000_4002, 0xE000_4005]) {
            "computer or other USB host"
        // Brick, Type-C, Power Delivery.
        } else if any(&[0xE000_4008, 0xE000_4009, 0xE000_400A]) {
            "USB-C charger"
        // Adapter, dedicated charging port, charging port.
        } else if any(&[0xE000_4003, 0xE000_4004, 0xE000_4006]) {
            "USB charger"
        } else if (0xE002_4000..=0xE002_4008).any(|c| self.adapters.contains(&c)) {
            "external power supply"
        } else if self.erased && self.adapters.is_empty() {
            "unknown power supply (erased)"
        } else {
            "unknown power supply"
        }
    }

    fn row(&self, levels: &[Level]) -> NewArtifact {
        let mut a = row("ios.charge_periods");
        a.occurred = cocoa(self.start);
        a.title = Some(self.supply().into());
        put(&mut a, "start", cocoa(self.start));
        put(&mut a, "end", self.end.and_then(cocoa));
        let seconds = self.end.map(|end| (end - self.start).round() as i64);
        put_number(&mut a, "seconds", seconds);
        put_number(&mut a, "level_start", level_at(levels, self.start));
        let last = self.end.and_then(|end| level_at(levels, end));
        put_number(&mut a, "level_end", last);
        put(&mut a, "power_supply", Some(self.supply().into()));
        let codes: Vec<String> = self.adapters.iter().map(|c| format!("0x{c:08X}")).collect();
        put(
            &mut a,
            "adapter_codes",
            (!codes.is_empty()).then(|| codes.join(", ")),
        );
        put(&mut a, "stream", Some(self.stream.into()));
        a
    }
}

/// The level at a moment. One is written at each point gained or lost: where two in a row are further
/// apart, those between are missing (the phone went off), and the nearer in time tells.
fn level_at(levels: &[Level], at: f64) -> Option<i64> {
    let next = levels.partition_point(|l| l.time <= at);
    let before = &levels[next.checked_sub(1)?];
    let nearer = levels.get(next).filter(|after| {
        (after.percent - before.percent).abs() > 1 && after.time - at < at - before.time
    });
    Some(nearer.unwrap_or(before).percent)
}

/// Charges in order, those that several records tell of made one: one goes on where the other stops,
/// or is within it. One that begins well within another and outlasts it was timed by a clock that had
/// gone back: it stays a charge of its own.
fn joined(mut list: Vec<Charge>) -> Vec<Charge> {
    list.retain(|c| cocoa(c.start).is_some() && c.end.is_none_or(|end| end >= c.start));
    list.sort_by(|a, b| a.start.total_cmp(&b.start));
    let mut out: Vec<Charge> = Vec::new();
    for c in list {
        match out.last_mut() {
            Some(p)
                if (p.near() || c.near())
                    && p.end.is_none_or(|end| {
                        (c.start - end).abs() <= SAME_CHARGE
                            || c.end.is_some_and(|e| e <= end + SAME_CHARGE)
                    }) =>
            {
                p.end = p.end.zip(c.end).map(|(a, b)| a.max(b));
                p.erased |= c.erased;
                p.wireless |= c.wireless;
                for code in c.adapters {
                    p.heard(Some(code.into()), false);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// The rows of what one store holds (`knowledgeC.db`).
pub(super) fn rows(mut levels: Vec<Level>, charges: Vec<Charge>) -> Vec<NewArtifact> {
    levels.sort_by(|a, b| a.time.total_cmp(&b.time));
    // The store has some events twice.
    levels.dedup_by(|a, b| a.time == b.time && a.percent == b.percent);
    let charges = joined(charges);
    let charged = charges.iter().map(|c| c.row(&levels));
    charged.chain(levels.iter().map(Level::row)).collect()
}

/// The segments of a stream's folder (it ends with `/`), each with its path: `own`, the file being
/// read, and those beside it.
fn segments(input: &Input, own: &str, folder: &str) -> Vec<(Arc<str>, Vec<u8>)> {
    let mut names: Vec<String> = (input.sibling)(folder)
        .and_then(|list| list.read_range(0..list.len().min(1 << 20)).ok())
        .map(|list| {
            String::from_utf8_lossy(&list)
                .lines()
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let ours = own
        .get(..folder.len())
        .filter(|f| f.eq_ignore_ascii_case(folder))
        .map(|_| &own[folder.len()..]);
    names.extend(ours.map(String::from));
    names.retain(|n| is_segment_name(n));
    names.sort();
    names.dedup();
    if names.len() > MAX_SEGMENTS {
        // Those nearest the file being read: a segment is named by its date.
        let name = own.rsplit('/').next().unwrap_or(own);
        let at = names.partition_point(|n| n.as_str() < name);
        let from = at.saturating_sub(MAX_SEGMENTS / 2);
        names.drain(..from.min(names.len() - MAX_SEGMENTS));
        names.truncate(MAX_SEGMENTS);
        crate::job::left_out(format!("{folder}: only {MAX_SEGMENTS} segments were read"));
    }
    names
        .into_iter()
        .filter_map(|name| {
            let (path, source) = if ours == Some(&name) {
                (own.into(), input.source.clone())
            } else {
                let path = format!("{folder}{name}");
                let source = (input.sibling)(&path)?;
                (Arc::from(path), source)
            };
            let bytes = (source.len() <= MAX_SEGMENT)
                .then(|| source.read_range(0..source.len()).ok())
                .flatten()?;
            Some((path, bytes))
        })
        .collect()
}

/// A `_DKEvent` record: a value from a moment to another, and what the system adds, by number.
struct Interval {
    start: f64,
    end: f64,
    value: f64,
    added: Vec<(u64, i64)>,
}

impl Interval {
    fn read(data: &[u8]) -> Option<Interval> {
        let fields = wire(data)?;
        let value = wire(bytes_of(&fields, 4)?)?;
        let added = fields.iter().filter_map(|(number, field)| match field {
            Wire::Bytes(b) if *number == 7 => {
                let entry = wire(b)?;
                let value = field_int(&wire(bytes_of(&entry, 2)?)?, 4)?;
                Some((field_int(&entry, 3)?, value as i64))
            }
            _ => None,
        });
        Some(Interval {
            start: double_of(&fields, 2)?,
            end: double_of(&fields, 3)?,
            value: double_of(&value, 5).or(field_int(&value, 4).map(|v| v as f64))?,
            added: added.collect(),
        })
    }

    fn added(&self, number: u64) -> Option<i64> {
        self.added.iter().find(|(n, _)| *n == number).map(|e| e.1)
    }
}

/// The intervals of a `_DKEvent` stream.
fn intervals(bytes: &[u8]) -> impl Iterator<Item = Interval> + '_ {
    records(bytes)
        .into_iter()
        .flatten()
        .filter_map(|r| Interval::read(r.data?))
}

/// Every level under a class' folder (`…/streams/restricted`), in order.
fn levels(input: &Input, own: &str, class: &str) -> Vec<Level> {
    let mut out = Vec::new();
    for (file, bytes) in segments(input, own, &format!("{class}/{LEVEL}/local/")) {
        for r in records(&bytes).into_iter().flatten() {
            if let Some(f) = r.data.and_then(wire) {
                let full = field_int(&f, 2) == Some(1);
                out.extend(
                    double_of(&f, 1).and_then(|p| Level::new(r.time, p, full, LEVEL, &file)),
                );
            }
        }
    }
    // The older stream has the same readings, a few seconds off: what comes before the newer one.
    let newer = out.iter().map(|l| l.time).fold(f64::INFINITY, f64::min);
    for (file, bytes) in segments(input, own, &format!("{class}/{OLD_LEVEL}/local/")) {
        let before = intervals(&bytes).filter(|i| i.start < newer);
        out.extend(before.filter_map(|i| {
            let full = i.added(37000) == Some(1);
            Level::new(i.start, i.value, full, OLD_LEVEL, &file)
        }));
    }
    out.sort_by(|a, b| a.time.total_cmp(&b.time));
    out
}

/// A record of `Device.Power.PluggedIn`.
struct Plug {
    time: f64,
    on: bool,
    adapter: Option<i64>,
    wireless: bool,
    erased: bool,
    file: Arc<str>,
}

impl Plug {
    /// An erased record has lost what it said, not its size: 15 bytes with an adapter's code, 6
    /// without, when the phone is unplugged or about to be (within two seconds). Checked on a real
    /// iPhone against the records still there, and against PowerLog.
    fn erased(time: f64, size: u64, file: &Arc<str>) -> Option<Plug> {
        let on = match size {
            15 => true,
            6 => false,
            _ => return None,
        };
        Some(Plug {
            time,
            on,
            adapter: None,
            wireless: false,
            erased: true,
            file: file.clone(),
        })
    }
}

/// Every charge under a class' folder, in order.
fn charges(input: &Input, own: &str, class: &str) -> Vec<Charge> {
    let local = format!("{class}/{PLUGGED}/local/");
    let segments_there = segments(input, own, &local);
    let mut plugs = Vec::new();
    for (file, bytes) in &segments_there {
        for r in records(bytes).into_iter().flatten() {
            let Some(data) = r.data else {
                plugs.extend(Plug::erased(r.time, r.size as u64, file));
                continue;
            };
            let Some(f) = wire(data) else { continue };
            plugs.push(Plug {
                time: r.time,
                on: field_int(&f, 1) == Some(1),
                adapter: field_int(&f, 3).map(|v| v as i64),
                wireless: field_int(&f, 2) == Some(1),
                erased: false,
                file: file.clone(),
            });
        }
    }
    for (file, bytes) in segments(input, own, &format!("{local}tombstone/")) {
        // What a segment still there erased is read in it.
        plugs.extend(
            tombstones(&records(&bytes).unwrap_or_default())
                .into_iter()
                .filter(|e| {
                    !segments_there
                        .iter()
                        .any(|(f, _)| f.strip_prefix(&*local) == Some(e.segment))
                })
                .filter_map(|e| Plug::erased(e.time, e.size, &file)),
        );
    }
    plugs.sort_by(|a, b| a.time.total_cmp(&b.time));
    let mut list = Vec::new();
    let mut open: Option<Charge> = None;
    for p in plugs {
        if p.on {
            let c = open.get_or_insert_with(|| Charge::new(p.time, PLUGGED, &p.file));
            c.heard(p.adapter, p.wireless);
            c.erased |= p.erased;
        } else if let Some(mut c) = open.take() {
            c.end = Some(p.time);
            c.erased |= p.erased;
            list.push(c);
        }
    }
    list.extend(open);
    // Whether the charges still written account for the whole of an interval: they are put together
    // when one follows another. An erased one does not count: the older stream knows what the phone was
    // plugged into.
    let mut written: Vec<(f64, f64)> = Vec::new();
    for c in list.iter().filter(|c| !c.erased) {
        let end = c.end.unwrap_or(f64::INFINITY) + SAME_CHARGE;
        match written.last_mut() {
            Some(last) if c.start - SAME_CHARGE <= last.1 => last.1 = last.1.max(end),
            _ => written.push((c.start - SAME_CHARGE, end)),
        }
    }
    let told = |i: &Interval| {
        let after = written.partition_point(|(start, _)| *start <= i.start);
        after
            .checked_sub(1)
            .is_some_and(|k| written[k].1 >= i.end.max(i.start))
    };
    for (file, bytes) in segments(input, own, &format!("{class}/{OLD_PLUGGED}/local/")) {
        list.extend(
            intervals(&bytes)
                .filter(|i| i.value == 1.0 && !told(i))
                .map(|i| {
                    let wireless = i.added(38001) == Some(1);
                    let adapter = i.added(38000);
                    Charge::between(i.start, i.end, adapter, wireless, OLD_PLUGGED, &file)
                }),
        );
    }
    joined(list)
}

/// The levels, or the charges, that begin in one segment. A charge goes on from a segment to the
/// next, and takes its levels from another stream: all are read, for each.
pub(crate) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let path = input.path.replace('\\', "/");
    let lower = path.to_ascii_lowercase();
    let stream = battery_stream(&lower).ok_or("not a stream of the battery")?;
    // A Mac has the same folder.
    if is_a_mac(input, "/biome/streams/") {
        return Ok(Vec::new());
    }
    if input.source.len() > MAX_SEGMENT {
        return Err("Biome segment too large".into());
    }
    let class = lower
        .find(&format!("/{}/", stream.to_ascii_lowercase()))
        .and_then(|at| path.get(..at))
        .ok_or("not a stream of the battery")?;
    let levels = levels(input, &path, class);
    Ok(if matches!(stream, LEVEL | OLD_LEVEL) {
        let ours = levels.iter().filter(|l| *l.file == *path);
        ours.map(Level::row).collect()
    } else {
        let charges = charges(input, &path, class);
        let ours = charges.iter().filter(|c| *c.file == *path);
        ours.map(|c| c.row(&levels)).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::macos::biome::tests::segb;
    use crate::artifacts::macos::biome::{ERASED, WRITTEN};
    use crate::datasource::memory::BytesSource;
    use crate::datasource::DataSource;

    const CLASS: &str = "/filesystem1/private/var/db/biome/streams/restricted";
    /// 2020-11-25 12:26:40.
    const T: f64 = 628_000_000.0;

    /// A volume holding `files`, each read as the treatment does.
    fn read_all(files: &BTreeMap<String, Vec<u8>>) -> Vec<NewArtifact> {
        let open = |bytes: &[u8]| Arc::new(BytesSource::new(bytes.to_vec())) as Arc<dyn DataSource>;
        let sibling = |path: &str| {
            if !path.ends_with('/') {
                return files.get(path).map(|b| open(b));
            }
            let held = files.keys().filter_map(|f| f.strip_prefix(path));
            let names: Vec<&str> = held.map(|f| f.split('/').next().unwrap()).collect();
            Some(open(names.join("\n").as_bytes()))
        };
        let mut rows = Vec::new();
        for (path, bytes) in files {
            assert!(is_battery_stream(&path.to_lowercase()), "{path}");
            rows.extend(
                read(&Input {
                    path,
                    source: open(bytes),
                    sibling: &sibling,
                })
                .unwrap(),
            );
        }
        rows.sort_by(|a, b| (&a.kind, &a.occurred).cmp(&(&b.kind, &b.occurred)));
        rows
    }

    fn varint(field: u8, mut v: u64) -> Vec<u8> {
        let mut out = vec![field << 3];
        while v > 127 {
            out.push(v as u8 | 128);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    fn double(field: u8, v: f64) -> Vec<u8> {
        [&[field << 3 | 1][..], &v.to_le_bytes()].concat()
    }

    fn nested(field: u8, inner: &[u8]) -> Vec<u8> {
        [&[field << 3 | 2, inner.len() as u8][..], inner].concat()
    }

    fn level(percent: f64) -> Vec<u8> {
        [double(1, percent), varint(2, u64::from(percent == 100.0))].concat()
    }

    /// What `Device.Power.PluggedIn` says; the adapter's code as the phone writes it, on 64 bits.
    fn plugged(on: u64, code: u32) -> Vec<u8> {
        let code = code as i32 as i64 as u64;
        [varint(1, on), varint(2, 0), varint(3, code)].concat()
    }

    fn interval(from: f64, to: f64, value: Vec<u8>, added: &[(u64, u64)]) -> Vec<u8> {
        let mut out = [double(2, from), double(3, to), nested(4, &value)].concat();
        for (number, v) in added {
            out.extend(nested(
                7,
                &[nested(2, &varint(4, *v)), varint(3, *number)].concat(),
            ));
        }
        out
    }

    fn at(seconds: f64) -> Option<String> {
        cocoa(T + seconds)
    }

    fn texts(r: &NewArtifact, columns: &[&str]) -> Vec<String> {
        let text = |c: &&str| match r.data.get(*c) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => String::new(),
        };
        columns.iter().map(text).collect()
    }

    const CHARGE: [&str; 6] = [
        "start",
        "end",
        "level_start",
        "level_end",
        "power_supply",
        "adapter_codes",
    ];

    /// The charge goes on from a segment to the next, its charger says what it is in three steps;
    /// the last one is not over. The older streams add only what comes before.
    #[test]
    fn a_charge_is_one_row_whatever_the_segments_and_the_streams_that_tell_it() {
        let day = |s: f64| T + s;
        let mut files = BTreeMap::new();
        files.insert(
            format!("{CLASS}/{PLUGGED}/local/1"),
            segb(&[
                (WRITTEN, day(1000.0), &plugged(1, 0xE000_4004)),
                (WRITTEN, day(1001.0), &plugged(1, 0xE000_4009)),
                (WRITTEN, day(1002.0), &plugged(1, 0xE000_400A)),
            ]),
        );
        files.insert(
            format!("{CLASS}/{PLUGGED}/local/2"),
            segb(&[
                (WRITTEN, day(1999.0), &plugged(1, 0)),
                (WRITTEN, day(2000.0), &plugged(0, 0)),
                (WRITTEN, day(2002.0), &plugged(1, 0xE000_4007)),
                (WRITTEN, day(2003.0), &plugged(1, 0xE000_4000)),
            ]),
        );
        files.insert(
            format!("{CLASS}/{LEVEL}/local/1"),
            segb(&[
                (WRITTEN, day(900.0), &level(43.0)),
                (WRITTEN, day(1300.0), &level(44.0)),
                (WRITTEN, day(1950.0), &level(100.0)),
                (ERASED, day(1960.0), &[0; 11]),
            ]),
        );
        let zero = |v: f64| double(5, v);
        files.insert(
            format!("{CLASS}/{OLD_LEVEL}/local/1"),
            segb(&[
                (
                    WRITTEN,
                    day(200.0),
                    &interval(day(100.0), day(200.0), zero(20.0), &[(37000, 0)]),
                ),
                // Told by the newer stream too.
                (
                    WRITTEN,
                    day(1300.0),
                    &interval(day(900.0), day(1300.0), zero(43.0), &[]),
                ),
            ]),
        );
        let host = 0xE000_4003_u32 as i32 as i64 as u64;
        files.insert(
            format!("{CLASS}/{OLD_PLUGGED}/local/1"),
            segb(&[
                (
                    WRITTEN,
                    day(150.0),
                    &interval(day(100.0), day(150.0), varint(4, 1), &[(38000, host)]),
                ),
                (
                    WRITTEN,
                    day(210.0),
                    &interval(
                        day(150.0),
                        day(210.0),
                        varint(4, 1),
                        &[(38000, 0), (38001, 1)],
                    ),
                ),
                (
                    WRITTEN,
                    day(1000.0),
                    &interval(day(210.0), day(1000.0), varint(4, 0), &[]),
                ),
                // Told by the newer stream too, a second off.
                (
                    WRITTEN,
                    day(1998.0),
                    &interval(day(999.0), day(1998.0), varint(4, 1), &[(38000, host)]),
                ),
            ]),
        );
        let rows = read_all(&files);
        let of = |kind: &str| rows.iter().filter(|r| r.kind == kind).collect::<Vec<_>>();
        let levels = of("ios.battery_levels");
        assert_eq!(
            levels
                .iter()
                .map(|r| texts(r, &["battery_level", "fully_charged", "stream"]).join(" "))
                .collect::<Vec<_>>(),
            [
                format!("20  {OLD_LEVEL}"),
                format!("43  {LEVEL}"),
                format!("44  {LEVEL}"),
                format!("100 yes {LEVEL}"),
            ]
        );
        assert_eq!(levels[0].occurred, at(100.0));
        let charges = of("ios.charge_periods");
        let date = |s: f64| at(s).unwrap();
        assert_eq!(
            charges
                .iter()
                .map(|r| texts(r, &CHARGE))
                .collect::<Vec<_>>(),
            [
                vec![
                    date(100.0),
                    date(210.0),
                    "20".into(),
                    "20".into(),
                    "wireless charger".into(),
                    "0xE0004003".into(),
                ],
                vec![
                    date(1000.0),
                    date(2000.0),
                    "43".into(),
                    "100".into(),
                    "USB-C charger".into(),
                    "0xE0004004, 0xE0004009, 0xE000400A".into(),
                ],
                vec![
                    date(2002.0),
                    String::new(),
                    "100".into(),
                    String::new(),
                    "computer or other USB host".into(),
                    "0xE0004007, 0xE0004000".into(),
                ],
            ]
        );
        assert_eq!(charges[1].data["seconds"], 1000);
        assert_eq!(charges[1].title.as_deref(), Some("USB-C charger"));

        // A Mac has the same folder.
        let mac = "/filesystem1/private/var/db/dslocal/nodes/Default/users/root.plist";
        let path = format!("{CLASS}/{LEVEL}/local/1");
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(files[&path].clone()));
        let rows = read(&Input {
            path: &path,
            source: source.clone(),
            sibling: &|p| (p == mac).then(|| source.clone()),
        });
        assert!(rows.unwrap().is_empty());
    }

    /// More segments than are read at once: each is read with its neighbours, none is lost.
    #[test]
    fn every_segment_of_a_long_stream_gives_its_levels() {
        let segments = MAX_SEGMENTS + 36;
        let files: BTreeMap<_, _> = (0..segments)
            .map(|i| {
                let percent = level((i % 90) as f64);
                let segment = segb(&[(WRITTEN, T + 1000.0 * i as f64, &percent)]);
                (format!("{CLASS}/{LEVEL}/local/{}", 1000 + i), segment)
            })
            .collect();
        let (rows, said) = crate::job::noting_left_out(|| read_all(&files));
        let levels = rows.iter().map(|r| &r.data["battery_level"]);
        assert!(levels.eq((0..segments).map(|i| i % 90).collect::<Vec<_>>().iter()));
        assert!(said[0].ends_with("only 64 segments were read"), "{said:?}");
    }

    /// The clock went back while nothing was plugged in, at 2,010: the newer stream took nothing until
    /// it was past that point again, the older one wrote the charge at its end.
    #[test]
    fn a_charge_the_newer_stream_lost_to_the_clock_is_read_in_the_older_one() {
        let code = |c: u32| [(38000, c as i32 as i64 as u64)];
        let on = |from: f64, to: f64, c: u32| interval(T + from, T + to, varint(4, 1), &code(c));
        let files = BTreeMap::from([
            (
                format!("{CLASS}/{PLUGGED}/local/1"),
                segb(&[
                    (WRITTEN, T + 1000.5, &plugged(1, 0xE000_4003)),
                    (WRITTEN, T + 2000.5, &plugged(0, 0)),
                    (WRITTEN, T + 9000.5, &plugged(1, 0xE000_4007)),
                    (WRITTEN, T + 9001.5, &plugged(0, 0)),
                ]),
            ),
            (
                format!("{CLASS}/{OLD_PLUGGED}/local/1"),
                segb(&[
                    (WRITTEN, T + 1999.0, &on(1000.0, 1999.0, 0xE000_4003)),
                    (WRITTEN, T + 2000.0, &on(1999.0, 2000.0, 0)),
                    (WRITTEN, T + 9000.0, &on(1200.0, 9000.0, 0xE000_400A)),
                    (WRITTEN, T + 9001.0, &on(9000.0, 9001.0, 0xE000_4007)),
                ]),
            ),
        ]);
        let rows = read_all(&files);
        let columns = ["start", "end", "power_supply", "stream"];
        let expected = |from: f64, to: f64, supply: &str, stream: &str| {
            let dates = [at(from).unwrap(), at(to).unwrap()];
            [&dates[..], &[supply.into(), stream.into()]].concat()
        };
        assert_eq!(
            rows.iter().map(|r| texts(r, &columns)).collect::<Vec<_>>(),
            [
                expected(1000.5, 2000.5, "USB charger", PLUGGED),
                expected(1200.0, 9001.5, "USB-C charger", OLD_PLUGGED),
            ]
        );
    }

    /// A record erased keeps its size, which says whether the phone was being plugged in; the
    /// tombstone tells those of the segments that are gone.
    #[test]
    fn the_erased_records_still_give_the_charges() {
        let gone = |segment: &str, time: f64, size: u64| {
            let name = nested(1, segment.as_bytes());
            [name, varint(3, size), double(6, time)].concat()
        };
        let mut files = BTreeMap::new();
        files.insert(
            format!("{CLASS}/{PLUGGED}/local/5"),
            segb(&[
                (ERASED, T + 500.0, &[0; 15]),
                // For a second, nothing plugged in: the charger asks again.
                (ERASED, T + 510.0, &[0; 6]),
                (ERASED, T + 511.0, &[0; 15]),
                (ERASED, T + 600.0, &[0; 6]),
                (ERASED, T + 602.0, &[0; 6]),
                (ERASED, T + 700.0, &[0; 9]),
            ]),
        );
        files.insert(
            format!("{CLASS}/{PLUGGED}/local/tombstone/6"),
            segb(&[
                (WRITTEN, T + 900.0, &gone("4", T + 100.0, 15)),
                (WRITTEN, T + 900.0, &gone("4", T + 200.0, 6)),
                (WRITTEN, T + 900.0, &gone("5", T + 500.0, 15)),
            ]),
        );
        let rows = read_all(&files);
        let unknown = "unknown power supply (erased)".to_string();
        let expected = |from: f64, to: f64| {
            let none = String::new;
            let dates = [at(from).unwrap(), at(to).unwrap()];
            [&dates[..], &[none(), none(), unknown.clone(), none()]].concat()
        };
        assert_eq!(
            rows.iter().map(|r| texts(r, &CHARGE)).collect::<Vec<_>>(),
            [expected(100.0, 200.0), expected(500.0, 600.0)]
        );
    }

    /// Where the readings stop and begin again far from there, the nearer one is the level.
    #[test]
    fn the_level_of_a_moment_is_the_last_one_unless_some_are_missing() {
        let list: Vec<Level> = [(0.0, 40.0), (100.0, 41.0), (1000.0, 10.0)]
            .into_iter()
            .filter_map(|(s, p)| Level::new(T + s, p, false, LEVEL, &"".into()))
            .collect();
        let at = |s: f64| level_at(&list, T + s);
        assert_eq!(
            [
                at(-1.0),
                at(99.0),
                at(100.0),
                at(200.0),
                at(900.0),
                at(2000.0)
            ],
            [None, Some(40), Some(41), Some(41), Some(10), Some(10)]
        );
    }

    #[test]
    fn damaged_streams_never_panic() {
        let mut files = BTreeMap::new();
        let i = interval(T, T + 9.0, varint(4, 1), &[(38000, 4)]);
        files.insert(
            format!("{CLASS}/{PLUGGED}/local/1"),
            segb(&[(WRITTEN, T, &plugged(1, 0xE000_4004)), (ERASED, T, &[0; 6])]),
        );
        files.insert(
            format!("{CLASS}/{OLD_PLUGGED}/local/1"),
            segb(&[(WRITTEN, T, &i)]),
        );
        files.insert(
            format!("{CLASS}/{LEVEL}/local/1"),
            segb(&[(WRITTEN, T, &level(3.0))]),
        );
        for path in files.keys().cloned().collect::<Vec<_>>() {
            for n in 0..files[&path].len() {
                for v in [0, 0x7f, 0xff] {
                    let mut bad = files.clone();
                    let file = bad.get_mut(&path).unwrap();
                    file[n] = v;
                    // A checksum that agrees: what a record says is damaged too.
                    if file.len() > 40 {
                        let end = 40
                            + u32::from_le_bytes(
                                file[file.len() - 16..file.len() - 12].try_into().unwrap(),
                            ) as usize;
                        if let Some(data) = file.get(40..end.saturating_sub(8)) {
                            let crc = crc32fast::hash(data).to_le_bytes();
                            file[32..36].copy_from_slice(&crc);
                        }
                    }
                    let _ = read_all(&bad);
                }
            }
        }
    }

    /// `FORENSICS_BIOME=<a folder laid out as `/private/var/db/biome` is>`: what is read of it.
    #[test]
    #[ignore = "needs a real iPhone's Biome folder"]
    fn real_battery() {
        let root = std::path::PathBuf::from(std::env::var("FORENSICS_BIOME").unwrap());
        let mut files = BTreeMap::new();
        let mut folders = vec![root.clone()];
        while let Some(folder) = folders.pop() {
            for e in std::fs::read_dir(folder).unwrap().flatten() {
                let inside = e.path().strip_prefix(&root).unwrap().display().to_string();
                let path = format!("/private/var/db/biome/{inside}");
                if e.path().is_dir() {
                    folders.push(e.path());
                } else if is_battery_stream(&path.to_lowercase()) {
                    files.insert(path, std::fs::read(e.path()).unwrap());
                }
            }
        }
        let rows = read_all(&files);
        for kind in ["ios.battery_levels", "ios.charge_periods"] {
            let of: Vec<_> = rows.iter().filter(|r| r.kind == kind).collect();
            println!(
                "{kind}: {} rows, {:?} -> {:?}",
                of.len(),
                of.first().and_then(|r| r.occurred.clone()),
                of.last().and_then(|r| r.occurred.clone())
            );
            let mut by: BTreeMap<String, usize> = BTreeMap::new();
            for r in &of {
                *by.entry(texts(r, &["stream", "power_supply"]).join(" | "))
                    .or_default() += 1;
            }
            println!("{by:#?}");
        }
        if let Ok(out) = std::env::var("FORENSICS_OUT") {
            let lines: Vec<String> = rows
                .iter()
                .map(|r| serde_json::to_string(&(&r.kind, &r.data)).unwrap())
                .collect();
            std::fs::write(out, lines.join("\n")).unwrap();
        }
    }
}
