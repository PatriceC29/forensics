//! The history of the battery the system keeps (`BatteryStatsHistory`), as its parcels are written.
//!
//! A fragment is a version, when it began, and records: what changed since the one before, or
//! everything (the clock set, the phone started or stopped). `battery-history/` holds the current
//! cycle's (`<n>.bin`, `<ms>.bh` since Android 15), `batterystats-checkin.bin` those of the one
//! before. Android 9 has them all in `batterystats.bin`.
//!
//! The layout changes with the version, and Samsung adds its own words. A wrong one makes every
//! word after it another: a fragment is read to its last byte, all of it plausible, or not at all.
//! A quiet phone's may be: what gives a wrong one away is the numbers that end each record
//! ([`Parcel::drawn`]).
//!
//! Checked on real phones (Android 10 and 14, Samsung's 13 against its own logs) and against
//! `dumpsys` (9, 12, 15, 16, 17); Samsung's others from what is known of its system.

use std::borrow::Cow;
use std::io::Read;
use std::sync::Arc;

use super::{Mark, Plug, Reading, Runs, Told, EARLIEST, LATEST, MAX_FILES};
use crate::job::left_out;

/// Bytes a compressed fragment may give (Android's own limit).
const MAX_FRAGMENT: u32 = 10_000_000;

/// A fragment that begins with its size, since Android 16.
const PARCEL: &[u8] = b"PRCL";
const COMPRESSED: &[u8] = b"GZIP";

/// The words of a parcel, one after the other.
struct Parcel<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Parcel<'a> {
    fn new(data: &'a [u8]) -> Self {
        Parcel { data, at: 0 }
    }

    fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(self.at..self.at.checked_add(count)?)?;
        self.at += count;
        Some(bytes)
    }

    fn int(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }

    fn long(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }

    fn skip(&mut self, words: usize) -> Option<()> {
        self.bytes(4 * words).map(drop)
    }

    /// A count of `unit`-byte characters, them, and a zero: a multiple of four bytes. -1 is none.
    fn text(&mut self, unit: usize) -> Option<()> {
        let count = self.int()?;
        if count == u32::MAX {
            return Some(());
        }
        let len = (count as usize).checked_mul(unit)?;
        let text = self.bytes(len.checked_add(unit)?.checked_next_multiple_of(4)?)?;
        text[len..len + unit].iter().all(|b| *b == 0).then_some(())
    }

    fn string(&mut self) -> Option<()> {
        self.text(2)
    }

    /// Numbers of seven bits a byte, packed four bytes a word.
    fn varints(&mut self, count: usize) -> Option<()> {
        let mut word = [].iter();
        for _ in 0..count {
            let mut bytes = 0;
            loop {
                let byte = match word.next() {
                    Some(byte) => byte,
                    None => {
                        word = self.bytes(4)?.iter();
                        word.next()?
                    }
                };
                bytes += 1;
                if byte & 0x80 == 0 {
                    break;
                }
                if bytes == 10 {
                    return None;
                }
            }
        }
        Some(())
    }

    /// What the modem and the Wi-Fi drew, in mAh: words read out of place give no such numbers.
    fn drawn(&mut self) -> Option<()> {
        for _ in 0..2 {
            let mah = f64::from_bits(self.long()? as u64);
            (mah == 0.0 || (1e-9..1e9).contains(&mah)).then_some(())?;
        }
        Some(())
    }

    /// The texts and numbers of a table, `count` rows at most a hundred.
    fn table(&mut self, words: usize) -> Option<usize> {
        let count = self.int().filter(|n| *n <= 100)?;
        for _ in 0..count {
            self.skip(words)?;
            self.string()?;
        }
        Some(count as usize)
    }
}

/// What a version puts in its records.
#[derive(Debug, Clone, Copy)]
struct Layout {
    /// Android's own version, without its maker's.
    version: u32,
    /// The bits of the first word that count the milliseconds since the record before.
    time: u32,
    /// The words Samsung adds: to a full record, and to another one behind each of two flags.
    full: usize,
    flagged: [usize; 2],
    /// Those of its newest phones are at the end, behind a word of flags.
    trailing: bool,
    /// Tried because the version is not known: the values must be a phone's.
    guessed: bool,
}

/// The layouts a version may have, the surest first.
fn layouts(version: u32) -> Vec<Layout> {
    let android = Layout {
        version: version & 0xFFFF,
        time: 19,
        full: 0,
        flagged: [0, 0],
        trailing: false,
        guessed: false,
    };
    let samsung = |full, first, second| Layout {
        time: 17,
        full,
        flagged: [first, second],
        ..android
    };
    let maker = version >> 16;
    let known = match maker {
        // One UI 5, 7 and 8, 8.5.
        0xC => samsung(5, 2, 3),
        0xE => samsung(6, 2, 4),
        0x15 => Layout {
            full: 8,
            trailing: true,
            ..android
        },
        _ => Layout {
            guessed: maker != 0,
            ..android
        },
    };
    // Samsung's others before One UI 7: four words of its own at first, then five. How many go
    // behind each flag is not known.
    let guesses = [
        (5, 2, 3),
        (6, 2, 4),
        (4, 2, 2),
        (5, 2, 2),
        (4, 1, 2),
        (4, 2, 1),
        (5, 1, 3),
        (5, 2, 4),
    ];
    let guesses = guesses.map(|(full, first, second)| Layout {
        guessed: true,
        ..samsung(full, first, second)
    });
    [known].into_iter().chain(guesses).collect()
}

/// What a record leaves the battery at.
#[derive(Debug, Clone, Copy)]
struct State {
    /// Milliseconds of the clock that never stops while the phone is on.
    time: i64,
    level: i64,
    status: u32,
    plug: Plug,
    temperature: i64,
    volt: i64,
    states2: u32,
}

enum Record {
    Changed,
    /// Android 9: its history was full, it begins again.
    Overflowed,
    /// The phone was started: its clock is not known until the next one.
    Started,
    /// The phone is being stopped.
    Stopped,
    /// The clock, milliseconds since 1970; whether it was set, or a new history begins.
    Clock(i64, bool),
}

/// Reads a record over the state before it; `consumers`: what the energy headers seen announce.
fn record(
    p: &mut Parcel,
    layout: Layout,
    state: &mut State,
    consumers: &mut [Option<usize>; 2],
) -> Option<Record> {
    let first = p.int()?;
    let step = first & ((1 << layout.time) - 1);
    let furthest = (1 << layout.time) - 1;
    if step == furthest - 2 {
        return full(p, layout, state);
    }
    let step = match furthest - step {
        0 => p.long()?,
        1 => i64::from(p.int()? as i32),
        _ => i64::from(step),
    };
    state.time = state.time.checked_add(step)?;
    let mut details = false;
    if first & 0x8_0000 != 0 {
        let word = p.int()?;
        details = word & 1 != 0;
        if layout.version < 214 {
            state.level = i64::from(word >> 25);
            state.temperature = i64::from(word >> 15 & 0x3FF);
            state.volt = i64::from(word >> 1 & 0x3FFF);
        } else {
            // What it gained or lost, unless it does not fit.
            let word = word as i32;
            state.level += i64::from(word >> 24);
            if word & 2 == 0 {
                state.temperature += i64::from(word << 8 >> 23);
                state.volt += i64::from(word << 17 >> 19);
            } else {
                let whole = p.int()? as i32;
                state.temperature = i64::from(whole >> 16);
                state.volt = i64::from(whole as i16);
            }
        }
    }
    for (flag, words) in [0x4_0000, 0x2_0000].into_iter().zip(layout.flagged) {
        if first & flag != 0 {
            p.skip(words)?;
        }
    }
    if first & 0x10_0000 != 0 {
        let word = p.int()?;
        state.status = word >> 29;
        state.plug = plugged([0, 1, 2, 4][(word >> 24 & 3) as usize])?;
    }
    if first & 0x20_0000 != 0 {
        state.states2 = p.int()?;
    }
    // Names, written where they are first used since Android 13; an index alone before.
    let tag = |p: &mut Parcel, index: u32| {
        if layout.version < 208 || index == 0xFFFF || index & 0x8000 == 0 {
            return Some(());
        }
        p.string()?;
        p.skip(1)
    };
    if first & 0x40_0000 != 0 {
        let word = p.int()?;
        tag(p, word & 0xFFFF)?;
        tag(p, word >> 16)?;
    }
    if first & 0x80_0000 != 0 {
        let word = p.int()?;
        tag(p, word >> 16)?;
    }
    if details {
        p.skip(17)?;
        match layout.version {
            ..200 => (p.string()?, p.string()?).1,
            200..214 => p.string()?,
            _ => p.text(1)?,
        }
    }
    if first & 0x100_0000 != 0 {
        p.skip(1)?;
    }
    if layout.version >= 186 {
        p.drawn()?;
    }
    if layout.trailing {
        let flags = p.int()?;
        p.skip((flags & 0xF7).count_ones() as usize + usize::from(flags & 2 != 0))?;
    }
    if layout.version >= 209 && state.states2 & 0x2_0000 != 0 {
        extension(p, layout.version, consumers)?;
    }
    Some(Record::Changed)
}

/// What a record adds of the energy each part of the phone took.
fn extension(p: &mut Parcel, version: u32, consumers: &mut [Option<usize>; 2]) -> Option<()> {
    let flags = p.int()?;
    if version == 209 {
        if flags & 1 != 0 {
            consumers[0] = Some(p.table(2)?);
        }
        if flags & 2 != 0 {
            p.varints(consumers[0]?)?;
        }
        if flags & 4 != 0 {
            consumers[1] = Some(p.table(0)?);
        }
        if flags & 8 != 0 {
            p.skip(1)?;
            p.varints(consumers[1]?)?;
        }
        return Some(());
    }
    if flags & 1 != 0 {
        p.skip(2)?;
        p.string()?;
        p.table(1)?;
        // A bundle: its size, its mark, it.
        match p.int()? {
            0 | u32::MAX => {}
            size => p.bytes((size as usize).checked_add(4)?).map(drop)?,
        }
    }
    if flags & 2 != 0 {
        let mut size = p.int()?;
        if size < 2 {
            // Since Android 16 a bundle ends with one word more: whether it holds an intent.
            size = p.int()?;
        }
        p.bytes(size as usize)?;
    }
    if flags & 4 != 0 && p.int()? & 0x8000_0000 != 0 {
        p.skip(1)?;
    }
    Some(())
}

/// A record that says everything.
fn full(p: &mut Parcel, layout: Layout, state: &mut State) -> Option<Record> {
    state.time = p.long()?;
    let word = p.int()?;
    state.level = i64::from(word >> 8 & 0xFF);
    state.status = word >> 16 & 0xF;
    state.plug = plugged(word >> 24 & 0xF)?;
    let both = p.int()? as i32;
    state.temperature = i64::from(both as i16);
    state.volt = i64::from(both >> 16);
    p.skip(layout.full + 1)?;
    if layout.version >= 186 {
        p.drawn()?;
    }
    p.skip(1)?;
    state.states2 = p.int()?;
    // The locks that keep it awake, what woke it, an event: names and who.
    for (flag, code) in [(1 << 28, 0), (1 << 29, 0), (1 << 30, 1)] {
        if word & flag != 0 {
            p.skip(code)?;
            p.string()?;
            p.skip(1)?;
        }
    }
    Some(match word & 0xFF {
        4 => Record::Started,
        what @ (5 | 7) => Record::Clock(p.long()?, what == 5),
        8 => Record::Stopped,
        6 => Record::Overflowed,
        0 => Record::Changed,
        _ => return None,
    })
}

/// `BatteryManager.BATTERY_PLUGGED_…`.
pub(super) fn plugged(kind: u32) -> Option<Plug> {
    Some(match kind {
        0 => Plug::Out,
        1 => Plug::Ac,
        2 => Plug::Usb,
        4 => Plug::Wireless,
        8 => Plug::Dock,
        _ => return None,
    })
}

/// What a fragment's records tell, in a run for each time the phone was on; `None`: that is not its
/// layout. The first run goes on from the fragment before when that one is of the same history.
fn records(data: &[u8], layout: Layout, follows: bool, file: &Arc<str>) -> Option<Told> {
    let mut p = Parcel::new(data);
    let mut state = State {
        time: 0,
        level: 0,
        status: 0,
        plug: Plug::Out,
        temperature: 0,
        volt: 0,
        states2: 0,
    };
    let mut consumers = [None; 2];
    // What the clock said when the other one was at zero; the last time it was set.
    let mut origin: Option<i64> = None;
    let mut known: Option<i64> = None;
    let mut out = Runs::default();
    out.run.follows = follows;
    while p.at < data.len() {
        let first = p.at == 0;
        let what = record(&mut p, layout, &mut state, &mut consumers)?;
        // It begins with the clock, or the phone's start.
        if first && matches!(what, Record::Changed | Record::Stopped) {
            return None;
        }
        let sane = (0..=100).contains(&state.level)
            && state.status <= 5
            && (0..LATEST).contains(&state.time)
            && (!layout.guessed
                || state.status == 0
                || ((-400..=1000).contains(&state.temperature)
                    && (2_000..=16_383).contains(&state.volt)));
        if !sane {
            return None;
        }
        let up = state.time;
        if !matches!(what, Record::Started) {
            out.up = up;
        }
        match what {
            Record::Changed | Record::Overflowed | Record::Stopped => {}
            Record::Started => {
                (origin, known) = (None, None);
                out.start();
            }
            Record::Clock(now, set) => {
                if !(0..LATEST).contains(&now) {
                    return None;
                }
                let set = set && !first;
                out.mark(Mark::Clock { up, now, set });
                origin = (now >= EARLIEST).then_some(now - state.time);
                if let Some(is) = origin {
                    out.moved += known.map_or(0, |was| is - was);
                    known = origin;
                    out.clock(now, state.time)?;
                }
            }
        }
        // A phone that starts knows nothing of its battery yet.
        if state.status == 0 {
            continue;
        }
        let reading = Reading {
            at: origin.unwrap_or(0) + state.time,
            level: state.level,
            plug: Some(state.plug),
            stopped: matches!(what, Record::Stopped),
            full: state.status == 5,
            temperature: Some(state.temperature),
            file: file.clone(),
            ..Default::default()
        };
        match origin {
            Some(_) => out.push(reading)?,
            None => out.hold(reading)?,
        }
    }
    Some(out.finish())
}

/// A fragment's version and records.
type Fragment<'a> = (u32, Cow<'a, [u8]>);

fn fragment(file: &[u8]) -> Option<Fragment<'_>> {
    let size = |file: &[u8]| Some(u32::from_be_bytes(file.get(4..8)?.try_into().ok()?));
    let file = match file.get(..4)? {
        PARCEL => Cow::Borrowed(file.get(8..)?),
        COMPRESSED => {
            let size = size(file).filter(|n| *n <= MAX_FRAGMENT)?;
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&file[8..])
                .take(size.into())
                .read_to_end(&mut out)
                .ok()?;
            Cow::Owned(out)
        }
        _ => Cow::Borrowed(file),
    };
    let mut p = Parcel::new(&file);
    let (version, size) = heading(&mut p)?;
    let start = p.at;
    p.bytes(size)?;
    let records = start..start + size;
    Some((
        version,
        match file {
            Cow::Borrowed(file) => Cow::Borrowed(&file[records]),
            Cow::Owned(file) => Cow::Owned(file[records].to_vec()),
        },
    ))
}

/// The version of a fragment and the size of its records, which come next.
fn heading(p: &mut Parcel) -> Option<(u32, usize)> {
    let version = p.int()?;
    // When it began; then, since Android 16, when it ended and what came before it.
    p.skip(if version & 0xFFFF < 214 { 2 } else { 6 })?;
    Some((version, p.int()? as usize))
}

/// The fragments a file holds, none when its history is elsewhere, `Err` for each that is not there;
/// `None`: not a history.
fn fragments(file: &[u8], summary: bool) -> Option<Vec<Result<Fragment<'_>, String>>> {
    if !summary {
        return Some(vec![Ok(fragment(file)?)]);
    }
    let mut p = Parcel::new(file);
    let version = p.int()?;
    if version & 0xFFFF < 186 {
        // Android 9: when it began, the names its records use, them.
        p.skip(2)?;
        for _ in 0..p.int()? {
            p.skip(1)?;
            p.string()?;
            p.skip(1)?;
        }
        let size = p.int()? as usize;
        return Some(vec![Ok((version, Cow::Borrowed(p.bytes(size)?)))]);
    }
    if p.int()? == 0 {
        return Some(Vec::new());
    }
    let (version, size) = heading(&mut p)?;
    let mut out = vec![Ok((version, Cow::Borrowed(p.bytes(size)?)))];
    // Those written before it, oldest first: a count, or since Android 16 a word before each.
    let mut left = p.int()?;
    while left > 0 {
        if out.len() == MAX_FILES {
            out.push(Err(format!(
                "only its first {MAX_FILES} fragments were read"
            )));
            break;
        }
        let mut next = || {
            let size = p.int()? as usize;
            let bytes = p.bytes(size.checked_next_multiple_of(4)?)?;
            left = if version & 0xFFFF < 214 {
                left - 1
            } else {
                p.int()?
            };
            Some(&bytes[..size])
        };
        let Some(bytes) = next() else {
            out.push(Err("the file is cut short".into()));
            break;
        };
        // One the phone could not read when it wrote them is empty.
        out.push(fragment(bytes).ok_or_else(|| "a fragment of the history is missing".into()));
    }
    // The one held in memory is the last.
    out.rotate_left(1);
    Some(out)
}

/// What a file of the history (`path`) tells. A fragment that cannot be read is left out, and nothing
/// goes on across it.
pub(super) fn told(file: &[u8], path: &Arc<str>) -> Result<Told, String> {
    let summary = !path.to_ascii_lowercase().contains("/battery-history/");
    let list = fragments(file, summary).ok_or("not a battery history")?;
    let (mut out, mut lost, mut read) = (Told::default(), Vec::new(), false);
    // The files of a folder follow one another, as the fragments of a file do.
    let mut follows = !summary;
    for one in list {
        let told = one.and_then(|(version, data)| {
            layouts(version)
                .into_iter()
                .find_map(|layout| records(&data, layout, follows, path))
                .ok_or_else(|| format!("battery history: layout {version} not known"))
        });
        follows = told.is_ok();
        read |= follows;
        match told {
            Ok(told) => {
                out.runs.extend(told.runs);
                out.marks.extend(told.marks);
            }
            Err(why) => {
                // The phone may have been started in it.
                out.marks.push(Mark::Start);
                lost.push(why);
            }
        }
    }
    if !read && !lost.is_empty() {
        return Err(lost.swap_remove(0));
    }
    lost.into_iter().for_each(left_out);
    Ok(out)
}

#[cfg(test)]
pub(super) mod tests;
