//! `/private/var/db/diagnostics/timesync/<16 hexadecimal digits>.timesync`: what the system's log
//! keeps of the clock, the same on an iPhone and on a Mac. At each start, about every hour, and each
//! time the clock is set, it writes its uptime counter beside the clock: a clock set to another
//! time is a jump between two of these readings.
//!
//! The dates a device writes are worth what its clock was: [`changes`] tells from when to when they
//! are doubtful, and what to add to them when that can be known.

use super::*;

/// A file read at most this big (they are 128 KiB).
const MAX_FILE: u64 = 1 << 20;
/// Files read before and after one, at most (nine cover three years of a phone).
const MAX_FILES: u64 = 16;

/// Nanoseconds.
pub(crate) const SECOND: i128 = 1_000_000_000;
/// From this on the clock was set to another time (what a time server corrects stays under 11 s).
const JUMP: i128 = 30 * SECOND;
/// A correction, however small; under it, the same time written twice.
const STEP: i128 = SECOND / 1000;
/// Two readings are at most this far apart.
const BETWEEN: i128 = 2 * 3600 * SECOND;
/// A clock put back by hand is right to the minute.
pub(crate) const PUT_BACK: i128 = 120 * SECOND;
/// How long a device may have gone on writing after its last reading: its extraction.
const EXTRACTION: i128 = 24 * 3600 * SECOND;
/// 2016-01-01: the format is no older, a clock before it has lost the time.
const LOST_BEFORE: i128 = 1_451_606_400 * SECOND;

const LOST: &str = "clock lost at start";
const NEVER_SET: &str = "clock lost at start, never set";
pub(crate) const RESTORED: &str = "clock set to the last time known";
pub(crate) const NEVER_CORRECTED: &str = "clock set to the last time known, never corrected";
const SET: &str = "clock set again";
const WENT_BACK: &str = "clock went back at start";
const CHANGED: &str = "clock changed";
const CORRECTED: &str = "clock corrected";
pub(crate) const ALREADY_WRONG: &str = "clock already wrong";

/// The number a (lower-case) path's file has, when it is one of these.
fn number_of(lower: &str) -> Option<u64> {
    let (_, name) = lower.split_once("/db/diagnostics/timesync/")?;
    let digits = name.strip_suffix(".timesync")?;
    (digits.len() == 16)
        .then(|| u64::from_str_radix(digits, 16).ok())
        .flatten()
}

pub(crate) fn is_timesync(lower: &str) -> bool {
    number_of(lower).is_some()
}

/// Who set the clock, when that is known.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum By {
    Unknown,
    /// What knows the time: it is right, however far it moved.
    Network,
    /// Someone: after the clock was lost, that proves nothing.
    Hand,
    /// The device, to a time it knows, having lost the right one.
    Itself,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Record {
    /// A start, or the one of the file before going on (the same `boot`).
    Start {
        boot: [u8; 16],
        /// What makes nanoseconds of ticks.
        scale: (u32, u32),
        clock: i128,
    },
    /// The uptime counter and the clock at one moment; `set`: written because the clock was set.
    Reading {
        ticks: u64,
        clock: i128,
        set: bool,
        by: By,
    },
}

/// The records of a file, with where each is.
fn records(b: &[u8]) -> Vec<(usize, Record)> {
    fn at<const N: usize>(b: &[u8], from: usize) -> Option<[u8; N]> {
        b.get(from..from + N)?.try_into().ok()
    }
    let u32_at = |from| at(b, from).map(u32::from_le_bytes);
    let clock_at = |from| at(b, from).map(|c| i128::from(i64::from_le_bytes(c)));
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(mark) = at::<4>(b, from) {
        let start = || {
            Some(Record::Start {
                boot: at(b, from + 8)?,
                scale: (u32_at(from + 24)?, u32_at(from + 28)?),
                clock: clock_at(from + 32)?,
            })
        };
        let reading = || {
            Some(Record::Reading {
                set: u32_at(from + 4)? & 1 == 1,
                ticks: at(b, from + 8).map(u64::from_le_bytes)?,
                clock: clock_at(from + 16)?,
                by: By::Unknown,
            })
        };
        let (record, len) = match mark {
            [0xb0, 0xbb, ..] => (start(), 48),
            [b'T', b's', b' ', 0] => (reading(), 32),
            // Not a record: the next one is looked for.
            _ => (None, 4),
        };
        out.extend(record.map(|r| (from, r)));
        from += len;
    }
    out
}

/// The file and the record that tell something.
pub(crate) type Place = (usize, usize);

/// A change of the clock. Times are what the clock said, in nanoseconds since 1970.
pub(crate) struct Change {
    pub place: Place,
    boot: [u8; 16],
    pub event: &'static str,
    /// What it said just before; for one lost or gone back at a start, the last time read before.
    before: Option<i128>,
    after: i128,
    /// By how much it moved, when that is known.
    shift: Option<i128>,
    /// The dates written from `after` to here are doubtful.
    pub until: Option<i128>,
    /// What to add to them, when that is known.
    pub correction: Option<i128>,
    /// Up to here the clock gave the same times when it was right: a date can be of either.
    twice: Option<i128>,
}

/// Whether the clock is to be believed.
#[derive(Clone, Copy, Default, PartialEq)]
enum Clock {
    #[default]
    Right,
    /// It counts from 1970.
    Lost,
    /// The device set it by itself to the last time it knew: late, by as long as it was off.
    Restored,
    /// It was set to another time, and nothing has told yet whether to the right one.
    Moved,
}

#[derive(Default)]
struct Reader {
    /// From this on the clock was set to another time.
    jump: i128,
    out: Vec<Change>,
    is: Clock,
    boot: [u8; 16],
    scale: (u32, u32),
    /// The last reading of this start: uptime and clock.
    last: Option<(i128, i128)>,
    /// The last time read that is a date.
    known: Option<i128>,
    /// The changes since the clock was right, by their place in `out`.
    doubtful: Vec<usize>,
    /// The last time it may have given while it was right.
    right: Option<i128>,
    /// By how much it moved since then.
    away: i128,
    /// Started again since the last change: where the doubtful dates end if the clock then proves
    /// right -- it was corrected in between, by how much is not known.
    restarted: Option<i128>,
    /// Since when it is believed without a proof. It may be ahead since its record begins; late,
    /// since the last start only: it may have stopped while the device was off.
    begun: Option<i128>,
    started: Option<i128>,
}

/// The changes of the clock over files that follow one another, and the dates they make doubtful.
///
/// The clock is believed until it is lost or jumps. It is right again once
/// - something outside the device corrects it by less than a jump: it was compared, and was right;
/// - lost, it is set to later than what the device could know by itself;
/// - set to the last time known, it goes forward, by no one's hand;
/// - it is back where it was before it moved;
/// - the network gives it. What it said before was wrong then, unless it had been found right.
pub(crate) fn changes(
    records: impl IntoIterator<Item = (Place, Record)>,
    jump: i128,
) -> Vec<Change> {
    let mut r = Reader {
        jump,
        ..Default::default()
    };
    for (place, record) in records {
        match record {
            Record::Start { boot, scale, clock } if boot != r.boot => {
                (r.boot, r.scale) = (boot, scale);
                r.start(place, clock);
            }
            Record::Start { .. } => {}
            Record::Reading {
                ticks,
                clock,
                set,
                by,
            } if r.scale.1 != 0 => {
                let up = i128::from(ticks) * i128::from(r.scale.0) / i128::from(r.scale.1);
                r.reading(place, up, clock, set, by);
            }
            Record::Reading { .. } => {}
        }
    }
    r.give_up(EXTRACTION);
    r.out
}

impl Reader {
    fn start(&mut self, place: Place, clock: i128) {
        self.last = None;
        if clock < LOST_BEFORE {
            self.give_up(BETWEEN);
            self.is = Clock::Lost;
            self.note(place, LOST, self.known, clock, None);
            return;
        }
        if let (None, Some(until)) = (self.restarted, self.until()) {
            let end = until + BETWEEN;
            self.restarted = Some(if clock > until { end.min(clock) } else { end });
        }
        if self.is == Clock::Lost || self.known.is_some_and(|k| clock < k - self.jump) {
            self.jump(place, clock, None, By::Unknown);
        } else if self.is == Clock::Right {
            if self.known.is_none() {
                self.begun = Some(clock);
            }
            self.started = Some(clock);
        }
    }

    fn reading(&mut self, place: Place, up: i128, clock: i128, set: bool, by: By) {
        let moved = self.last.map(|(u, c)| (clock - c) - (up - u));
        self.last = Some((up, clock));
        let jumped = match moved {
            Some(m) => m.abs() >= self.jump,
            None => self.is == Clock::Lost && clock >= LOST_BEFORE,
        };
        if jumped {
            return self.jump(place, clock, moved, by);
        }
        self.seen(clock);
        if clock >= LOST_BEFORE {
            self.known = Some(clock);
        }
        if set
            && moved.is_some_and(|m| m.abs() >= STEP)
            && matches!(self.is, Clock::Restored | Clock::Moved)
        {
            self.proved_right();
        }
    }

    /// The clock says `clock`, `moved` further than it should (`None`: by how much is not known).
    fn jump(&mut self, place: Place, clock: i128, moved: Option<i128>, by: By) {
        let before = moved.map(|m| clock - m);
        if let Some(b) = before {
            self.seen(b);
        }
        self.away += moved.unwrap_or(0);
        let back = self.away.abs() < PUT_BACK;
        let given = by == By::Network;
        // Since when it was wrong already, if this is the right time.
        let since = if self.away > 0 {
            self.started
        } else {
            self.begun.or(self.started)
        };
        let (event, is) = match (self.is, moved) {
            _ if by == By::Itself => (RESTORED, Clock::Restored),
            (Clock::Lost, _) if given => (SET, Clock::Right),
            (Clock::Lost | Clock::Restored, Some(_)) if by == By::Hand => {
                (CHANGED, Clock::Restored)
            }
            (Clock::Lost, _) => match self.known {
                Some(k) if clock > k + BETWEEN => (SET, Clock::Right),
                Some(_) => (RESTORED, Clock::Restored),
                None => (SET, Clock::Restored),
            },
            (_, None) => (WENT_BACK, Clock::Restored),
            (Clock::Restored, Some(m)) if m > 0 || given => (CORRECTED, Clock::Right),
            (Clock::Restored, _) => (CHANGED, Clock::Restored),
            (Clock::Moved, _) if back => (CORRECTED, Clock::Right),
            _ if given && back => (CORRECTED, Clock::Right),
            _ if given && since.is_some() => {
                let until = if self.doubtful.is_empty() {
                    before
                } else {
                    self.right
                };
                self.out.push(Change {
                    place,
                    boot: self.boot,
                    event: ALREADY_WRONG,
                    before: None,
                    after: since.unwrap_or(clock),
                    shift: None,
                    until,
                    correction: Some(self.away),
                    twice: until.filter(|_| self.away < 0),
                });
                (CORRECTED, Clock::Right)
            }
            _ => (CHANGED, Clock::Moved),
        };
        self.is = is;
        self.restarted = None;
        if is == Clock::Right {
            self.settle(moved);
        }
        self.note(place, event, before.or(self.known), clock, moved);
        self.known = Some(clock);
    }

    /// Something outside the device found the clock right: since the last change, or since the
    /// device was started again.
    fn proved_right(&mut self) {
        self.is = Clock::Right;
        let Some(i) = self.doubtful.pop() else {
            return;
        };
        let last = &mut self.out[i];
        last.until = self.restarted;
        let mut by = None;
        if self.restarted.is_none() {
            by = last.shift;
            last.event = match last.event {
                RESTORED => SET,
                _ if !self.doubtful.is_empty() => CORRECTED,
                other => other,
            };
        }
        self.settle(by);
    }

    /// The clock is right, `last` further than what it said: what to add to the dates written since
    /// each change.
    fn settle(&mut self, last: Option<i128>) {
        let mut add = last;
        for i in self.doubtful.drain(..).rev() {
            let c = &mut self.out[i];
            c.correction = add;
            c.twice = match add {
                // Ahead: once right, it came to these times again.
                Some(a) if a < 0 => c.until,
                // Late: it went through them before.
                _ if c.after >= LOST_BEFORE && self.right >= Some(c.after) => {
                    c.until.min(self.right)
                }
                _ => None,
            };
            add = add.zip(c.shift).map(|(a, b)| a + b);
        }
        (self.restarted, self.begun, self.started) = (None, None, None);
        self.away = 0;
    }

    /// The clock was lost, or nothing more is known of it: by how much it was wrong will not be
    /// told. It may have written dates for `more` after its last reading.
    fn give_up(&mut self, more: i128) {
        if let Some(i) = self.doubtful.last() {
            let c = &mut self.out[*i];
            c.event = match c.event {
                LOST => NEVER_SET,
                RESTORED => NEVER_CORRECTED,
                other => other,
            };
            c.until = c.until.map(|u| u + more);
        }
        self.settle(None);
    }

    fn note(
        &mut self,
        place: Place,
        event: &'static str,
        before: Option<i128>,
        after: i128,
        shift: Option<i128>,
    ) {
        self.out.push(Change {
            place,
            boot: self.boot,
            event,
            before,
            after,
            shift,
            until: None,
            correction: None,
            twice: None,
        });
        if self.is != Clock::Right {
            if self.doubtful.is_empty() {
                // At a start, its last reading was up to `BETWEEN` before it stopped.
                self.right = before.map(|b| if shift.is_some() { b } else { b + BETWEEN });
            }
            self.doubtful.push(self.out.len() - 1);
            self.seen(after);
        }
    }

    /// The dates written since the last change are doubtful as far as here.
    fn seen(&mut self, clock: i128) {
        if let Some(i) = self.doubtful.last() {
            self.out[*i].until = Some(clock);
        }
    }

    fn until(&self) -> Option<i128> {
        self.out[*self.doubtful.last()?].until
    }
}

impl Change {
    /// Its row, of the artefact `kind`.
    pub(crate) fn row(&self, kind: &str) -> NewArtifact {
        let date = |t: i128| crate::util::unix_seconds_text(t.div_euclid(SECOND).try_into().ok()?);
        let seconds = |d: i128| i64::try_from((d + SECOND / 2).div_euclid(SECOND)).ok();
        let mut a = row(kind);
        // A clock that says 1970 is told where the device's own dates stop.
        let when = self.before.filter(|_| self.after < LOST_BEFORE);
        a.occurred = date(when.unwrap_or(self.after));
        a.title = Some(self.event.into());
        put(&mut a, "event", Some(self.event.into()));
        put(&mut a, "clock_before", self.before.and_then(date));
        put(&mut a, "clock_after", date(self.after));
        put_number(&mut a, "clock_shift", self.shift.and_then(seconds));
        put(&mut a, "doubtful_until", self.until.and_then(date));
        put_number(
            &mut a,
            "clock_correction",
            self.correction.and_then(seconds),
        );
        put(&mut a, "given_twice_until", self.twice.and_then(date));
        a
    }
}

/// One row for each change of the clock. What one was worth shows later, maybe in another file:
/// the files around are read each time, and this one's changes given.
pub(crate) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let lower = input.path.replace('\\', "/").to_ascii_lowercase();
    let number = number_of(&lower).ok_or("not a timesync file")?;
    let whole = |source: &dyn crate::datasource::DataSource| {
        let len = source.len();
        (len <= MAX_FILE).then(|| source.read_range(0..len).ok())?
    };
    let other = |n: Option<u64>| whole(&*(input.sibling)(&format!("{:016x}.timesync", n?))?);
    let own = whole(&*input.source).ok_or("timesync file not read")?;
    let mut files: Vec<Vec<u8>> = (1..=MAX_FILES)
        .map_while(|k| other(number.checked_sub(k)))
        .collect();
    files.reverse();
    let mine = files.len();
    files.push(own);
    files.extend((1..=MAX_FILES).map_while(|k| other(number.checked_add(k))));

    let kind = if is_a_mac(input, "/diagnostics/timesync/") {
        "macos.clock_changes"
    } else {
        "ios.clock_changes"
    };
    let records = files.iter().enumerate().flat_map(|(n, file)| {
        let of = records(file).into_iter();
        of.map(move |(at, record)| ((n, at), record))
    });
    let rows = changes(records, JUMP).into_iter();
    Ok(rows
        .filter(|c| c.place.0 == mine)
        .map(|c| {
            let mut a = c.row(kind);
            a.origin_locator = Some(format!("offset {}", c.place.1));
            put(
                &mut a,
                "boot_session",
                Some(crate::util::uuid_upper(&c.boot)),
            );
            a
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;
    use crate::datasource::DataSource;
    use std::sync::Arc;

    const FOLDER: &str = "/private/var/db/diagnostics/timesync";
    /// 2025-03-03 08:00:00.
    const DAY: f64 = 1_740_988_800.0;
    const HOUR: f64 = 3600.0;

    fn start(boot: u8, clock: f64) -> Vec<u8> {
        let mut b = vec![0xb0, 0xbb, 48, 0, 0, 0, 0, 0];
        b.extend([boot; 16]);
        b.extend(125u32.to_le_bytes());
        b.extend(3u32.to_le_bytes());
        b.extend(((clock * 1e3) as i64 * 1_000_000).to_le_bytes());
        b.extend([0; 8]);
        b
    }

    fn reading(up: f64, clock: f64, set: bool) -> Vec<u8> {
        let mut b = b"Ts \0".to_vec();
        b.extend(u32::from(set).to_le_bytes());
        b.extend(((up * 1e3) as u64 * 24_000).to_le_bytes());
        b.extend(((clock * 1e3) as i64 * 1_000_000).to_le_bytes());
        b.extend([0; 8]);
        b
    }

    /// The rows of the file at `mine`, `there` being files of the volume.
    fn rows_of(files: &[Vec<u8>], mine: usize, there: &[&str]) -> Vec<NewArtifact> {
        let named = |n: usize| format!("{:016x}.timesync", n + 9);
        let source =
            |n: usize| -> Arc<dyn DataSource> { Arc::new(BytesSource::new(files[n].clone())) };
        read(&Input {
            path: &format!("{FOLDER}/{}", named(mine)),
            source: source(mine),
            sibling: &|p| {
                (there.contains(&p))
                    .then_some(0)
                    .or_else(|| (0..files.len()).find(|n| named(*n) == p))
                    .map(source)
            },
        })
        .unwrap()
    }

    /// Event, clock after, doubtful until, correction.
    fn told(files: &[Vec<u8>]) -> Vec<(String, String, String, Option<i64>)> {
        let text = |a: &NewArtifact, c: &str| {
            let v = a.data.get(c).and_then(|v| v.as_str());
            v.unwrap_or("-").to_string()
        };
        (0..files.len())
            .flat_map(|n| rows_of(files, n, &[]))
            .map(|a| {
                (
                    text(&a, "event"),
                    text(&a, "clock_after"),
                    text(&a, "doubtful_until"),
                    a.data.get("clock_correction").and_then(|v| v.as_i64()),
                )
            })
            .collect()
    }

    fn row_of(
        e: &str,
        after: &str,
        until: &str,
        add: Option<i64>,
    ) -> (String, String, String, Option<i64>) {
        (e.into(), after.into(), until.into(), add)
    }

    /// The device is on and right, then its battery dies; it starts again in 1970 and sets its clock
    /// to the last time it knew, ten minutes before.
    fn battery_dead() -> Vec<u8> {
        [
            start(1, DAY),
            reading(20.0, DAY + 20.0, false),
            reading(HOUR, DAY + HOUR + 0.05, true),
            start(2, 100.0),
            reading(110.0, 110.0, false),
            reading(120.0, DAY + HOUR - 600.0, true),
            reading(120.0 + HOUR, DAY + 2.0 * HOUR - 600.0, false),
        ]
        .concat()
    }

    #[test]
    fn a_clock_lost_then_corrected_says_by_how_much_its_dates_are_off() {
        // Two days later the network gives the time.
        let up = 120.0 + 2.0 * HOUR;
        let late = 2.0 * 24.0 * HOUR;
        let file = [
            battery_dead(),
            reading(up, DAY + 3.0 * HOUR - 600.0 + late, false),
            reading(up + 60.0, DAY + 3.0 * HOUR - 540.0 + late - 0.3, true),
        ]
        .concat();
        let shift = (DAY + HOUR - 600.0 - 120.0 + late) as i64;
        assert_eq!(
            told(std::slice::from_ref(&file)),
            [
                row_of(
                    LOST,
                    "1970-01-01 00:01:40",
                    "1970-01-01 00:02:00",
                    Some(shift)
                ),
                row_of(
                    RESTORED,
                    "2025-03-03 08:50:00",
                    "2025-03-03 10:50:00",
                    Some(172_800)
                ),
                row_of(CORRECTED, "2025-03-05 10:50:00", "-", None),
            ]
        );
        let rows = rows_of(std::slice::from_ref(&file), 0, &[]);
        assert_eq!(rows[0].kind, "ios.clock_changes");
        assert_eq!(rows[0].occurred.as_deref(), Some("2025-03-03 09:00:00"));
        assert_eq!(rows[0].data["clock_before"], "2025-03-03 09:00:00");
        assert_eq!(rows[2].data["clock_before"], "2025-03-03 10:50:00");
        assert_eq!(rows[2].data["clock_shift"], 172_800);
        // What it gave between the last reading and its end is not known: two hours at most.
        assert_eq!(rows[1].data["given_twice_until"], "2025-03-03 10:50:00");
        assert!(!rows[0].data.contains_key("given_twice_until"));
        assert_eq!(rows[0].origin_locator.as_deref(), Some("offset 112"));
        assert_eq!(
            rows[0].data["boot_session"],
            "02020202-0202-0202-0202-020202020202"
        );
        // The same on a Mac.
        let mac = "/private/var/db/dslocal/nodes/Default/users/root.plist";
        assert_eq!(rows_of(&[file], 0, &[mac])[0].kind, "macos.clock_changes");
    }

    #[test]
    fn a_clock_never_corrected_leaves_its_dates_doubtful() {
        let lost = row_of(LOST, "1970-01-01 00:01:40", "1970-01-01 00:02:00", None);
        // To its last reading, and what an extraction takes.
        assert_eq!(
            told(&[battery_dead()]),
            [
                lost.clone(),
                row_of(
                    NEVER_CORRECTED,
                    "2025-03-03 08:50:00",
                    "2025-03-04 09:50:00",
                    None
                ),
            ]
        );
        // Lost again, then never set: two hours, there was no reading later.
        let file = [battery_dead(), start(3, 5.0), reading(10.0, 10.0, false)].concat();
        assert_eq!(
            told(&[file])[1..],
            [
                row_of(
                    NEVER_CORRECTED,
                    "2025-03-03 08:50:00",
                    "2025-03-03 11:50:00",
                    None
                ),
                row_of(
                    NEVER_SET,
                    "1970-01-01 00:00:05",
                    "1970-01-02 00:00:10",
                    None
                ),
            ]
        );
    }

    #[test]
    fn a_clock_something_outside_set_is_right() {
        // Set to a day after the last time known: the device cannot know it by itself.
        let from_outside = [
            start(1, DAY),
            reading(20.0, DAY + 20.0, false),
            start(2, 6.0),
            reading(8.0, 8.0, false),
            reading(600.0, DAY + 24.0 * HOUR, true),
        ]
        .concat();
        let r = told(&[from_outside]);
        assert_eq!(r[0].2, "1970-01-01 00:10:00");
        assert_eq!(r[1], row_of(SET, "2025-03-04 08:00:00", "-", None));
        // Set to a time the device could know, and found right.
        let found_right = [battery_dead(), reading(5000.0, DAY + 7880.02, true)].concat();
        assert_eq!(
            told(&[found_right])[1],
            row_of(SET, "2025-03-03 08:50:00", "-", None)
        );
        // Forty seconds of drift taken back.
        let drift = [
            start(1, DAY),
            reading(20.0, DAY + 20.0, false),
            reading(80.0, DAY + 120.0, true),
            reading(90.0, DAY + 130.2, true),
        ]
        .concat();
        assert_eq!(
            told(&[drift]),
            [row_of(CHANGED, "2025-03-03 08:02:00", "-", None)]
        );
    }

    #[test]
    fn a_clock_moved_and_put_back_was_wrong_in_between() {
        let moved = |back: f64| {
            [
                start(1, DAY),
                reading(20.0, DAY + 20.0, false),
                reading(60.0, DAY + 60.0 - 24.0 * HOUR, true),
                reading(HOUR, DAY + HOUR - 24.0 * HOUR, false),
                reading(2.0 * HOUR, DAY + 2.0 * HOUR + back, true),
            ]
            .concat()
        };
        assert_eq!(
            told(&[moved(-40.0)]),
            [
                row_of(
                    CHANGED,
                    "2025-03-02 08:01:00",
                    "2025-03-02 10:00:00",
                    Some(86_360)
                ),
                row_of(CORRECTED, "2025-03-03 09:59:20", "-", None),
            ]
        );
        let twice = |files: &[Vec<u8>]| rows_of(files, 0, &[])[0].data["given_twice_until"].clone();
        // It had been through that morning before.
        assert_eq!(twice(&[moved(-40.0)]), "2025-03-02 10:00:00");
        // To yet another time: nothing tells which one is right.
        let r = told(&[moved(5.0 * HOUR)]);
        assert_eq!((r[0].0.as_str(), r[0].3), (CHANGED, None));
        assert_eq!(
            (r[1].0.as_str(), r[1].2.as_str()),
            (CHANGED, "2025-03-04 15:00:00")
        );
        // A day ahead, then put back: it comes to that day again.
        let ahead = [
            start(1, DAY),
            reading(20.0, DAY + 20.0, false),
            reading(60.0, DAY + 60.0 + 24.0 * HOUR, true),
            reading(HOUR, DAY + HOUR, true),
        ]
        .concat();
        assert_eq!(told(std::slice::from_ref(&ahead))[0].3, Some(-86_400));
        assert_eq!(twice(&[ahead]), "2025-03-04 09:00:00");
    }

    #[test]
    fn a_wrong_clock_outlives_a_restart() {
        // Started again, and only then set forward.
        let later = 5.0 * 24.0 * HOUR;
        let again = |clock: f64| {
            [
                battery_dead(),
                start(3, clock),
                reading(10.0, clock + 10.0, false),
            ]
            .concat()
        };
        let corrected = [
            again(DAY + 3.0 * HOUR),
            reading(20.0, DAY + 3.0 * HOUR + 20.0 + later, true),
        ]
        .concat();
        assert_eq!(
            told(&[corrected])[1],
            row_of(
                RESTORED,
                "2025-03-03 08:50:00",
                "2025-03-03 11:00:20",
                Some(432_000)
            )
        );
        // Right when it starts again: corrected while it could not be seen.
        let unseen = [again(DAY + later), reading(20.0, DAY + later + 20.1, true)].concat();
        assert_eq!(
            told(&[unseen])[1],
            row_of(RESTORED, "2025-03-03 08:50:00", "2025-03-03 11:50:00", None)
        );
        // Earlier than it ever said, without having lost the time.
        let back = [
            start(1, DAY),
            reading(20.0, DAY + 20.0, false),
            start(2, DAY - HOUR),
        ]
        .concat();
        assert_eq!(told(&[back])[0].0, WENT_BACK);
    }

    #[test]
    fn the_files_are_read_together_and_each_gives_its_own_changes() {
        let whole = [battery_dead(), reading(9000.0, DAY + 1e6, true)].concat();
        // Cut inside a start: the next file begins with that start again.
        let cut = 48 + 64 + 48 + 32;
        let second = [start(2, DAY), whole[cut..].to_vec()].concat();
        let files = [whole[..cut].to_vec(), second];
        assert_eq!(told(&files), told(&[whole]));
        assert_eq!(rows_of(&files, 0, &[]).len(), 1);
        assert_eq!(rows_of(&files, 1, &[]).len(), 2);
    }

    #[test]
    fn damaged_files_never_panic() {
        let good = [battery_dead(), reading(9000.0, DAY + 1e6, true)].concat();
        for i in 0..good.len() {
            for bad in [0, 0x7f, 0xff] {
                let mut b = good.clone();
                b[i] = bad;
                b[(i * 7) % good.len()] ^= 0x80;
                let _ = told(&[b.clone(), b[i..].to_vec()]);
            }
        }
        assert!(told(&[Vec::new()]).is_empty());
    }

    /// `FORENSICS_TIMESYNC=<a folder of .timesync files>`: what is told of them.
    #[test]
    #[ignore = "needs a real device's timesync files"]
    fn real_timesync() {
        let dir = std::env::var("FORENSICS_TIMESYNC").unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.unwrap().file_name().into_string().ok())
            .filter(|n| n.ends_with(".timesync"))
            .collect();
        names.sort();
        let open = |n: &str| -> Option<Arc<dyn DataSource>> {
            Some(Arc::new(BytesSource::new(
                std::fs::read(format!("{dir}/{n}")).ok()?,
            )))
        };
        for n in &names {
            let rows = read(&Input {
                path: &format!("{FOLDER}/{n}"),
                source: open(n).unwrap(),
                sibling: &open,
            })
            .unwrap();
            println!("{n}: {} changes", rows.len());
            for a in rows {
                println!("  {:?} {:?}", a.occurred, a.data);
            }
        }
    }
}
