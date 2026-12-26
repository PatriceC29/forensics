//! The changes of a phone's clock, from what the history of its battery notes of it.
//!
//! The system writes its clock beside a counter no setting changes: as the phone starts, as a fragment
//! begins, each time the clock is set. Set to another time, it is a jump between two of these marks.
//! Which side of a jump is wrong is for [`timesync`] to tell, as for an iPhone. An Android phone gives
//! two more clues:
//! - who set it. Its settings set a whole minute, or a date that keeps the hour: whole days. The
//!   network does neither, and is believed;
//! - a clock that lost the time is first set by the system to its own date, seconds after the start:
//!   that is no better.
//!
//! Less than a minute is no change: a Samsung notes some marks up to half a minute late.
//!
//! Checked on virtual phones (Android 9, 12 and 15) whose clock was set, by hand and by the network,
//! and lost.

use std::collections::HashMap;
use std::sync::Arc;

use super::super::{put, xml_root};
use super::{Mark, Phone, Store, AHEAD, BY_ZONE, MAX_FILES};
use crate::artifacts::macos::timesync::{self, By, Place, Record, SECOND};
use crate::artifacts::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::job::{check_cancelled, left_out, noting_left_out};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// How long after its start a phone that lost the time takes the date of its system, at most.
const STARTING: i64 = 10_000;
/// A history goes on from the one before when its clock does: they may be hours apart, the phone full
/// and quiet, and the local time of a log another zone's.
const FOLLOWS: i64 = 26 * HOUR;
/// Bytes of logs read for one file at most: Samsung keeps 40, of some megabytes.
const MAX_LOGS: u64 = 512 << 20;
/// Less than this (nanoseconds) is no change.
const JUMP: i128 = AHEAD as i128 / 1000 * SECOND;
/// Times a clock comes back to that are looked for, at most, between two starts.
const MAX_KEPT: usize = 256;

const SYSTEM_DATE: &str = "clock set to the date of its system";
const SYSTEM_DATE_KEPT: &str = "clock set to the date of its system, never corrected";

/// Who set a clock, from what it said then and how far it moved.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Who {
    Hand,
    /// By whole days: a date set by hand, or the network putting one right.
    Days,
    Network,
    System,
}

impl Who {
    fn of(moved: i64, now: i64) -> Who {
        // An hour more or less, where summer time begins or ends in between.
        let days = [-HOUR, 0, HOUR].into_iter().any(|h| {
            let moved = moved.abs() + h;
            moved > DAY / 2 && (moved + AHEAD / 2) % DAY < AHEAD
        });
        if now.rem_euclid(60_000) < 1_000 {
            Who::Hand
        } else if days {
            Who::Days
        } else {
            Who::Network
        }
    }
}

/// A file's marks.
type File = (Arc<str>, Vec<Mark>);

/// The changes one file tells (`marks`: its own). What one was worth shows later, maybe in another file:
/// all are read, for each that has one.
pub(super) fn changes(phone: &Phone, store: Store, marks: Vec<Mark>) -> Vec<NewArtifact> {
    let noted = |mark: &Mark| matches!(mark, Mark::Clock { .. });
    if !matches!(store, Store::History | Store::Log) || !marks.iter().any(noted) {
        return Vec::new();
    }
    let read = |s: Store| {
        let mut left = MAX_LOGS;
        let mut files: Vec<File> = Vec::new();
        for path in s.files(phone, MAX_FILES / 2, MAX_FILES / 2) {
            if check_cancelled().is_err() {
                break;
            }
            let marks = if *path == *phone.own {
                marks.clone()
            } else {
                let Some(size) = phone.open(&path).map(|source| source.len()) else {
                    continue;
                };
                let told = (size <= left).then(|| {
                    left -= size;
                    // What it leaves out, or why it cannot be read, it says when its turn comes.
                    noting_left_out(|| phone.told(s, &path)).0
                });
                if told.is_none() {
                    left_out(
                        "too many logs beside it: what its clock was before may not be known"
                            .into(),
                    );
                }
                // The phone may have been started in one that cannot be read.
                let told = told.and_then(Result::ok);
                told.map_or_else(|| vec![Mark::Start], |told| told.marks)
            };
            files.push((path, marks));
        }
        files
    };
    let history = match store {
        Store::History => read(Store::History),
        _ => vec![(phone.own.into(), marks.clone())],
    };
    let rows = told(phone, store, &history);
    if rows.is_empty() {
        return rows;
    }
    let mut files = read(Store::Log);
    if files.is_empty() {
        return rows;
    }
    match store {
        Store::History => files.extend(history),
        _ => files.extend(read(Store::History)),
    }
    told(phone, store, &files)
}

/// The changes the phone's own file tells, among `files` in the order of time.
fn told(phone: &Phone, store: Store, files: &[File]) -> Vec<NewArtifact> {
    let mut who = HashMap::new();
    let mut chains = chains(files, &mut who);
    let last = chains.len().saturating_sub(1);
    let mut rows = Vec::new();
    for (n, records) in chains.iter_mut().enumerate() {
        judge(records, &mut who, || n == last && sets_itself(phone));
        let changes = timesync::changes(records.iter().copied(), JUMP);
        for mut c in changes {
            if *files[c.place.0].0 != *phone.own {
                continue;
            }
            let who = who
                .get(&c.place)
                .filter(|_| c.event != timesync::ALREADY_WRONG);
            if who == Some(&Who::System) {
                c.event = match c.event {
                    timesync::RESTORED => SYSTEM_DATE,
                    timesync::NEVER_CORRECTED => SYSTEM_DATE_KEPT,
                    other => other,
                };
            }
            let mut a = c.row("android.clock_changes");
            let how = match who {
                Some(Who::Hand) => Some("probably by hand"),
                // Put right later, it was no network's.
                Some(Who::Days) => c.correction.map(|_| "probably by hand"),
                Some(Who::Network) => Some("probably automatic"),
                _ => None,
            };
            put(&mut a, "how_set", how.map(Into::into));
            put(&mut a, "source", Some(store.name().into()));
            let zone = (store == Store::Log).then(|| BY_ZONE.into());
            put(&mut a, "dated_by", zone);
            rows.push(a);
        }
    }
    rows
}

/// Whether the phone sets its clock by itself, as its settings say.
fn sets_itself(phone: &Phone) -> bool {
    let path = format!("{}/system/users/0/settings_global.xml", phone.root);
    let setting = || {
        let root = xml_root(&Input {
            path: &path,
            source: phone.open(&path)?,
            sibling: phone.input.sibling,
        })?;
        let mut settings = root.children_named("setting");
        let auto = settings.find(|s| s.attr("name") == Some("auto_time"))?;
        Some(auto.attr("value")? == "1")
    };
    setting().unwrap_or(false)
}

/// The history a file is a part of: a folder's fragments, or the file.
fn history_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((folder, _)) if folder.contains("/battery-history") => folder,
        _ => path,
    }
}

/// The marks as [`timesync`] takes them, a list for each time the clock goes on from a history to the
/// next, and who made its jumps.
fn chains(files: &[File], who: &mut HashMap<Place, Who>) -> Vec<Vec<(Place, Record)>> {
    let first = |marks: &[Mark]| {
        marks.iter().find_map(|mark| match *mark {
            Mark::Clock { up, now, .. } => Some((up, now)),
            _ => None,
        })
    };
    let is_log = |path: &str| path.contains("/log/batterystats/");
    // The histories, by their first file: what Samsung is about to put away comes before the current one.
    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_by_key(|n| !is_log(&files[*n].0) && !files[*n].0.contains("/temporary/"));
    let mut histories: Vec<(&str, i64)> = Vec::new();
    for n in &order {
        let (path, marks) = &files[*n];
        if histories
            .last()
            .is_none_or(|(of, _)| *of != history_of(path))
        {
            histories.extend(first(marks).map(|(_, now)| (history_of(path), now)));
        }
    }
    // Told again by a better file, the next ones: a log is in whole seconds, maybe of another zone.
    let again = |of: &str| {
        let at = histories.iter().position(|(path, _)| *path == of)?;
        let now = histories[at].1;
        histories[at + 1..].iter().find(|(path, then)| {
            let apart = (now - then).abs();
            let hours = if is_log(of) {
                apart % (HOUR / 4)
            } else {
                apart
            };
            !is_log(path) && apart < FOLLOWS && (hours <= 2_000 || HOUR / 4 - hours <= 2_000)
        })
    };
    order.retain(|n| again(history_of(&files[*n].0)).is_none());

    let mut out: Vec<Vec<(Place, Record)>> = Vec::new();
    let mut history = "";
    // What makes one counter of all the histories'.
    let mut base = 0;
    // The last mark: the counter, the clock. Before the last start, what the clock said.
    let mut last: Option<(i64, i64)> = None;
    let mut before: Option<i64> = None;
    // A start is to be told; since when the phone is on, until its clock is set.
    let mut begins = false;
    let mut started: Option<i64> = None;
    let mut boot = 0u128;
    for (k, &n) in order.iter().enumerate() {
        let (path, marks) = &files[n];
        let Some((up, now)) = first(marks) else {
            // Nothing of the clock; the phone may have been started there.
            if marks.contains(&Mark::Start) {
                (last, begins, started) = (None, true, None);
            }
            continue;
        };
        // The marks of the history's next file.
        let after = order.get(k + 1).map(|n| &files[*n]);
        let after = after.filter(|(next, _)| history_of(next) == history_of(path));
        let after = after.map_or(&[][..], |(_, marks)| marks);
        if history != history_of(path) {
            history = history_of(path);
            // Nothing is told of the clock between two histories: it went on.
            let gap = last.map(|(up, was)| (up, now - was));
            if let Some((last, gap)) = gap.filter(|(_, gap)| gap.abs() < FOLLOWS) {
                base = last + gap - up;
            } else {
                out.push(Vec::new());
                (base, last, before, begins) = ((1 << 50) - up, None, None, true);
            }
        }
        let Some(records) = out.last_mut() else {
            continue;
        };
        for (i, mark) in marks.iter().enumerate() {
            let place = (n, i);
            let mut by = By::Unknown;
            let (up, now) = match *mark {
                Mark::Start => {
                    before = last.map(|(_, now)| now).or(before);
                    (last, begins, started) = (None, true, Some(i64::MAX));
                    continue;
                }
                // What the clock said then.
                Mark::Last(up) => match last {
                    Some((then, now)) => (base + up, now + (base + up - then)),
                    None => continue,
                },
                Mark::Clock { up, now, set } => {
                    let up = base + up;
                    let origin = now - up;
                    let was = last.map(|(up, now)| now - up);
                    if let Some(was) = was.filter(|was| (origin - was).abs() >= AHEAD) {
                        let next = marks[i + 1..].iter().chain(after);
                        let mut next = next.take_while(|mark| **mark != Mark::Start);
                        let next = next.find_map(|mark| match *mark {
                            Mark::Clock { up, now, set } => Some((base + up, now, set)),
                            _ => None,
                        });
                        // The change's own mark, or the one a file begins with at that moment.
                        let own = next.is_some_and(|(u, t, set)| {
                            set && u - up < 1_000 && (t - u - origin).abs() < 1_000
                        });
                        let goes_back = next.map_or(origin - was < FOLLOWS, |(u, t, _)| {
                            (t - u - was).abs() < AHEAD
                        });
                        if !set && !own && origin > was && goes_back {
                            // Noted late, not changed.
                            continue;
                        }
                        if !set && !own && first(&marks[..i]).is_none() {
                            // A file may be missing before this one, and a start with it.
                            (last, begins, started) = (None, true, None);
                        }
                        let start = started.take();
                        let own_date = start.is_some_and(|start| {
                            before.map_or(up - start < STARTING, |before| now < before)
                        });
                        if own_date && origin > was {
                            by = By::Itself;
                            who.insert(place, Who::System);
                        } else if last.is_some() {
                            let of = if set || own {
                                Who::of(origin - was, now)
                            } else {
                                // Nobody noted it: the phone was starting, no one at its settings.
                                Who::Network
                            };
                            by = if of == Who::Network { By::Network } else { by };
                            who.insert(place, of);
                        }
                    }
                    if std::mem::take(&mut begins) {
                        boot += 1;
                        started = started.map(|_| up);
                        let start = Record::Start {
                            boot: boot.to_le_bytes(),
                            // Milliseconds.
                            scale: (1_000_000, 1),
                            clock: i128::from(now) * SECOND / 1000,
                        };
                        records.push((place, start));
                    }
                    (up, now)
                }
            };
            last = Some((up, now));
            let reading = Record::Reading {
                ticks: up.max(0) as u64,
                clock: i128::from(now) * SECOND / 1000,
                set: false,
                by,
            };
            records.push((place, reading));
        }
    }
    out
}

/// A time a clock kept for a while: how far it was from the counter.
struct Kept {
    from_counter: i128,
    /// Ticks of the counter.
    lasted: u64,
    times: usize,
    by_network: bool,
}

/// Says which jumps set the right time, between two starts, where that can be told: the time the clock
/// kept the longest of those the network gave it or it came back to; else the last one of all, on a
/// phone that sets its clock by itself (`sets_itself`), unless it was set by hand.
fn judge(
    records: &mut [(Place, Record)],
    who: &mut HashMap<Place, Who>,
    sets_itself: impl FnOnce() -> bool,
) {
    let mut sets_itself = Some(sets_itself);
    let mut end = records.len();
    while end > 0 {
        let start = records[..end]
            .iter()
            .rposition(|(_, r)| matches!(r, Record::Start { .. }));
        let start = start.unwrap_or(0);
        let mut kept: Vec<Kept> = Vec::new();
        // The reading where each jump is, and the time it set.
        let mut jumps: Vec<(usize, usize)> = Vec::new();
        let mut last: Option<(u64, i128, usize)> = None;
        for (i, (_, record)) in (start..).zip(&records[start..end]) {
            let Record::Reading {
                ticks, clock, by, ..
            } = *record
            else {
                continue;
            };
            let from_counter = clock - i128::from(ticks) * SECOND / 1000;
            if let Some((then, _, at)) = last {
                kept[at].lasted += ticks.saturating_sub(then);
            }
            let same = last.filter(|(_, was, _)| (from_counter - was).abs() < JUMP);
            let at = same.map(|(.., at)| at).unwrap_or_else(|| {
                let near = |k: &Kept| (from_counter - k.from_counter).abs() < timesync::PUT_BACK;
                let at = kept
                    .iter()
                    .take(MAX_KEPT)
                    .position(near)
                    .unwrap_or_else(|| {
                        kept.push(Kept {
                            from_counter,
                            lasted: 0,
                            times: 0,
                            by_network: false,
                        });
                        kept.len() - 1
                    });
                kept[at].times += 1;
                kept[at].by_network |= by == By::Network;
                if last.is_some() {
                    jumps.push((i, at));
                }
                at
            });
            last = Some((ticks, from_counter, at));
        }
        let told = kept
            .iter()
            .enumerate()
            .filter(|(_, k)| k.by_network || k.times > 1);
        let mut right = told.max_by_key(|(_, k)| k.lasted).map(|(at, _)| at);
        if let Some((i, at)) = jumps.last() {
            // Only for the last of all: what the settings were before is not known.
            let phone = sets_itself.take();
            let by_hand = matches!(who.get(&records[*i].0), Some(Who::Hand | Who::System));
            if right.is_none() && !by_hand && phone.is_some_and(|sets| sets()) {
                right = Some(*at);
            }
        }
        for (i, at) in jumps {
            let (place, record) = &mut records[i];
            if let Record::Reading { by, .. } = record {
                *by = match who.get(place) {
                    _ if *by == By::Itself => By::Itself,
                    _ if right == Some(at) => By::Network,
                    Some(Who::Hand | Who::Days) => By::Hand,
                    _ => By::Unknown,
                };
            }
            // No network moves a right clock by whole days.
            if right.is_some_and(|right| right != at) && who.get(place) == Some(&Who::Days) {
                who.insert(*place, Who::Hand);
            }
        }
        end = start;
    }
}

#[cfg(test)]
mod tests;
