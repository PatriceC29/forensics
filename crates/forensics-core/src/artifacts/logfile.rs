//! The NTFS transaction log (`$LogFile`): the redo and undo of every metadata
//! change NTFS made, in the order it made them. Only the changes to a
//! directory's *index* are interpreted here -- they carry the name of the file
//! (`$FILE_NAME`: its parent folder, its dates, its size) -- which gives, for
//! the last hours or days a volume was in use, **files created, renamed,
//! moved and deleted**, and the files **written to**, even those long gone, with the
//! name before and after.
//!
//! Layout (reverse-engineered, checked against a volume made on Windows 11 with
//! known operations, `testdata/logfile`): two *restart pages* (`RSTR`) -- the
//! log page size, the number of bits of an LSN that hold its sequence number --
//! then *log pages* (`RCRD`), each protected by an update sequence array and
//! holding records from offset 0x40. A record: a 0x30-byte header (its LSN, the
//! previous one of the client, the length of its data, its transaction, ...) then
//! an `NTFS_LOG_RECORD` -- the redo and undo operation codes, the offsets and
//! lengths of the redo and undo data, the target. An LSN is
//! `sequence << (64 - bits) | offset / 8`: **a record is where its own LSN says
//! it is**, which is how records are found without trusting a page's "next record"
//! pointer, and how stale records (a log that was reset still holds the old
//! ones) are told from noise. Records are read in LSN order.
//!
//! What is read (operations, by NTFS's own numbers): 12 and 14 add an index
//! entry (root of the index, or an index buffer), 13 and 15 delete one (the
//! entry is in the *undo* data), 19 and 20 update a file name in place, 2
//! initialises a file record, 7 rewrites a value of a file record in place (the
//! first attribute's times, `$STANDARD_INFORMATION`: a write; a file record is
//! told by where the log says it is, `record_number`). A rename or move is a delete and an add of the
//! same file a few records apart; a creation is an add with an initialised
//! record; a deletion is a delete with no add. The time of a rename or a move is
//! that of the file-name update that follows; the time of a creation is the
//! file's own; **a deletion has no time in the log** (its place in the order is
//! what is known).

use std::collections::HashMap;

use super::usn::{names, ATTRIBUTES};
use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::dates;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};

/// The log is read whole, in pieces of this many pages.
const MAX_LOG: u64 = 1 << 30;
/// Events kept (the index changes of a very busy volume).
const MAX_EVENTS: usize = 3_000_000;
/// A record's data at most (a page is 4 KiB; a spanning record is a few).
const MAX_RECORD: usize = 1 << 20;
/// Records between a delete and the add of the same file for them to be one rename.
const WINDOW: usize = 24;
const MIN_FILETIME: u64 = 124_000_000_000_000_000;
const MAX_FILETIME: u64 = 157_000_000_000_000_000;

/// The sizes the restart area gives.
struct Layout {
    page: usize,
    data_offset: usize,
    seq_bits: u32,
}

/// What a file name the log shows holds.
#[derive(Clone)]
struct Name {
    record: u64,
    sequence: u64,
    parent: u64,
    parent_sequence: u64,
    times: [u64; 4],
    size: u64,
    flags: u32,
    namespace: u8,
    name: String,
    /// The transaction the log record was part of.
    tid: u32,
}

enum Event {
    Add(Name),
    Delete(Name),
    /// A file name updated in place: the four times it was given.
    Update([u64; 4]),
    /// A file record initialised: its number, and where the log says it is
    /// (`target_vcn`, `cluster_index`: see [`record_number`]).
    Init {
        record: u64,
        vcn: u64,
        index: u64,
    },
    /// The sizes of an attribute set anew (`SetNewAttributeSizes`): allocated,
    /// real. Of a file's data when it grows or is written.
    Size {
        vcn: u64,
        index: u64,
        real: u64,
    },
    /// The times of a file's `$STANDARD_INFORMATION` rewritten in place --
    /// what a write to the file, or a touch, does -- starting at the time
    /// `first` (0 created, 1 modified, 2 MFT changed, 3 accessed); a time left
    /// as it was is `None`.
    Touch {
        /// The transaction it was part of.
        tid: u32,
        vcn: u64,
        index: u64,
        first: usize,
        times: [Option<u64>; 4],
    },
}

/// [`fix_up`] on the page itself; `false` (and the page as it was) when the
/// update sequence array does not match.
fn fix_up_in_place(page: &mut [u8]) -> bool {
    match fix_up(page) {
        Some(fixed) => {
            page.copy_from_slice(&fixed);
            true
        }
        None => false,
    }
}

fn fix_up(page: &[u8]) -> Option<Vec<u8>> {
    let (at, count) = (usize::from(le16(page, 4)?), usize::from(le16(page, 6)?));
    if count < 2 || at + count * 2 > page.len() || (count - 1) * 512 > page.len() {
        return None;
    }
    let mut out = page.to_vec();
    for i in 1..count {
        let end = i * 512;
        if end > out.len() || out[end - 2..end] != page[at..at + 2] {
            return None;
        }
        out[end - 2..end].copy_from_slice(&page[at + 2 * i..at + 2 * i + 2]);
    }
    Some(out)
}

fn layout(restart: &[u8]) -> Option<Layout> {
    if restart.get(..4)? != b"RSTR" && restart.get(..4)? != b"CHKD" {
        return None;
    }
    let page = le32(restart, 0x14)? as usize;
    let area = usize::from(le16(restart, 0x18)?);
    if !(512..=65_536).contains(&page) || !page.is_power_of_two() {
        return None;
    }
    let fixed = fix_up(restart.get(..page)?)?;
    let seq_bits = le32(&fixed, area + 0x10)?;
    let data_offset = usize::from(le16(&fixed, area + 0x26)?);
    ((32..=63).contains(&seq_bits) && (0x28..page).contains(&data_offset)).then_some(Layout {
        page,
        data_offset,
        seq_bits,
    })
}

fn time(t: u64) -> Option<u64> {
    (MIN_FILETIME..=MAX_FILETIME).contains(&t).then_some(t)
}

/// A `$FILE_NAME` index entry: the file reference, a key (the name), flags.
fn entry(b: &[u8]) -> Option<Name> {
    let reference = le64(b, 0)?;
    let (len, key) = (usize::from(le16(b, 8)?), usize::from(le16(b, 10)?));
    let k = b.get(0x10..0x10 + key)?;
    let chars = usize::from(*k.get(0x40)?);
    if len < 0x10 + key || key < 0x42 + chars * 2 || chars == 0 {
        return None;
    }
    let units: Vec<u16> = k
        .get(0x42..0x42 + chars * 2)?
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let parent = le64(k, 0)?;
    Some(Name {
        record: reference & 0xFFFF_FFFF_FFFF,
        sequence: reference >> 48,
        parent: parent & 0xFFFF_FFFF_FFFF,
        parent_sequence: parent >> 48,
        times: [le64(k, 8)?, le64(k, 16)?, le64(k, 24)?, le64(k, 32)?],
        size: le64(k, 0x30)?,
        flags: le32(k, 0x38)?,
        namespace: *k.get(0x41)?,
        name: String::from_utf16_lossy(&units),
        tid: 0,
    })
}

/// Every record of the log, in LSN order, as the events they stand for.
fn events(log: Vec<u8>) -> Vec<(u64, Event)> {
    let mut out: Vec<(u64, Event)> = Vec::new();
    records(log, &mut |lsn, tid, data| {
        if let Some(e) = event(data, tid) {
            out.push((lsn, e));
        }
        out.len() < MAX_EVENTS
    });
    out.sort_by_key(|(lsn, _)| *lsn);
    out.dedup_by_key(|(lsn, _)| *lsn);
    out
}

/// The data of every log record found (an `NTFS_LOG_RECORD` and what it
/// carries), by LSN, in the order of the file.
///
/// `visit(lsn, transaction, data)`; `false` stops.
fn records(mut log: Vec<u8>, visit: &mut dyn FnMut(u64, u32, &[u8]) -> bool) {
    let Some(lay) = layout(&log) else {
        return;
    };
    let mask = (1u64 << (64 - lay.seq_bits)) - 1;
    let pages = log.len() / lay.page;
    // The log pages, fixed up in place (a log can be big: no second copy), and
    // which of them are good.
    let good: Vec<bool> = log
        .chunks_exact_mut(lay.page)
        .enumerate()
        .map(|(i, p)| i >= 2 && p.get(..4) == Some(b"RCRD") && fix_up_in_place(p))
        .collect();
    let page_of = |i: usize| -> Option<&[u8]> {
        good.get(i)
            .copied()
            .unwrap_or(false)
            .then(|| &log[i * lay.page..(i + 1) * lay.page])
    };
    for i in 0..pages {
        let Some(page) = page_of(i) else { continue };
        let end = usize::from(le16(page, 0x18).unwrap_or(0)).min(lay.page);
        let mut x = lay.data_offset;
        while x + 0x30 <= end {
            let position = (i * lay.page + x) as u64;
            let Some(lsn) = le64(page, x) else { break };
            let length = le32(page, x + 0x18).unwrap_or(u32::MAX) as usize;
            let kind = le32(page, x + 0x20).unwrap_or(0);
            // A record is where its own LSN says: the test that finds them.
            if (lsn & mask) << 3 != position || kind != 1 || !(0x28..=MAX_RECORD).contains(&length)
            {
                x += 8;
                continue;
            }
            // Its data, from this page and the next ones' data areas if it goes on.
            let mut data = page[x + 0x30..(x + 0x30 + length).min(lay.page)].to_vec();
            let mut next = i + 1;
            while data.len() < length && next < pages {
                let Some(p) = page_of(next) else {
                    break;
                };
                let more = (length - data.len()).min(lay.page - lay.data_offset);
                data.extend_from_slice(&p[lay.data_offset..lay.data_offset + more]);
                next += 1;
            }
            if data.len() == length && !visit(lsn, le32(page, x + 0x24).unwrap_or(0), &data) {
                return;
            }
            x = (x + 0x30 + length + 7) & !7;
        }
    }
}

/// What one log record's operation is, when it is one of the few that are read.
fn event(d: &[u8], tid: u32) -> Option<Event> {
    let (redo_op, undo_op) = (le16(d, 0)?, le16(d, 2)?);
    let slice = |offset_at: usize| -> Option<&[u8]> {
        let (o, l) = (
            usize::from(le16(d, offset_at)?),
            usize::from(le16(d, offset_at + 2)?),
        );
        d.get(o..o.checked_add(l)?)
    };
    let (redo, undo) = (slice(4)?, slice(8)?);
    match (redo_op, undo_op) {
        (12 | 14, _) => entry(redo).map(|n| Event::Add(Name { tid, ..n })),
        (13 | 15, _) => entry(undo).map(|n| Event::Delete(Name { tid, ..n })),
        (19 | 20, _) => Some(Event::Update([
            le64(redo, 0)?,
            le64(redo, 8)?,
            le64(redo, 16)?,
            le64(redo, 24)?,
        ])),
        (2, _) => Some(Event::Init {
            record: u64::from(le32(redo, 0x2C)?),
            vcn: le64(d, 0x18)?,
            index: u64::from(le16(d, 0x14)?),
        }),
        (7, 7) => touch(d, redo, tid),
        (11, 11) => Some(Event::Size {
            vcn: le64(d, 0x18)?,
            index: u64::from(le16(d, 0x14)?),
            real: le64(redo, 8)?,
        }),
        _ => None,
    }
}

/// `UpdateResidentValue` on a file record's first attribute -- the
/// `$STANDARD_INFORMATION` -- from one of its four times on: a write.
fn touch(d: &[u8], redo: &[u8], tid: u32) -> Option<Event> {
    let (at, within) = (le16(d, 0x10)?, usize::from(le16(d, 0x12)?));
    // The first attribute of a record (after a header of 48 or 72 bytes, rounded);
    // the value starts 24 bytes into it, the times at its start.
    if !matches!(at, 0x38 | 0x48) || !(24..=48).contains(&within) || (within - 24) % 8 != 0 {
        return None;
    }
    let first = (within - 24) / 8;
    let mut times = [None; 4];
    for (i, c) in redo.chunks_exact(8).take(4 - first).enumerate() {
        times[first + i] = time(le64(c, 0)?);
    }
    times[first]?;
    Some(Event::Touch {
        tid,
        vcn: le64(d, 0x18)?,
        index: u64::from(le16(d, 0x14)?),
        first,
        times,
    })
}

/// A file record's number from where the log puts it: the cluster of the
/// `$MFT` it is in and the 512-byte unit within the cluster.
fn record_number(vcn: u64, index: u64, cluster: u64) -> u64 {
    (vcn.saturating_mul(cluster).saturating_add(index * 512)) / 1024
}

/// The cluster size the log's own records tell: an initialised record says its
/// number, so the number of clusters before it gives the size. 4 096 when none does.
fn cluster_size(events: &[(u64, Event)]) -> u64 {
    events
        .iter()
        .find_map(|(_, e)| match e {
            Event::Init { record, vcn, index } if *vcn > 0 => {
                let bytes = (record * 1024).checked_sub(index * 512)?;
                let c = bytes / vcn;
                (c.is_power_of_two() && (512..=65_536).contains(&c) && c * vcn == bytes)
                    .then_some(c)
            }
            _ => None,
        })
        .unwrap_or(4096)
}

/// A FILETIME as text, when it is a plausible one.
fn stamp(t: u64) -> Option<String> {
    time(t).and_then(filetime_utc)
}

/// The row of a file name.
fn row(
    operation: &str,
    lsn: u64,
    n: &Name,
    previous: Option<&Name>,
    when: Option<u64>,
) -> NewArtifact {
    let when = when.and_then(stamp);
    let mut r = NewArtifact {
        kind: "logfile".into(),
        occurred: when.clone(),
        title: Some(n.name.clone()),
        origin_locator: Some(format!("LSN {lsn}")),
        ..Default::default()
    };
    let d = &mut r.data;
    d.insert("operation".into(), operation.into());
    if let Some(w) = when {
        d.insert("timestamp".into(), w.into());
    }
    d.insert("name".into(), n.name.clone().into());
    if let Some(p) = previous {
        if p.name != n.name {
            d.insert("previous_name".into(), p.name.clone().into());
        }
        if p.parent != n.parent {
            d.insert("previous_parent_record".into(), p.parent.into());
        }
    }
    d.insert("file_record".into(), n.record.into());
    d.insert("file_sequence".into(), n.sequence.into());
    d.insert("parent_record".into(), n.parent.into());
    d.insert("parent_sequence".into(), n.parent_sequence.into());
    for (key, t) in [
        ("created", n.times[0]),
        ("modified", n.times[1]),
        ("mft_changed", n.times[2]),
        ("accessed", n.times[3]),
    ] {
        if let Some(s) = stamp(t) {
            d.insert(key.into(), s.into());
        }
    }
    d.insert("size".into(), n.size.into());
    d.insert(
        "attributes".into(),
        names(n.flags & 0xFFFF, ATTRIBUTES).into(),
    );
    if lsn < (1 << 53) {
        d.insert("lsn".into(), lsn.into());
    }
    r
}

/// The operations the events add up to.
fn interpret(events: &[(u64, Event)]) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    // "A few records apart" counts the index operations only: the writes and sizes
    // between them (plenty on a busy volume) are not what pairs a delete with an add.
    let mut rank = Vec::with_capacity(events.len() + 1);
    let mut count = 0usize;
    for (_, e) in events {
        rank.push(count);
        count += usize::from(!matches!(e, Event::Touch { .. } | Event::Size { .. }));
    }
    rank.push(count);
    let near = |a: usize, b: usize| rank[a.max(b)] - rank[a.min(b)] <= WINDOW;
    // The time of the first file-name update among the events after `at`.
    let update_after = |at: usize| -> Option<u64> {
        events
            .iter()
            .enumerate()
            .skip(at + 1)
            .take_while(|(j, _)| near(at, *j))
            .find_map(|(_, (_, e))| match e {
                Event::Update(t) => time(t[2]),
                _ => None,
            })
    };
    let inits_near = |at: usize, record: u64| -> bool {
        let from = (0..=at)
            .rev()
            .take_while(|j| near(at, *j))
            .last()
            .unwrap_or(at);
        events[from..]
            .iter()
            .enumerate()
            .take_while(|(k, _)| near(at, from + k))
            .any(|(_, (_, e))| matches!(e, Event::Init { record: r, .. } if *r == record))
    };
    // Deletes waiting for the add that makes them a rename: by file record.
    let mut deleted: HashMap<u64, (usize, Name)> = HashMap::new();
    let mut paired: std::collections::HashSet<usize> = Default::default();
    for (i, (lsn, e)) in events.iter().enumerate() {
        match e {
            Event::Delete(n) if n.namespace != 2 => {
                deleted.insert(n.record, (i, n.clone()));
            }
            Event::Add(n) if n.namespace != 2 => {
                // The delete of the same file (not of a record since reused by another).
                let same = deleted
                    .get(&n.record)
                    .is_some_and(|(at, old)| near(*at, i) && old.sequence == n.sequence);
                match same.then(|| deleted.remove(&n.record)).flatten() {
                    Some((at, old)) => {
                        paired.insert(at);
                        let what = match (old.parent != n.parent, old.name != n.name) {
                            (true, true) => "moved and renamed",
                            (true, false) => "moved",
                            (false, true) => "renamed",
                            (false, false) => continue,
                        };
                        rows.push(row(what, *lsn, n, Some(&old), update_after(i)));
                    }
                    _ if inits_near(i, n.record) => {
                        rows.push(row("created", *lsn, n, None, Some(n.times[2])));
                    }
                    _ => rows.push(row("name added", *lsn, n, None, Some(n.times[2]))),
                }
            }
            _ => {}
        }
    }
    rows.extend(modifications(events));
    // What was deleted and never came back as a name. The log gives no time to
    // a deletion; the folder it was in has its own modification time rewritten
    // in the same transaction, which is when.
    let cluster = cluster_size(events);
    for (at, n) in deleted.into_values() {
        if !paired.contains(&at) {
            let lsn = events[at].0;
            let after = events
                .iter()
                .enumerate()
                .skip(at + 1)
                .take_while(|(j, _)| near(at, *j))
                .map(|(_, (_, e))| e);
            // Nothing after the deletion can have happened before it: the name
            // the next record adds was given at its own (mft change) time.
            let bound = after.clone().find_map(|e| match e {
                Event::Add(a) => time(a.times[2]),
                _ => None,
            });
            let when = after
                .filter_map(|e| match e {
                    Event::Touch {
                        tid,
                        vcn,
                        index,
                        times,
                        ..
                    } if *tid == n.tid && record_number(*vcn, *index, cluster) == n.parent => {
                        times[1]
                    }
                    _ => None,
                })
                .next()
                .filter(|t| bound.is_none_or(|b| *t <= b + 20_000_000));
            rows.push(row("deleted", lsn, &n, None, when));
        }
    }
    rows.sort_by_key(|r| r.data.get("lsn").and_then(|v| v.as_u64()));
    bracket_the_deletions(&mut rows);
    rows
}

/// Seconds between two `YYYY-MM-DD HH:MM:SS` times (a large number when they do not parse).
fn seconds_between(a: &str, b: &str) -> i64 {
    match (dates::secs_of(a), dates::secs_of(b)) {
        (Some(a), Some(b)) => (b - a).abs(),
        _ => i64::MAX,
    }
}

/// A deletion with no time of its own happened between the operations around it
/// in the log, which is in time order: after the latest time seen before it, and
/// before the first later one that is not earlier than that (an index being
/// rebalanced adds names back with the old times they had). Only times given on
/// the spot count, not a write's, which is the file's own.
fn bracket_the_deletions(rows: &mut [NewArtifact]) {
    let operation = |r: &NewArtifact| {
        r.data
            .get("operation")
            .and_then(|v| v.as_str())
            .map(String::from)
    };
    let times: Vec<Option<String>> = rows
        .iter()
        .map(|r| {
            matches!(
                operation(r).as_deref(),
                Some(
                    "created"
                        | "renamed"
                        | "moved"
                        | "moved and renamed"
                        | "name added"
                        | "deleted"
                )
            )
            .then(|| r.occurred.clone())
            .flatten()
        })
        .collect();
    let mut before: Option<String> = None;
    let mut next = 0usize;
    for i in 0..rows.len() {
        if operation(&rows[i]).as_deref() == Some("deleted") && rows[i].occurred.is_none() {
            // The first later time that is not before `before` (the pointer only moves on).
            next = next.max(i + 1);
            let not_earlier = |t: &Option<String>| match (t, &before) {
                (Some(t), Some(b)) => t >= b,
                (Some(_), None) => true,
                (None, _) => false,
            };
            while next < rows.len() && !not_earlier(&times[next]) {
                next += 1;
            }
            if let Some(b) = before.clone() {
                rows[i].data.insert("not_before".into(), b.into());
            }
            if let Some(Some(t)) = times.get(next) {
                rows[i].data.insert("not_after".into(), t.clone().into());
                // Both ends the same second or the next: that is when.
                let close = before.as_ref().is_some_and(|b| seconds_between(b, t) <= 1);
                if close {
                    rows[i].occurred = Some(t.clone());
                    rows[i].data.insert("timestamp".into(), t.clone().into());
                }
            }
        }
        if let Some(t) = &times[i] {
            if before.as_ref().is_none_or(|b| t > b) {
                before = Some(t.clone());
            }
        }
    }
}

/// The writes: a file's modification time rewritten, once a time, for the files
/// the log names (the others are named from the file table when stored). The
/// folders an index operation changed are left out -- that is what such an
/// operation does to them -- and so is the first time a new file is given.
fn modifications(events: &[(u64, Event)]) -> Vec<NewArtifact> {
    let cluster = cluster_size(events);
    let mut names: HashMap<u64, &Name> = HashMap::new();
    let mut parents: std::collections::HashSet<u64> = Default::default();
    for (_, e) in events {
        match e {
            Event::Add(n) | Event::Delete(n) => {
                parents.insert(n.parent);
                if matches!(e, Event::Add(_)) && n.namespace != 2 {
                    names.insert(n.record, n);
                }
            }
            _ => {}
        }
    }
    let mut seen: std::collections::HashSet<(u64, u64)> = Default::default();
    let mut rows = Vec::new();
    for (at, (lsn, e)) in events.iter().enumerate() {
        let Event::Touch {
            tid: _,
            vcn,
            index,
            first: 0 | 1,
            times,
        } = e
        else {
            continue;
        };
        let record = record_number(*vcn, *index, cluster);
        let Some(modified) = times[1] else { continue };
        let name = names.get(&record).copied();
        // The volume's own files (0 to 15) and the folders an index operation changed.
        if record < 16
            || parents.contains(&record)
            || name.is_some_and(|n| n.flags & 0x1000_0000 != 0 || n.times[0] == modified)
            || !seen.insert((record, modified))
        {
            continue;
        }
        let mut r = match name {
            Some(n) => row("modified", *lsn, n, None, Some(modified)),
            None => {
                let mut r = NewArtifact {
                    kind: "logfile".into(),
                    origin_locator: Some(format!("LSN {lsn}")),
                    ..Default::default()
                };
                r.data.insert("operation".into(), "modified".into());
                r.data.insert("file_record".into(), record.into());
                if *lsn < (1 << 53) {
                    r.data.insert("lsn".into(), (*lsn).into());
                }
                r
            }
        };
        r.occurred = stamp(modified);
        for (key, t) in [
            ("modified", times[1]),
            ("mft_changed", times[2]),
            ("accessed", times[3]),
        ] {
            match t.and_then(stamp) {
                Some(v) => r.data.insert(key.into(), v.into()),
                None => r.data.remove(key),
            };
        }
        if let Some(w) = r.occurred.clone() {
            r.data.insert("timestamp".into(), w.into());
        }
        // The size the file was given around the same time (a file that grew).
        let size = events[at.saturating_sub(WINDOW)..events.len().min(at + WINDOW)]
            .iter()
            .find_map(|(_, e)| match e {
                Event::Size { vcn, index, real }
                    if record_number(*vcn, *index, cluster) == record =>
                {
                    Some(*real)
                }
                _ => None,
            });
        if let Some(size) = size {
            r.data.insert("size".into(), size.into());
        }
        rows.push(r);
    }
    rows
}

pub fn read(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let size = input.source.len();
    if !(0x2000..=MAX_LOG).contains(&size) {
        return Ok(Vec::new());
    }
    let log = input
        .source
        .read_range(0..size)
        .map_err(|e| e.to_string())?;
    let mut rows = interpret(&events(log));
    // The last batch is returned, the others handed on.
    let tail = rows.len() % 5_000;
    let tail = rows.split_off(rows.len() - tail);
    for chunk in rows.chunks(5_000) {
        part(chunk.to_vec());
    }
    Ok(tail)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::datasource::memory::BytesSource;

    fn rows(log: Vec<u8>) -> Vec<NewArtifact> {
        let input = Input {
            path: "/$LogFile",
            source: Arc::new(BytesSource::new(log)),
            sibling: &|_| None,
        };
        let mut all = Vec::new();
        let rest = read(&input, &mut |p| all.extend(p)).unwrap();
        all.extend(rest);
        all
    }

    /// The log of a volume on which known operations were run (`testdata/logfile`).
    fn volume_log() -> Vec<u8> {
        use std::io::Read;
        let gz = include_bytes!("../../testdata/logfile/ntfs_ops.logfile.gz");
        let mut log = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut log)
            .unwrap();
        log
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    #[test]
    fn the_operations_run_on_a_real_volume_are_found() {
        let r = rows(volume_log());
        let of = |name: &str| r.iter().find(|x| text(x, "name") == Some(name)).unwrap();
        for (name, when) in [
            ("created_a.txt", "2026-10-25 18:45:14"),
            ("to_rename.txt", "2026-10-25 18:45:16"),
            ("to_delete.txt", "2026-10-25 18:45:20"),
            ("folder_c", "2026-10-25 18:45:24"),
            ("inside.txt", "2026-10-25 18:45:26"),
        ] {
            let x = of(name);
            assert_eq!(text(x, "operation"), Some("created"), "{name}");
            assert_eq!(x.occurred.as_deref(), Some(when), "{name}");
        }
        let renamed = of("renamed_b.txt");
        assert_eq!(text(renamed, "operation"), Some("renamed"));
        assert_eq!(text(renamed, "previous_name"), Some("to_rename.txt"));
        assert_eq!(renamed.occurred.as_deref(), Some("2026-10-25 18:45:18"));
        let moved = of("moved_a.txt");
        assert_eq!(text(moved, "operation"), Some("moved and renamed"));
        assert_eq!(text(moved, "previous_name"), Some("created_a.txt"));
        assert_eq!(moved.occurred.as_deref(), Some("2026-10-25 18:45:28"));
        // Into folder_c (record 40, the record to_delete.txt had: sequence 2).
        assert_eq!(
            (
                moved.data["parent_record"].as_u64(),
                moved.data["parent_sequence"].as_u64()
            ),
            (Some(40), Some(2))
        );
        assert_eq!(moved.data["previous_parent_record"], 5);
        // The write of 18:45:30: a modification of inside.txt, the only one the
        // volume's own files and the folders touched by the others leave out.
        let written: Vec<_> = r
            .iter()
            .filter(|x| text(x, "operation") == Some("modified") && x.data.contains_key("name"))
            .filter(|x| {
                x.occurred
                    .as_deref()
                    .is_some_and(|t| t > "2026-10-25 18:45:11" && t < "2026-10-25 18:45:32")
            })
            .collect();
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(text(written[0], "name"), Some("inside.txt"));
        assert_eq!(written[0].occurred.as_deref(), Some("2026-10-25 18:45:30"));
        assert_eq!(written[0].data["file_record"], 41);
        // A deletion has no time in the log, and is not mistaken for the folder that took its record.
        let gone = r
            .iter()
            .find(|x| text(x, "operation") == Some("deleted"))
            .unwrap();
        assert_eq!(text(gone, "name"), Some("to_delete.txt"));
        assert_eq!(gone.occurred, None);
        assert_eq!(gone.data["file_sequence"], 1);
        // The order is the log's.
        let lsns: Vec<u64> = r.iter().filter_map(|x| x.data["lsn"].as_u64()).collect();
        assert!(lsns.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn a_damaged_log_never_panics() {
        let base = volume_log();
        let mut seed = 2025u32;
        for _ in 0..60 {
            let mut b = base.clone();
            for _ in 0..40 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let at = (seed as usize >> 4) % b.len();
                b[at] ^= (seed >> 3) as u8 | 1;
            }
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            b.truncate(b.len() - (seed as usize >> 8) % (b.len() / 2));
            let _ = rows(b);
        }
        assert!(rows(vec![0; 100]).is_empty());
        assert!(rows(vec![0xFF; 1 << 16]).is_empty());
    }

    fn name(record: u64, parent: u64, name: &str, created: u64, tid: u32) -> Name {
        Name {
            record,
            sequence: 1,
            parent,
            parent_sequence: 1,
            times: [created, created, created, created],
            size: 0,
            flags: 0x20,
            namespace: 1,
            name: name.into(),
            tid,
        }
    }

    /// Ticks of a FILETIME in `2026-10-25 18:45:<s>`.
    fn at(s: u64) -> u64 {
        const BASE: u64 = 134_374_275_000_000_000;
        BASE + s * 10_000_000
    }

    fn touch_of(tid: u32, record: u64, modified: u64) -> Event {
        // Record `n` is in cluster `n / 4`, unit `(n % 4) * 2` (1 KiB records, 4 KiB clusters).
        Event::Touch {
            tid,
            vcn: record / 4,
            index: (record % 4) * 2,
            first: 1,
            times: [None, Some(modified), Some(modified), None],
        }
    }

    #[test]
    fn a_write_gets_the_size_the_file_was_given_and_a_deletion_the_time_of_its_folder() {
        let (parent, file, other) = (40, 41, 42);
        let events = vec![
            (10, Event::Add(name(file, parent, "a.txt", at(1), 1))),
            (
                20,
                Event::Size {
                    vcn: 10,
                    index: 2,
                    real: 5_000,
                },
            ),
            (30, touch_of(2, file, at(5))),
            // `other` is deleted, and its folder's modification time rewritten then.
            (40, Event::Delete(name(other, parent, "b.txt", at(1), 3))),
            (50, touch_of(3, parent, at(7))),
            // A later transaction of the same number, long after the next name.
            (60, Event::Add(name(43, parent, "c.txt", at(9), 4))),
            (70, Event::Delete(name(44, parent, "d.txt", at(1), 5))),
            (80, Event::Add(name(45, parent, "e.txt", at(8), 6))),
            (90, touch_of(5, parent, at(30))),
        ];
        let r = interpret(&events);
        let written = r
            .iter()
            .find(|x| text(x, "operation") == Some("modified"))
            .unwrap();
        assert_eq!(
            (text(written, "name"), written.data["size"].as_u64()),
            (Some("a.txt"), Some(5_000))
        );
        let gone = |n: &str| {
            r.iter()
                .find(|x| text(x, "operation") == Some("deleted") && text(x, "name") == Some(n))
                .unwrap()
        };
        assert_eq!(
            gone("b.txt").occurred.as_deref(),
            Some("2026-10-25 18:45:07")
        );
        // That folder time is after the next name's own: it is another event's.
        assert_eq!(gone("d.txt").occurred, None);
    }

    #[test]
    fn a_deletion_with_no_time_is_bracketed_by_the_operations_around_it() {
        let parent = 40;
        let events = vec![
            (10, Event::Add(name(41, parent, "a.txt", at(1), 1))),
            (20, Event::Delete(name(42, parent, "gone.txt", at(0), 2))),
            (30, Event::Add(name(43, parent, "b.txt", at(5), 3))),
            (40, Event::Delete(name(44, parent, "last.txt", at(0), 4))),
        ];
        let r = interpret(&events);
        let gone = |n: &str| {
            r.iter()
                .find(|x| text(x, "operation") == Some("deleted") && text(x, "name") == Some(n))
                .unwrap()
        };
        let g = gone("gone.txt");
        assert_eq!(g.occurred, None);
        assert_eq!(text(g, "not_before"), Some("2026-10-25 18:45:01"));
        assert_eq!(text(g, "not_after"), Some("2026-10-25 18:45:05"));
        // Nothing after it: only a lower bound.
        let l = gone("last.txt");
        assert_eq!(text(l, "not_before"), Some("2026-10-25 18:45:05"));
        assert_eq!(text(l, "not_after"), None);
    }

    /// `FORENSICS_LOGFILE=<a $LogFile>`: its operations.
    #[test]
    #[ignore]
    fn real_logfile() {
        let Ok(path) = std::env::var("FORENSICS_LOGFILE") else {
            return;
        };
        let r = rows(std::fs::read(path).unwrap());
        println!("{} operations", r.len());
        for x in &r {
            println!(
                "{:?} {:?} {:?} prev={:?} file={:?}.{:?} parent={:?}.{:?}",
                x.occurred,
                x.data.get("operation"),
                x.data.get("name"),
                x.data.get("previous_name"),
                x.data.get("file_record"),
                x.data.get("file_sequence"),
                x.data.get("parent_record"),
                x.data.get("parent_sequence")
            );
        }
    }
}
