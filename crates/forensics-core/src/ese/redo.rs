//! Replay of an ESE database's transaction logs, in memory.
//!
//! A database that was not shut down cleanly lacks the writes still in the
//! log. Replaying them is what the engine does when it opens the database --
//! a write to the evidence, which the application never does. Here the pages
//! the log changes are rebuilt *in memory* and handed on as a `DataSource`
//! that reads the pages it holds and the file for the rest.
//!
//! What is replayed is what the engine replays: every record after the
//! database's attach position (`lgposAttach` in its header), a record applying
//! to a page only if the page's `dbtime` is older than the record's (a page
//! already flushed is left alone), and then only if it is exactly the record's
//! `dbtimeBefore` -- anything else is a page that missed writes (it is marked
//! *stale*, never patched). Only the **committed** transactions are applied;
//! the dbtime still moves for the others.
//!
//! **Done**: the operations on a row (insert, flag-insert, replace -- whole or
//! as a diff -- flag-delete, delete, delta, external header), and the **splits
//! and merges of pages** (`reshape`: the engine's macros of `Split2` and
//! `Merge2`, redone as their effect on the nodes). **Not done**: new pages
//! and the creation and conversion of trees (they reshape the space trees),
//! page and root moves, undo records: a page one of those must still change is
//! marked stale, and reported, not guessed. The replayed pages are rebuilt
//! compactly (the checksum is not recomputed): they hold the same rows as the
//! engine's, not the same bytes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use super::log::{self, Lgpos, Log};

mod create;
mod reshape;
use crate::datasource::{BackendKind, DataSource, SourceMetadata};

/// What a replay did.
#[derive(Debug, Default, Clone)]
pub struct ReplaySummary {
    /// Log files used.
    pub logs: usize,
    /// Records replayed or looked at (after the attach position).
    pub records: usize,
    /// The records after the attach position, by type.
    pub seen: BTreeMap<u8, usize>,
    /// Row operations applied to a page.
    pub applied: usize,
    /// The same, by record type (the engine's `lrtyp`).
    pub applied_types: BTreeMap<u8, usize>,
    /// Operations a page already had (flushed before the crash).
    pub current: usize,
    /// Operations of a transaction that never committed: not applied.
    pub uncommitted: usize,
    /// Record types (numbers of the engine's `lrtyp`) the replay does not
    /// do, with the number of times a page needed one.
    pub unsupported: BTreeMap<u8, usize>,
    /// Pages that are not what the log expects (they missed writes) or that
    /// an unsupported record had to change: read as they are on disk.
    pub stale_pages: BTreeSet<u32>,
    /// Why pages are stale, with how many times: a page that is not the one
    /// the log expects (`dbtime`), a row operation it refused, a record that
    /// reshapes a tree.
    pub stale_reasons: BTreeMap<&'static str, usize>,
    /// Undo records taken as there being nothing to take back (the operation
    /// they undo was not done).
    pub undone: usize,
    /// The first few records a page refused, for whoever looks into it
    /// (type, page, line, the page's tags and its `dbtime`).
    pub refused: Vec<String>,
    /// Pages the replay rebuilt.
    pub changed_pages: usize,
    /// All the logs from the attach position on were there and read to the end.
    pub complete: bool,
    /// Where a log record of a type this does not know ended its segment
    /// (generation, sector, offset, type): what follows in it was not seen.
    pub stopped_at: Option<(i32, u16, u16, u8)>,
}

/// What an `UndoInfo` record says: the node (whole key, bookmark data), the
/// operation, and the data a replaced node had.
struct UndoInfo {
    key: Vec<u8>,
    data: Vec<u8>,
    oper: usize,
    before: Vec<u8>,
}

/// A database's pages with the replayed ones in place of the file's.
struct Overlay {
    base: Arc<dyn DataSource>,
    page_size: usize,
    pages: HashMap<u64, Vec<u8>>,
    /// The file's length once the pages a split made past its end are there.
    len: u64,
    meta: SourceMetadata,
}

impl DataSource for Overlay {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let end = (offset + buf.len() as u64).min(self.len);
        if offset >= end {
            return Ok(0);
        }
        let want = (end - offset) as usize;
        let n = self.base.read_at(offset, &mut buf[..want])?;
        // Past the file's own end: pages a split added, zero where not replayed.
        buf[n..want].fill(0);
        let ps = self.page_size as u64;
        let mut page = offset / ps;
        while page * ps < end {
            if let Some(p) = self.pages.get(&page) {
                let (from, to) = ((page * ps).max(offset), ((page + 1) * ps).min(end));
                buf[(from - offset) as usize..(to - offset) as usize]
                    .copy_from_slice(&p[(from - page * ps) as usize..(to - page * ps) as usize]);
            }
            page += 1;
        }
        Ok(want)
    }
    fn metadata(&self) -> &SourceMetadata {
        &self.meta
    }
}

fn le16(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

const NODE_DELETED: u8 = 2;
const NODE_COMPRESSED: u8 = 4;

/// A tag of a page: its flags (the top three bits of the tag, or of the
/// node's first word on large pages) and its bytes, those bits cleared.
struct Node {
    flags: u8,
    raw: Vec<u8>,
}

impl Node {
    /// Where the data starts in `raw`: after the key (a compressed key has a
    /// word more, the length shared with the page's prefix).
    fn data_at(&self) -> Option<usize> {
        let (at, skip) = if self.flags & NODE_COMPRESSED != 0 {
            (2, 4)
        } else {
            (0, 2)
        };
        Some(skip + (le16(&self.raw, at)? & 0x7fff))
    }
    fn data(&self) -> Option<&[u8]> {
        self.raw.get(self.data_at()?..)
    }
    fn set_data(&mut self, data: &[u8]) -> Option<()> {
        let at = self.data_at()?;
        self.raw.truncate(at);
        self.raw.extend_from_slice(data);
        Some(())
    }
    fn new(prefix: usize, suffix: &[u8], data: &[u8]) -> Node {
        let mut raw = Vec::new();
        if prefix > 0 {
            raw.extend((prefix as u16).to_le_bytes());
        }
        raw.extend((suffix.len() as u16).to_le_bytes());
        raw.extend_from_slice(suffix);
        raw.extend_from_slice(data);
        Node {
            flags: if prefix > 0 { NODE_COMPRESSED } else { 0 },
            raw,
        }
    }
}

/// A page taken apart: header, tags.
struct PageModel {
    head: Vec<u8>,
    tags: Vec<Node>,
    page_size: usize,
    root: bool,
}

impl PageModel {
    fn header(page_size: usize) -> usize {
        if page_size >= 16384 {
            80
        } else {
            40
        }
    }

    fn parse(buf: &[u8], page_size: usize) -> Option<PageModel> {
        let ext = page_size >= 16384;
        let hdr = Self::header(page_size);
        let state = le16(buf, 34)?;
        // One reserved tag (the external header or key prefix) is every
        // page's; a page declaring more is a format this does not rebuild.
        if state & 0x7000 > 0x1000 {
            return None;
        }
        let n = state & 0x0fff;
        if n == 0 || n > page_size / 4 {
            return None;
        }
        let mut tags = Vec::with_capacity(n);
        for i in 0..n {
            let at = page_size.checked_sub(4 * (i + 1))?;
            let (a, b) = (le16(buf, at)?, le16(buf, at + 2)?);
            let (ib, cb, mut flags) = if ext {
                (b & 0x7fff, a & 0x7fff, 0)
            } else {
                (b & 0x1fff, a & 0x1fff, (b >> 13) as u8)
            };
            let mut raw = buf.get(hdr + ib..hdr + ib + cb)?.to_vec();
            if ext && i > 0 {
                flags = raw.get(1)? >> 5;
                raw[1] &= 0x1f;
            }
            tags.push(Node { flags, raw });
        }
        Some(PageModel {
            head: buf[..hdr].to_vec(),
            tags,
            page_size,
            root: le32(buf, 36)? & 1 != 0,
        })
    }

    fn dbtime(&self) -> u64 {
        le64(&self.head, 8).unwrap_or(0)
    }

    /// The page again, its tags laid end to end; `None` when it no longer fits.
    fn build(&self, dbtime: u64) -> Option<Vec<u8>> {
        let ext = self.page_size >= 16384;
        let hdr = self.head.len();
        let n = self.tags.len();
        let mut out = vec![0u8; self.page_size];
        out[..hdr].copy_from_slice(&self.head);
        let mut at = 0usize;
        for (i, node) in self.tags.iter().enumerate() {
            let mut raw = node.raw.clone();
            let mut ib_flags = 0u16;
            if ext {
                if i > 0 {
                    *raw.get_mut(1)? |= node.flags << 5;
                }
            } else {
                ib_flags = u16::from(node.flags) << 13;
            }
            let end = hdr + at + raw.len();
            if end + 4 * n > self.page_size || at > 0x7fff {
                return None;
            }
            out[hdr + at..end].copy_from_slice(&raw);
            let t = self.page_size - 4 * (i + 1);
            out[t..t + 2].copy_from_slice(&(raw.len() as u16).to_le_bytes());
            out[t + 2..t + 4].copy_from_slice(&(at as u16 | ib_flags).to_le_bytes());
            at += raw.len();
        }
        let free = (self.page_size - hdr - at - 4 * n) as u16;
        out[8..16].copy_from_slice(&dbtime.to_le_bytes());
        out[28..30].copy_from_slice(&free.to_le_bytes());
        out[30..32].copy_from_slice(&0u16.to_le_bytes());
        out[32..34].copy_from_slice(&(at as u16).to_le_bytes());
        let keep = le16(&self.head, 34)? & 0xf000;
        out[34..36].copy_from_slice(&((n | keep) as u16).to_le_bytes());
        Some(out)
    }
}

/// What a page holds, whatever its layout: header fields, first tag, nodes
/// (to compare a replayed page with the engine's).
#[cfg(test)]
pub(super) fn logical(page: &[u8], page_size: usize) -> String {
    let Some(m) = PageModel::parse(page, page_size) else {
        return format!("raw {:?}", page.iter().all(|&b| b == 0));
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let nodes = m.entries().map_or("?".to_string(), |e| {
        // Nodes flagged deleted are what a rolled-back insert leaves: not rows.
        e.iter()
            .filter(|n| n.flags & 2 == 0 || std::env::var("FORENSICS_ESE_DELETED").is_ok())
            .map(|n| format!("[{}:{}:{}]", n.flags, hex(&n.key), hex(&n.data)))
            .collect()
    });
    format!(
        "flags={:#x} objid={} prev={} next={} tag0={} nodes={nodes}",
        // The engine sets flags of its own on a page it writes back.
        le32(&m.head, 36).unwrap_or(0) & !0x1a000,
        le32(&m.head, 24).unwrap_or(0),
        le32(&m.head, 16).unwrap_or(0),
        le32(&m.head, 20).unwrap_or(0),
        hex(&m.tags[0].raw),
    )
}

/// The after-image of a diff (`ErrLGGetAfterImage`): runs of the old data
/// kept, replaced, inserted or dropped.
fn apply_diff(diff: &[u8], old: &[u8], diff2: bool, max: usize) -> Option<Vec<u8>> {
    let (mut d, mut o) = (0usize, 0usize);
    let mut new = Vec::new();
    while d < diff.len() {
        let (ib, flags) = if diff2 {
            let v = (le16(diff, d)?, *diff.get(d + 2)?);
            d += 3;
            (v.0, v.1)
        } else {
            let w = le16(diff, d)?;
            d += 2;
            (w & 0x1fff, (w >> 8) as u8)
        };
        let (same, insert, two) = (flags & 0x20 != 0, flags & 0x40 != 0, flags & 0x80 != 0);
        let len = |d: &mut usize| -> Option<usize> {
            let v = if two {
                le16(diff, *d)?
            } else {
                usize::from(*diff.get(*d)?)
            };
            *d += if two { 2 } else { 1 };
            Some(v)
        };
        new.extend_from_slice(old.get(o..ib)?);
        o = ib;
        let cb_new = len(&mut d)?;
        if insert {
            new.extend_from_slice(diff.get(d..d + cb_new)?);
            d += cb_new;
        } else {
            let cb_old = if same { cb_new } else { len(&mut d)? };
            new.extend_from_slice(diff.get(d..d + cb_new)?);
            d += cb_new;
            o += cb_old;
        }
        if new.len() > max || o > old.len() {
            return None;
        }
    }
    new.extend_from_slice(old.get(o..)?);
    (new.len() <= max).then_some(new)
}

#[cfg(test)]
pub(super) fn apply_diff_for_test(diff: &[u8], old: &[u8], diff2: bool) -> Option<Vec<u8>> {
    apply_diff(diff, old, diff2, 1 << 15)
}

/// Applies the row operation `rec` (record type, then the node-record header
/// of 44 bytes) to `page`.
fn apply_node(page: &mut PageModel, rec: &[u8]) -> Option<()> {
    let line = le16(rec, 29)? + 1;
    let t = rec[0];
    match t {
        29 => {
            let (suffix, prefix, data) = (le16(rec, 44)?, le16(rec, 46)?, le16(rec, 48)?);
            let body = rec.get(50..50 + prefix + suffix + data)?;
            // A compressed key shares the start of the page's own prefix.
            let allowed = if page.root {
                0
            } else {
                page.tags.first()?.raw.len()
            };
            if prefix > allowed || line > page.tags.len() {
                return None;
            }
            let node = Node::new(
                prefix,
                &body[prefix..prefix + suffix],
                &body[prefix + suffix..],
            );
            page.tags.insert(line, node);
        }
        30 | 31 => {
            let node = page.tags.get_mut(line)?;
            if node.flags & NODE_DELETED == 0 {
                return None;
            }
            if t == 31 {
                let (key, data) = (le16(rec, 44)?, le16(rec, 46)?);
                node.set_data(rec.get(52 + key..52 + key + data)?)?;
            }
            node.flags &= !NODE_DELETED;
        }
        32 => page.tags.get_mut(line)?.flags |= NODE_DELETED,
        35 => {
            if line >= page.tags.len() {
                return None;
            }
            page.tags.remove(line);
        }
        33 | 34 => {
            let (cb, new_len) = (le16(rec, 44)? & 0x7fff, le16(rec, 48)?);
            let body = rec.get(50..50 + cb)?;
            let node = page.tags.get_mut(line)?;
            let data = if t == 33 {
                body.to_vec()
            } else {
                apply_diff(
                    body,
                    node.data()?,
                    le16(rec, 44)? & 0x8000 != 0,
                    page.page_size,
                )?
            };
            if data.len() != new_len {
                return None;
            }
            node.set_data(&data)?;
        }
        37 | 93 => {
            let wide = t == 93;
            let off = le16(rec, if wide { 56 } else { 52 })?;
            let node = page.tags.get_mut(line)?;
            let at = node.data_at()? + off;
            let n = if wide { 8 } else { 4 };
            let cell = node.raw.get_mut(at..at + n)?;
            if wide {
                let v = i64::from_le_bytes((&*cell).try_into().ok()?);
                let d = i64::from_le_bytes(rec.get(48..56)?.try_into().ok()?);
                cell.copy_from_slice(&v.wrapping_add(d).to_le_bytes());
            } else {
                let v = i32::from_le_bytes((&*cell).try_into().ok()?);
                let d = i32::from_le_bytes(rec.get(48..52)?.try_into().ok()?);
                cell.copy_from_slice(&v.wrapping_add(d).to_le_bytes());
            }
        }
        38 => {
            let cb = le16(rec, 44)?;
            page.tags.first_mut()?.raw = rec.get(46..46 + cb)?.to_vec();
        }
        _ => return None,
    }
    Some(())
}

/// The pages a record that changes the shape of a tree touches (what the
/// replay cannot redo), and the `dbtime` it gives them.
fn structural_pages(rec: &[u8]) -> Option<(Vec<u32>, u64)> {
    let at = |o| le32(rec, o);
    let (pages, time_at) = match rec[0] {
        24 => (vec![at(4)?, at(36)?, at(40)?], 8),
        25 | 26 | 39 | 48 | 64 | 65 | 96 => (vec![at(4)?], 8),
        58 => (vec![at(4)?, at(36)?, at(40)?], 8),
        27 | 62 => {
            let mut p = vec![at(4)?, at(32)?, at(48)?];
            let right = at(36)?;
            if right != 0 {
                p.push(right);
            }
            (p, 8)
        }
        28 | 63 => {
            let mut p = vec![at(4)?, at(32)?, at(56)?];
            let left = at(44)?;
            if left != 0 {
                p.push(left);
            }
            (p, 8)
        }
        95 => (vec![at(4)?], 12),
        _ => return None,
    };
    Some((pages, le64(rec, time_at)?))
}

struct Replayer<'a> {
    base: &'a Arc<dyn DataSource>,
    page_size: usize,
    pages: u64,
    models: HashMap<u32, PageModel>,
    /// Pages the replay changed (rebuilt at the end).
    dirty: HashSet<u32>,
    times: HashMap<u32, u64>,
    /// The nodes (page, whole key) whose operation was not done because its
    /// transaction did not commit: the undo record that follows has nothing to
    /// take back.
    skipped: HashSet<(u32, Vec<u8>)>,
    /// Operations of a transaction that never finished whose page was written
    /// with them: taken back at the end.
    on_disk: Vec<Vec<u8>>,
    /// What the pages flushed with uncommitted changes recorded to undo them,
    /// by the operation's id (`UndoInfo`).
    undo_infos: HashMap<u32, UndoInfo>,
    sum: ReplaySummary,
}

/// The replay keeps at most this much of rebuilt pages in memory: logs that
/// touch more (hostile ones, or a database far larger than any met) leave the
/// rest as the file has them, said in the summary -- never an allocation that
/// ends the process.
const MAX_MODEL_BYTES: usize = 512 << 20;
/// A page the logs create past the file's end is at most this far past it.
const MAX_GROWTH_PAGES: u64 = 1 << 20;

impl Replayer<'_> {
    /// Whether page `pgno` may be held (it is already, or there is room and
    /// it is not absurdly far past the file); else it is left stale.
    pub(super) fn room(&mut self, pgno: u32) -> bool {
        if self.models.contains_key(&pgno) {
            return true;
        }
        if u64::from(pgno) > self.pages.saturating_add(MAX_GROWTH_PAGES) {
            self.stale(pgno, "page far past the file's end");
            return false;
        }
        if (self.models.len() + 1).saturating_mul(self.page_size) > MAX_MODEL_BYTES {
            self.stale(pgno, "replay memory limit reached");
            return false;
        }
        true
    }

    fn page_bytes(&self, pgno: u32) -> Option<Vec<u8>> {
        if pgno == 0 || u64::from(pgno) > self.pages {
            return None;
        }
        let at = (u64::from(pgno) + 1) * self.page_size as u64;
        let p = self.base.read_range(at..at + self.page_size as u64).ok()?;
        (p.len() == self.page_size).then_some(p)
    }

    /// The page's `dbtime` as the replay has it so far.
    fn time(&mut self, pgno: u32) -> Option<u64> {
        if let Some(t) = self.times.get(&pgno) {
            return Some(*t);
        }
        let t = le64(&self.page_bytes(pgno)?, 8)?;
        self.times.insert(pgno, t);
        Some(t)
    }

    fn stale(&mut self, pgno: u32, why: &'static str) {
        *self.sum.stale_reasons.entry(why).or_default() += 1;
        self.sum.stale_pages.insert(pgno);
    }

    fn row_operation(&mut self, rec: &[u8], committed: bool, unfinished: bool) {
        let (Some(pgno), Some(time), Some(before)) = (le32(rec, 4), le64(rec, 8), le64(rec, 16))
        else {
            return;
        };
        if self.sum.stale_pages.contains(&pgno) {
            return;
        }
        let Some(cur) = self.time(pgno) else {
            return self.stale(pgno, "page outside the file");
        };
        if cur >= time {
            self.sum.current += 1;
            // Written to the disk before the crash with a change nobody
            // finished: the engine takes it back at the end.
            if !committed && unfinished && rec[31] & 1 != 0 {
                self.on_disk.push(rec.to_vec());
            }
        } else if cur != before {
            self.stale(
                pgno,
                "page not at the record's dbtimeBefore (missed writes)",
            );
        } else {
            if !self.room(pgno) {
                return;
            }
            if !self.models.contains_key(&pgno) {
                let Some(m) = self
                    .page_bytes(pgno)
                    .and_then(|b| PageModel::parse(&b, self.page_size))
                else {
                    return self.stale(pgno, "page layout not rebuilt");
                };
                self.models.insert(pgno, m);
            }
            if !committed {
                return self.rolled_back(pgno, rec, time);
            }
            let model = self.models.get_mut(&pgno).expect("inserted above");
            // Every operation checks before it changes anything; a page that
            // refuses one, or that no longer fits, is not used at all.
            if apply_node(model, rec).is_some() && model.build(time).is_some() {
                self.times.insert(pgno, time);
                self.dirty.insert(pgno);
                self.sum.applied += 1;
                *self.sum.applied_types.entry(rec[0]).or_default() += 1;
            } else {
                if self.sum.refused.len() < 16 {
                    let tags = self.models.get(&pgno).map_or(0, |m| m.tags.len());
                    let line = le16(rec, 29).unwrap_or(0);
                    self.sum.refused.push(format!(
                        "type {} page {pgno} line {line} of {tags} tags, dbtime {time}",
                        rec[0]
                    ));
                }
                self.stale(pgno, "row operation refused or page full");
            }
        }
    }

    /// One record outside a macro (or in one with no split or merge).
    fn record(&mut self, rec: &[u8], committed: Option<bool>, unfinished: bool) {
        match rec[0] {
            // With no transaction open the engine does not redo it either.
            29..=35 | 37 | 38 | 93 => {
                if let Some(c) = committed {
                    self.row_operation(rec, kept(rec, c), unfinished);
                }
            }
            // What a page flushed with a change of an open transaction needs
            // to be taken back.
            36 => self.undo_info(rec),
            // Trees made and unmade, and the undo of operations.
            24 | 25 | 48 | 58 | 64 | 95 => {
                if self.shape(rec).is_none() {
                    self.structural(rec);
                }
            }
            39 => self.undo(rec),
            _ => self.structural(rec),
        }
    }

    /// The records of a committed macro.
    fn group(
        &mut self,
        records: &[&log::Record],
        members: &[usize],
        committed: &[Option<bool>],
        unfinished: &[bool],
    ) {
        let of_type = |t: u8| -> Vec<&[u8]> {
            members
                .iter()
                .map(|&i| records[i].bytes.as_slice())
                .filter(|b| b[0] == t)
                .collect()
        };
        let (mut splits, mut merges) = (of_type(62), of_type(63));
        splits.extend(of_type(27));
        merges.extend(of_type(28));
        if !splits.is_empty() {
            // The row operation of the macro is done by the split itself.
            let op = members
                .iter()
                .find(|&&i| matches!(records[i].bytes[0], 29 | 31 | 33))
                .map(|&i| {
                    let r = records[i].bytes.as_slice();
                    (r, kept(r, committed[i].unwrap_or(false)), unfinished[i])
                });
            self.split_group(&splits, op);
        } else if !merges.is_empty() {
            self.merge_group(&merges);
        } else {
            for &i in members {
                self.record(&records[i].bytes, committed[i], unfinished[i]);
            }
        }
    }

    /// An operation that was not kept (its transaction was rolled back or never
    /// finished). What its rollback leaves is what is done: an insert is a node
    /// flagged deleted (later operations count the line), the others change
    /// nothing; the page moves on in time. What the rollback will have to find
    /// is remembered.
    fn rolled_back(&mut self, pgno: u32, rec: &[u8], time: u64) {
        let line = le16(rec, 29).unwrap_or(0) + 1;
        self.sum.uncommitted += 1;
        let Some(model) = self.models.get_mut(&pgno) else {
            return;
        };
        if rec[0] == 29 {
            let done = apply_node(model, rec).is_some()
                && model.tags.get_mut(line).is_some_and(|n| {
                    n.flags |= NODE_DELETED;
                    true
                })
                && model.build(time).is_some();
            if done {
                self.dirty.insert(pgno);
            } else {
                self.stale(pgno, "row operation refused or page full");
            }
        } else if let Some(key) = model.key_at(line) {
            self.skipped.insert((pgno, key));
        }
        self.times.insert(pgno, time);
    }

    fn structural(&mut self, rec: &[u8]) {
        let Some((pages, time)) = structural_pages(rec) else {
            return;
        };
        let mut needed = false;
        for p in pages {
            if p != 0 && self.time(p).is_none_or(|t| t < time) {
                self.stale(p, "reshaped by a record not replayed");
                needed = true;
            }
        }
        if needed {
            *self.sum.unsupported.entry(rec[0]).or_default() += 1;
        } else {
            self.sum.current += 1;
        }
    }
}

/// The fate of the row operations of `records`, by index: `Some(true)` for
/// those of a transaction that committed, `Some(false)` for the rolled back
/// and the unfinished, `None` for those outside any transaction. A
/// transaction is a stack of levels: `Begin0` opens its first, `Begin` more,
/// `Commit` folds the ones above a level into it, `Rollback` drops the top
/// ones, `Commit0` commits what is left.
fn committed_records(records: &[&log::Record]) -> (Vec<Option<bool>>, Vec<bool>) {
    let mut out = vec![None; records.len()];
    let mut unfinished = vec![false; records.len()];
    let mut open: HashMap<usize, Vec<Vec<usize>>> = HashMap::new();
    for (i, r) in records.iter().enumerate() {
        let b = &r.bytes;
        let Some(proc) = le16(b, 1) else { continue };
        let arg = usize::from(b.get(3).copied().unwrap_or(0));
        match b[0] {
            8 => {
                open.insert(proc, vec![Vec::new(); (arg >> 4).max(1)]);
            }
            5 => {
                if let Some(stack) = open.get_mut(&proc) {
                    stack.extend(std::iter::repeat_n(Vec::new(), arg >> 4));
                }
            }
            6 => {
                if let Some(stack) = open.get_mut(&proc) {
                    while stack.len() > arg.max(1) {
                        let top = stack.pop().unwrap_or_default();
                        if let Some(below) = stack.last_mut() {
                            below.extend(top);
                        }
                    }
                }
            }
            9 => {
                for k in open.remove(&proc).into_iter().flatten().flatten() {
                    out[k] = Some(true);
                }
            }
            7 => {
                if let Some(stack) = open.get_mut(&proc) {
                    for _ in 0..arg {
                        for k in stack.pop().unwrap_or_default() {
                            out[k] = Some(false);
                        }
                    }
                    if stack.is_empty() {
                        open.remove(&proc);
                    }
                }
            }
            29..=35 | 37 | 38 | 93 => {
                if let Some(stack) = open.get_mut(&proc) {
                    if !stack.is_empty() {
                        // The level the operation ran at.
                        let level = usize::from(b.get(28).copied().unwrap_or(1));
                        let at = level.clamp(1, stack.len()) - 1;
                        stack[at].push(i);
                        out[i] = Some(false);
                    }
                }
            }
            _ => {}
        }
    }
    // What is left on the stacks never finished: the engine rolls it back when
    // it ends the recovery.
    for k in open.into_values().flatten().flatten() {
        unfinished[k] = true;
    }
    (out, unfinished)
}

/// Whether the operation stays: one of a transaction that committed does, and
/// one that was not *versioned* (no undo record can take it back: the space
/// trees' changes, the physical deletes of the version cleaner) always does.
fn kept(rec: &[u8], committed: bool) -> bool {
    committed || rec.get(31).is_none_or(|f| f & 1 == 0)
}

/// The macros of the log: for each record, the macro it belongs to (the
/// index of the record that closes it), and for each committed macro its
/// records. A macro is the engine's atomic group of changes (a split, a
/// merge): its records are redone together, when it commits; one that aborts
/// is not redone.
fn macro_groups(records: &[&log::Record]) -> (Vec<Option<usize>>, HashMap<usize, Vec<usize>>) {
    let mut member_of = vec![None; records.len()];
    let mut groups = HashMap::new();
    let mut open: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, r) in records.iter().enumerate() {
        let b = &r.bytes;
        let Some(proc) = le16(b, 1) else { continue };
        match b[0] {
            11 => {
                open.insert(proc, Vec::new());
            }
            12 | 13 => {
                if let Some(members) = open.remove(&proc) {
                    for &k in &members {
                        member_of[k] = Some(i);
                    }
                    if b[0] == 12 {
                        groups.insert(i, members);
                    }
                }
            }
            // What the engine holds back while a macro goes: every operation of
            // the session but the creation of trees' first pages.
            27 | 28 | 29..=35 | 37 | 38 | 48 | 58 | 62 | 63 | 64 | 93 | 95 => {
                if let Some(v) = open.get_mut(&proc) {
                    v.push(i);
                }
            }
            _ => {}
        }
    }
    (member_of, groups)
}

/// Replays `logs` over the database `base`. `None` when there is nothing to
/// do or nothing usable (not an ESE header, no log of this database, the log
/// of the attach position missing).
pub(crate) fn replay(
    base: &Arc<dyn DataSource>,
    logs: Vec<Log>,
) -> Option<(Arc<dyn DataSource>, ReplaySummary)> {
    let head = base.read_range(0..0x1000.min(base.len())).ok()?;
    let page_size = le32(&head, 0xEC)? as usize;
    if !matches!(page_size, 4096 | 8192 | 16384 | 32768) {
        return None;
    }
    let attach = Lgpos {
        offset: le16(&head, 0x50)? as u16,
        sector: le16(&head, 0x52)? as u16,
        generation: le32(&head, 0x54)? as i32,
    };
    let signature = head.get(108..136)?;
    let mut logs: Vec<Log> = logs
        .into_iter()
        .filter(|l| l.signature == signature && l.generation >= attach.generation)
        .collect();
    logs.sort_by_key(|l| l.generation);
    logs.dedup_by_key(|l| l.generation);
    // From the generation of the attach position (a session starts there,
    // so no transaction comes from before), with no hole.
    let first = attach.generation;
    let mut complete = true;
    let mut stopped_at = None;
    let mut chain = Vec::new();
    for (k, l) in logs.into_iter().enumerate() {
        if first.checked_add(k as i32) != Some(l.generation) {
            complete = false;
            break;
        }
        complete &= l.complete;
        if stopped_at.is_none() {
            stopped_at = l
                .unknown
                .map(|(p, t)| (p.generation, p.sector, p.offset, t));
        }
        chain.push(l);
    }
    if chain.iter().all(|l| l.generation != attach.generation) {
        return None;
    }
    let records: Vec<&log::Record> = chain.iter().flat_map(|l| l.records.iter()).collect();
    let (committed, unfinished) = committed_records(&records);
    let mut rp = Replayer {
        base,
        page_size,
        pages: (base.len() / page_size as u64).saturating_sub(2),
        models: HashMap::new(),
        dirty: HashSet::new(),
        times: HashMap::new(),
        skipped: HashSet::new(),
        on_disk: Vec::new(),
        undo_infos: HashMap::new(),
        sum: ReplaySummary {
            logs: chain.len(),
            complete,
            stopped_at,
            ..Default::default()
        },
    };
    let (member_of, groups) = macro_groups(&records);
    for (i, r) in records.iter().enumerate() {
        if r.at <= attach {
            continue;
        }
        rp.sum.records += 1;
        *rp.sum.seen.entry(r.bytes[0]).or_default() += 1;
        if member_of[i].is_some() {
            continue; // redone with its macro
        }
        if let Some(members) = groups.get(&i) {
            rp.group(&records, members, &committed, &unfinished);
            continue;
        }
        rp.record(&r.bytes, committed[i], unfinished[i]);
    }
    rp.take_back_open_changes();
    let mut pages = HashMap::new();
    for pgno in &rp.dirty {
        let Some(model) = rp.models.get(pgno) else {
            continue;
        };
        if rp.sum.stale_pages.contains(pgno) {
            continue;
        }
        let time = rp
            .times
            .get(pgno)
            .copied()
            .unwrap_or_else(|| model.dbtime());
        if let Some(p) = model.build(time) {
            pages.insert(u64::from(*pgno) + 1, p);
        }
    }
    let end = pages.keys().max().map_or(0, |k| (k + 1) * page_size as u64);
    let mut sum = rp.sum;
    sum.changed_pages = pages.len();
    let mut meta = base.metadata().clone();
    meta.display_name = format!("{} (journaux rejoués)", meta.display_name);
    meta.backend_kind = BackendKind::LocalFile;
    Some((
        Arc::new(Overlay {
            base: base.clone(),
            page_size,
            pages,
            len: base.len().max(end),
            meta,
        }),
        sum,
    ))
}

/// Names a log of a database can have: `<prefix>.log` or `.jtx` for the
/// current one, `<prefix><generation in 5 hex digits>` for the others. The
/// prefix is the engine's instance setting, not stored in the database.
const PREFIXES: [&str; 8] = ["edb", "USS", "V00", "V01", "V02", "V03", "V04", "tmp"];

/// Replays the logs found through `siblings` over `base` (see [`replay`]).
pub(crate) fn replay_beside(
    base: &Arc<dyn DataSource>,
    siblings: &dyn Fn(&str) -> Option<Arc<dyn DataSource>>,
) -> Option<(Arc<dyn DataSource>, ReplaySummary)> {
    let head = base.read_range(0..0x1000.min(base.len())).ok()?;
    let attach = le32(&head, 0x54)? as i32;
    let mut logs = Vec::new();
    for prefix in PREFIXES {
        for ext in ["log", "jtx"] {
            // The current log has the last generation: the older ones are
            // looked for from the attach position to it.
            let Some(current) =
                siblings(&format!("{prefix}.{ext}")).and_then(|s| log::parse(s.as_ref()))
            else {
                continue;
            };
            let last = current.generation.min(attach.max(0).saturating_add(256));
            logs.push(current);
            for g in attach.max(0)..last {
                if let Some(l) =
                    siblings(&format!("{prefix}{g:05X}.{ext}")).and_then(|s| log::parse(s.as_ref()))
                {
                    logs.push(l);
                }
            }
        }
    }
    // A backup set has the numbered logs only, no current one.
    if logs.is_empty() {
        for prefix in PREFIXES {
            for ext in ["log", "jtx"] {
                for g in attach.max(0)..=attach.max(0).saturating_add(32) {
                    if let Some(l) = siblings(&format!("{prefix}{g:05X}.{ext}"))
                        .and_then(|s| log::parse(s.as_ref()))
                    {
                        logs.push(l);
                    }
                }
            }
        }
    }
    replay(base, logs)
}
