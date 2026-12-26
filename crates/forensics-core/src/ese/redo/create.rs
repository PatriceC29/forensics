//! Trees made and unmade: the records that give a tree its first pages
//! (`CreateSEFDP`, `CreateMEFDP`, `ConvertFDP`, `NewPage`) and the one that
//! empties it (`EmptyTree`), redone on the pages in memory.
//!
//! A tree's root page (its *FDP*) holds, as external header, a 16-byte
//! `SPACE_HEADER` (primary size, parent, flags, then the bitmap of the pages it
//! still owns or the root of its owned-extent tree); a tree of more than a few
//! pages has two *space trees* beside it -- owned extents (OE) and available
//! extents (AE) -- whose nodes are (last page of the extent, big-endian;
//! length in pages, little-endian). What the records of the engine say is
//! enough to build all three, as `space.cxx` does; the pages the user rows go
//! in are the FDP's own and its children's, which later row records fill.

use super::reshape::{Entry, Need};
use super::*;

const ROOT: u32 = 0x01;
const LEAF: u32 = 0x02;
const PARENT_OF_LEAF: u32 = 0x04;
const EMPTY: u32 = 0x08;
const SPACE_TREE: u32 = 0x20;
/// `SPACE_HEADER`'s first flag byte.
const SPH_MULTIPLE: u8 = 0x01;
const SPH_NON_UNIQUE: u8 = 0x02;
/// What a single-extent tree can hand out from its bitmap at most.
const CPG_SMALL_SPACE_AVAIL_MOST: u32 = 32;

/// A `SPACE_HEADER`.
fn space_header(cpg_primary: u32, parent: u32, flags: u8, last: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(16);
    v.extend(cpg_primary.to_le_bytes());
    v.extend(parent.to_le_bytes());
    v.extend(u32::from(flags).to_le_bytes());
    v.extend(last.to_le_bytes());
    v
}

fn extent_node(pgno_last: u32, cpg: u32) -> Entry {
    Entry {
        key: pgno_last.to_be_bytes().to_vec(),
        data: cpg.to_le_bytes().to_vec(),
        flags: 0,
    }
}

/// The extents a single-extent tree still has (`SPIConvertCalcExtents`):
/// (last page, pages), from its primary extent and its bitmap, high to low.
fn available_extents(cpg_primary: u32, rgbit: u32, pgno_fdp: u32) -> Vec<(u32, u32)> {
    let mut ext: Vec<(u32, u32)> = Vec::new();
    let mut mask = 0x8000_0000u32;
    let mut pgno;
    if cpg_primary.saturating_sub(1) > CPG_SMALL_SPACE_AVAIL_MOST {
        pgno = pgno_fdp.wrapping_add(cpg_primary - 1);
        let cpg = cpg_primary - CPG_SMALL_SPACE_AVAIL_MOST - 1;
        ext.push((pgno, cpg));
        pgno = pgno.wrapping_sub(cpg);
    } else {
        pgno = pgno_fdp.wrapping_add(CPG_SMALL_SPACE_AVAIL_MOST);
        while mask != 0 && ext.is_empty() {
            if mask & rgbit != 0 {
                ext.push((pgno, 1));
            }
            pgno = pgno.wrapping_sub(1);
            mask >>= 1;
        }
    }
    while mask != 0 {
        if mask & rgbit != 0 {
            let (last, cpg) = *ext.last().expect("one extent at least");
            let first = last.wrapping_sub(cpg).wrapping_add(1);
            if first.wrapping_sub(1) == pgno {
                ext.last_mut().expect("one extent at least").1 += 1;
            } else {
                ext.push((pgno, 1));
            }
        }
        pgno = pgno.wrapping_sub(1);
        mask >>= 1;
    }
    ext
}

impl Replayer<'_> {
    /// A header every new page is cut from: any page of the file with its
    /// fields cleared.
    fn blank_head(&mut self) -> Option<Vec<u8>> {
        let any = self
            .models
            .values()
            .next()
            .map(|m| m.head.clone())
            .or_else(|| PageModel::parse(&self.page_bytes(4)?, self.page_size).map(|m| m.head))?;
        let mut head = any;
        head[..8].fill(0);
        head[8..16].fill(0);
        head[16..28].fill(0);
        head[28..34].fill(0);
        head[36..40].fill(0);
        Some(head)
    }

    /// Makes page `pgno` of `flags`, `objid` and `tag0` holding `nodes`, if the
    /// file does not have it already (its `dbtime` is older than `time`).
    fn make_page(
        &mut self,
        pgno: u32,
        objid: u32,
        time: u64,
        flags: u32,
        tag0: Vec<u8>,
        nodes: &[Entry],
    ) -> Option<bool> {
        if self.time(pgno).is_some_and(|t| t >= time) {
            return Some(false);
        }
        if !self.room(pgno) {
            return None;
        }
        let head = self.blank_head()?;
        let mut page = PageModel {
            head,
            tags: vec![Node {
                flags: 0,
                raw: tag0,
            }],
            page_size: self.page_size,
            root: false,
        };
        page.head[24..28].copy_from_slice(&objid.to_le_bytes());
        page.set_flags(flags);
        page.set_entries(None, nodes);
        page.build(time)?;
        self.models.insert(pgno, page);
        self.touched(pgno, time);
        Some(true)
    }

    /// The creation and emptying of trees. `None`: the record could not be
    /// redone (the caller marks its pages).
    pub(super) fn shape(&mut self, rec: &[u8]) -> Option<()> {
        let pgno = le32(rec, 4)?;
        let mut made = false;
        if rec[0] == 95 {
            // NewPage: LR, procid, dbid, pgno, objid, dbtime after.
            let (objid, time) = (le32(rec, 8)?, le64(rec, 12)?);
            made |= self.make_page(pgno, objid, time, 0, Vec::new(), &[])?;
            return self.shaped(rec, made);
        }
        let time = le64(rec, 8)?;
        let sph_flags = if rec.get(31)? & 0x04 != 0 {
            0
        } else {
            SPH_NON_UNIQUE
        };
        match rec[0] {
            // CreateSingleExtentFDP.
            25 => {
                let (objid, parent, cpg, page_flags) = (
                    le32(rec, 32)?,
                    le32(rec, 36)?,
                    le32(rec, 40)?,
                    le32(rec, 44)?,
                );
                let bits = if cpg > CPG_SMALL_SPACE_AVAIL_MOST {
                    u32::MAX
                } else {
                    // One bit for each page after the root.
                    (1u64 << cpg.saturating_sub(1)).wrapping_sub(1) as u32
                };
                let sph = space_header(cpg, parent, sph_flags, bits);
                made |= self.make_page(pgno, objid, time, page_flags | ROOT | LEAF, sph, &[])?;
            }
            // CreateMultipleExtentFDP: the root and its two space trees.
            24 => {
                let (objid, oe, ae) = (le32(rec, 32)?, le32(rec, 36)?, le32(rec, 40)?);
                let (parent, cpg, page_flags) = (le32(rec, 44)?, le32(rec, 48)?, le32(rec, 52)?);
                let last = pgno.wrapping_add(cpg).wrapping_sub(1);
                let sph = space_header(cpg, parent, SPH_MULTIPLE | sph_flags, oe);
                made |= self.make_page(pgno, objid, time, page_flags | ROOT | LEAF, sph, &[])?;
                let space = page_flags | ROOT | LEAF | SPACE_TREE;
                let owned: Vec<Entry> = (cpg != 0)
                    .then(|| extent_node(last, cpg))
                    .into_iter()
                    .collect();
                made |= self.make_page(oe, objid, time, space, vec![0; 16], &owned)?;
                let free_cpg = cpg.saturating_sub(3);
                let avail: Vec<Entry> = (free_cpg != 0)
                    .then(|| extent_node(last, free_cpg))
                    .into_iter()
                    .collect();
                made |= self.make_page(ae, objid, time, space, vec![0; 16], &avail)?;
            }
            // ConvertFDP: a single-extent tree becomes a multiple-extent one.
            58 => {
                let before = le64(rec, 16)?;
                let objid = le32(rec, 32)?;
                let (oe, ae, parent) = (le32(rec, 36)?, le32(rec, 40)?, le32(rec, 44)?);
                let (secondary, cpg, cpg_secondary) =
                    (le32(rec, 48)?, le32(rec, 52)?, le32(rec, 56)?);
                let (rgbit, page_flags) = (le32(rec, 60)?, le32(rec, 64)?);
                let sph = space_header(cpg, parent, SPH_MULTIPLE | sph_flags, secondary);
                let space = page_flags | ROOT | LEAF | SPACE_TREE;
                // Owned: the secondary extent and the primary one.
                let mut owned = vec![
                    extent_node(
                        secondary.wrapping_add(cpg_secondary).wrapping_sub(1),
                        cpg_secondary,
                    ),
                    extent_node(pgno.wrapping_add(cpg).wrapping_sub(1), cpg),
                ];
                owned.sort_by(|a, b| a.key.cmp(&b.key));
                // Available: what the secondary extent leaves, and the bitmap's.
                let mut avail = Vec::new();
                let free = cpg_secondary.saturating_sub(2);
                if free != 0 {
                    avail.push(extent_node(
                        secondary.wrapping_add(cpg_secondary).wrapping_sub(1),
                        free,
                    ));
                }
                avail.extend(
                    available_extents(cpg, rgbit, pgno)
                        .into_iter()
                        .map(|(last, n)| extent_node(last, n)),
                );
                avail.sort_by(|a, b| a.key.cmp(&b.key));
                made |= self.make_page(oe, objid, time, space, vec![0; 16], &owned)?;
                made |= self.make_page(ae, objid, time, space, vec![0; 16], &avail)?;
                match self.need(pgno, time, before) {
                    Need::Redo => {
                        let root = self.model(pgno)?;
                        root.tags.first_mut()?.raw = sph;
                        root.build(time)?;
                        self.touched(pgno, time);
                        made = true;
                    }
                    Need::Stale => return None,
                    Need::Current => {}
                }
            }
            // EmptyTree: the tree's pages emptied, its root a leaf again.
            48 => {
                let before = le64(rec, 16)?;
                let cb = le16(rec, 44)?;
                let list = rec.get(46..46 + cb)?;
                for e in list.chunks_exact(16) {
                    let (e_before, e_pgno) = (le64(e, 0)?, le32(e, 8)?);
                    match self.need(e_pgno, time, e_before) {
                        Need::Redo => {
                            let page = self.model(e_pgno)?;
                            page.empty();
                            page.build(time)?;
                            self.touched(e_pgno, time);
                            made = true;
                        }
                        Need::Stale => return None,
                        Need::Current => {}
                    }
                }
                match self.need(pgno, time, before) {
                    Need::Redo => {
                        let root = self.model(pgno)?;
                        root.tags.truncate(1);
                        let f = (root.flags() & !PARENT_OF_LEAF) | LEAF;
                        root.set_flags(f);
                        root.build(time)?;
                        self.touched(pgno, time);
                        made = true;
                    }
                    Need::Stale => return None,
                    Need::Current => {}
                }
            }
            // Scrubbing zeroes what no row uses: nothing to read changes.
            64 => {
                let before = le64(rec, 16)?;
                match self.need(pgno, time, before) {
                    Need::Redo => {
                        self.times.insert(pgno, time);
                        made = true;
                    }
                    Need::Stale => return None,
                    Need::Current => {}
                }
            }
            _ => return None,
        }
        self.shaped(rec, made)
    }

    fn shaped(&mut self, rec: &[u8], made: bool) -> Option<()> {
        if made {
            self.sum.applied += 1;
            *self.sum.applied_types.entry(rec[0]).or_default() += 1;
        } else {
            self.sum.current += 1;
        }
        Some(())
    }

    /// An undo record: the engine takes back an operation it had done. The
    /// operations of a transaction that did not commit were not done here (an
    /// insert left a node flagged deleted, which is what its undo gives), so
    /// there is only what a flushed page held to take back: a live node an undo
    /// of an insert flags, a deletion an undo of a flag-delete clears. The undo
    /// of a replacement or of a delta that a page was flushed with needs the
    /// data before it, which is not here: the page is reported.
    pub(super) fn undo(&mut self, rec: &[u8]) {
        let (Some(pgno), Some(time), Some(before)) = (le32(rec, 4), le64(rec, 8), le64(rec, 16))
        else {
            return;
        };
        if self.sum.stale_pages.contains(&pgno) {
            return;
        }
        match self.need(pgno, time, before) {
            Need::Current => self.sum.current += 1,
            Need::Stale => self.stale(
                pgno,
                "page not at the record's dbtimeBefore (missed writes)",
            ),
            Need::Redo => {
                let ok = (|| {
                    let (cb_key, cb_data, oper) = (le16(rec, 44)?, le16(rec, 46)?, le16(rec, 48)?);
                    let key = rec.get(51..51 + cb_key)?.to_vec();
                    let data = rec.get(51 + cb_key..51 + cb_key + cb_data)?.to_vec();
                    let nothing_to_take_back = self.skipped.remove(&(pgno, key.clone()));
                    let before = self
                        .undo_infos
                        .get(&le32(rec, 32)?)
                        .map(|i| i.before.clone());
                    let page = self.model(pgno)?;
                    let node = page.find(&key, &data);
                    match (oper, node) {
                        _ if nothing_to_take_back => {}
                        (1, Some(t)) if page.tags[t].flags & NODE_DELETED == 0 => {
                            page.tags[t].flags |= NODE_DELETED;
                            self.dirty.insert(pgno);
                        }
                        (1, _) => {}
                        (3, Some(t)) => {
                            page.tags[t].flags &= !NODE_DELETED;
                            self.dirty.insert(pgno);
                        }
                        (2, Some(t)) => {
                            page.tags[t].set_data(&before?)?;
                            self.dirty.insert(pgno);
                        }
                        _ => return None,
                    }
                    Some(())
                })();
                if ok.is_none() {
                    return self.stale(pgno, "undo of a change the page was flushed with");
                }
                self.times.insert(pgno, time);
                self.sum.undone += 1;
            }
        }
    }
}

impl PageModel {
    /// The page emptied: no node, no prefix, flagged empty (`NDEmptyPage`).
    pub(super) fn empty(&mut self) {
        if !self.root {
            self.tags[0].raw.clear();
        }
        self.tags.truncate(1);
        let f = self.flags() | EMPTY;
        self.set_flags(f);
    }
}

impl Replayer<'_> {
    /// An `UndoInfo`: a page was written with an uncommitted change and the
    /// engine logged what taking it back needs.
    pub(super) fn undo_info(&mut self, rec: &[u8]) {
        let parsed = (|| {
            let (cb_key, cb_data, oper, cb_before) = (
                le16(rec, 44)?,
                le16(rec, 46)?,
                le16(rec, 48)?,
                le16(rec, 54)?,
            );
            let key = rec.get(56..56 + cb_key)?.to_vec();
            let data = rec.get(56 + cb_key..56 + cb_key + cb_data)?.to_vec();
            let before = rec
                .get(56 + cb_key + cb_data..56 + cb_key + cb_data + cb_before)?
                .to_vec();
            Some((
                le32(rec, 32)?,
                UndoInfo {
                    key,
                    data,
                    oper,
                    before,
                },
            ))
        })();
        if let Some((rceid, info)) = parsed {
            self.undo_infos.insert(rceid, info);
        }
    }

    /// The leaf node a bookmark names, found from the tree's root.
    fn seek(&mut self, root: u32, key: &[u8], data: &[u8]) -> Option<(u32, usize)> {
        let mut pgno = root;
        for _ in 0..32 {
            let page = self.model(pgno)?;
            if page.flags() & LEAF != 0 {
                return page.find(key, data).map(|t| (pgno, t));
            }
            let n = page.tags.len();
            let mut child = None;
            for t in 1..n {
                let k = page.key_at(t)?;
                if (k.is_empty() && t + 1 == n) || k.as_slice() >= key {
                    child = le32(page.tags[t].data()?, 0);
                    break;
                }
            }
            pgno = child?;
        }
        None
    }

    /// The end of the recovery: the changes of the transactions that never
    /// finished, which a page was written with, are taken back. An insert is a
    /// node flagged deleted; a flag-delete is cleared; a replacement gets back
    /// the data the page recorded; a delta is reversed.
    pub(super) fn take_back_open_changes(&mut self) {
        let todo = std::mem::take(&mut self.on_disk);
        for rec in todo.iter().rev() {
            let done = self.take_back(rec);
            if done.is_none() {
                if let Some(p) = le32(rec, 4) {
                    self.stale(p, "an uncommitted change on disk that cannot be taken back");
                }
            }
        }
    }

    fn take_back(&mut self, rec: &[u8]) -> Option<()> {
        let root = le32(rec, 36)?;
        let (key, data, change): (Vec<u8>, Vec<u8>, Change) = match rec[0] {
            29 => {
                let (suffix, prefix, cb_data) = (le16(rec, 44)?, le16(rec, 46)?, le16(rec, 48)?);
                let body = rec.get(50..50 + prefix + suffix + cb_data)?;
                (
                    body[..prefix + suffix].to_vec(),
                    body[prefix + suffix..].to_vec(),
                    Change::Flag(true),
                )
            }
            32..=34 => {
                let info = self.undo_infos.get(&le32(rec, 32)?)?;
                let change = match (rec[0], info.oper) {
                    (32, 3) => Change::Flag(false),
                    (33 | 34, 2) => Change::Data(info.before.clone()),
                    _ => return None,
                };
                (info.key.clone(), info.data.clone(), change)
            }
            37 | 93 => {
                let wide = rec[0] == 93;
                let (cb_key, cb_data) = (le16(rec, 44)?, le16(rec, 46)?);
                let start = if wide { 58 } else { 54 };
                let key = rec.get(start..start + cb_key)?.to_vec();
                let data = rec.get(start + cb_key..start + cb_key + cb_data)?.to_vec();
                let off = le16(rec, if wide { 56 } else { 52 })?;
                let delta = if wide {
                    i64::from_le_bytes(rec.get(48..56)?.try_into().ok()?)
                } else {
                    i64::from(i32::from_le_bytes(rec.get(48..52)?.try_into().ok()?))
                };
                (key, data, Change::Delta(off, wide, delta))
            }
            _ => return None,
        };
        let (pgno, tag) = self.seek(root, &key, &data)?;
        let page = self.models.get_mut(&pgno)?;
        match change {
            Change::Flag(deleted) => {
                if deleted {
                    page.tags[tag].flags |= NODE_DELETED;
                } else {
                    page.tags[tag].flags &= !NODE_DELETED;
                }
            }
            Change::Data(before) => page.tags[tag].set_data(&before)?,
            Change::Delta(off, wide, delta) => {
                let at = page.tags[tag].data_at()? + off;
                let n = if wide { 8 } else { 4 };
                let cell = page.tags[tag].raw.get_mut(at..at + n)?;
                if wide {
                    let v = i64::from_le_bytes((&*cell).try_into().ok()?);
                    cell.copy_from_slice(&v.wrapping_sub(delta).to_le_bytes());
                } else {
                    let v = i32::from_le_bytes((&*cell).try_into().ok()?);
                    cell.copy_from_slice(&v.wrapping_sub(delta as i32).to_le_bytes());
                }
            }
        }
        page.build(le64(&page.head, 8)?)?;
        self.dirty.insert(pgno);
        Some(())
    }
}

/// What taking back a change does to a node.
enum Change {
    /// Flag the node deleted (`true`) or clear the flag.
    Flag(bool),
    /// Put this data back.
    Data(Vec<u8>),
    /// Subtract this from the integer at this offset of the data (8 bytes if
    /// the boolean).
    Delta(usize, bool, i64),
}
