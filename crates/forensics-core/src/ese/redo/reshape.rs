//! Splits and merges of pages: what a macro of `Split2` / `Merge2` records
//! does to a tree, redone on the pages in memory.
//!
//! Not the engine's code but its effect, from what its redo (`logredo.cxx`,
//! `bt.cxx`) does with a record: a split moves the nodes from `ilineSplit` on
//! (the page's nodes with the operation of the macro applied at `ilineOper`)
//! to a new page, keeps the others, gives each of the two the key prefix the
//! record carries and the other siblings' pointers; the page above gets the
//! separator key in front of the pointer to the split page and the pointer
//! that followed it repointed to the new page. A merge moves a page's nodes
//! (all, or from or up to `ilineMerge`) to its right or left sibling, drops
//! the flag-deleted ones, unlinks the page, and the page above loses or
//! changes the pointer to it. Every page is redone only if its `dbtime` is the
//! record's `dbtimeBefore` (see [`super`]); the page of a page that was
//! already flushed but whose neighbour was not has its before-image in the
//! record -- used only when it is stored whole.

use super::*;

/// A node taken apart: full key, data, flags.
#[derive(Clone)]
pub(super) struct Entry {
    pub(super) key: Vec<u8>,
    pub(super) data: Vec<u8>,
    pub(super) flags: u8,
}

const PAGE_LEAF: u32 = 0x0002;

fn le_pgno(p: u32) -> Vec<u8> {
    p.to_le_bytes().to_vec()
}

impl PageModel {
    /// The key prefix the page's nodes are compressed against (none on a root,
    /// whose first tag is its external header).
    fn prefix(&self) -> Vec<u8> {
        if self.root {
            Vec::new()
        } else {
            self.tags.first().map(|n| n.raw.clone()).unwrap_or_default()
        }
    }

    /// The whole key of the node at tag `tag`.
    pub(super) fn key_at(&self, tag: usize) -> Option<Vec<u8>> {
        let n = self.tags.get(tag).filter(|_| tag > 0)?;
        if n.flags & NODE_COMPRESSED != 0 {
            let shared = le16(&n.raw, 0)?;
            let ks = le16(&n.raw, 2)?;
            Some([self.prefix().get(..shared)?, n.raw.get(4..4 + ks)?].concat())
        } else {
            let ks = le16(&n.raw, 0)?;
            n.raw.get(2..2 + ks).map(<[u8]>::to_vec)
        }
    }

    /// The tag of the node a bookmark names: its whole key, and in a tree whose
    /// keys are not unique its data too.
    pub(super) fn find(&self, key: &[u8], data: &[u8]) -> Option<usize> {
        (1..self.tags.len()).find(|&t| {
            self.key_at(t).as_deref() == Some(key)
                && (data.is_empty() || self.tags[t].data() == Some(data))
        })
    }

    /// The nodes with their whole keys.
    pub(super) fn entries(&self) -> Option<Vec<Entry>> {
        let prefix = self.prefix();
        self.tags[1..]
            .iter()
            .map(|n| {
                let key = if n.flags & NODE_COMPRESSED != 0 {
                    let shared = le16(&n.raw, 0)?;
                    let ks = le16(&n.raw, 2)?;
                    [prefix.get(..shared)?, n.raw.get(4..4 + ks)?].concat()
                } else {
                    let ks = le16(&n.raw, 0)?;
                    n.raw.get(2..2 + ks)?.to_vec()
                };
                Some(Entry {
                    key,
                    data: n.data()?.to_vec(),
                    flags: n.flags & NODE_DELETED,
                })
            })
            .collect()
    }

    /// Puts `entries` in the page (its first tag kept, or `prefix` if given),
    /// each compressed against the page's prefix when that saves more than
    /// the word it costs.
    pub(super) fn set_entries(&mut self, prefix: Option<Vec<u8>>, entries: &[Entry]) {
        if let Some(p) = prefix {
            if !self.root {
                self.tags[0].raw = p;
            }
        }
        let prefix = self.prefix();
        self.tags.truncate(1);
        for e in entries {
            let common = e
                .key
                .iter()
                .zip(&prefix)
                .take_while(|(a, b)| a == b)
                .count();
            let mut node = if common > 2 {
                Node::new(common, &e.key[common..], &e.data)
            } else {
                Node::new(0, &e.key, &e.data)
            };
            node.flags |= e.flags;
            self.tags.push(node);
        }
    }

    pub(super) fn flags(&self) -> u32 {
        le32(&self.head, 36).unwrap_or(0)
    }
    pub(super) fn set_flags(&mut self, f: u32) {
        self.head[36..40].copy_from_slice(&f.to_le_bytes());
        self.root = f & 1 != 0;
    }
    fn set_siblings(&mut self, prev: Option<u32>, next: Option<u32>) {
        if let Some(p) = prev {
            self.head[16..20].copy_from_slice(&p.to_le_bytes());
        }
        if let Some(n) = next {
            self.head[20..24].copy_from_slice(&n.to_le_bytes());
        }
    }
}

/// What a page needs from a record.
#[derive(PartialEq, Clone, Copy)]
pub(super) enum Need {
    /// The page has it already.
    Current,
    /// The page is as the record found it: redo.
    Redo,
    /// The page is neither.
    Stale,
}

impl Replayer<'_> {
    pub(super) fn need(&mut self, pgno: u32, time: u64, before: u64) -> Need {
        match self.time(pgno) {
            Some(c) if c >= time => Need::Current,
            Some(c) if c == before => Need::Redo,
            _ => Need::Stale,
        }
    }

    /// The page as a model (loaded from the file the first time).
    pub(super) fn model(&mut self, pgno: u32) -> Option<&mut PageModel> {
        if !self.room(pgno) {
            return None;
        }
        if !self.models.contains_key(&pgno) {
            let m = PageModel::parse(&self.page_bytes(pgno)?, self.page_size)?;
            self.models.insert(pgno, m);
        }
        self.models.get_mut(&pgno)
    }

    /// Makes a page of its own (a split's new page), taking its header from
    /// `like`.
    fn new_page(&mut self, pgno: u32, like: &PageModel) {
        // Refused: the caller finds no page and drops the record.
        if !self.room(pgno) {
            return;
        }
        let mut head = like.head.clone();
        head[..8].fill(0);
        head[16..24].fill(0);
        head[28..34].fill(0);
        self.models.insert(
            pgno,
            PageModel {
                head,
                tags: vec![Node {
                    flags: 0,
                    raw: Vec::new(),
                }],
                page_size: self.page_size,
                root: false,
            },
        );
    }

    pub(super) fn touched(&mut self, pgno: u32, time: u64) {
        self.times.insert(pgno, time);
        self.dirty.insert(pgno);
    }

    /// A page image a record carries, whole again: compressed (Xpress) and
    /// dehydrated (its free space dropped) as the engine may have stored it.
    fn preimage(&self, raw: &[u8], flags: u32) -> Option<Vec<u8>> {
        let mut d = if flags & 2 != 0 {
            crate::ese::decompress(raw, None)?
        } else {
            raw.to_vec()
        };
        if flags & 1 != 0 {
            // The tags sit at the end of the shortened page: put them back at
            // the end of the whole one.
            let n = le16(&d, 34)? & 0x0fff;
            let tags = d.len().checked_sub(4 * n)?;
            if d.len() > self.page_size || tags < PageModel::header(self.page_size) {
                return None;
            }
            let moved = d.split_off(tags);
            d.resize(self.page_size - moved.len(), 0);
            d.extend_from_slice(&moved);
        }
        (d.len() == self.page_size).then_some(d)
    }

    /// The page the record stands for before it: the model if it still needs
    /// the record, else the before-image the record carries (whole only).
    fn before_entries(
        &mut self,
        pgno: u32,
        need: Need,
        image: Option<&[u8]>,
    ) -> Option<Vec<Entry>> {
        if need == Need::Redo {
            return self.model(pgno)?.entries();
        }
        PageModel::parse(image?, self.page_size)?.entries()
    }

    /// Redoes the macro of splits `levels` (root first), `op` the row
    /// operation the macro carries and whether its transaction committed.
    pub(super) fn split_group(&mut self, levels: &[&[u8]], op: Option<(&[u8], bool, bool)>) {
        let Some(time) = levels.first().and_then(|r| le64(r, 8)) else {
            return;
        };
        let mut child: Option<(Vec<u8>, u32, u32)> = None;
        for (k, rec) in levels.iter().enumerate().rev() {
            let new = le32(rec, 32).unwrap_or(0);
            let pgno = le32(rec, 4).unwrap_or(0);
            // The `dbtime` a page had before is told by the record of the level
            // under it (`dbtimeParentBefore`), by its own for the leaf.
            let before = match levels.get(k + 1) {
                Some(under) => le64(under, 52),
                None => le64(rec, 16),
            }
            .unwrap_or(0);
            let ok = if new == 0 {
                match child.take() {
                    Some((sep, split, new_child)) => {
                        self.parent_pointer(pgno, before, &sep, split, new_child, time)
                    }
                    None => Some(()),
                }
            } else {
                let sep = self.split_level(rec, before, child.as_ref(), op, time);
                child = sep.map(|s| (s, pgno, new));
                child.as_ref().map(|_| ())
            };
            if ok.is_none() {
                self.stale(pgno, "split not redone (page layout or before-image)");
                if new != 0 {
                    self.stale(new, "split not redone (page layout or before-image)");
                }
                return;
            }
        }
    }

    /// The page above a split page with no split of its own.
    fn parent_pointer(
        &mut self,
        q: u32,
        before: u64,
        sep: &[u8],
        split: u32,
        new: u32,
        time: u64,
    ) -> Option<()> {
        match self.need(q, time, before) {
            Need::Current => {
                self.sum.current += 1;
                return Some(());
            }
            Need::Stale => return None,
            Need::Redo => {}
        }
        let model = self.model(q)?;
        let mut entries = model.entries()?;
        // The first pointer past the separator: the last node of a branch
        // page has an empty key, which stands for "the rest".
        let n = entries.len();
        let at = entries
            .iter()
            .enumerate()
            .position(|(i, e)| (e.key.is_empty() && i + 1 == n) || e.key.as_slice() > sep)?;
        if entries[at].data != le_pgno(split) {
            return None;
        }
        entries.insert(
            at,
            Entry {
                key: sep.to_vec(),
                data: le_pgno(split),
                flags: 0,
            },
        );
        entries[at + 1].data = le_pgno(new);
        model.set_entries(None, &entries);
        model.build(time)?;
        self.touched(q, time);
        self.sum.applied += 1;
        *self.sum.applied_types.entry(62).or_default() += 1;
        Some(())
    }

    /// One level of a split. Returns the separator key for the level above.
    fn split_level(
        &mut self,
        rec: &[u8],
        before: u64,
        child: Option<&(Vec<u8>, u32, u32)>,
        op: Option<(&[u8], bool, bool)>,
        time: u64,
    ) -> Option<Vec<u8>> {
        let (p, new, right) = (le32(rec, 4)?, le32(rec, 32)?, le32(rec, 36)?);
        let right_before = le64(rec, 40)?;
        let (splittype, splitoper) = (*rec.get(68)?, *rec.get(69)?);
        let (il_oper, il_split, clines) = (le16(rec, 70)?, le16(rec, 72)?, le16(rec, 74)?);
        let (new_flags, split_flags) = (le32(rec, 76)?, le32(rec, 80)?);
        let il_prefix_split = le32(rec, 88)? as i32;
        let il_prefix_new = le32(rec, 92)? as i32;
        let (cb_key, cb_old, cb_new) = (le16(rec, 100)?, le16(rec, 96)?, le16(rec, 98)?);
        // Before Windows 8 the record ended with the keys and prefixes.
        let (pre_flags, cb_image, start) = if rec[0] == 62 {
            (le32(rec, 102)?, le32(rec, 106)? as usize, 110)
        } else {
            (0, 0, 102)
        };
        let body = rec.get(start..)?;
        let key_parent = body.get(..cb_key)?.to_vec();
        let prefix_new = body
            .get(cb_key + cb_old..cb_key + cb_old + cb_new)?
            .to_vec();
        let at = cb_key + cb_old + cb_new;
        let image = body
            .get(at..at + cb_image)
            .and_then(|raw| self.preimage(raw, pre_flags));
        let leaf = new_flags & PAGE_LEAF != 0;
        let vertical = splittype == 0;

        let need_p = self.need(p, time, before);
        if need_p == Need::Stale {
            return None;
        }
        // The new page is made whole by the redo unless it already holds it.
        let redo_new = self.time(new).is_none_or(|t| t < time);
        // A page written with the change of a transaction that never finished:
        // the engine takes it back at the end.
        if let (Some((rec_op, false, true)), true, true) =
            (op, leaf, need_p == Need::Current || !redo_new)
        {
            if splitoper != 0 && rec_op[31] & 1 != 0 {
                self.on_disk.push(rec_op.to_vec());
            }
        }
        // The right sibling takes the new page for its left one, whether the
        // split page and the new one are already on disk or not.
        let mut done = false;
        if leaf && !vertical && right != 0 && self.need(right, time, right_before) == Need::Redo {
            let r = self.model(right)?;
            r.set_siblings(Some(new), None);
            self.touched(right, time);
            done = true;
        }
        if need_p == Need::Current && !redo_new {
            if done {
                self.sum.applied += 1;
                *self.sum.applied_types.entry(62).or_default() += 1;
            } else {
                self.sum.current += 1;
            }
            return Some(key_parent);
        }
        let before_nodes = self.before_entries(p, need_p, image.as_deref())?;

        // The nodes as they are once the operation is done.
        let mut all = before_nodes.clone();
        let mut oper_inserted = None;
        match splitoper {
            0 => {}
            1 => {
                let entry = if leaf {
                    let (r, _, _) = op?;
                    insert_entry(r)?
                } else {
                    let (sep, split, _) = child?;
                    Entry {
                        key: sep.clone(),
                        data: le_pgno(*split),
                        flags: 0,
                    }
                };
                if il_oper > all.len() {
                    return None;
                }
                all.insert(il_oper, entry);
                oper_inserted = Some(il_oper);
            }
            2 | 3 => {
                let (r, _, _) = op?;
                let e = all.get_mut(il_oper)?;
                e.data = replaced_data(r)?;
                if splitoper == 3 {
                    e.flags &= !NODE_DELETED;
                }
            }
            _ => return None,
        }
        // An operation of a transaction that did not commit is not done.
        if let (Some((_, false, _)), true) = (op, leaf) {
            match splitoper {
                1 => {
                    // dropped below, once the page it lands on is known
                }
                2 | 3 => *all.get_mut(il_oper)? = before_nodes.get(il_oper)?.clone(),
                _ => {}
            }
        }
        // Above the leaf the pointer after the separator now means the new page.
        if !leaf {
            if let Some((_, _, new_child)) = child {
                all.get_mut(il_oper + 1)?.data = le_pgno(*new_child);
            }
        }
        if all.len() != clines || il_split > all.len() {
            return None;
        }
        let (stay, moved) = all.split_at(il_split);
        let (mut stay, mut moved) = (stay.to_vec(), moved.to_vec());
        // ... but its insert stays as a node flagged deleted, which is what the
        // rollback leaves (later operations count the line).
        if let (Some(at), Some((_, false, _)), true) = (oper_inserted, op, leaf) {
            if at < il_split {
                stay[at].flags |= NODE_DELETED;
            } else {
                moved[at - il_split].flags |= NODE_DELETED;
            }
        }
        let prefix_of_new = match il_prefix_new {
            i if i >= 0 => all.get(il_split + i as usize)?.key.clone(),
            _ => Vec::new(),
        };

        if redo_new {
            let template = if let Some(m) = self.models.get(&p) {
                PageModel {
                    head: m.head.clone(),
                    tags: Vec::new(),
                    page_size: m.page_size,
                    root: false,
                }
            } else {
                let mut m = PageModel::parse(&self.page_bytes(p)?, self.page_size)?;
                m.tags.clear();
                m
            };
            self.new_page(new, &template);
            let page = self.models.get_mut(&new)?;
            page.set_flags(new_flags);
            page.head[24..28].copy_from_slice(&le32(rec, 64)?.to_le_bytes());
            if leaf && !vertical {
                page.set_siblings(Some(p), Some(right));
            } else {
                page.set_siblings(Some(0), Some(0));
            }
            page.set_entries(Some(prefix_of_new), &moved);
            page.build(time)?;
            self.touched(new, time);
        }
        if need_p == Need::Redo {
            let page = self.model(p)?;
            if vertical {
                // The root keeps its external header and points to the new page.
                page.set_flags(split_flags);
                let pointer = Entry {
                    key: Vec::new(),
                    data: le_pgno(new),
                    flags: 0,
                };
                page.set_entries(None, &[pointer]);
            } else {
                let prefix = (splittype != 2).then(|| match il_prefix_split {
                    i if i >= 0 => prefix_new.clone(),
                    _ => Vec::new(),
                });
                page.set_entries(prefix, &stay);
                if leaf {
                    page.set_siblings(None, Some(new));
                }
            }
            page.build(time)?;
            self.touched(p, time);
        }
        self.sum.applied += 1;
        *self.sum.applied_types.entry(62).or_default() += 1;
        Some(key_parent)
    }

    /// Redoes the macro of merges `levels` (root first; the last is the leaf).
    pub(super) fn merge_group(&mut self, levels: &[&[u8]]) {
        let Some((leaf, upper)) = levels.split_last() else {
            return;
        };
        let Some(time) = le64(leaf, 8) else {
            return;
        };
        if self.merge_level(leaf, upper, time).is_none() {
            for r in levels {
                if let Some(p) = le32(r, 4) {
                    self.stale(p, "merge not redone (page layout or before-image)");
                }
            }
        }
    }

    fn merge_level(&mut self, leaf: &[u8], upper: &[&[u8]], time: u64) -> Option<()> {
        let p = le32(leaf, 4)?;
        let (right, right_before) = (le32(leaf, 32)?, le64(leaf, 36)?);
        let (left, left_before) = (le32(leaf, 44)?, le64(leaf, 48)?);
        let (il_merge, flags, mergetype) = (le16(leaf, 82)?, *leaf.get(84)?, *leaf.get(85)?);
        // Empty tree and page move are other operations.
        if !matches!(mergetype, 1 | 2 | 3 | 5 | 6) {
            return None;
        }
        let cb_sep = le16(leaf, 86)?;
        // Before Windows 8 the record ended with the separator key.
        let (pre_flags, cb_image, start) = if leaf[0] == 63 {
            (le32(leaf, 88)?, le32(leaf, 92)? as usize, 96)
        } else {
            (0, 0, 88)
        };
        let sep = leaf.get(start..start + cb_sep)?.to_vec();
        let image = leaf
            .get(start + cb_sep..start + cb_sep + cb_image)
            .and_then(|raw| self.preimage(raw, pre_flags));
        // 1 empty page, 2 full right, 3 partial right, 5 full left, 6 partial left.
        let to_left = matches!(mergetype, 5 | 6);
        let moves = matches!(mergetype, 2 | 3 | 5 | 6);
        let partial = matches!(mergetype, 3 | 6);
        let (dest, dest_before) = if to_left {
            (left, left_before)
        } else {
            (right, right_before)
        };

        let need_p = self.need(p, time, le64(leaf, 16)?);
        if need_p == Need::Stale {
            return None;
        }
        // What the siblings need, before the sibling that takes the nodes has
        // its `dbtime` moved on.
        let need_left = (left != 0).then(|| self.need(left, time, left_before));
        let need_right = (right != 0).then(|| self.need(right, time, right_before));
        let need_dest = if moves && dest != 0 {
            self.need(dest, time, dest_before)
        } else {
            Need::Current
        };
        if need_dest == Need::Stale {
            return None;
        }
        let mut any = false;
        // The nodes the sibling takes, the flag-deleted ones left behind.
        if need_dest == Need::Redo {
            let source = self.before_entries(p, need_p, image.as_deref())?;
            let kept: Vec<Entry> = if to_left {
                source.get(..=il_merge)?.to_vec()
            } else {
                source.get(il_merge..)?.to_vec()
            }
            .into_iter()
            .filter(|e| e.flags & NODE_DELETED == 0)
            .collect();
            let page = self.model(dest)?;
            let mut nodes = page.entries()?;
            if to_left {
                nodes.extend(kept);
            } else {
                nodes.splice(0..0, kept);
            }
            page.set_entries(None, &nodes);
            page.build(time)?;
            self.touched(dest, time);
            any = true;
        }
        if need_p == Need::Redo {
            let page = self.model(p)?;
            let mut nodes = page.entries()?;
            if flags & 4 != 0 {
                nodes.clear();
                page.empty();
            } else if mergetype == 3 {
                nodes.truncate(il_merge);
            } else if mergetype == 6 {
                let n = (il_merge + 1).min(nodes.len());
                nodes.drain(..n);
            }
            page.set_entries(None, &nodes);
            page.build(time)?;
            self.touched(p, time);
            any = true;
        }
        // Both siblings take the merge's `dbtime`, and, unless it was a
        // partial one, are linked to each other.
        if need_left == Some(Need::Redo) {
            let page = self.model(left)?;
            if !partial {
                page.set_siblings(None, Some(right));
            }
            self.touched(left, time);
            any = true;
        }
        if need_right == Some(Need::Redo) {
            let page = self.model(right)?;
            if !partial {
                page.set_siblings(Some(left), None);
            }
            self.touched(right, time);
            any = true;
        }
        // The pages above: a pointer deleted or given another key.
        for (k, rec) in upper.iter().enumerate() {
            let q = le32(rec, 4)?;
            let under = upper.get(k + 1).copied().unwrap_or(leaf);
            match self.need(q, time, le64(under, 60)?) {
                Need::Stale => return None,
                Need::Current => continue,
                Need::Redo => {}
            }
            let (il, f) = (le16(rec, 29)?, *rec.get(84)?);
            let page = self.model(q)?;
            let mut nodes = page.entries()?;
            if mergetype == 5 && f & 2 != 0 && f & 1 != 0 {
                nodes.get_mut(il)?.data = le_pgno(left);
                nodes.remove(il.checked_sub(1)?);
            } else if f & 2 != 0 {
                let null_keyed = nodes.get(il)?.key.is_empty();
                nodes.remove(il);
                if null_keyed && il > 0 {
                    nodes.get_mut(il - 1)?.key.clear();
                }
            } else if f & 1 != 0 {
                let at = if mergetype == 6 {
                    il.checked_sub(1)?
                } else {
                    il
                };
                nodes.get_mut(at)?.key = sep.clone();
            }
            if f & 4 != 0 {
                nodes.clear();
                page.empty();
            }
            page.set_entries(None, &nodes);
            page.build(time)?;
            self.touched(q, time);
            any = true;
        }
        if any {
            self.sum.applied += 1;
            *self.sum.applied_types.entry(63).or_default() += 1;
        } else {
            self.sum.current += 1;
        }
        Some(())
    }
}

/// The node an `Insert` record adds: whole key (prefix then suffix), data.
fn insert_entry(r: &[u8]) -> Option<Entry> {
    let (suffix, prefix, data) = (le16(r, 44)?, le16(r, 46)?, le16(r, 48)?);
    let body = r.get(50..50 + prefix + suffix + data)?;
    Some(Entry {
        key: body[..prefix + suffix].to_vec(),
        data: body[prefix + suffix..].to_vec(),
        flags: 0,
    })
}

/// The data a `Replace` or `FlagInsertAndReplaceData` record gives a node.
fn replaced_data(r: &[u8]) -> Option<Vec<u8>> {
    match r[0] {
        33 => {
            let cb = le16(r, 44)? & 0x7fff;
            Some(r.get(50..50 + cb)?.to_vec())
        }
        31 => {
            let (key, data) = (le16(r, 44)?, le16(r, 46)?);
            Some(r.get(52 + key..52 + key + data)?.to_vec())
        }
        29 => insert_entry(r).map(|e| e.data),
        _ => None,
    }
}
