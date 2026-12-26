//! Deleted keys and values: what the hive's *free* cells still hold.
//!
//! Deleting a key frees its cells -- the key node, its value list, its
//! values, their data -- without wiping them: a free cell is only a cell
//! whose size turned positive, merged with free neighbours. Until the
//! space is used again, the records are whole. [`Hive::deleted`] walks the
//! hive bins, looks for `nk` and `vk` records at every cell boundary of the
//! free space (8-byte steps: a merged cell keeps the records it swallowed),
//! and reads them back **from free cells only** -- a value list or data
//! cell allocated again belongs to a live record, never to the deleted one
//! (the value is then given without its data, said so).
//!
//! A deleted key is placed by its parent offset: a live key gives its path,
//! a deleted parent its own name in turn, anything else `?`. A key node
//! whose path a live key still has is an *earlier record* of that key (a
//! rename or a move left it), not a deletion. Values no deleted key names
//! are listed on their own, their key unknown.

use std::collections::{HashMap, HashSet};

use super::{le16, le32, Hive, Key, Value, MAX_DEPTH};

/// Records listed at most, keys and values together.
const MAX_RECORDS: usize = 1_000_000;
/// Live keys mapped at most (their paths place the deleted ones).
const MAX_LIVE: usize = 5_000_000;
/// A value record's fixed part, before its name.
const VK_FIXED: usize = 20;

/// A deleted value: its data, `None` when its data cell was taken again.
#[derive(Debug, Clone)]
pub struct DeletedValue {
    pub value: Value,
    pub data_lost: bool,
    /// The record's offset in the bins (for the locator).
    pub offset: u32,
}

#[derive(Debug, Clone)]
pub struct DeletedKey {
    /// From the root (not named), `\`-separated; `?\…` when the chain of
    /// parents breaks.
    pub path: String,
    pub key: Key,
    pub values: Vec<DeletedValue>,
    /// A live key has this path: this is an earlier record of it.
    pub earlier_record: bool,
}

impl DeletedKey {
    pub fn offset(&self) -> u32 {
        self.key.off
    }
}

#[derive(Debug, Default)]
pub struct Deleted {
    pub keys: Vec<DeletedKey>,
    /// Values no deleted key names.
    pub values: Vec<DeletedValue>,
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}\\{name}")
    }
}

/// A value type as Windows writes them: `REG_*` (0 to 11) or a device
/// property's (`0xFFFF00xx`). Anything else is a `vk` by chance.
fn plausible_kind(kind: u32) -> bool {
    kind <= 11 || kind & 0xFFFF_0000 == 0xFFFF_0000
}

impl Hive {
    /// The deleted keys and values the free cells hold.
    pub fn deleted(&self) -> Deleted {
        let (nks, vks) = self.free_records();
        let keys: HashMap<u32, Key> = nks
            .into_iter()
            .filter_map(|off| self.key_at_in(off, true).map(|k| (off, k)))
            .filter(|(_, k)| !k.name.is_empty() && k.last_written.is_some())
            .collect();
        let mut out = Deleted::default();
        if keys.is_empty() && vks.is_empty() {
            return out;
        }
        let live = self.live_paths();
        let live_lower: HashSet<String> = live.values().map(|p| p.to_lowercase()).collect();
        let mut named = HashSet::new();
        let mut offsets: Vec<u32> = keys.keys().copied().collect();
        offsets.sort_unstable();
        for off in offsets {
            let key = &keys[&off];
            let path = self.deleted_path(key, &keys, &live);
            let values = self.deleted_values(key);
            named.extend(values.iter().map(|v| v.offset));
            out.keys.push(DeletedKey {
                earlier_record: live_lower.contains(&path.to_lowercase()),
                path,
                key: key.clone(),
                values,
            });
        }
        out.values = vks
            .into_iter()
            .filter(|o| !named.contains(o))
            .filter_map(|o| self.deleted_value(o))
            .collect();
        out
    }

    /// The offsets of the `nk` and `vk` records in free space.
    fn free_records(&self) -> (Vec<u32>, Vec<u32>) {
        let (mut nks, mut vks) = (Vec::new(), Vec::new());
        let d = &self.data;
        let mut bin = 0usize;
        while bin + 32 <= d.len() && nks.len() + vks.len() < MAX_RECORDS {
            if d.get(bin..bin + 4) != Some(b"hbin") {
                // A damaged bin: try the next page.
                bin += 4096;
                continue;
            }
            let size = le32(d, bin + 8).unwrap_or(0) as usize;
            let size = if size < 4096 || !size.is_multiple_of(4096) {
                4096
            } else {
                size
            };
            let end = (bin + size).min(d.len());
            let mut at = bin + 32;
            while at + 4 <= end {
                let Some(raw) = d.get(at..at + 4) else { break };
                let cell = i32::from_le_bytes(raw.try_into().unwrap_or_default());
                let len = cell.unsigned_abs() as usize;
                if len < 8 || !len.is_multiple_of(8) || at + len > end {
                    break;
                }
                if cell > 0 {
                    let mut p = at;
                    while p + 6 <= at + len && nks.len() + vks.len() < MAX_RECORDS {
                        match d.get(p + 4..p + 6) {
                            Some(b"nk") => nks.push(p as u32),
                            Some(b"vk") => vks.push(p as u32),
                            _ => {}
                        }
                        p += 8;
                    }
                }
                at += len;
            }
            bin += size;
        }
        (nks, vks)
    }

    /// The path of every live key, by offset.
    fn live_paths(&self) -> HashMap<u32, String> {
        let mut out = HashMap::new();
        let Some(root) = self.root() else { return out };
        out.insert(root.off, String::new());
        let mut stack = vec![(root, String::new(), 0usize)];
        while let Some((key, path, depth)) = stack.pop() {
            if depth >= MAX_DEPTH || out.len() >= MAX_LIVE {
                continue;
            }
            for sub in self.subkeys(&key) {
                if out.contains_key(&sub.off) {
                    continue;
                }
                let p = join(&path, &sub.name);
                out.insert(sub.off, p.clone());
                stack.push((sub, p, depth + 1));
            }
        }
        out
    }

    /// A deleted key's path, up its parents.
    fn deleted_path(
        &self,
        key: &Key,
        deleted: &HashMap<u32, Key>,
        live: &HashMap<u32, String>,
    ) -> String {
        let mut names = vec![key.name.as_str()];
        let mut seen = HashSet::from([key.off]);
        let mut parent = key.parent;
        let prefix = loop {
            if let Some(p) = live.get(&parent) {
                break p.as_str();
            }
            match deleted.get(&parent) {
                Some(k) if names.len() < MAX_DEPTH && seen.insert(parent) => {
                    names.push(&k.name);
                    parent = k.parent;
                }
                _ => break "?",
            }
        };
        names
            .iter()
            .rev()
            .fold(prefix.to_string(), |acc, n| join(&acc, n))
    }

    /// The values a deleted key's (free) value list names.
    fn deleted_values(&self, key: &Key) -> Vec<DeletedValue> {
        let Some(c) = self.cell_in(key.off, true) else {
            return Vec::new();
        };
        let (Some(count), Some(list)) = (le32(c, 36), le32(c, 40)) else {
            return Vec::new();
        };
        if count == 0 || list == 0xFFFF_FFFF {
            return Vec::new();
        }
        let Some(l) = self.cell_in(list, true) else {
            return Vec::new();
        };
        (0..(count as usize).min(l.len() / 4))
            .filter_map(|i| self.deleted_value(le32(l, i * 4)?))
            .collect()
    }

    fn deleted_value(&self, off: u32) -> Option<DeletedValue> {
        let c = self.cell_in(off, true)?;
        let name_len = le16(c, 2)? as usize;
        if c.len() < VK_FIXED + name_len {
            return None;
        }
        let (value, data_lost) = match self.value_at_in(off, true)? {
            Ok(v) => (v, false),
            Err(v) => (v, true),
        };
        plausible_kind(value.kind).then_some(DeletedValue {
            value,
            data_lost,
            offset: off,
        })
    }
}
