//! What a Cellebrite full file system ZIP (its `version` entry says `CLBX-0.3.1`) keeps of the phone's file
//! system beside the files. For each `filesystem<N>/`:
//! - `metadata<N>/metadata.msgpack`, one MessagePack map: the path of a file under that folder -> its `stat`:
//!   `mtime`, `atime`, `ctime` (inode change) and `btime` (creation) in nanoseconds since 1970, UTC (0: not
//!   known), `uid`, `gid`, `mode`, `inode`, `links`, `size`, `prot` (data protection class), `xattr` (name ->
//!   bytes);
//! - `metadata<N>/filesystem.msgpack`: where it was mounted (`mount_point`).
//!
//! **The dates of the ZIP's own entries are not the file's**: on three real iPhones (2 079 799 entries) the three
//! times of every entry's extended timestamp are its last access, so that what reads as "modified" was another
//! date for three entries in ten. The rows take theirs from here; the rest is read for the one file that is asked
//! about ([`Details`]): `metadata.msgpack` is stored, not compressed, and read where the record is.
//!
//! What is listed here and not in the ZIP is what the tool saw and did not copy (an iCloud document the phone
//! had not downloaded, a file gone meanwhile): listed too, [`NOT_EXTRACTED`], not readable, and counted on the
//! folder's row -- as are the records damage kept from being read, whose files keep the ZIP's dates.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::zip::{protection_class, ZIP_DATE, ZIP_PERMISSIONS};
use super::{fs_err, open_content, random_access, Content, Details, Item};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{format_xattr_value, MetadataField, TimeBasis};
use crate::msgpack::{self, Value};

/// The attribute of a file the phone had and the ZIP lacks.
pub const NOT_EXTRACTED: &str = "not extracted";

/// Bytes read at a time.
const WINDOW: u64 = 8 << 20;
/// A record longer than this is damage.
const MAX_RECORD: usize = 64 << 20;
/// Bytes of a path at most (Linux's `PATH_MAX`; an iPhone's is 1 024): a longer one is damage.
const MAX_PATH: usize = 4_096;
/// Files listed though the ZIP lacks them, at most (38 on a real extraction of 830 000 entries).
const MAX_MISSING: usize = 100_000;
/// `metadata<N>` read at most: a phone has one or two file systems.
const MAX_FILE_SYSTEMS: usize = 16;

const S_IFMT: i64 = 0o170000;
const S_IFDIR: i64 = 0o040000;
const S_IFREG: i64 = 0o100000;
const S_IFLNK: i64 = 0o120000;

/// Gives `items` (a ZIP's entries) the dates and facts the extraction recorded, and says how to read the rest of
/// one; `None` when the ZIP has no such record. An error only when the job was cancelled.
pub(super) fn apply(items: &mut Vec<Item>) -> Result<Option<Details>, ForensicsError> {
    let found: Vec<(usize, String)> = items
        .iter()
        .enumerate()
        .filter_map(|(i, item)| {
            let n = item.path.strip_prefix("metadata")?;
            let n = n.strip_suffix("/metadata.msgpack")?;
            n.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| (i, n.to_string()))
        })
        .take(MAX_FILE_SYSTEMS)
        .collect();
    let mut files: Vec<Arc<dyn DataSource>> = Vec::new();
    // By item: its record's file, offset and length.
    let mut records: Vec<Option<(usize, u64, usize)>> = vec![None; items.len()];
    let mut room = MAX_MISSING;
    for (i, n) in found {
        let Ok(source) = open_content(&items[i].content, "metadata.msgpack") else {
            continue;
        };
        let source = random_access(Arc::from(source));
        let Some((folder, root)) = files_folder(items, &n) else {
            continue;
        };
        records.resize(items.len(), None);
        let (mut known, mut others, mut listed) = (Vec::new(), Vec::new(), HashSet::new());
        let (mut lacking, mut left_out, mut left) = (0u64, 0u64, room);
        let (unread, empty) = {
            let by_path: HashMap<&str, usize> = items
                .iter()
                .enumerate()
                .filter_map(|(i, item)| {
                    let path = item.path.strip_prefix(&folder)?;
                    Some((path.trim_end_matches('/'), i))
                })
                .collect();
            // The folders the ZIP has no entry for, told by what it has below them.
            let mut implied: HashSet<&str> = HashSet::new();
            for path in by_path.keys() {
                let mut path = *path;
                while let Some((above, _)) = path.rsplit_once('/') {
                    if by_path.contains_key(above) || !implied.insert(above) {
                        break;
                    }
                    path = above;
                }
            }
            let unread = each_record(source.as_ref(), &mut |path, stat, at, len| {
                let of = (files.len(), at, len);
                // A path said twice: the first.
                if let Some(&i) = by_path.get(path) {
                    if records[i].is_none() {
                        records[i] = Some(of);
                        known.push((i, Row::of(stat)));
                    }
                } else if !listed.contains(path) {
                    let copied = implied.contains(path);
                    lacking += u64::from(!copied);
                    if !copied && left == 0 {
                        left_out += 1;
                        return;
                    }
                    left -= usize::from(!copied);
                    listed.insert(path.to_string());
                    others.push((format!("{folder}{path}"), Row::of(stat), of, copied));
                }
            })?;
            (unread, by_path.len() == 1)
        };
        let mut say = |label: &str, value: String| {
            items[root].metadata.push(MetadataField::new(label, value));
        };
        // The paths of another tree: nothing to say of these files.
        if known.is_empty() && !empty {
            say("Files' metadata", "of other paths, not used".into());
            continue;
        }
        room = left;
        if lacking > 0 {
            let count = match left_out {
                0 => lacking.to_string(),
                n => format!("{lacking}, {n} of them not shown"),
            };
            say("Files listed, not extracted", count);
        }
        if unread > 0 {
            tracing::warn!(unread, "phone extraction: metadata records not read");
            say("Metadata records not read (damaged)", unread.to_string());
        }
        for (i, row) in known {
            row.give(&mut items[i]);
        }
        for (path, row, of, copied) in others {
            let kind = row.mode & S_IFMT;
            let content = match kind {
                0 | S_IFREG | S_IFLNK if !copied => Content::Refused(
                    "listed by the phone's file system, not copied by the extraction tool".into(),
                ),
                // A folder, a pipe, a socket, a device: nothing to read.
                _ => Content::Range(Arc::clone(&source), 0, 0),
            };
            let mut item = Item::new(path, copied || kind == S_IFDIR, row.size, content);
            item.stored_size = 0;
            if !copied {
                item.attributes.push(NOT_EXTRACTED);
            }
            row.give(&mut item);
            item.is_dir |= copied;
            items.push(item);
            records.push(Some(of));
        }
        files.push(source);
    }
    if files.is_empty() {
        return Ok(None);
    }
    Ok(Some(Box::new(move |i| {
        let Some(&Some((file, at, len))) = records.get(i) else {
            return Ok(Vec::new());
        };
        let bytes = files[file].read_range(at..at + len as u64)?;
        let (stat, _) = msgpack::decode(&bytes)
            .ok_or_else(|| fs_err("the phone's metadata of this file can no longer be read"))?;
        Ok(details(&stat))
    })))
}

/// The folder of the ZIP the paths of `metadata<n>/` start from and the item it is (made when the ZIP has no entry
/// for it), on which what `filesystem.msgpack` says is put: `filesystem<n>/`; or, an Android's files being under
/// `Dump/`, the place there of what was mounted (not met on a real extraction).
fn files_folder(items: &mut Vec<Item>, n: &str) -> Option<(String, usize)> {
    let path = format!("metadata{n}/filesystem.msgpack");
    let facts = items
        .iter()
        .find(|i| i.path == path)
        .and_then(|i| open_content(&i.content, "filesystem.msgpack").ok())
        .and_then(|s| s.read_range(0..1 << 16).ok())
        .and_then(|b| msgpack::decode(&b))
        .map_or(Value::Nil, |(facts, _)| facts);
    let mounted = facts.named("mount_point").and_then(Value::as_str);
    let mounted = mounted.unwrap_or_default().trim_matches('/');
    let folder = [
        format!("filesystem{n}/"),
        format!("Dump/{mounted}/").replace("//", "/"),
    ]
    .into_iter()
    .find(|f| items.iter().any(|i| i.path.starts_with(f.as_str())))?;
    let root = items.iter().position(|i| i.path == folder);
    let root = root.unwrap_or_else(|| {
        let content = Content::Refused(String::new());
        items.push(Item::new(folder.clone(), true, 0, content));
        items.len() - 1
    });
    if let Value::Map(facts) = facts {
        for (key, value) in facts {
            let label = match plain(&key).as_str() {
                "mount_point" => "Mount point".to_string(),
                other => other.to_string(),
            };
            items[root]
                .metadata
                .push(MetadataField::new(label, plain(&value)));
        }
    }
    Some((folder, root))
}

/// What a record gives the row of its file.
struct Row {
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    mode: i64,
    size: u64,
}

impl Row {
    fn of(stat: &Value) -> Row {
        let number = |key| stat.named(key).and_then(Value::as_i64).unwrap_or(0);
        Row {
            created: date(stat.named("btime")),
            modified: date(stat.named("mtime")),
            accessed: date(stat.named("atime")),
            mode: number("mode"),
            size: u64::try_from(number("size")).unwrap_or(0),
        }
    }

    fn give(self, item: &mut Item) {
        item.created = self.created;
        item.modified = self.modified;
        item.accessed = self.accessed;
        item.time_basis = TimeBasis::Utc;
        // The ZIP's own date and permissions: not the file's.
        item.metadata
            .retain(|f| f.label != ZIP_DATE && f.label != ZIP_PERMISSIONS);
        // The ZIP has a socket or a disk's device as a folder (whose address it keeps), a link as a file.
        let kind = self.mode & S_IFMT;
        if kind != 0 {
            item.is_dir = kind == S_IFDIR;
        }
        let special = match kind {
            S_IFLNK => Some("symlink"),
            0o010000 => Some("fifo"),
            0o020000 | 0o060000 => Some("device"),
            0o140000 => Some("socket"),
            _ => None,
        };
        item.attributes
            .extend(special.filter(|s| !item.attributes.contains(s)));
        // It changed between the moment it was listed and the moment it was copied.
        if kind == S_IFREG && self.size != item.size {
            let size = self.size.to_string();
            item.metadata
                .push(MetadataField::new("Size when listed", size));
        }
    }
}

/// A date of a record.
fn date(value: Option<&Value>) -> Option<String> {
    let ns = value?.as_i64().filter(|ns| *ns != 0)?;
    crate::dates::text(ns.div_euclid(1_000_000_000))
}

/// A record beyond its row: owner, permissions, links, inode and its change, protection, extended attributes.
fn details(stat: &Value) -> Vec<MetadataField> {
    let Value::Map(pairs) = stat else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, label) in [
        ("uid", "Owner UID"),
        ("gid", "Group GID"),
        ("links", "Link count"),
        ("inode", "Inode"),
    ] {
        out.extend(stat.named(key).map(|v| MetadataField::new(label, plain(v))));
    }
    let number = |key| stat.named(key).and_then(Value::as_i64);
    if let Some(mode) = number("mode") {
        let mode = format!("{:04o}", mode & 0o7777);
        out.insert(out.len().min(2), MetadataField::new("Permissions", mode));
    }
    if let Some(changed) = date(stat.named("ctime")) {
        out.push(MetadataField::timestamp("Inode change time", changed));
    }
    if let Some(class) = number("prot").filter(|c| *c != 0) {
        let class = protection_class(class);
        out.push(MetadataField::new("Data protection class", class));
    }
    for (key, value) in pairs {
        match (key.as_str().unwrap_or_default(), value) {
            ("xattr", Value::Map(attributes)) => {
                out.extend(attributes.iter().map(|(name, value)| {
                    let shown = match value {
                        Value::Bin(b) => format_xattr_value(b),
                        other => plain(other),
                    };
                    MetadataField::new(plain(name), shown)
                }));
            }
            // Said above, or in the row.
            (
                "xattr" | "uid" | "gid" | "links" | "inode" | "mode" | "prot" | "size" | "mtime"
                | "atime" | "ctime" | "btime",
                _,
            ) => {}
            // What another version of the tool adds.
            (other, value) => out.push(MetadataField::new(other, plain(value))),
        }
    }
    out
}

/// A plain value as text.
fn plain(value: &Value) -> String {
    match value {
        Value::Str(s) => s.clone(),
        Value::Int(i) => i.to_string(),
        Value::UInt(u) => u.to_string(),
        Value::Bin(b) => format_xattr_value(b),
        other => format!("{other:?}"),
    }
}

/// Hands `f` each path of the map in `source` with its record, where that starts and its length. How many records
/// of those announced were not read: damage ends the walk, what was read before it stands; a record that is not
/// one, or whose path cannot be one, is left out.
fn each_record(
    source: &dyn DataSource,
    f: &mut dyn FnMut(&str, &Value, u64, usize),
) -> std::io::Result<u64> {
    let mut bytes = source.read_range(0..WINDOW).unwrap_or_default();
    let Some((count, mut at)) = msgpack::map_header(&bytes) else {
        crate::job::check_cancelled()?;
        return Ok(1);
    };
    let (mut base, mut unread) = (0u64, 0u64);
    for n in 0..count {
        crate::job::check_cancelled()?;
        let (path, stat, start, len) = loop {
            let end = bytes.len().min(at + MAX_RECORD);
            if let Some(pair) = pair(&bytes[at..end]) {
                break pair;
            }
            // Cut by the end of what was read: some more, unless it is damage.
            let next = base + bytes.len() as u64;
            let more = match bytes.len() - at < MAX_RECORD {
                true => source.read_range(next..next + WINDOW).unwrap_or_default(),
                false => Vec::new(),
            };
            if more.is_empty() {
                crate::job::check_cancelled()?;
                return Ok(unread + count - n);
            }
            bytes.drain(..at);
            base += at as u64;
            at = 0;
            bytes.extend(more);
        };
        match path {
            Some(path) if matches!(stat, Value::Map(_)) => {
                f(&path, &stat, base + (at + start) as u64, len);
            }
            _ => unread += 1,
        }
        at += start + len;
    }
    Ok(unread)
}

/// The path and the record at the start of `bytes`, where the record starts and its length. No path when it is not
/// text -- decoded, its bytes would be another file's name -- or longer than one can be.
fn pair(bytes: &[u8]) -> Option<(Option<String>, Value, usize, usize)> {
    let (path, start) = msgpack::decode(bytes)?;
    let (stat, len) = msgpack::decode(&bytes[start..])?;
    let path = match path {
        Value::Str(p) if p.len() <= MAX_PATH && bytes[..start].ends_with(p.as_bytes()) => Some(p),
        _ => None,
    };
    Some((path, stat, start, len))
}

#[cfg(test)]
mod tests;
