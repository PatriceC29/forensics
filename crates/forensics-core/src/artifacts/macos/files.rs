//! What the file system itself remembers of the files: the FSEvents log
//! (`/.fseventsd/<hex>`), and Finder's `.DS_Store` (a folder's file names,
//! their positions, comments and dates -- and, in a Trash, where each item
//! came from).

use super::*;

/// A decompressed log read at most this big.
const MAX_LOG: u64 = 1 << 30;

// --- FSEvents ------------------------------------------------------------------------

/// What an on-disk FSEvents flag stands for. The bit of an event is
/// `1 << type` of the kernel's event types (created, removed, stat changed,
/// renamed, content modified, exchanged, Finder info changed, directory
/// created, owner changed, xattr modified, xattr removed...), then the kind of
/// item from `0x800000`; read off a Mojave log (a file creation with its
/// quarantine attribute is `0x800219`: file, xattr, modified, renamed, created).
const FSEVENT_FLAGS: &[(u32, &str)] = &[
    (0x1, "created"),
    (0x2, "removed"),
    (0x4, "metadata changed"),
    (0x8, "renamed"),
    (0x10, "modified"),
    (0x20, "exchanged"),
    (0x40, "Finder info changed"),
    (0x80, "directory created"),
    (0x100, "owner changed"),
    (0x200, "xattr modified"),
    (0x400, "xattr removed"),
];

fn fsevent_flags(flags: u32) -> (Vec<String>, &'static str) {
    let mut names: Vec<String> = FSEVENT_FLAGS
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, n)| n.to_string())
        .collect();
    let unknown = flags & !(0x7ff | 0x80_0000 | 0x100_0000 | 0x200_0000 | 0x400_0000);
    if unknown != 0 {
        names.push(format!("{unknown:#x}"));
    }
    let item = if flags & 0x100_0000 != 0 {
        "directory"
    } else if flags & 0x200_0000 != 0 {
        "symbolic link"
    } else if flags & 0x80_0000 != 0 {
        "file"
    } else {
        ""
    };
    (names, item)
}

/// The page file's bytes, decompressed (they are gzip) or as they are.
fn log_bytes(input: &Input) -> Option<Vec<u8>> {
    whole_file(input, MAX_LOG)
}

/// `/.fseventsd/<16 hex digits>`: pages (`1SLD`, `2SLD`, `3SLD`, a 4-byte
/// unknown, the page length), each a list of `path\0`, event id (u64), flags
/// (u32), and from version 2 the node id (u64); version 3 adds 4 bytes.
pub(super) fn fsevents(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(data) = log_bytes(input) else {
        return Ok(Vec::new());
    };
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    let mut rows = Vec::new();
    let mut at = 0usize;
    while at + 12 <= data.len() && room(rows.len(), MAX_ROWS, "events") {
        let version = match &data[at..at + 4] {
            b"1SLD" => 1,
            b"2SLD" => 2,
            b"3SLD" => 3,
            _ => break,
        };
        let page = u32::from_le_bytes(data[at + 8..at + 12].try_into().unwrap_or([0; 4])) as usize;
        if page < 12 {
            break;
        }
        let end = at.saturating_add(page).min(data.len());
        let mut p = at + 12;
        let tail = match version {
            1 => 12,
            2 => 20,
            _ => 24,
        };
        while p < end {
            let Some(z) = data[p..end].iter().position(|b| *b == 0) else {
                break;
            };
            let record = p + z + 1;
            let Some(fixed) = data
                .get(record..record + tail)
                .filter(|_| record + tail <= end)
            else {
                break;
            };
            let event_id = u64::from_le_bytes(fixed[..8].try_into().unwrap_or([0; 8]));
            let flags = u32::from_le_bytes(fixed[8..12].try_into().unwrap_or([0; 4]));
            let node = (version > 1)
                .then(|| u64::from_le_bytes(fixed[12..20].try_into().unwrap_or([0; 8])));
            let path = format!("/{}", String::from_utf8_lossy(&data[p..p + z]));
            let (events, item) = fsevent_flags(flags);
            let mut a = row("macos.fsevents");
            // `fs_path` is the title, stored once (`windows_artifacts::stored_data` puts it back).
            a.title = Some(path);
            put(&mut a, "item", Some(item.to_string()));
            if !events.is_empty() {
                a.data.insert("events".into(), events.into());
            }
            put_number(&mut a, "event_id", i64::try_from(event_id).ok());
            put_number(&mut a, "node_id", node.and_then(|n| i64::try_from(n).ok()));
            put(&mut a, "log", Some(file.clone()));
            rows.push(a);
            p = record + tail;
        }
        at = end;
    }
    Ok(rows)
}

// --- .DS_Store ------------------------------------------------------------------------

/// Nodes of the B-tree visited at most.
const MAX_NODES: usize = 200_000;
/// Records read at most.
const MAX_RECORDS: usize = 2_000_000;

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// A record's value.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Bool(bool),
    Number(u64),
    Text(String),
    Blob(Vec<u8>),
    /// Seconds since 1904 (the fixed-point `dutc`, fraction dropped).
    Date(u64),
}

#[derive(Debug, Clone, PartialEq)]
struct Record {
    name: String,
    code: [u8; 4],
    value: Value,
}

/// The reader over one block of the buddy allocator.
struct Store<'a> {
    /// The file after its first 4 bytes: offsets count from here.
    d: &'a [u8],
    /// Address of each block: offset | log2 of its size.
    blocks: Vec<u32>,
}

impl<'a> Store<'a> {
    fn block(&self, id: u32) -> Option<&'a [u8]> {
        let addr = *self.blocks.get(id as usize)?;
        let (offset, size) = ((addr & !0x1f) as usize, 1usize.checked_shl(addr & 0x1f)?);
        self.d.get(offset..offset.checked_add(size)?)
    }
}

fn open_store(data: &[u8]) -> Option<(Store<'_>, u32)> {
    if data.get(..8)? != b"\0\0\0\x01Bud1" {
        return None;
    }
    let d = &data[4..];
    let (offset, size) = (be32(d, 4)? as usize, be32(d, 8)? as usize);
    let root = d.get(offset..offset.checked_add(size)?.min(d.len()))?;
    let count = be32(root, 0)? as usize;
    // The offsets table is padded to a multiple of 256 entries.
    let table = count.checked_add(255)? / 256 * 256;
    let blocks: Vec<u32> = (0..count.min(table))
        .map(|i| be32(root, 8 + i * 4))
        .collect::<Option<_>>()?;
    // The table of contents: name -> block id; "DSDB" is the tree.
    let mut at = 8 + table * 4;
    let entries = be32(root, at)? as usize;
    at += 4;
    let mut dsdb = None;
    for _ in 0..entries.min(1024) {
        let len = *root.get(at)? as usize;
        let name = root.get(at + 1..at + 1 + len)?;
        let id = be32(root, at + 1 + len)?;
        if name == b"DSDB" {
            dsdb = Some(id);
        }
        at += 5 + len;
    }
    Some((Store { d, blocks }, dsdb?))
}

fn utf16be(d: &[u8], at: usize, chars: usize) -> Option<String> {
    let bytes = d.get(at..at.checked_add(chars.checked_mul(2)?)?)?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// One record at `at` of a node; the offset after it.
fn record(d: &[u8], at: usize) -> Option<(Record, usize)> {
    let chars = be32(d, at)? as usize;
    let name = utf16be(d, at + 4, chars)?;
    let mut p = at + 4 + chars * 2;
    let code: [u8; 4] = d.get(p..p + 4)?.try_into().ok()?;
    let kind: [u8; 4] = d.get(p + 4..p + 8)?.try_into().ok()?;
    p += 8;
    let (value, p) = match &kind {
        b"bool" => (Value::Bool(*d.get(p)? != 0), p + 1),
        b"long" | b"shor" | b"type" => (Value::Number(u64::from(be32(d, p)?)), p + 4),
        b"comp" => (
            Value::Number(u64::from_be_bytes(d.get(p..p + 8)?.try_into().ok()?)),
            p + 8,
        ),
        b"dutc" => (
            Value::Date(u64::from_be_bytes(d.get(p..p + 8)?.try_into().ok()?) >> 16),
            p + 8,
        ),
        b"ustr" => {
            let n = be32(d, p)? as usize;
            (Value::Text(utf16be(d, p + 4, n)?), p + 4 + n * 2)
        }
        b"blob" => {
            let n = be32(d, p)? as usize;
            (
                Value::Blob(d.get(p + 4..p.checked_add(4)?.checked_add(n)?)?.to_vec()),
                p + 4 + n,
            )
        }
        _ => return None,
    };
    Some((Record { name, code, value }, p))
}

/// Every record of the tree rooted at block `id`, in order.
fn walk(
    store: &Store,
    id: u32,
    depth: usize,
    seen: &mut usize,
    out: &mut Vec<Record>,
) -> Option<()> {
    *seen += 1;
    if depth > 24 || *seen > MAX_NODES || out.len() > MAX_RECORDS {
        return None;
    }
    let node = store.block(id)?;
    let (rightmost, count) = (be32(node, 0)?, be32(node, 4)? as usize);
    let mut at = 8usize;
    for _ in 0..count {
        if rightmost != 0 {
            let child = be32(node, at)?;
            at += 4;
            walk(store, child, depth + 1, seen, out)?;
        }
        let (r, next) = record(node, at)?;
        out.push(r);
        at = next;
    }
    if rightmost != 0 {
        walk(store, rightmost, depth + 1, seen, out)?;
    }
    Some(())
}

fn records(data: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    if let Some((store, dsdb)) = open_store(data) {
        if let Some(info) = store.block(dsdb) {
            if let Some(root) = be32(info, 0) {
                // A damaged tree gives what was read before the damage.
                let _ = walk(&store, root, 0, &mut 0, &mut out);
            }
        }
    }
    out
}

/// Seconds since 1904 as a date.
fn mac_date(secs: u64) -> Option<String> {
    unix_text(i64::try_from(secs).ok()?.checked_sub(2_082_844_800)?)
}

/// `.DS_Store`: one row for each name the Finder recorded in the folder --
/// where its icon was, its comment, its dates and sizes, and (in a Trash)
/// the folder and name it came from.
pub(super) fn ds_store(input: &Input) -> Result<Vec<NewArtifact>, String> {
    if input.source.len() > MAX_PLIST {
        return Ok(Vec::new());
    }
    let Ok(data) = input.source.read_range(0..input.source.len()) else {
        return Ok(Vec::new());
    };
    let folder = {
        let p = input.path.replace('\\', "/");
        let parent = p.rsplit_once('/').map_or("", |(d, _)| d);
        if parent.is_empty() {
            "/".to_string()
        } else {
            parent.to_string()
        }
    };
    let mut rows: Vec<NewArtifact> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    for r in records(&data) {
        let i = *index.entry(r.name.clone()).or_insert_with(|| {
            let mut a = row("macos.ds_store");
            a.title = Some(r.name.clone());
            put(&mut a, "folder", Some(folder.clone()));
            put(&mut a, "name", Some(r.name.clone()));
            rows.push(a);
            rows.len() - 1
        });
        let a = &mut rows[i];
        let text = |v: &Value| match v {
            Value::Text(t) => Some(t.clone()),
            _ => None,
        };
        let number = |v: &Value| match v {
            Value::Number(n) => i64::try_from(*n).ok(),
            _ => None,
        };
        match (&r.code, &r.value) {
            (b"Iloc", Value::Blob(b)) if b.len() >= 8 => {
                let x = u32::from_be_bytes(b[..4].try_into().unwrap_or([0; 4]));
                let y = u32::from_be_bytes(b[4..8].try_into().unwrap_or([0; 4]));
                put(a, "icon_position", Some(format!("{x}, {y}")));
            }
            (b"cmmt", v) => put(a, "comment", text(v)),
            (b"modD" | b"moDD", Value::Date(s)) => {
                let when = mac_date(*s);
                if a.occurred.is_none() {
                    a.occurred = when.clone();
                }
                put(a, "modified", when);
            }
            (b"lg1S" | b"logS", v) => put_number(a, "size", number(v)),
            (b"ph1S" | b"phyS", v) => put_number(a, "physical_size", number(v)),
            (b"ptbL", v) => put(a, "original_folder", text(v)),
            (b"ptbN", v) => put(a, "original_name", text(v)),
            _ => {}
        }
        let code = String::from_utf8_lossy(&r.code).into_owned();
        let list = a
            .data
            .entry("records".to_string())
            .or_insert_with(|| serde_json::json!([]));
        if let Some(l) = list.as_array_mut() {
            l.push(code.into());
        }
        if !room(rows.len(), MAX_ROWS, "entries") {
            break;
        }
    }
    Ok(rows)
}

// --- Quick Look thumbnails -----------------------------------------------------------

/// `com.apple.QuickLook.thumbnailcache/index.sqlite` (under `/private/var/folders/`):
/// the files whose preview the system drew -- by the Finder, a preview pane, Spotlight
/// -- with the file's size and date as they were then, the generator that drew it,
/// how many times it was asked for and the last time. **A file's presence is the
/// proof it was seen, even if it is gone since.**
pub(super) fn quicklook(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    // The thumbnails of each file: how many, how often asked, the last time.
    let mut seen: std::collections::HashMap<i64, (i64, i64, f64)> = Default::default();
    for t in table_rows(&db, "thumbnails", None) {
        let Some(file) = int_of(&t, "file_id") else {
            continue;
        };
        let e = seen.entry(file).or_insert((0, 0, 0.0));
        e.0 += 1;
        e.1 += int_of(&t, "hit_count").unwrap_or(0).max(0);
        e.2 = e.2.max(real_of(&t, "last_hit_date").unwrap_or(0.0));
    }
    let mut rows = Vec::new();
    for f in table_rows(&db, "files", Some("rowid")) {
        let Some(name) = text_of(&f, "file_name") else {
            continue;
        };
        let id = int_of(&f, "rowid").unwrap_or(0);
        let folder = text_of(&f, "folder").unwrap_or_default();
        let path = format!("{}/{name}", folder.trim_end_matches('/'));
        let mut a = row("macos.quicklook");
        let (thumbnails, hits, last) = seen.get(&id).copied().unwrap_or_default();
        let last_hit = cocoa(last);
        a.occurred = last_hit.clone();
        a.title = Some(name);
        put(&mut a, "path", Some(path));
        if let Some(crate::sqlite::Value::Blob(b)) = f.get("version") {
            if let Ok(Plist::Dictionary(d)) = crate::util::plist_value(b) {
                put(
                    &mut a,
                    "modified",
                    d.get("date").and_then(Plist::as_real).and_then(cocoa),
                );
                put_number(
                    &mut a,
                    "size",
                    d.get("size").and_then(Plist::as_signed_integer),
                );
                put(&mut a, "generator", show(d.get("gen")));
            }
        }
        put_number(&mut a, "thumbnails", Some(thumbnails).filter(|n| *n > 0));
        put_number(&mut a, "hits", Some(hits).filter(|n| *n > 0));
        put(&mut a, "last_hit", last_hit);
        rows.push(a);
    }
    Ok(rows)
}
