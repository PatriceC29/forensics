//! TAR archives -- v7, POSIX ustar, GNU (long names `L`/`K`, old-style
//! atime/ctime) and pax extended headers (`x`, `g`: path, linkpath, size,
//! mtime/atime/ctime, uid/gid, uname/gname). Hand-written: a sequence of
//! 512-byte headers each followed by its data, padded to 512.
//!
//! An item's content is a plain range of the archive -- inside a `.tar.gz`
//! that range is read through the decompressed stream. A hard link reads
//! as its target's content; a GNU sparse member is listed and refused.
//! Dates are Unix times (UTC).

use std::collections::HashMap;
use std::sync::Arc;

use super::{fs_err, unix_utc, ArchiveFs, Content, Item};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

pub(super) const BLOCK: u64 = 512;
/// Members one archive may list.
const MAX_MEMBERS: usize = 1_000_000;
/// A pax or GNU long-name record is metadata: anything past this is not.
const MAX_META_RECORD: u64 = 1024 * 1024;

/// A number field: octal (NUL/space padded), or GNU base-256 when its first
/// byte has the high bit set.
fn number(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            v = v.checked_mul(256)?.checked_add(b as u64)?;
        }
        return Some(v);
    }
    let s: String = field
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    let s = s.trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn text(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// Whether `h` is a TAR header: its checksum (unsigned or, as some old
/// writers did, signed) matches, and it names something.
pub(super) fn is_header(h: &[u8]) -> bool {
    if h.len() < BLOCK as usize {
        return false;
    }
    // An empty name is only credible in a real ustar header.
    if h[0] == 0 && &h[257..262] != b"ustar" {
        return false;
    }
    let Some(recorded) = number(&h[148..156]) else {
        return false;
    };
    let unsigned: u64 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                b' ' as u64
            } else {
                b as u64
            }
        })
        .sum();
    let signed: i64 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                b' ' as i64
            } else {
                b as i8 as i64
            }
        })
        .sum();
    recorded == unsigned || recorded as i64 == signed
}

/// pax `len key=value\n` records.
fn pax_records(data: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = data;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let Some(len) = std::str::from_utf8(&rest[..sp])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        if len <= sp + 1 || len > rest.len() {
            break;
        }
        let record = &rest[sp + 1..len];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(eq) = record.iter().position(|&b| b == b'=') {
            out.insert(
                String::from_utf8_lossy(&record[..eq]).into_owned(),
                String::from_utf8_lossy(&record[eq + 1..]).into_owned(),
            );
        }
        rest = &rest[len..];
    }
    out
}

/// A pax time (`seconds[.fraction]`).
fn pax_time(v: &str) -> Option<String> {
    unix_utc(v.split('.').next()?.parse::<i64>().ok()?)
}

/// `source` as a TAR archive, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let first = source.read_range(0..BLOCK).map_err(ForensicsError::Io)?;
    if !is_header(&first) {
        return Ok(None);
    }
    let len = source.len();
    let mut items: Vec<Item> = Vec::new();
    let mut by_path: HashMap<String, usize> = HashMap::new();
    let mut global: HashMap<String, String> = HashMap::new();
    let mut pending_pax: HashMap<String, String> = HashMap::new();
    let (mut long_name, mut long_link): (Option<String>, Option<String>) = (None, None);
    let mut pos = 0u64;
    while pos + BLOCK <= len && items.len() < MAX_MEMBERS {
        let h = source
            .read_range(pos..pos + BLOCK)
            .map_err(ForensicsError::Io)?;
        if h.iter().all(|&b| b == 0) {
            break; // end-of-archive marker
        }
        if !is_header(&h) {
            if items.is_empty() {
                return Err(fs_err(format!("damaged TAR header at {pos}")));
            }
            break; // trailing garbage after a real archive: keep what was read
        }
        let kind = h[156];
        // A bad first header means this isn't a TAR at all (its checksum
        // only matched by chance); a bad later one, a damaged archive.
        let bad = |what: &str| {
            if items.is_empty() && pos == 0 {
                None
            } else {
                Some(fs_err(what.to_string()))
            }
        };
        let Some(size) = number(&h[124..136]) else {
            return match bad("bad TAR size field") {
                None => Ok(None),
                Some(e) => Err(e),
            };
        };
        let data = pos + BLOCK;
        let Some(next) = data.checked_add(size.div_ceil(BLOCK) * BLOCK) else {
            return match bad("bad TAR size field") {
                None => Ok(None),
                Some(e) => Err(e),
            };
        };
        // An oversized metadata record is skipped (empty), not trusted.
        let read_meta = || -> Result<Vec<u8>, ForensicsError> {
            if size > MAX_META_RECORD {
                return Ok(Vec::new());
            }
            source
                .read_range(data..data + size)
                .map_err(ForensicsError::Io)
        };
        match kind {
            // `X`: Solaris' older extended header; `A`: a Solaris ACL
            // record -- both metadata about the next member.
            b'x' | b'X' => {
                pending_pax = pax_records(&read_meta()?);
                pos = next;
                continue;
            }
            b'g' => {
                global.extend(pax_records(&read_meta()?));
                pos = next;
                continue;
            }
            b'L' => {
                long_name = Some(text(&read_meta()?));
                pos = next;
                continue;
            }
            b'K' => {
                long_link = Some(text(&read_meta()?));
                pos = next;
                continue;
            }
            b'V' | b'A' => {
                pos = next;
                continue; // volume label, Solaris ACL
            }
            _ => {}
        }
        let mut pax = global.clone();
        pax.extend(std::mem::take(&mut pending_pax));
        let magic = &h[257..263];
        let posix = magic == b"ustar\0";
        let gnu = magic == b"ustar ";
        let mut path = text(&h[0..100]);
        if posix && h[345] != 0 {
            path = format!("{}/{}", text(&h[345..500]), path);
        }
        if let Some(n) = long_name.take() {
            path = n;
        }
        if let Some(n) = pax.get("path") {
            path = n.clone();
        }
        let mut link = text(&h[157..257]);
        if let Some(n) = long_link.take() {
            link = n;
        }
        if let Some(n) = pax.get("linkpath") {
            link = n.clone();
        }
        let size = pax.get("size").and_then(|s| s.parse().ok()).unwrap_or(size);
        // A member's data is the PAX size long (the ustar field may say 0, or
        // be too small for 8 GiB): the next header is after it. Links,
        // devices, folders and FIFOs carry no data.
        let next = if pax.contains_key("size") && !matches!(kind, b'1'..=b'6') {
            data.checked_add(size.div_ceil(BLOCK) * BLOCK)
                .ok_or_else(|| fs_err("bad PAX size".to_string()))?
        } else {
            next
        };
        // GNU sparse, pax flavour: the stored data is a map then the
        // non-hole pieces, not the file -- its real size is recorded apart.
        let sparse_real = pax
            .get("GNU.sparse.realsize")
            .or_else(|| pax.get("GNU.sparse.size"))
            .and_then(|s| s.parse::<u64>().ok());
        if let Some(n) = pax.get("GNU.sparse.name") {
            path = n.clone();
        }
        let mode = number(&h[100..108]).unwrap_or(0);
        let mtime = pax
            .get("mtime")
            .and_then(|v| pax_time(v))
            .or_else(|| number(&h[136..148]).and_then(|t| unix_utc(t as i64)));
        let atime = pax.get("atime").and_then(|v| pax_time(v)).or_else(|| {
            gnu.then(|| number(&h[345..357]))
                .flatten()
                .filter(|&t| t != 0)
                .and_then(|t| unix_utc(t as i64))
        });
        let ctime = pax.get("ctime").and_then(|v| pax_time(v)).or_else(|| {
            gnu.then(|| number(&h[357..369]))
                .flatten()
                .filter(|&t| t != 0)
                .and_then(|t| unix_utc(t as i64))
        });

        let is_dir =
            kind == b'5' || kind == b'D' || (kind == 0 || kind == b'0') && path.ends_with('/');
        let mut attributes = Vec::new();
        let mut metadata = vec![MetadataField::new(
            "Permissions",
            format!("{:04o}", mode & 0o7777),
        )];
        let uid = pax
            .get("uid")
            .cloned()
            .or_else(|| number(&h[108..116]).map(|v| v.to_string()));
        let gid = pax
            .get("gid")
            .cloned()
            .or_else(|| number(&h[116..124]).map(|v| v.to_string()));
        if let Some(u) = uid {
            metadata.push(MetadataField::new("Owner UID", u));
        }
        if let Some(g) = gid {
            metadata.push(MetadataField::new("Group GID", g));
        }
        let uname = pax
            .get("uname")
            .cloned()
            .unwrap_or_else(|| text(&h[265..297]));
        let gname = pax
            .get("gname")
            .cloned()
            .unwrap_or_else(|| text(&h[297..329]));
        if !uname.is_empty() {
            metadata.push(MetadataField::new("Owner", uname));
        }
        if !gname.is_empty() {
            metadata.push(MetadataField::new("Group", gname));
        }
        if let Some(c) = &ctime {
            metadata.push(MetadataField::timestamp(
                "Status changed (ctime)",
                c.clone(),
            ));
        }
        let content = match kind {
            b'1' => {
                attributes.push("hard link");
                metadata.push(MetadataField::new("Link target", link.clone()));
                match by_path.get(link.trim_start_matches("./")) {
                    Some(&t) => match &items[t].content {
                        Content::Range(s, a, l) => Content::Range(Arc::clone(s), *a, *l),
                        _ => Content::Refused("hard link to an unreadable member".into()),
                    },
                    None => Content::Refused(format!(
                        "hard link to a member not in the archive: {link}"
                    )),
                }
            }
            b'2' => {
                attributes.push("symlink");
                metadata.push(MetadataField::new("Link target", link.clone()));
                Content::Range(Arc::clone(&source), data, 0)
            }
            b'3' | b'4' => {
                attributes.push("device");
                metadata.push(MetadataField::new(
                    "Device",
                    format!(
                        "{}:{}",
                        number(&h[329..337]).unwrap_or(0),
                        number(&h[337..345]).unwrap_or(0)
                    ),
                ));
                Content::Range(Arc::clone(&source), data, 0)
            }
            b'6' => {
                attributes.push("fifo");
                Content::Range(Arc::clone(&source), data, 0)
            }
            b'S' => {
                attributes.push("sparse");
                Content::Refused("GNU sparse TAR member: not supported".into())
            }
            _ if sparse_real.is_some() => {
                attributes.push("sparse");
                Content::Refused("GNU sparse TAR member: not supported".into())
            }
            _ if data + size > len => {
                attributes.push("truncated");
                Content::Range(Arc::clone(&source), data, len.saturating_sub(data))
            }
            _ => Content::Range(Arc::clone(&source), data, size),
        };
        if !is_dir {
            by_path.insert(path.trim_start_matches("./").to_string(), items.len());
        }
        let hard_link_size = match (&content, kind) {
            (Content::Range(_, _, l), b'1') => *l,
            _ => size,
        };
        items.push(Item {
            path,
            is_dir,
            size: if is_dir {
                0
            } else {
                sparse_real.unwrap_or(hard_link_size)
            },
            stored_size: if kind == b'1' { 0 } else { size },
            created: None,
            modified: mtime,
            accessed: atime,
            time_basis: TimeBasis::Utc,
            attributes,
            metadata,
            content,
            raw: None,
        });
        pos = next;
    }
    Ok(Some(Box::new(ArchiveFs::new("tar", items))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::archive::zip::tests::source;

    fn sample() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/compressed/sample.tar"
        ))
        .unwrap()
    }

    fn read_all(fs: &dyn FileSystem, path: &str) -> Vec<u8> {
        let s = fs.open_file(path).unwrap();
        s.read_range(0..s.len()).unwrap()
    }

    /// A real archive made by bsdtar (pax headers, a long name, a symlink, a
    /// hard link, folders) lists and reads back what was put in.
    #[test]
    fn a_real_archive_lists_and_reads() {
        let fs = open(source(sample(), "sample.tar")).unwrap().unwrap();
        let mut root: Vec<String> = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        root.sort();
        assert_eq!(root, ["dir", "hello.txt", "link-to-hello", "same-as-hello"]);
        assert_eq!(read_all(fs.as_ref(), "/hello.txt"), b"hello tar\n");
        assert_eq!(read_all(fs.as_ref(), "/same-as-hello"), b"hello tar\n");
        let long = "a-rather-long-file-name-that-goes-well-beyond-the-one-hundred-bytes-of-a-classic-tar-header-name-field.txt";
        assert_eq!(
            read_all(fs.as_ref(), &format!("/dir/sub/{long}")),
            b"deep\n"
        );
        let link = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "link-to-hello")
            .unwrap();
        assert!(link.attributes.contains(&"symlink"));
        let hello = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "hello.txt")
            .unwrap();
        assert_eq!(hello.modified.as_deref(), Some("2024-01-02 15:30:45"));
    }

    #[test]
    fn numbers_and_pax_records_parse() {
        assert_eq!(number(b"0000644\0"), Some(0o644));
        assert_eq!(number(b"   12 \0"), Some(0o12));
        assert_eq!(number(&[0x80, 0, 0, 0, 0, 0, 1, 0]), Some(256));
        let pax = pax_records(b"18 path=a/b/c.txt\n13 size=1234\n");
        assert_eq!(pax["path"], "a/b/c.txt");
        assert_eq!(pax["size"], "1234");
    }

    #[test]
    fn anything_else_is_not_a_tar_and_damage_never_panics() {
        assert!(open(source(vec![0u8; 2048], "x.tar")).unwrap().is_none());
        assert!(open(source(b"plain text".repeat(100), "x.tar"))
            .unwrap()
            .is_none());
        let data = sample();
        for cut in [600usize, 1100, data.len() / 2] {
            let _ = open(source(data[..cut].to_vec(), "x.tar"));
        }
    }
}
