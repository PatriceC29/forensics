//! CPIO archives -- the four variants: portable ASCII ("odc", `070707`),
//! SVR4 "newc" (`070701`) and its CRC flavour (`070702`), and the old
//! binary format in either byte order. Hand-written: header, name, data,
//! with each variant's own padding, up to `TRAILER!!!`. Used inside RPM
//! payloads and older macOS installer packages.
//!
//! In newc, the members of a hard-link group all carry the same inode and
//! only the last one carries the data: the others read as that content.

use std::collections::HashMap;
use std::sync::Arc;

use super::{fs_err, unix_utc, ArchiveFs, Content, Item};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

const MAX_MEMBERS: usize = 1_000_000;
const MAX_NAME: u64 = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    Odc,
    Newc,
    BinLe,
    BinBe,
}

impl Variant {
    fn detect(h: &[u8]) -> Option<Self> {
        match h {
            [b'0', b'7', b'0', b'7', b'0', b'7', ..] => Some(Self::Odc),
            [b'0', b'7', b'0', b'7', b'0', b'1' | b'2', ..] => Some(Self::Newc),
            [0xc7, 0x71, ..] => Some(Self::BinLe),
            [0x71, 0xc7, ..] => Some(Self::BinBe),
            _ => None,
        }
    }
}

/// One header's fields.
struct Header {
    header_len: u64,
    ino: u64,
    mode: u64,
    uid: u64,
    gid: u64,
    nlink: u64,
    mtime: u64,
    size: u64,
    name_len: u64,
    dev: u64,
}

fn ascii_num(b: &[u8], radix: u32) -> Option<u64> {
    u64::from_str_radix(std::str::from_utf8(b).ok()?.trim(), radix).ok()
}

fn parse(variant: Variant, h: &[u8]) -> Option<Header> {
    match variant {
        Variant::Odc => {
            let n = |o: usize, l: usize| ascii_num(h.get(o..o + l)?, 8);
            Some(Header {
                header_len: 76,
                dev: n(6, 6)?,
                ino: n(12, 6)?,
                mode: n(18, 6)?,
                uid: n(24, 6)?,
                gid: n(30, 6)?,
                nlink: n(36, 6)?,
                mtime: n(48, 11)?,
                name_len: n(59, 6)?,
                size: n(65, 11)?,
            })
        }
        Variant::Newc => {
            let n = |i: usize| ascii_num(h.get(6 + i * 8..14 + i * 8)?, 16);
            Some(Header {
                header_len: 110,
                ino: n(0)?,
                mode: n(1)?,
                uid: n(2)?,
                gid: n(3)?,
                nlink: n(4)?,
                mtime: n(5)?,
                size: n(6)?,
                dev: (n(7)? << 32) | n(8)?,
                name_len: n(11)?,
            })
        }
        Variant::BinLe | Variant::BinBe => {
            let w = |i: usize| -> Option<u64> {
                let b = h.get(i * 2..i * 2 + 2)?;
                Some(if variant == Variant::BinLe {
                    u16::from_le_bytes([b[0], b[1]])
                } else {
                    u16::from_be_bytes([b[0], b[1]])
                } as u64)
            };
            // 32-bit values are stored as two 16-bit words, high first.
            let d = |i: usize| -> Option<u64> { Some((w(i)? << 16) | w(i + 1)?) };
            Some(Header {
                header_len: 26,
                dev: w(1)?,
                ino: w(2)?,
                mode: w(3)?,
                uid: w(4)?,
                gid: w(5)?,
                nlink: w(6)?,
                mtime: d(8)?,
                name_len: w(10)?,
                size: d(11)?,
            })
        }
    }
}

/// Rounds `v` up to `align`.
fn pad(v: u64, align: u64) -> u64 {
    v.div_ceil(align) * align
}

/// `source` as a CPIO archive, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let first = source.read_range(0..110).map_err(ForensicsError::Io)?;
    let Some(variant) = Variant::detect(&first) else {
        return Ok(None);
    };
    if parse(variant, &first).is_none() {
        return Ok(None);
    }
    let (align_name, align_data) = match variant {
        Variant::Odc => (1, 1),
        Variant::Newc => (4, 4),
        _ => (2, 2),
    };
    let len = source.len();
    let mut items: Vec<Item> = Vec::new();
    // (dev, ino) -> the item of a newc hard-link group carrying the data.
    let mut groups: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    let mut pos = 0u64;
    while pos < len && items.len() < MAX_MEMBERS {
        let raw = source
            .read_range(pos..pos + 110)
            .map_err(ForensicsError::Io)?;
        let h = match Variant::detect(&raw)
            .filter(|v| *v == variant)
            .and_then(|_| parse(variant, &raw))
        {
            Some(h) => h,
            None if items.is_empty() => return Ok(None),
            None => return Err(fs_err(format!("damaged CPIO header at {pos}"))),
        };
        if h.name_len == 0 || h.name_len > MAX_NAME {
            return Err(fs_err("bad CPIO name length"));
        }
        let name_at = pos + h.header_len;
        let raw_name = source
            .read_range(name_at..name_at + h.name_len)
            .map_err(ForensicsError::Io)?;
        let name =
            String::from_utf8_lossy(raw_name.strip_suffix(&[0]).unwrap_or(&raw_name)).into_owned();
        let data = pad(name_at + h.name_len, align_name);
        let next = pad(data.saturating_add(h.size), align_data);
        if name == "TRAILER!!!" {
            break;
        }
        let kind = h.mode & 0o170000;
        let is_dir = kind == 0o040000;
        let mut attributes = Vec::new();
        let mut metadata = vec![
            MetadataField::new("Permissions", format!("{:04o}", h.mode & 0o7777)),
            MetadataField::new("Owner UID", h.uid.to_string()),
            MetadataField::new("Group GID", h.gid.to_string()),
            MetadataField::new("Inode", h.ino.to_string()),
        ];
        match kind {
            0o120000 => {
                attributes.push("symlink");
                if h.size <= MAX_NAME {
                    if let Ok(t) = source.read_range(data..data + h.size) {
                        metadata.push(MetadataField::new(
                            "Link target",
                            String::from_utf8_lossy(&t),
                        ));
                    }
                }
            }
            0o020000 | 0o060000 => attributes.push("device"),
            0o010000 => attributes.push("fifo"),
            _ => {}
        }
        if h.nlink > 1 && !is_dir {
            attributes.push("hard link");
            groups.entry((h.dev, h.ino)).or_default().push(items.len());
        }
        let available = len.saturating_sub(data).min(h.size);
        if available < h.size {
            attributes.push("truncated");
        }
        items.push(Item {
            path: name,
            is_dir,
            size: h.size,
            stored_size: h.size,
            created: None,
            modified: unix_utc(h.mtime as i64),
            accessed: None,
            time_basis: TimeBasis::Utc,
            attributes,
            metadata,
            content: Content::Range(Arc::clone(&source), data, available),
            raw: None,
        });
        if next <= pos {
            break;
        }
        pos = next;
    }
    // A newc hard-link group: the members without data read as the one with.
    for members in groups.values() {
        let Some(&with) = members.iter().find(|&&i| items[i].size > 0) else {
            continue;
        };
        let Content::Range(s, a, l) = &items[with].content else {
            continue;
        };
        let (s, a, l, size) = (Arc::clone(s), *a, *l, items[with].size);
        for &i in members {
            if items[i].size == 0 {
                items[i].content = Content::Range(Arc::clone(&s), a, l);
                items[i].size = size;
            }
        }
    }
    Ok(Some(Box::new(ArchiveFs::new("cpio", items))))
}
