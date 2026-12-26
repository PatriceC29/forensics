//! Unix `ar` archives -- static libraries (`.a`, `.lib`) and Debian
//! packages (`.deb`: `debian-binary`, `control.tar.*`, `data.tar.*`, which
//! then open as archives of their own). Hand-written: an `!<arch>\n`
//! signature, then 60-byte member headers, data padded to 2 bytes. Long
//! names in both dialects: GNU (a `//` table, `/<offset>` references, `/`
//! terminators; `/` itself is the symbol table) and BSD (`#1/<len>`, the
//! name stored at the start of the data).

use std::sync::Arc;

use super::{unix_utc, ArchiveFs, Content, Item};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

const MAGIC: &[u8] = b"!<arch>\n";
const HEADER: u64 = 60;
const MAX_MEMBERS: usize = 1_000_000;
/// A GNU long-name table bigger than this is not one.
const MAX_NAMES: u64 = 64 * 1024 * 1024;

fn field(h: &[u8], a: usize, b: usize) -> String {
    String::from_utf8_lossy(&h[a..b]).trim_end().to_string()
}

fn num(h: &[u8], a: usize, b: usize, radix: u32) -> Option<u64> {
    let s = field(h, a, b);
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(&s, radix).ok()
}

/// `source` as an `ar` archive, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    if source.read_range(0..8).map_err(ForensicsError::Io)? != MAGIC {
        return Ok(None);
    }
    let len = source.len();
    let mut items = Vec::new();
    let mut long_names: Vec<u8> = Vec::new();
    let mut pos = MAGIC.len() as u64;
    while pos + HEADER <= len && items.len() < MAX_MEMBERS {
        let h = source
            .read_range(pos..pos + HEADER)
            .map_err(ForensicsError::Io)?;
        if &h[58..60] != b"`\n" {
            break; // damaged member header: keep what was read
        }
        let Some(size) = num(&h, 48, 58, 10) else {
            break;
        };
        let mut data = pos + HEADER;
        let mut data_len = size;
        let next = (data + size).div_ceil(2) * 2;
        let raw = field(&h, 0, 16);
        let name = if raw == "//" {
            // GNU long-name table.
            if size <= MAX_NAMES {
                long_names = source
                    .read_range(data..data + size)
                    .map_err(ForensicsError::Io)?;
            }
            pos = next;
            continue;
        } else if raw == "/" || raw == "/SYM64/" || raw == "__.SYMDEF" || raw == "__.SYMDEF SORTED"
        {
            "[symbol table]".to_string()
        } else if let Some(off) = raw.strip_prefix('/').and_then(|o| o.parse::<usize>().ok()) {
            let rest = long_names.get(off..).unwrap_or(&[]);
            let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end])
                .trim_end_matches('/')
                .to_string()
        } else if let Some(n) = raw.strip_prefix("#1/").and_then(|n| n.parse::<u64>().ok()) {
            // BSD: the name is the first `n` bytes of the data.
            let n = n.min(size);
            let name = source
                .read_range(data..data + n)
                .map_err(ForensicsError::Io)?;
            data += n;
            data_len -= n;
            String::from_utf8_lossy(&name)
                .trim_end_matches('\0')
                .to_string()
        } else {
            raw.trim_end_matches('/').to_string()
        };
        let mode = num(&h, 40, 48, 8).unwrap_or(0);
        let available = len.saturating_sub(data).min(data_len);
        items.push(Item {
            path: name,
            is_dir: false,
            size: data_len,
            stored_size: data_len,
            created: None,
            modified: num(&h, 16, 28, 10).and_then(|t| unix_utc(t as i64)),
            accessed: None,
            time_basis: TimeBasis::Utc,
            attributes: if available < data_len {
                vec!["truncated"]
            } else {
                Vec::new()
            },
            metadata: vec![
                MetadataField::new("Permissions", format!("{:04o}", mode & 0o7777)),
                MetadataField::new("Owner UID", field(&h, 28, 34)),
                MetadataField::new("Group GID", field(&h, 34, 40)),
            ],
            content: Content::Range(Arc::clone(&source), data, available),
            raw: None,
        });
        if next <= pos {
            break;
        }
        pos = next;
    }
    Ok(Some(Box::new(ArchiveFs::new("ar", items))))
}
