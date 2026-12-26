//! Bases of the first format -- one SQLite file per base (`<id>.hashdb`,
//! a `meta` key/value table, digests as blobs in `entry(h1[, h2])`) --
//! converted to the current one (under a new id), then removed. Their
//! name, category and creation date are kept.
//!
//! **Never while listing**: an NSRL-sized base takes minutes -- the caller
//! runs [`convert`] in the background, one base at a time, and lists the
//! pending ones ([`pending`]) meanwhile. A conversion is built in
//! [`WORK_DIR`] and moved into place only once complete, so one cut short
//! (the app quit) leaves nothing half-made: its leftovers are cleared by the
//! next one, and the old file is still there to convert again.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension};

use super::{create, db_err, Category, HashDb, HashDbInfo, EXTENSION as CURRENT};
use crate::error::ForensicsError;

pub(super) const EXTENSION: &str = "hashdb";
const FORMAT: &str = "forensics-hashdb";
/// Where conversions are built (a hidden folder of the bases' folder).
const WORK_DIR: &str = ".converting";

/// A base of the first format waiting to be converted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBase {
    pub path: PathBuf,
    pub name: String,
    /// Its entries, as its own metadata says (for progress).
    pub entries: u64,
}

fn open(path: &Path) -> Result<Connection, ForensicsError> {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(db_err)
}

fn meta(conn: &Connection, key: &str) -> Result<String, ForensicsError> {
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| db_err(format!("base sans « {key} »")))
}

/// The first-format bases of `dir`, by name. Cheap: only their metadata.
pub fn pending(dir: &Path) -> Vec<PendingBase> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PendingBase> = read
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(EXTENSION) && p.is_file())
        .filter_map(|path| {
            let conn = open(&path).ok()?;
            if meta(&conn, "format").ok()? != FORMAT {
                return None;
            }
            Some(PendingBase {
                name: meta(&conn, "name").ok()?,
                entries: meta(&conn, "entries").ok()?.parse().unwrap_or(0),
                path,
            })
        })
        .collect();
    out.sort_by_key(|p| p.name.to_lowercase());
    out
}

/// Converts `base` into `dir`, then removes the old file. `on_progress`
/// gets entries read / entries to read.
pub fn convert(
    dir: &Path,
    base: &PendingBase,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<HashDbInfo, ForensicsError> {
    let work = dir.join(WORK_DIR);
    // Leftovers of a conversion cut short.
    let _ = std::fs::remove_dir_all(&work);
    let conn = open(&base.path)?;
    let algorithms: Vec<String> = meta(&conn, "algorithms")?
        .split(',')
        .map(str::to_string)
        .collect();
    let category = Category::parse(&meta(&conn, "category")?).unwrap_or(Category::Uncategorized);
    let info = create(&work, &meta(&conn, "name")?, &algorithms, category)?;
    let built = (|| -> Result<(), ForensicsError> {
        let mut db = HashDb::open(&work, &info.id)?;
        let mut staging = db.staging();
        let pair = algorithms.len() == 2;
        let sql = if pair {
            "SELECT h1, h2 FROM entry"
        } else {
            "SELECT h1, NULL FROM entry"
        };
        let mut stmt = conn.prepare(sql).map_err(db_err)?;
        let mut rows = stmt.query([]).map_err(db_err)?;
        let mut read = 0u64;
        while let Some(row) = rows.next().map_err(db_err)? {
            let mut record: Vec<u8> = row.get(0).map_err(db_err)?;
            if pair {
                let h2: Vec<u8> = row.get(1).map_err(db_err)?;
                record.extend_from_slice(&h2);
            }
            db.stage(&mut staging, &record)?;
            read += 1;
            if read.is_multiple_of(100_000) {
                on_progress(read, base.entries.max(read));
            }
        }
        on_progress(read, read);
        db.commit(staging)?;
        // The original dates, not the conversion's.
        db.meta.created_on = meta(&conn, "created_on")?;
        db.save()
    })();
    drop(conn);
    if let Err(e) = built {
        let _ = std::fs::remove_dir_all(&work);
        return Err(e);
    }
    let folder = format!("{}.{CURRENT}", info.id);
    std::fs::rename(work.join(&folder), dir.join(&folder)).map_err(ForensicsError::Io)?;
    let _ = std::fs::remove_dir_all(&work);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = base.path.as_os_str().to_owned();
        p.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
    HashDb::open(dir, &info.id).map(|db| db.info)
}
