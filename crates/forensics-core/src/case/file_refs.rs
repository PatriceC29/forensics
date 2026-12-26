//! The case's file table (§6.5/§9) and the tags/notes hanging off it.
//! `file_ref` holds one row per file or directory of each volume, keyed on
//! `(source_id, address)`: the case's own `source.id` (durable, unlike the
//! runtime `SourceId`) and the entry's record location within its
//! filesystem (`filesystem::DirEntry::address`) -- unique even for two
//! deleted entries shown under the same name, which a path alone can't
//! tell apart. Rows come from the volume inventory (`upsert_files`, one
//! directory per call) and, ahead of it, from tagging/noting an entry
//! (`resolve_file_ref`, the same upsert). `file_tag`/`file_note` mirror
//! `source_tag`/`source_note` exactly, just keyed on `file_id`. Same
//! conventions as `tags.rs`: free functions on `&Connection`, soft-deleted
//! via `deleted_on`, nothing physically destroyed (§4).

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, Row};

use super::parts::{by_file, each, files_of, once, steps, Parts};
use super::tags::{NoteRow, TagRow};
use super::CaseError;

/// One file-table row to write -- a `filesystem::DirEntry` plus where it
/// lives (`path`), detached from the filesystem module so the case layer
/// doesn't depend on it.
#[derive(Debug, Clone, Default)]
pub struct NewFile {
    pub address: String,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_deleted: bool,
    pub is_virtual: bool,
    pub fs_node_id: Option<i64>,
    pub size_bytes: Option<i64>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    /// `DirEntry::attributes` joined with `", "` (`""`: none). `None` when
    /// not known (a mark resolved from the browser): an upsert then keeps
    /// the row's own.
    pub attributes: Option<String>,
    /// `"local"` when the entry's dates are its writer's local time while
    /// its volume's aren't (an archive entry's DOS date --
    /// `DirEntry::time_basis`); `None`: the volume's own basis.
    pub time_basis: Option<String>,
}

/// SQL for what `file_ref` stores of the name `name` of the file at `path`
/// (both SQL expressions): `(name_kept, name_len)` -- the length when the name
/// is the end of the path (read back as `substr(path, -name_len)`), the name
/// itself otherwise.
pub(crate) fn packed_name(name: &str, path: &str) -> (String, String) {
    let suffix = format!("length({name}) > 0 AND substr({path}, -length({name})) = {name}");
    (
        format!("(CASE WHEN {suffix} THEN NULL ELSE {name} END)"),
        format!("(CASE WHEN {suffix} THEN length({name}) END)"),
    )
}

/// SQL for what `file_ref` stores of the date `date` (an SQL expression): a
/// `YYYY-MM-DD HH:MM:SS` as its seconds counted as if UTC -- whatever its
/// basis, only an encoding, given back as the same text --, anything else as
/// written.
pub(crate) fn packed_date(date: &str) -> String {
    format!(
        "(CASE WHEN {date} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]'
               AND datetime(unixepoch({date}), 'unixepoch') = {date}
          THEN unixepoch({date}) ELSE {date} END)"
    )
}

/// `upsert_files`'s statement.
fn upsert_sql() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(|| {
        let (kept, len) = packed_name("?4", "?5");
        let (created, modified, accessed) =
            (packed_date("?11"), packed_date("?12"), packed_date("?13"));
        format!(
            "INSERT INTO file_ref (source_id, parent_file_id, address, name_kept, name_len, path,
               is_dir, is_deleted, is_virtual, fs_node_id, size_bytes, created_s, modified_s,
               accessed_s, attributes, time_basis)
             VALUES (?1, ?2, ?3, {kept}, {len}, ?5, ?6, ?7, ?8, ?9, ?10, {created}, {modified},
               {accessed}, ?14, ?15)
             ON CONFLICT(source_id, address) DO UPDATE SET
               parent_file_id = COALESCE(excluded.parent_file_id, parent_file_id),
               name_kept = excluded.name_kept, name_len = excluded.name_len,
               path = excluded.path, is_dir = excluded.is_dir,
               is_deleted = excluded.is_deleted, is_virtual = excluded.is_virtual,
               fs_node_id = excluded.fs_node_id, size_bytes = excluded.size_bytes,
               created_s = excluded.created_s, modified_s = excluded.modified_s,
               accessed_s = excluded.accessed_s,
               attributes = COALESCE(excluded.attributes, attributes),
               time_basis = CASE WHEN excluded.attributes IS NULL THEN time_basis
                                 ELSE excluded.time_basis END,
               deleted_on = NULL
             RETURNING id"
        )
    })
}

/// Writes `files` (typically one directory's listing) under `source_id`,
/// returning each one's row id in order. Idempotent: an entry already in
/// the table (same address) has its attributes refreshed and is
/// resurrected if it had been soft-deleted -- its id, and so its tags and
/// notes, never change. `parent_file_id` is set when given, kept otherwise
/// (a single entry marked from the browser doesn't know its parent's row).
///
/// A mark carried over from before v7 was keyed on path alone (`address`
/// NULL): the first entry written at that path adopts it -- the entry the
/// old first-name-match lookup would have resolved -- instead of getting a
/// new row, so those tags and notes land on their exact entry.
pub fn upsert_files(
    conn: &Connection,
    source_id: i64,
    parent_file_id: Option<i64>,
    files: &[NewFile],
) -> Result<Vec<i64>, CaseError> {
    let has_legacy: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM file_ref WHERE source_id = ?1 AND address IS NULL)",
        )?
        .query_row([source_id], |row| row.get(0))?;
    let mut ids = Vec::with_capacity(files.len());
    for f in files {
        if has_legacy {
            adopt_legacy_row(conn, source_id, f)?;
        }
        let id = conn.prepare_cached(upsert_sql())?.query_row(
            rusqlite::params![
                source_id,
                parent_file_id,
                f.address,
                f.name,
                f.path,
                f.is_dir,
                f.is_deleted,
                f.is_virtual,
                f.fs_node_id,
                f.size_bytes,
                f.created,
                f.modified,
                f.accessed,
                f.attributes,
                f.time_basis,
            ],
            |row| row.get(0),
        )?;
        ids.push(id);
    }
    Ok(ids)
}

/// Hands `f`'s address to a pre-v7 row at the same path, if there's one
/// and nothing holds that address yet -- the upsert that follows then
/// lands on (and refreshes) that row instead of creating a new one.
fn adopt_legacy_row(conn: &Connection, source_id: i64, f: &NewFile) -> Result<(), CaseError> {
    conn.prepare_cached(
        "UPDATE file_ref SET address = ?3
         WHERE id = (SELECT id FROM file_ref
                     WHERE source_id = ?1 AND path = ?2 AND address IS NULL
                     ORDER BY id LIMIT 1)
           AND NOT EXISTS (SELECT 1 FROM file_ref WHERE source_id = ?1 AND address = ?3)",
    )?
    .execute(rusqlite::params![source_id, f.path, f.address])?;
    Ok(())
}

/// The row for one entry, created on first use -- what tagging/noting an
/// entry from the browser resolves before the volume's inventory has
/// reached it (the inventory then finds the very same row by address).
pub fn resolve_file_ref(
    conn: &Connection,
    source_id: i64,
    file: &NewFile,
) -> Result<i64, CaseError> {
    Ok(upsert_files(conn, source_id, None, std::slice::from_ref(file))?[0])
}

/// Whether `source_id`'s volume has been fully inventoried already.
pub fn inventory_finished(conn: &Connection, source_id: i64) -> Result<bool, CaseError> {
    Ok(conn
        .query_row(
            "SELECT finished_on IS NOT NULL FROM volume_inventory WHERE source_id = ?1",
            [source_id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false))
}

/// Records an inventory start (or restart: an interrupted one runs again,
/// harmlessly -- every write is an upsert).
pub fn start_inventory(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    conn.execute(
        "INSERT INTO volume_inventory (source_id, started_on) VALUES (?1, ?2)
         ON CONFLICT(source_id) DO UPDATE SET started_on = ?2, finished_on = NULL",
        rusqlite::params![source_id, crate::dates::now()],
    )?;
    // The dates of the files already known are written again.
    super::timeline::build::changed(conn, source_id, super::timeline::Family::File)
}

pub fn finish_inventory(
    conn: &Connection,
    source_id: i64,
    file_count: u64,
) -> Result<(), CaseError> {
    let finished = crate::dates::now();
    conn.execute(
        "UPDATE volume_inventory SET finished_on = ?2, file_count = ?3 WHERE source_id = ?1",
        rusqlite::params![source_id, finished, file_count as i64],
    )?;
    // Which run this reader made (`schema::list_phone_zips_again`): an earlier build's has none.
    conn.execute(
        "INSERT OR REPLACE INTO case_field (name, value) VALUES ('inventory_read:' || ?1, ?2)",
        rusqlite::params![source_id, finished],
    )?;
    // What was built from the dates while they were being written again is out of date too.
    super::timeline::build::changed(conn, source_id, super::timeline::Family::File)
}

/// The folders of `source_id`'s inventory that are an iPhone/iPad backup:
/// those holding `Manifest.db` beside `Manifest.plist`
/// (`filesystem::ios_backup::looks_like_backup`: iTunes's, and a UFED
/// extraction's `Snapshot` without `Status.plist`). Paths of the volume.
pub fn phone_backup_folders(conn: &Connection, source_id: i64) -> Result<Vec<String>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT m.path FROM file_ref m
         WHERE m.source_id = ?1 AND substr(m.path, -12) = '/Manifest.db'
           AND m.name = 'Manifest.db' AND m.is_dir = 0
           AND m.is_deleted = 0 AND m.deleted_on IS NULL AND m.parent_file_id IS NOT NULL
           AND (SELECT COUNT(DISTINCT s.name) FROM file_ref s
                WHERE s.parent_file_id = m.parent_file_id AND s.is_dir = 0
                  AND s.is_deleted = 0 AND s.deleted_on IS NULL
                  AND s.name = 'Manifest.plist') = 1
         ORDER BY m.path",
    )?;
    let rows = stmt.query_map([source_id], |row| row.get::<_, String>(0))?;
    Ok(rows
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter_map(|p| p.strip_suffix("/Manifest.db").map(str::to_string))
        .map(|f| if f.is_empty() { "/".to_string() } else { f })
        .collect())
}

/// One `file_ref` row, just enough for a treatment ("Traitements") to
/// reopen it (`address`), work from its name (type identification) and
/// weigh it (`size`, hashing progress).
pub struct FileForTreatment {
    pub id: i64,
    pub address: String,
    pub name: String,
    /// Where it sits in its volume -- shown while a large file is treated.
    pub path: String,
    pub size: u64,
    /// A symbolic link: what is read of it is its target, not its content.
    pub symlink: bool,
    /// Flagged as a possible decompression bomb (`filesystem::archive::BOMB_ATTRIBUTE`): left
    /// alone by a treatment that reads whole contents.
    pub bomb: bool,
}

/// Every real file of `source_id` a treatment should visit: not a
/// directory, not a virtual analysis file (§9's "FAT 1"/"Free space", which
/// aren't real evidence content), not soft-deleted from the case's own
/// table. An on-disk *deleted* file (`is_deleted`) is included -- its
/// recovered content is exactly the kind of thing treatments exist to
/// check. A row with no `address` (a stale pre-v7 mark never re-attached)
/// can't be reopened, so it's excluded too.
/// `free_space`: also the volume's "Free space" virtual file (§9's
/// convention: FAT, exFAT, NTFS, ext), the other virtual files never.
pub fn list_files_for_treatment(
    case: Parts,
    source_id: i64,
    free_space: bool,
) -> Result<Vec<FileForTreatment>, CaseError> {
    let mut out = Vec::new();
    by_file(
        case,
        &format!(
            "SELECT id, address, name, size_bytes, path,
                    COALESCE(',' || REPLACE(attributes, ' ', '') || ',' LIKE '%,symlink,%', 0),
                    COALESCE(attributes LIKE '%{}%', 0)
             FROM file_ref INDEXED BY idx_file_ref_kind
             WHERE id BETWEEN ?1 AND ?2 AND source_id = ?3 AND is_dir = 0
               AND (is_virtual = 0 OR (?4 AND name = 'Free space'))
               AND deleted_on IS NULL AND address IS NOT NULL
               AND path <> '/$BadClus/:$Bad'",
            crate::filesystem::archive::BOMB_ATTRIBUTE
        ),
        &[&source_id, &free_space],
        |row| {
            out.push(FileForTreatment {
                id: row.get(0)?,
                address: row.get(1)?,
                name: row.get(2)?,
                size: row.get::<_, Option<i64>>(3)?.unwrap_or(0).max(0) as u64,
                path: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                symlink: row.get(5)?,
                bomb: row.get(6)?,
            });
            Ok(())
        },
    )?;
    Ok(out)
}

/// How many files (not folders) the case's live sources have in their tables.
pub fn count_files(conn: &Connection) -> Result<i64, CaseError> {
    conn.query_row(
        "SELECT COALESCE(SUM(r.n), 0) FROM row_count r
         JOIN source s ON s.id = r.source_id AND s.deleted_on IS NULL
         WHERE r.name = 'file'",
        [],
        |r| r.get(0),
    )
    .map_err(CaseError::from)
}

/// What changes whenever `source_id`'s table does -- an inventory (its
/// dates), rows added (their count, the newest id): what a map made from the
/// table is kept against.
pub fn table_state(conn: &Connection, source_id: i64) -> Result<String, CaseError> {
    conn.query_row(
        "SELECT (SELECT COUNT(*) FROM file_ref WHERE source_id = ?1),
                (SELECT COALESCE(MAX(id), 0) FROM file_ref WHERE source_id = ?1),
                COALESCE((SELECT started_on || '/' || COALESCE(finished_on, '')
                          FROM volume_inventory WHERE source_id = ?1), '')",
        [source_id],
        |r| {
            Ok(format!(
                "{}:{}:{}",
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?
            ))
        },
    )
    .map_err(CaseError::from)
}

/// Every entry of `source_id`'s table a raw search's hit can belong to
/// (`search::owners`): files, folders, deleted entries and the virtual
/// files (`Free space` holds what no file does).
pub fn list_files_for_map(
    conn: &Connection,
    source_id: i64,
) -> Result<Vec<crate::search::owners::MapFile>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, address, path, size_bytes, is_deleted, is_virtual FROM file_ref
         WHERE source_id = ?1 AND deleted_on IS NULL AND address IS NOT NULL
           AND path <> '/$BadClus/:$Bad'",
    )?;
    let rows = stmt.query_map([source_id], |row| {
        Ok(crate::search::owners::MapFile {
            id: row.get(0)?,
            address: row.get(1)?,
            path: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            size: row.get::<_, Option<i64>>(3)?.unwrap_or(0).max(0) as u64,
            deleted: row.get(4)?,
            is_virtual: row.get(5)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// `(row id, path)` of the live files of `source_id` whose path matches one of
/// the SQL `LIKE` patterns (ASCII case-insensitive): what a treatment looking
/// for a few kinds of file (the Windows artefacts) narrows the table to.
///
/// The paths are read once and matched in Rust (`like::LikeSet`, the same
/// answers as `LIKE`): a scan of the table for each of the artefacts' 126
/// patterns took minutes on two million files.
pub fn paths_matching(
    case: Parts,
    source_id: i64,
    patterns: &[&str],
) -> Result<Vec<(i64, String)>, CaseError> {
    let mut set = super::like::LikeSet::new(patterns);
    let mut out = Vec::new();
    by_file(
        case,
        "SELECT id, path FROM file_ref INDEXED BY idx_file_ref_kind
         WHERE id BETWEEN ?1 AND ?2 AND source_id = ?3 AND is_dir = 0
           AND deleted_on IS NULL AND address IS NOT NULL AND path IS NOT NULL",
        &[&source_id],
        |r| {
            let path = r.get_ref(1)?.as_str()?;
            if set.is_match(path) {
                out.push((r.get(0)?, path.to_string()));
            }
            Ok(())
        },
    )?;
    Ok(out)
}

/// The case source a file-table row belongs to.
pub fn source_of(conn: &Connection, file_id: i64) -> Result<i64, CaseError> {
    Ok(conn.query_row(
        "SELECT source_id FROM file_ref WHERE id = ?1",
        [file_id],
        |r| r.get(0),
    )?)
}

/// What `idx_file_ref_treatable` holds: the files of [`list_files_for_treatment`], without its
/// `Free space` option. Always asked by that index: `idx_file_ref_kind` reads every row (8.6 s
/// cold on 673 000 files; 0.2 s through this one).
const TREATABLE: &str =
    "is_dir = 0 AND is_virtual = 0 AND deleted_on IS NULL AND address IS NOT NULL";

/// The case sources a treatment can run on: those with an inventoried file table. A volume never
/// displayed yet has none (the inventory starts when it is).
pub fn sources_with_files(conn: &Connection) -> Result<Vec<i64>, CaseError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT id FROM source WHERE deleted_on IS NULL AND EXISTS (
             SELECT 1 FROM file_ref INDEXED BY idx_file_ref_treatable
             WHERE source_id = source.id AND {TREATABLE})"
    ))?;
    let ids = stmt.query_map([], |r| r.get(0))?;
    ids.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// [`sources_with_files`], and how many files each would visit.
pub fn treatable_sources(case: Parts) -> Result<Vec<(i64, u64)>, CaseError> {
    let mut out = Vec::new();
    for source in once(case, sources_with_files)? {
        let mut files: i64 = 0;
        by_file(
            case,
            &format!(
                "SELECT COUNT(*) FROM file_ref INDEXED BY idx_file_ref_treatable
                 WHERE id BETWEEN ?1 AND ?2 AND source_id = ?3 AND {TREATABLE}"
            ),
            &[&source],
            |r| {
                files += r.get::<_, i64>(0)?;
                Ok(())
            },
        )?;
        for path in NEVER_TREATED {
            files -= once(case, |conn| {
                let mut stmt = conn.prepare_cached(&format!(
                    "SELECT COUNT(*) FROM file_ref INDEXED BY idx_file_ref_path
                     WHERE source_id = ?1 AND path = ?2 AND {TREATABLE}"
                ))?;
                Ok(stmt.query_row(rusqlite::params![source, path], |r| r.get::<_, i64>(0))?)
            })?;
        }
        out.push((source, files.max(0) as u64));
    }
    Ok(out)
}

/// The folders added on their own that a treatment can run on but that have
/// no file table yet: opened as a volume of this machine (`filesystem::host`),
/// they are inventoried first. Never a plain file: a file may be a volume or
/// an archive of its own (a ZIP added as a file is mounted as its volume),
/// which only opening it tells -- it is treatable once displayed. A phone
/// backup found in a volume (`ios_backup`) is the same: its device tree
/// exists once it is opened, and is inventoried first.
pub fn host_sources_to_inventory(conn: &Connection) -> Result<Vec<i64>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id FROM source
         WHERE deleted_on IS NULL
           AND ((parent_source_id IS NULL AND backend_kind = 'folder' AND origin_path IS NOT NULL)
                OR backend_kind = 'ios_backup')
           AND NOT EXISTS (SELECT 1 FROM volume_inventory v
                           WHERE v.source_id = source.id AND v.finished_on IS NOT NULL)",
    )?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    rows.collect::<Result<_, _>>().map_err(Into::into)
}

/// The sources whose inventory ended once and is to run again (a phone's ZIP an earlier build listed,
/// `schema::list_phone_zips_again`; a new listing the user stopped): it runs before a treatment.
pub fn sources_to_list_again(
    conn: &Connection,
) -> Result<std::collections::HashSet<i64>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT source_id FROM volume_inventory WHERE finished_on IS NULL AND file_count IS NOT NULL",
    )?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    rows.collect::<Result<_, _>>().map_err(Into::into)
}

/// The sources whose file table was made through this machine's own
/// filesystem (`filesystem::host`: a folder, or a plain file shown in the
/// browser): their root row's address is `host:/`. What tells how to open
/// them again -- by type alone, a ZIP added as a file and a plain file look
/// the same.
pub fn host_sources(conn: &Connection) -> Result<std::collections::HashSet<i64>, CaseError> {
    let mut stmt = conn.prepare(
        // A lookup a source: no index starts with the address.
        "SELECT id FROM source
         WHERE EXISTS (SELECT 1 FROM file_ref f WHERE f.source_id = source.id
                         AND f.address = 'host:/' AND f.deleted_on IS NULL)",
    )?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    rows.collect::<Result<_, _>>().map_err(Into::into)
}

/// Files a treatment leaves alone: NTFS's `$BadClus:$Bad` stream, whose
/// size is the whole volume's (a sparse list of the bad clusters, zeros
/// where there are none). It made a 1.8 TB volume's hashing weigh 3.2 TB
/// and, read, would hash 1.8 TB of zeros (127 of the 233 GB of a real
/// volume). Still listed and openable in the browser.
pub const NEVER_TREATED: &[&str] = &["/$BadClus/:$Bad"];

/// What the left-hand folder tree needs to draw a folder it hasn't listed:
/// how many entries it holds (the gray "(N)") and how many of them are
/// subfolders, which decides whether it gets a [+] at all (the tree shows
/// folders only -- never files, not even one with children of its own).
pub struct DirChildCounts {
    pub address: String,
    pub total: i64,
    pub subdirs: i64,
}

/// [`DirChildCounts`] for each of `addresses` (folders of `source_id`),
/// straight from the file table the volume inventory already filled --
/// one statement per [`ADDRESS_CHUNK`] folders, instead of listing every
/// visible folder through its filesystem just to know that. A deleted
/// subfolder only counts when `include_deleted` (the tree asks for them: it
/// draws deleted folders, in grey).
/// An address with no row (not inventoried yet) is simply absent: the
/// caller then falls back to listing it.
pub fn dir_child_counts(
    conn: &Connection,
    source_id: i64,
    addresses: &[&str],
    include_deleted: bool,
) -> Result<Vec<DirChildCounts>, CaseError> {
    let mut out = Vec::new();
    for chunk in addresses.chunks(ADDRESS_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT p.address,
                    COUNT(c.id),
                    COALESCE(SUM((?2 OR c.is_deleted = 0) AND c.is_dir = 1), 0)
             FROM file_ref p
             LEFT JOIN file_ref c ON c.parent_file_id = p.id AND c.deleted_on IS NULL
             WHERE p.source_id = ?1 AND p.deleted_on IS NULL AND p.address IN ({placeholders})
             GROUP BY p.id"
        ))?;
        let params = [&source_id as &dyn rusqlite::ToSql, &include_deleted]
            .into_iter()
            .chain(chunk.iter().map(|a| a as &dyn rusqlite::ToSql));
        let rows = stmt.query_map(rusqlite::params_from_iter(params), |row| {
            Ok(DirChildCounts {
                address: row.get(0)?,
                total: row.get(1)?,
                subdirs: row.get(2)?,
            })
        })?;
        for row in rows {
            out.push(row?);
        }
    }
    Ok(out)
}

/// One file-table row as the recursive view lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedFile {
    pub address: String,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_deleted: bool,
    pub is_virtual: bool,
    pub fs_node_id: Option<i64>,
    pub size_bytes: Option<i64>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    /// `None`: inventoried before attributes were kept (v20).
    pub attributes: Option<String>,
    /// See [`NewFile::time_basis`].
    pub time_basis: Option<String>,
}

/// The `path` range of everything below folder `dir`: `(> prefix, < end)`.
/// A range rather than `LIKE`: the `(source_id, path)` index answers it,
/// and no character of a name needs escaping (`'/' + 1` is `'0'`).
fn subtree_range(dir: &str) -> (String, String) {
    let prefix = if dir.ends_with('/') {
        dir.to_string()
    } else {
        format!("{dir}/")
    };
    let end = format!("{}0", &prefix[..prefix.len() - 1]);
    (prefix, end)
}

/// The volume's bucket of recovered entries, a folder of the file table whose
/// descendants -- by `parent_file_id` -- are entries with no known place: its
/// row id and path (`/[orphans]`, or `/[orphans] (2)`... when a real folder
/// of the root bears that name). Told by its address
/// (`inventory::is_orphans_bucket`), never by its name.
pub fn orphans_bucket(
    conn: &Connection,
    source_id: i64,
) -> Result<Option<(i64, String)>, CaseError> {
    Ok(conn
        .prepare_cached(
            // A case inventoried before v56 may hold the folder under its old
            // address too, beside the new one a later inventory added: the one
            // the orphans are filed under, the newest if both or neither.
            // `+`: found by its address, not among all the folders.
            "SELECT b.id, b.path FROM file_ref b
             WHERE b.source_id = ?1 AND b.deleted_on IS NULL AND +b.is_dir = 1
               AND b.address IN (?2, ?3, ?4)
             ORDER BY EXISTS (SELECT 1 FROM file_ref c
                              WHERE c.parent_file_id = b.id AND c.deleted_on IS NULL) DESC,
                      b.id DESC
             LIMIT 1",
        )?
        .query_row(
            rusqlite::params![
                source_id,
                crate::inventory::ORPHANS_ADDRESS,
                crate::filesystem::ntfs::ORPHANS_FOLDER_ADDRESS,
                crate::filesystem::ntfs::OLD_ORPHANS_FOLDER_ADDRESS
            ],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                ))
            },
        )
        .optional()?)
}

/// Whether `path` is `base` or below it.
fn at_or_below(path: &str, base: &str) -> bool {
    path == base || path.starts_with(&format!("{}/", base.trim_end_matches('/')))
}

/// Whether the folder at `dir` is one of the files carving found
/// (`filesystem::carved`: `carve:dir:` addresses) -- told by its address, never
/// its name: a real folder may be named `[carving]`, and the carving's then
/// takes another (`[carving] (2)`).
fn in_carving(conn: &Connection, source_id: i64, dir: &str) -> Result<bool, CaseError> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM file_ref WHERE source_id = ?1 AND path = ?2
               AND deleted_on IS NULL AND address LIKE 'carve:dir:%')",
        )?
        .query_row(
            rusqlite::params![source_id, dir.trim_end_matches('/')],
            |r| r.get(0),
        )?)
}

/// Every file and folder of `source_id` below folder `dir` (`"/"`: the
/// whole volume), at any depth -- the recursive view ("explorer
/// récursivement"), read from the file table, never from the volume.
/// Archive contents included in the case and recovered entries are part of
/// it like any other row -- **except the recovered orphans**, a branch of their
/// own beside the root, listed through their bucket (`list_orphans_under`;
/// left out by their links: a case from before v60 stored them with the
/// module's hint, `/lost.txt`, which read as the root's) -- **and the files carving found**
/// (`carve:` addresses), a branch of their own beside the volume's root,
/// listed only from `/[carving]`. `exclude_embedded`: leaves out the elements a
/// file carries (a document's pictures, a mailbox's attachments: addresses with
/// `!emb:`). `files_only`: leaves out the folder rows themselves (X-Ways'
/// "list all subdirectories" setting, off) -- a file's own `path` still
/// carries its full parent chain, so nothing else needs a folder row to
/// reconstruct a path, and the view stays whole without them.
pub fn list_files_under(
    conn: &Connection,
    source_id: i64,
    dir: &str,
    exclude_embedded: bool,
    files_only: bool,
) -> Result<Vec<ListedFile>, CaseError> {
    let (prefix, end) = subtree_range(dir);
    // Depth-bounded: a damaged parent chain must end, not loop.
    let mut stmt = conn.prepare(&format!(
        "WITH RECURSIVE orphans(id, depth) AS (
             SELECT id, 0 FROM file_ref
             WHERE id = ?5
             UNION ALL
             SELECT f.id, o.depth + 1 FROM file_ref f JOIN orphans o ON f.parent_file_id = o.id
             WHERE o.depth < 64
         )
         SELECT {LISTED_COLUMNS}
         FROM file_ref
         WHERE source_id = ?1 AND deleted_on IS NULL AND address IS NOT NULL
           AND path > ?2 AND path < ?3
           AND id NOT IN (SELECT id FROM orphans)
           AND (?4 = 0 OR address NOT LIKE '%!emb:%')
           AND (?6 = 0 OR is_dir = 0)
           AND (?7 = 1 OR address NOT LIKE 'carve:%')"
    ))?;
    let rows = stmt.query_map(
        rusqlite::params![
            source_id,
            prefix,
            end,
            exclude_embedded,
            orphans_bucket(conn, source_id)?.map_or(-1, |(id, _)| id),
            files_only,
            in_carving(conn, source_id, dir)?,
        ],
        listed,
    )?;
    rows.collect::<Result<_, _>>().map_err(Into::into)
}

const LISTED_COLUMNS: &str = "address, name, path, is_dir, is_deleted, is_virtual, fs_node_id, \
     size_bytes, created, modified, accessed, attributes, time_basis";

fn listed(row: &rusqlite::Row<'_>) -> rusqlite::Result<ListedFile> {
    Ok(ListedFile {
        address: row.get(0)?,
        name: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
        path: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
        is_dir: row.get(3)?,
        is_deleted: row.get(4)?,
        is_virtual: row.get(5)?,
        fs_node_id: row.get(6)?,
        size_bytes: row.get(7)?,
        created: row.get(8)?,
        modified: row.get(9)?,
        accessed: row.get(10)?,
        attributes: row.get(11)?,
        time_basis: row.get(12)?,
    })
}

/// The recursive view of a folder under the volume's `[orphans]` (`dir`
/// is the browser's path: `/[orphans]`, `/[orphans]/<folder>/...`).
/// Their subtree is followed through `parent_file_id`, each row's path
/// rebuilt from `dir` -- the path the inventory stores since v60, rebuilt
/// so that a case still holding a module's hint (`/name`) lists the same. `files_only`:
/// as `list_files_under`'s -- the recursion still walks every folder to
/// rebuild a path, only the final rows leave folders out.
pub fn list_orphans_under(
    conn: &Connection,
    source_id: i64,
    dir: &str,
    files_only: bool,
) -> Result<Vec<ListedFile>, CaseError> {
    let mut segments = dir.split('/').filter(|s| !s.is_empty());
    let Some(root) = segments.next() else {
        return Ok(Vec::new());
    };
    let mut id: i64 = match orphans_bucket(conn, source_id)? {
        Some((id, path)) if path == format!("/{root}") => id,
        _ => return Ok(Vec::new()),
    };
    for name in segments {
        id = match conn
            .query_row(
                "SELECT id FROM file_ref WHERE parent_file_id = ?1 AND deleted_on IS NULL
                   AND is_dir = 1 AND name = ?2 LIMIT 1",
                rusqlite::params![id, name],
                |r| r.get(0),
            )
            .optional()?
        {
            Some(id) => id,
            None => return Ok(Vec::new()),
        };
    }
    // Depth-bounded: a damaged parent chain must end, not loop.
    let mut stmt = conn.prepare(
        "WITH RECURSIVE t(id, path, depth) AS (
             SELECT id, ?2, 0 FROM file_ref WHERE id = ?1
             UNION ALL
             SELECT f.id, t.path || '/' || f.name, t.depth + 1
             FROM file_ref f JOIN t ON f.parent_file_id = t.id
             WHERE f.deleted_on IS NULL AND t.depth < 256
         )
         SELECT f.address, f.name, t.path, f.is_dir, f.is_deleted, f.is_virtual, f.fs_node_id,
                f.size_bytes, f.created, f.modified, f.accessed, f.attributes, f.time_basis
         FROM t CROSS JOIN file_ref f ON f.id = t.id
         WHERE t.id != ?1 AND f.address IS NOT NULL
           AND (?3 = 0 OR f.is_dir = 0)",
    )?;
    let rows = stmt.query_map(
        rusqlite::params![id, dir.trim_end_matches('/'), files_only],
        listed,
    )?;
    rows.collect::<Result<_, _>>().map_err(Into::into)
}

/// Rows a step of [`by_path`] reads.
const PATHS: usize = if cfg!(test) { 2 } else { 2_000 };

/// `row`, for each live row of `source_id` whose path is in one of `ranges` (`from <= path < to`),
/// some at a time: the range's place, then the row's id, path and `columns`.
fn by_path(
    case: Parts,
    source_id: i64,
    ranges: &[(String, String)],
    columns: &str,
    mut row: impl FnMut(usize, &Row) -> rusqlite::Result<()>,
) -> Result<(), CaseError> {
    let sql = format!(
        "SELECT id, path, {columns} FROM file_ref INDEXED BY idx_file_ref_path
         WHERE source_id = ?1 AND path >= ?2 AND path < ?3 AND (path > ?2 OR id > ?4)
           AND deleted_on IS NULL
         ORDER BY path, id LIMIT {PATHS}"
    );
    let mut range = 0;
    // The last row read of it: several may have one path.
    let mut last: Option<(String, i64)> = None;
    steps(case, |conn| {
        let Some((from, to)) = ranges.get(range) else {
            return Ok(false);
        };
        let (from, id) = last.as_ref().map_or((from, 0), |(path, id)| (path, *id));
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(rusqlite::params![source_id, from, to, id])?;
        let (mut n, mut full) = (0, None);
        while let Some(r) = rows.next()? {
            row(range, r)?;
            n += 1;
            if n == PATHS {
                full = Some((r.get(1)?, r.get(0)?));
            }
        }
        if full.is_none() {
            range += 1;
        }
        last = full;
        Ok(true)
    })
}

/// Every row below `tops` by the rows' own links (`parent_file_id`), each once -- a damaged chain
/// ends, never loops --, and whether it is a live file.
fn below(case: Parts, mut tops: Vec<i64>) -> Result<HashMap<i64, bool>, CaseError> {
    let mut out = HashMap::new();
    steps(case, |conn| {
        let Some(top) = tops.pop() else {
            return Ok(false);
        };
        let mut stmt = conn.prepare_cached(
            "SELECT id, is_dir = 0 AND deleted_on IS NULL FROM file_ref
             INDEXED BY idx_file_ref_parent WHERE parent_file_id = ?1",
        )?;
        let mut rows = stmt.query([top])?;
        while let Some(r) = rows.next()? {
            let id = r.get(0)?;
            if out.insert(id, r.get(1)?).is_none() {
                tops.push(id);
            }
        }
        Ok(true)
    })?;
    Ok(out)
}

/// `row`, for each of the live rows of `source_id` at one of `addresses`: its id, path and whether
/// it is a folder.
fn at_addresses(
    case: Parts,
    source_id: i64,
    addresses: &[&str],
    mut row: impl FnMut(i64, Option<String>, bool),
) -> Result<(), CaseError> {
    each(case, addresses.chunks(ADDRESS_CHUNK), |conn, chunk| {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT id, path, is_dir FROM file_ref
             WHERE source_id = ? AND deleted_on IS NULL AND address IN ({placeholders})"
        ))?;
        let params = std::iter::once(&source_id as &dyn rusqlite::ToSql)
            .chain(chunk.iter().map(|a| a as &dyn rusqlite::ToSql));
        let mut rows = stmt.query(rusqlite::params_from_iter(params))?;
        while let Some(r) = rows.next()? {
            row(r.get(0)?, r.get(1)?, r.get(2)?);
        }
        Ok(())
    })
}

/// Whether the row's `column` is an address carving gave.
fn is_carved(r: &Row, column: usize) -> rusqlite::Result<bool> {
    let address = r.get_ref(column)?.as_str_or_null()?;
    Ok(address.is_some_and(|a| a.starts_with("carve:")))
}

/// The files a selection made in the browser stands for, by row id: each
/// selected file, and every file below each selected item at any depth --
/// a folder's files, and the elements the case holds under a file (an
/// archive's or a document's included content), so selecting a folder or
/// every file in it is the same run. Addresses not in the file table yet
/// (an entry the inventory hasn't reached) stand for nothing.
pub fn selection_files(
    case: Parts,
    source_id: i64,
    addresses: &[&str],
) -> Result<HashSet<i64>, CaseError> {
    let mut out = HashSet::new();
    let mut chosen: Vec<(i64, String)> = Vec::new();
    at_addresses(case, source_id, addresses, |id, path, is_dir| {
        if !is_dir {
            out.insert(id);
        }
        chosen.extend(path.map(|path| (id, path)));
    })?;
    let bucket = once(case, |conn| orphans_bucket(conn, source_id))?;
    let (mut links, mut ranges, mut carving) = (Vec::new(), Vec::new(), Vec::new());
    each(case, chosen, |conn, (id, path)| {
        // Another row of the same path (a live folder and a deleted one), or
        // the recovered entries (kept under their old paths): the item's own
        // descendants by link, never every file under that path.
        let orphans = bucket.as_ref().is_some_and(|(_, b)| at_or_below(&path, b));
        let mut namesakes = conn.prepare_cached(
            "SELECT COUNT(*) > 1 FROM file_ref INDEXED BY idx_file_ref_path
             WHERE source_id = ?1 AND path = ?2 AND deleted_on IS NULL",
        )?;
        if orphans || namesakes.query_row(rusqlite::params![source_id, path], |r| r.get(0))? {
            links.push(id);
        } else {
            carving.push(in_carving(conn, source_id, &path)?);
            ranges.push(subtree_range(&path));
        }
        Ok(())
    })?;
    let linked = below(case, links)?;
    out.extend(linked.iter().filter(|(_, file)| **file).map(|(id, _)| *id));
    if ranges.is_empty() {
        return Ok(out);
    }
    // By path, never the recovered orphans (by their links) nor the carved
    // files unless the folder is theirs: both are branches of
    // their own beside the root, as in `list_files_under`.
    let orphans = below(case, bucket.iter().map(|(id, _)| *id).collect())?;
    by_path(case, source_id, &ranges, "is_dir, address", |i, r| {
        let id = r.get(0)?;
        let is_dir: bool = r.get(2)?;
        if !is_dir && !orphans.contains_key(&id) && (carving[i] || !is_carved(r, 3)?) {
            out.insert(id);
        }
        Ok(())
    })?;
    Ok(out)
}

/// What extraction (`crate::export`) keeps of a file or folder beside its
/// content: its deleted flag, recorded dates, attributes and time basis.
#[derive(Debug, Clone, Default)]
pub struct ExtractionMeta {
    pub path: String,
    pub deleted: bool,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub attributes: Option<String>,
    pub time_basis: Option<String>,
}

/// [`ExtractionMeta`] of every file (`dirs: false`) or folder (`dirs:
/// true`) of `source_id`, by row id -- or only of those at or below one of
/// the paths `under` (a selection: never the whole volume's in memory).
/// `[orphans]` and `[carving]` are branches of their own beside the root: a
/// selected path outside them never takes their rows.
pub fn extraction_meta(
    case: Parts,
    source_id: i64,
    dirs: bool,
    under: Option<&[String]>,
) -> Result<HashMap<i64, ExtractionMeta>, CaseError> {
    let meta = |r: &Row| {
        Ok::<_, rusqlite::Error>(ExtractionMeta {
            path: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            deleted: r.get(2)?,
            created: r.get(3)?,
            modified: r.get(4)?,
            accessed: r.get(5)?,
            attributes: r.get(6)?,
            time_basis: r.get(7)?,
        })
    };
    let mut out = HashMap::new();
    match under {
        None => by_file(
            case,
            "SELECT id, path, is_deleted, created, modified, accessed, attributes, time_basis
             FROM file_ref INDEXED BY idx_file_ref_kind
             WHERE id BETWEEN ?1 AND ?2 AND source_id = ?3 AND is_dir = ?4 AND is_virtual = 0
               AND deleted_on IS NULL",
            &[&source_id, &dirs],
            |r| {
                out.insert(r.get(0)?, meta(r)?);
                Ok(())
            },
        )?,
        Some(paths) => {
            let bucket = once(case, |conn| orphans_bucket(conn, source_id))?;
            let in_orphans =
                |path: &str| bucket.as_ref().is_some_and(|(_, b)| at_or_below(path, b));
            // Each path itself, then what is below it.
            let (mut ranges, mut carving) = (Vec::new(), Vec::new());
            each(case, paths, |conn, path| {
                carving.push(in_carving(conn, source_id, path)?);
                ranges.extend([(path.clone(), format!("{path}\0")), subtree_range(path)]);
                Ok(())
            })?;
            let columns = "is_deleted, created, modified, accessed, attributes, time_basis,
                 address, is_dir, is_virtual";
            by_path(case, source_id, &ranges, columns, |i, r| {
                let (of_kind, meta) = (r.get::<_, bool>(9)? == dirs, meta(r)?);
                if of_kind
                    && !r.get::<_, bool>(10)?
                    && (in_orphans(&paths[i / 2]) || !in_orphans(&meta.path))
                    && (carving[i / 2] || !is_carved(r, 8)?)
                {
                    out.insert(r.get(0)?, meta);
                }
                Ok(())
            })?
        }
    }
    Ok(out)
}

/// Whether `path` lies below one of `containers` (a file with elements):
/// an element of a file, at any depth (a folder inside an archive too).
pub fn under_container(path: &str, containers: &std::collections::HashSet<String>) -> bool {
    path.match_indices('/')
        .skip(1)
        .any(|(i, _)| containers.contains(&path[..i]))
}

/// Paths of the files of `source_id` that have rows below them (streams,
/// forks, archive contents): extraction gives them a folder of their own.
pub fn container_paths(case: Parts, source_id: i64) -> Result<HashSet<String>, CaseError> {
    let mut out = HashSet::new();
    by_file(
        case,
        "SELECT DISTINCT p.path FROM file_ref c INDEXED BY idx_file_ref_kind
         CROSS JOIN file_ref p ON p.id = c.parent_file_id
         WHERE c.id BETWEEN ?1 AND ?2 AND c.source_id = ?3 AND c.is_dir IN (0, 1)
           AND c.deleted_on IS NULL AND p.is_dir = 0 AND p.path IS NOT NULL",
        &[&source_id],
        |r| {
            out.insert(r.get(0)?);
            Ok(())
        },
    )?;
    Ok(out)
}

/// The paths of the selected `addresses` of `source_id`, and whether each
/// is a folder.
pub fn selection_paths(
    case: Parts,
    source_id: i64,
    addresses: &[&str],
) -> Result<Vec<(String, bool)>, CaseError> {
    let mut out = Vec::new();
    at_addresses(case, source_id, addresses, |_, path, is_dir| {
        out.extend(path.map(|path| (path, is_dir)));
    })?;
    Ok(out)
}

/// Every attribute name the file table records for `source_id`'s entries
/// (stored joined with `", "`), each once.
pub fn distinct_attributes(conn: &Connection, source_id: i64) -> Result<Vec<String>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT attributes FROM file_ref
         WHERE source_id = ?1 AND deleted_on IS NULL AND attributes IS NOT NULL AND attributes <> ''",
    )?;
    let mut out: Vec<String> = Vec::new();
    for joined in stmt.query_map([source_id], |r| r.get::<_, String>(0))? {
        for a in joined?.split(", ") {
            if !a.is_empty() && !out.iter().any(|x| x == a) {
                out.push(a.to_string());
            }
        }
    }
    Ok(out)
}

/// Addresses per `IN (...)` statement -- well under SQLite's bound-parameter
/// limit, and a handful of index probes each.
pub(crate) const ADDRESS_CHUNK: usize = 500;

/// Applies `tag_id` to `file_id`. Idempotent, and re-applies a
/// previously-removed mark rather than erroring on the primary-key
/// conflict -- same contract as `tags::tag_source`.
pub fn tag_file(conn: &Connection, file_id: i64, tag_id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.prepare_cached(
        "INSERT INTO file_tag (tag_id, file_id, tagged_on) VALUES (?1, ?2, ?3)
         ON CONFLICT(tag_id, file_id) DO UPDATE SET deleted_on = NULL, tagged_on = ?3",
    )?
    .execute(rusqlite::params![tag_id, file_id, now])?;
    Ok(())
}

/// [`tag_file`] on every file of `ids`, all or nothing.
pub fn tag_files(conn: &Connection, ids: &[i64], tag_id: i64) -> Result<(), CaseError> {
    super::item_tags::in_savepoint(conn, "tag_files", || {
        ids.iter().try_for_each(|id| tag_file(conn, *id, tag_id))
    })
}

/// [`untag_file`] on every file of `ids`, all or nothing.
pub fn untag_files(conn: &Connection, ids: &[i64], tag_id: i64) -> Result<(), CaseError> {
    super::item_tags::in_savepoint(conn, "untag_files", || {
        ids.iter().try_for_each(|id| untag_file(conn, *id, tag_id))
    })
}

/// Removes a mark. No-op (not an error) if it wasn't set.
pub fn untag_file(conn: &Connection, file_id: i64, tag_id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.prepare_cached(
        "UPDATE file_tag SET deleted_on = ?1
         WHERE tag_id = ?2 AND file_id = ?3 AND deleted_on IS NULL",
    )?
    .execute(rusqlite::params![now, tag_id, file_id])?;
    Ok(())
}

/// Tags currently on one file, alphabetically. `prepare_cached`: also run
/// once per row by `list_files_by_tag`/`list_noted_files`.
pub fn list_file_tags(conn: &Connection, file_id: i64) -> Result<Vec<TagRow>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT tag.id, tag.name, tag.color
         FROM file_tag JOIN tag ON tag.id = file_tag.tag_id
         WHERE file_tag.file_id = ?1
           AND file_tag.deleted_on IS NULL
           AND tag.deleted_on IS NULL
         ORDER BY tag.name",
    )?;
    let rows = stmt.query_map([file_id], |row| {
        Ok(TagRow {
            id: row.get(0)?,
            name: row.get(1)?,
            color: row.get(2)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// Appends a note to a file's thread. Returns the stored row so the caller
/// has the exact `created_on` without re-deriving it.
pub fn add_file_note(conn: &Connection, file_id: i64, body: &str) -> Result<NoteRow, CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "INSERT INTO file_note (file_id, body, created_on) VALUES (?1, ?2, ?3)",
        rusqlite::params![file_id, body, now],
    )?;
    Ok(NoteRow {
        id: conn.last_insert_rowid(),
        body: body.to_string(),
        created_on: now,
    })
}

/// A file's notes, oldest first.
pub fn list_file_notes(conn: &Connection, file_id: i64) -> Result<Vec<NoteRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, body, created_on FROM file_note
         WHERE file_id = ?1 AND deleted_on IS NULL ORDER BY created_on, id",
    )?;
    let rows = stmt.query_map([file_id], |row| {
        Ok(NoteRow {
            id: row.get(0)?,
            body: row.get(1)?,
            created_on: row.get(2)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// No-op (not an error) if the note is already gone / unknown.
pub fn soft_delete_file_note(conn: &Connection, note_id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "UPDATE file_note SET deleted_on = ?1 WHERE id = ?2 AND deleted_on IS NULL",
        rusqlite::params![now, note_id],
    )?;
    Ok(())
}

/// One file tagged with a given tag, wherever it lives in the case (§9's
/// Artefacts "Tags" view isn't scoped to the currently open volume) --
/// joined with `source` for a human-readable origin rather than a bare id.
/// Carries its *full* tag list and note count, not just the one tag this
/// query filtered on, so the Artefacts view's table can show a "Tags"/
/// "Notes" column exactly like `FilesystemBrowser`'s own.
pub struct TaggedFileRow {
    pub file_id: i64,
    pub source_id: i64,
    pub source_display_name: String,
    pub path: String,
    pub address: Option<String>,
    pub size_bytes: Option<i64>,
    pub tags: Vec<TagRow>,
    pub note_count: i64,
}

/// Every file (across every source) currently tagged `tag_id`, grouped by
/// source then path. A soft-deleted source (`sources::soft_delete`, which
/// marks only `source` rows, not their `file_ref`s) takes its files out of
/// this list too, as does a deleted tag.
pub fn list_files_by_tag(conn: &Connection, tag_id: i64) -> Result<Vec<TaggedFileRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT file_ref.id, file_ref.source_id, source.display_name, file_ref.path,
                file_ref.address, file_ref.size_bytes
         FROM file_tag
         JOIN tag ON tag.id = file_tag.tag_id
         JOIN file_ref ON file_ref.id = file_tag.file_id
         JOIN source ON source.id = file_ref.source_id
         WHERE file_tag.tag_id = ?1
           AND file_tag.deleted_on IS NULL
           AND tag.deleted_on IS NULL
           AND file_ref.deleted_on IS NULL
           AND source.deleted_on IS NULL
         ORDER BY source.display_name, file_ref.path",
    )?;
    let rows = stmt.query_map([tag_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, Option<String>>(4)?,
            row.get::<_, Option<i64>>(5)?,
        ))
    })?;
    rows.into_iter()
        .map(|row| {
            let (file_id, source_id, source_display_name, path, address, size_bytes) = row?;
            Ok(TaggedFileRow {
                file_id,
                source_id,
                source_display_name,
                path,
                address,
                size_bytes,
                tags: list_file_tags(conn, file_id)?,
                note_count: count_file_notes(conn, file_id)?,
            })
        })
        .collect()
}

/// One file with at least one note, plus how many it has and its full tag
/// list -- same reasoning as `TaggedFileRow`, for the Artefacts "Notes"
/// view's table.
pub struct NotedFileRow {
    pub file_id: i64,
    pub source_id: i64,
    pub source_display_name: String,
    pub path: String,
    pub address: Option<String>,
    pub size_bytes: Option<i64>,
    pub tags: Vec<TagRow>,
    pub note_count: i64,
}

/// Every file (across every source) with at least one non-deleted note.
pub fn list_noted_files(conn: &Connection) -> Result<Vec<NotedFileRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT file_ref.id, file_ref.source_id, source.display_name, file_ref.path,
                file_ref.address, file_ref.size_bytes, COUNT(file_note.id) AS note_count
         FROM file_note
         JOIN file_ref ON file_ref.id = file_note.file_id
         JOIN source ON source.id = file_ref.source_id
         WHERE file_note.deleted_on IS NULL
           AND file_ref.deleted_on IS NULL
           AND source.deleted_on IS NULL
         GROUP BY file_ref.id
         ORDER BY source.display_name, file_ref.path",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, Option<String>>(4)?,
            row.get::<_, Option<i64>>(5)?,
            row.get::<_, i64>(6)?,
        ))
    })?;
    rows.into_iter()
        .map(|row| {
            let (file_id, source_id, source_display_name, path, address, size_bytes, note_count) =
                row?;
            Ok(NotedFileRow {
                file_id,
                source_id,
                source_display_name,
                path,
                address,
                size_bytes,
                tags: list_file_tags(conn, file_id)?,
                note_count,
            })
        })
        .collect()
}

/// How many non-deleted notes `file_id` has -- the count `list_files_by_tag`
/// needs but doesn't already have from its own query (unlike
/// `list_noted_files`, which gets it from its own `GROUP BY`).
fn count_file_notes(conn: &Connection, file_id: i64) -> Result<i64, CaseError> {
    conn.prepare_cached("SELECT COUNT(*) FROM file_note WHERE file_id = ?1 AND deleted_on IS NULL")?
        .query_row([file_id], |row| row.get(0))
        .map_err(CaseError::from)
}

/// A file/directory's own marks, one per file row of one source -- the
/// `FilesystemBrowser`'s "Tags"/note-presence columns need this once per
/// directory listing shown, not once per row (`list_file_tags` alone would
/// be an N+1 query). Matched to listed entries by `address`; `path` only
/// matters for a pre-v7 mark not yet re-attached (`address` NULL). Only
/// rows carrying at least one tag or note are returned; two separate
/// queries (tags, then note counts) rather than one join, since a file can
/// have several tags but SQLite has no convenient row-to-list aggregation
/// available here.
pub struct FileMarkRow {
    pub address: Option<String>,
    pub path: Option<String>,
    pub tags: Vec<TagRow>,
    pub note_count: i64,
}

pub fn list_file_marks(conn: &Connection, source_id: i64) -> Result<Vec<FileMarkRow>, CaseError> {
    let mut by_file: std::collections::BTreeMap<i64, FileMarkRow> =
        std::collections::BTreeMap::new();
    let empty = |address, path| FileMarkRow {
        address,
        path,
        tags: Vec::new(),
        note_count: 0,
    };

    let mut tag_stmt = conn.prepare(
        "SELECT file_ref.id, file_ref.address, file_ref.path, tag.id, tag.name, tag.color
         FROM file_tag
         JOIN file_ref ON file_ref.id = file_tag.file_id
         JOIN tag ON tag.id = file_tag.tag_id
         WHERE file_ref.source_id = ?1
           AND file_tag.deleted_on IS NULL
           AND file_ref.deleted_on IS NULL
           AND tag.deleted_on IS NULL
         ORDER BY file_ref.id, tag.name",
    )?;
    let tag_rows = tag_stmt.query_map([source_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<String>>(2)?,
            TagRow {
                id: row.get(3)?,
                name: row.get(4)?,
                color: row.get(5)?,
            },
        ))
    })?;
    for row in tag_rows {
        let (id, address, path, tag) = row?;
        by_file
            .entry(id)
            .or_insert_with(|| empty(address, path))
            .tags
            .push(tag);
    }

    let mut note_stmt = conn.prepare(
        "SELECT file_ref.id, file_ref.address, file_ref.path, COUNT(file_note.id)
         FROM file_note
         JOIN file_ref ON file_ref.id = file_note.file_id
         WHERE file_ref.source_id = ?1
           AND file_note.deleted_on IS NULL
           AND file_ref.deleted_on IS NULL
         GROUP BY file_ref.id",
    )?;
    let note_rows = note_stmt.query_map([source_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    for row in note_rows {
        let (id, address, path, count) = row?;
        by_file
            .entry(id)
            .or_insert_with(|| empty(address, path))
            .note_count = count;
    }

    Ok(by_file.into_values().collect())
}

/// The highest row id of the file table: what a run measures the rows it
/// adds against (new rows are numbered past it).
pub fn last_row_id(conn: &Connection) -> Result<i64, CaseError> {
    Ok(
        conn.query_row("SELECT COALESCE(MAX(id), 0) FROM file_ref", [], |r| {
            r.get(0)
        })?,
    )
}

/// How many live rows of `source_id` were added after row `last`
/// ([`last_row_id`] before a run): the new elements an inclusion wrote.
pub fn rows_added_since(conn: &Connection, source_id: i64, last: i64) -> Result<u64, CaseError> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM file_ref
         WHERE id > ?1 AND source_id = ?2 AND deleted_on IS NULL",
        rusqlite::params![last, source_id],
        |r| r.get::<_, i64>(0),
    )? as u64)
}

/// A file found by its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundFile {
    pub id: i64,
    pub address: Option<String>,
    pub size: Option<i64>,
}

/// A file of `source_id` at exactly `path`. What a mail attachment's element
/// is found by (its path is the mailbox's, then the message's folder, then
/// its name).
pub fn find_by_path(
    conn: &Connection,
    source_id: i64,
    path: &str,
) -> Result<Option<FoundFile>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, address, size_bytes FROM file_ref INDEXED BY idx_file_ref_path
         WHERE source_id = ?1 AND path = ?2 AND is_dir = 0 AND deleted_on IS NULL LIMIT 1",
    )?;
    let mut rows = stmt.query(rusqlite::params![source_id, path])?;
    Ok(match rows.next()? {
        Some(r) => Some(FoundFile {
            id: r.get(0)?,
            address: r.get(1)?,
            size: r.get(2)?,
        }),
        None => None,
    })
}

/// SQL condition: file row `c` is an archive element directly inside file
/// row `p` -- addressed `<p's address>!<prefix>:<n>` (exactly one more
/// level, and a `:` in it: a resource fork's `<file>!rsrc` is no archive).
/// Compared as text, never with `LIKE` (an address may hold `_` or `%`).
///
/// `instr(c.address, '!')` first: read from the index on `(source_id,
/// address)`, it leaves out a volume's own files before their row and their
/// parent's are read (2026-12-14, a VSS snapshot of 1.6 million rows:
/// 12-14 s -> 1 s on a Mac, 268 s under Windows before, the case locked).
/// `> ''` leaves nothing out: it has SQLite choose that index, not the one on
/// `(source_id, is_dir)`.
const ARCHIVE_CHILD: &str = "c.address > '' AND instr(c.address, '!') > 0
    AND p.is_dir = 0 AND p.address IS NOT NULL AND c.address IS NOT NULL
    AND substr(c.address, 1, length(p.address) + 1) = p.address || '!'
    AND instr(substr(c.address, length(p.address) + 2), '!') = 0
    AND instr(substr(c.address, length(p.address) + 2), ':') > 0";

/// SQL condition: the element `c` is *embedded content* (`<file>!emb:<n>`),
/// not an archive entry.
const EMBEDDED_CHILD: &str = "substr(c.address, length(p.address) + 2, 4) = 'emb:'";

/// Files of `source_id` whose archive content is already in the file table:
/// rows with a child addressed inside them (`<file>!<prefix>:<n>` -- a
/// resource fork's `<file>!rsrc` doesn't count). What an archive inclusion
/// run skips unless asked to recompute.
pub fn archives_included(case: Parts, source_id: i64) -> Result<HashSet<i64>, CaseError> {
    with_elements(case, source_id, &format!("NOT ({EMBEDDED_CHILD})"))
}

/// Files of `source_id` with an element (`c`) such as `which`.
fn with_elements(case: Parts, source_id: i64, which: &str) -> Result<HashSet<i64>, CaseError> {
    files_of(
        case,
        &format!(
            "SELECT DISTINCT p.id FROM file_ref c INDEXED BY idx_file_ref_kind
             CROSS JOIN file_ref p ON p.id = c.parent_file_id
             WHERE c.id BETWEEN ?1 AND ?2 AND c.source_id = ?3 AND c.is_dir IN (0, 1)
               AND c.deleted_on IS NULL AND {ARCHIVE_CHILD} AND {which}"
        ),
        &[&source_id],
    )
}

/// Files of `source_id` whose embedded content is already in the file
/// table (what "Inclure les fichiers incorporés" skips unless asked to
/// recompute).
pub fn embedded_included(case: Parts, source_id: i64) -> Result<HashSet<i64>, CaseError> {
    with_elements(case, source_id, EMBEDDED_CHILD)
}

/// The archives of `source_id` whose content the case includes ("Inclure le
/// contenu des archives"), by address, each with how many elements it
/// directly holds -- archives nested in an included one too (their rows are
/// in the table as well). Rows under an archive are addressed
/// `<archive>!<prefix>:<n>` (a resource fork's `<file>!rsrc` isn't one).
pub fn included_archives(
    conn: &Connection,
    source_id: i64,
) -> Result<std::collections::HashMap<String, crate::filesystem::IncludedElements>, CaseError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT p.address,
                SUM(CASE WHEN {EMBEDDED_CHILD} THEN 0 ELSE 1 END),
                SUM(CASE WHEN {EMBEDDED_CHILD} THEN 1 ELSE 0 END)
             FROM file_ref c
             JOIN file_ref p ON p.id = c.parent_file_id
             WHERE c.source_id = ?1 AND c.deleted_on IS NULL AND {ARCHIVE_CHILD}
             GROUP BY p.id"
    ))?;
    let rows = stmt.query_map([source_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            crate::filesystem::IncludedElements {
                archive: r.get::<_, i64>(1)? as u32,
                embedded: r.get::<_, i64>(2)? as u32,
            },
        ))
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::parts::in_hand;
    use crate::case::sources::{add_source, NewSource};
    use crate::case::Case;

    fn case_with_source(reference: &str) -> (tempfile::TempDir, Case, i64) {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), reference, &BTreeMap::new(), None).unwrap();
        let host = crate::case::hosts::create_host(case.connection(), "PC-A").unwrap();
        let source = add_source(
            case.connection(),
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        (dir, case, source)
    }

    /// An entry at `path` whose address is derived from it -- distinct
    /// paths, distinct addresses, which is all most tests here need.
    fn file(path: &str) -> NewFile {
        NewFile {
            address: format!("test:{path}"),
            name: path.rsplit('/').next().unwrap_or(path).to_string(),
            path: path.to_string(),
            ..Default::default()
        }
    }

    /// The name and dates are stored packed and read back exactly as written,
    /// whatever their form.
    #[test]
    fn a_files_name_and_dates_read_back_exactly_as_written() {
        let (_dir, case, source) = case_with_source("FILES-PACKED");
        let conn = case.connection();
        let date = |s: &str| Some(s.to_string());
        let rows = [
            // An ordinary entry: name and dates packed.
            NewFile {
                created: date("2023-11-14 22:13:20"),
                modified: date("1601-01-01 00:00:00"),
                accessed: date("9999-12-31 23:59:59"),
                ..file("/Windows/INF/hidbatt.PNF")
            },
            // Not packed: a name that is not the path's end, dates with a
            // fraction, an impossible day, a zone.
            NewFile {
                name: "Résumé:Zone.Identifier".into(),
                created: date("2023-11-14 22:13:20.1234567"),
                modified: date("2023-02-30 10:00:00"),
                accessed: date("2023-11-14T22:13:20Z"),
                ..file("/Users/été/Résumé")
            },
            NewFile {
                name: String::new(),
                ..file("/")
            },
            NewFile {
                name: "日本語.txt".into(),
                ..file("/docs/日本語.txt")
            },
        ];
        let ids = upsert_files(conn, source, None, &rows).unwrap();
        for (id, row) in ids.iter().zip(&rows) {
            let read: (
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
            ) = conn
                .query_row(
                    "SELECT name, path, created, modified, accessed FROM file_ref WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .unwrap();
            assert_eq!(
                read,
                (
                    row.name.clone(),
                    row.path.clone(),
                    row.created.clone(),
                    row.modified.clone(),
                    row.accessed.clone()
                )
            );
        }
        let stored: (Option<String>, Option<i64>, String, String) = conn
            .query_row(
                "SELECT name_kept, name_len, typeof(created_s), typeof(modified_s) FROM file_ref
                 WHERE id = ?1",
                [ids[0]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(stored, (None, Some(11), "integer".into(), "integer".into()));
        // Written again (an inventory run again), still one row, still exact.
        assert_eq!(
            upsert_files(conn, source, None, &rows[..1]).unwrap(),
            ids[..1]
        );
        let name: String = conn
            .query_row("SELECT name FROM file_ref WHERE id = ?1", [ids[0]], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(name, "hidbatt.PNF");
    }

    /// A folder holding `Manifest.db` and the three plists is a phone backup;
    /// one missing a plist, or a manifest alone, is not.
    #[test]
    fn phone_backups_are_told_by_their_files() {
        let (_dir, case, source) = case_with_source("FILES-BACKUPS");
        let conn = case.connection();
        let folder = |path: &str| NewFile {
            is_dir: true,
            ..file(path)
        };
        for (root, names) in [
            (
                "/Users/x/MobileSync/Backup/ABC",
                &[
                    "Info.plist",
                    "Manifest.db",
                    "Manifest.plist",
                    "Status.plist",
                ][..],
            ),
            (
                "/Users/x/MobileSync/Backup/INCOMPLETE",
                &["Manifest.db", "Info.plist"][..],
            ),
            // A UFED extraction's backup.
            (
                "/iPhoneDump/Backup Service/00008101/Snapshot",
                &["Manifest.db", "Manifest.plist", "info.plist"][..],
            ),
        ] {
            let dir = upsert_files(conn, source, None, &[folder(root)]).unwrap()[0];
            let files: Vec<NewFile> = names.iter().map(|n| file(&format!("{root}/{n}"))).collect();
            upsert_files(conn, source, Some(dir), &files).unwrap();
        }
        assert_eq!(
            phone_backup_folders(conn, source).unwrap(),
            [
                "/Users/x/MobileSync/Backup/ABC",
                "/iPhoneDump/Backup Service/00008101/Snapshot"
            ]
        );
    }

    /// A long list of patterns (matched in one pass) gives what the same list asked
    /// one by one gives (SQLite's `LIKE`), deleted entries and folders left out.
    #[test]
    fn a_long_pattern_list_finds_what_the_patterns_one_by_one_find() {
        let (_dir, case, source) = case_with_source("FILES-PATHS");
        let conn = case.connection();
        let mut files: Vec<NewFile> = [
            "/Windows/Prefetch/A.EXE-1.pf",
            "/Users/x/NTUSER.DAT",
            "/Users/x/Library/opera_touch.sqlite",
            "/Users/x/Library/operaXtouch.sqlite",
            "/Users/x/notes.txt",
            "/Users/x/Index.DAT",
            "/Users/x/.zsh_history",
        ]
        .iter()
        .map(|p| file(p))
        .collect();
        files.push(NewFile {
            is_dir: true,
            ..file("/Windows/Prefetch/dir.pf")
        });
        upsert_files(conn, source, None, &files).unwrap();
        let patterns = [
            "%/prefetch/%.pf",
            "%/ntuser.dat",
            "%/opera_touch.sqlite",
            "%/index.dat",
            "%/.zsh_history",
            "%/nothing/%",
        ];
        let together = paths_matching(&in_hand(conn), source, &patterns).unwrap();
        let mut one_by_one = Vec::new();
        for p in patterns {
            one_by_one.extend(paths_matching(&in_hand(conn), source, &[p]).unwrap());
        }
        one_by_one.sort();
        one_by_one.dedup();
        assert_eq!(together, one_by_one);
        assert_eq!(together.len(), 6);
    }

    /// Time and answer of the two ways on a real case's table
    /// (`FORENSICS_CASE_DB`: its `.sqlite`, opened read-only; `FORENSICS_CASE_SOURCE`:
    /// the source row; the artefacts' own patterns).
    #[test]
    #[ignore]
    fn real_paths_matching_in_one_pass() {
        let (Ok(db), Ok(source)) = (
            std::env::var("FORENSICS_CASE_DB"),
            std::env::var("FORENSICS_CASE_SOURCE"),
        ) else {
            return;
        };
        let conn = Connection::open_with_flags(
            db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let source: i64 = source.parse().unwrap();
        let patterns = crate::artifacts::PATH_PREFILTERS;
        let t = std::time::Instant::now();
        let together = paths_matching(&in_hand(&conn), source, patterns).unwrap();
        eprintln!("one pass: {} files in {:?}", together.len(), t.elapsed());
        if std::env::var("FORENSICS_CASE_COMPARE").is_ok() {
            let t = std::time::Instant::now();
            let mut each = Vec::new();
            for p in patterns {
                each.extend(paths_matching(&in_hand(&conn), source, &[p]).unwrap());
            }
            each.sort();
            each.dedup();
            eprintln!("one by one: {} files in {:?}", each.len(), t.elapsed());
            assert_eq!(together, each);
        }
    }

    /// What a run added: rows numbered past the last one before it, of its
    /// source only -- a row it merely updates, or another source's, isn't new.
    #[test]
    fn rows_a_run_added_are_counted_from_the_last_row_before_it() {
        let (_dir, case, source) = case_with_source("FILES-ADDED");
        let conn = case.connection();
        upsert_files(conn, source, None, &[file("/a"), file("/b")]).unwrap();
        let last = last_row_id(conn).unwrap();
        assert_eq!(rows_added_since(conn, source, last).unwrap(), 0);
        // One known row again, two new ones.
        upsert_files(conn, source, None, &[file("/b"), file("/c"), file("/d")]).unwrap();
        assert_eq!(rows_added_since(conn, source, last).unwrap(), 2);
        // Another source's rows are not this one's.
        assert_eq!(rows_added_since(conn, source + 1, last).unwrap(), 0);
    }

    /// A treatment is told which files are symbolic links (their attributes
    /// say it): what it reads of them is their target.
    #[test]
    fn symbolic_links_are_marked_for_the_treatments() {
        let (_dir, case, source) = case_with_source("FILES-SYMLINK");
        let conn = case.connection();
        let with = |path: &str, attributes: &str| NewFile {
            attributes: Some(attributes.into()),
            ..file(path)
        };
        upsert_files(
            conn,
            source,
            None,
            &[
                with("/link.svg", "symlink"),
                with("/both.svg", "hidden, symlink"),
                with("/plain.svg", "hidden"),
                with("/none.svg", ""),
                file("/unsaid.svg"),
            ],
        )
        .unwrap();
        let mut marked: Vec<(String, bool)> =
            list_files_for_treatment(&in_hand(conn), source, false)
                .unwrap()
                .into_iter()
                .map(|f| (f.path, f.symlink))
                .collect();
        marked.sort();
        let marked: Vec<(&str, bool)> = marked.iter().map(|(p, s)| (p.as_str(), *s)).collect();
        assert_eq!(
            marked,
            [
                ("/both.svg", true),
                ("/link.svg", true),
                ("/none.svg", false),
                ("/plain.svg", false),
                ("/unsaid.svg", false),
            ]
        );
    }

    /// What listing a big volume's files for a treatment costs in time and in
    /// memory (a probe: `--ignored --nocapture`, release).
    #[test]
    #[ignore]
    fn probe_list_files_for_treatment_on_a_million_files() {
        let (_dir, case, source) = case_with_source("FILES-BIG");
        let conn = case.connection();
        let rows: Vec<NewFile> = (0..1_000_000u32)
            .map(|i| NewFile {
                address: format!("ntfs:{i:x}-1"),
                name: format!("document-{i}.docx"),
                path: format!(
                    "/Users/someone/AppData/Local/Temp/folder-{}/document-{i}.docx",
                    i % 5000
                ),
                size_bytes: Some(i64::from(i)),
                ..Default::default()
            })
            .collect();
        for chunk in rows.chunks(50_000) {
            upsert_files(conn, source, None, chunk).unwrap();
        }
        let t = std::time::Instant::now();
        let files = list_files_for_treatment(&in_hand(conn), source, false).unwrap();
        let took = t.elapsed();
        let heap: usize = files
            .iter()
            .map(|f| f.address.capacity() + f.name.capacity() + f.path.capacity())
            .sum();
        let shell = files.capacity() * std::mem::size_of::<FileForTreatment>();
        println!(
            "LIST {} files in {took:?}: {} MB of strings + {} MB of structs",
            files.len(),
            heap / (1 << 20),
            shell / (1 << 20)
        );
    }

    fn archive_only(n: u32) -> crate::filesystem::IncludedElements {
        crate::filesystem::IncludedElements {
            archive: n,
            embedded: 0,
        }
    }

    /// Embedded files count apart from archive entries: a document with
    /// both has both counts.
    #[test]
    fn embedded_elements_are_counted_apart_from_archive_entries() {
        let (_dir, case, source) = case_with_source("FILES-EMBEDDED");
        let conn = case.connection();
        let at = |address: &str| NewFile {
            address: address.to_string(),
            name: address.to_string(),
            path: format!("/{address}"),
            ..Default::default()
        };
        let top = upsert_files(conn, source, None, &[at("d:1"), at("p:2")]).unwrap();
        upsert_files(
            conn,
            source,
            Some(top[0]),
            &[at("d:1!emb:0"), at("d:1!emb:1"), at("d:1!zip:5")],
        )
        .unwrap();
        upsert_files(conn, source, Some(top[1]), &[at("p:2!emb:0")]).unwrap();
        let included = included_archives(conn, source).unwrap();
        assert_eq!(
            included["d:1"],
            crate::filesystem::IncludedElements {
                archive: 1,
                embedded: 2
            }
        );
        assert_eq!(
            included["p:2"],
            crate::filesystem::IncludedElements {
                archive: 0,
                embedded: 1
            }
        );
        // The archive inclusion's "done" ignores embedded rows, and the other way.
        assert_eq!(
            archives_included(&in_hand(conn), source).unwrap(),
            [top[0]].into_iter().collect()
        );
        assert_eq!(
            embedded_included(&in_hand(conn), source).unwrap(),
            [top[0], top[1]].into_iter().collect()
        );
    }

    /// An archive counts as included through its direct elements only:
    /// not a resource fork (`!rsrc`), not its nested archive's elements --
    /// and an address's `_` is no wildcard.
    #[test]
    fn included_archives_are_files_with_archive_elements() {
        let (_dir, case, source) = case_with_source("FILES-ARCHIVES");
        let conn = case.connection();
        let at = |address: &str| NewFile {
            address: address.to_string(),
            name: address.to_string(),
            path: format!("/{address}"),
            ..Default::default()
        };
        let top = upsert_files(conn, source, None, &[at("a_b:1"), at("axb:1"), at("f:2")]).unwrap();
        let inner = upsert_files(
            conn,
            source,
            Some(top[0]),
            &[at("a_b:1!zip:0"), at("a_b:1!zip:3")],
        )
        .unwrap();
        upsert_files(conn, source, Some(inner[1]), &[at("a_b:1!zip:3!gz:0")]).unwrap();
        upsert_files(conn, source, Some(top[2]), &[at("f:2!rsrc")]).unwrap();
        // A row filed under the wrong parent by an older bug: not counted.
        upsert_files(conn, source, Some(top[1]), &[at("a_b:1!zip:9")]).unwrap();

        let included = included_archives(conn, source).unwrap();
        assert_eq!(
            included,
            std::collections::HashMap::from([
                ("a_b:1".to_string(), archive_only(2)),
                ("a_b:1!zip:3".to_string(), archive_only(1))
            ])
        );
        let done = archives_included(&in_hand(conn), source).unwrap();
        assert_eq!(done, [top[0], inner[1]].into_iter().collect());
    }

    /// A browser selection: its files, and every file below its folders
    /// (not the folders themselves, nor anything beside them); an address
    /// not in the table stands for nothing.
    #[test]
    fn selection_files_expands_folders() {
        let (_dir, case, source) = case_with_source("FILES-SELECTION");
        let conn = case.connection();
        let dir = |path: &str| NewFile {
            is_dir: true,
            ..file(path)
        };
        let ids = upsert_files(
            conn,
            source,
            None,
            &[
                dir("/A"),
                file("/A/x"),
                dir("/A/sub"),
                file("/A/sub/y"),
                file("/AB"),
                file("/z"),
                // An archive's included entry, below the file.
                file("/z/inner.txt"),
            ],
        )
        .unwrap();
        let picked = selection_files(
            &in_hand(conn),
            source,
            &["test:/A", "test:/z", "test:/nope"],
        )
        .unwrap();
        let mut picked: Vec<i64> = picked.into_iter().collect();
        picked.sort();
        assert_eq!(picked, [ids[1], ids[3], ids[5], ids[6]]);
        // The folder, or each of its files picked one by one: the same run.
        let mut one_by_one: Vec<i64> =
            selection_files(&in_hand(conn), source, &["test:/A/x", "test:/A/sub/y"])
                .unwrap()
                .into_iter()
                .collect();
        one_by_one.sort();
        assert_eq!(one_by_one, [ids[1], ids[3]]);
    }

    /// Two folders of one path (a live one and a deleted one): selecting one
    /// takes its own files, by their links, never the other's.
    #[test]
    fn a_folder_selected_takes_its_files_not_a_namesakes() {
        let (_dir, case, source) = case_with_source("FILES-NAMESAKES");
        let conn = case.connection();
        let at = |address: &str, path: &str, is_dir: bool| NewFile {
            address: address.into(),
            is_dir,
            ..file(path)
        };
        let live = upsert_files(conn, source, None, &[at("n:1", "/D", true)]).unwrap()[0];
        let gone = upsert_files(conn, source, None, &[at("n:2", "/D", true)]).unwrap()[0];
        let mine = upsert_files(conn, source, Some(live), &[at("n:3", "/D/a.txt", false)]).unwrap();
        let theirs =
            upsert_files(conn, source, Some(gone), &[at("n:4", "/D/b.txt", false)]).unwrap();
        let picked = selection_files(&in_hand(conn), source, &["n:1"]).unwrap();
        assert_eq!(picked.into_iter().collect::<Vec<_>>(), mine);
        let picked = selection_files(&in_hand(conn), source, &["n:2"]).unwrap();
        assert_eq!(picked.into_iter().collect::<Vec<_>>(), theirs);
    }

    /// A real folder of the root named `[orphans]`: the bucket took
    /// `[orphans] (2)`; each is listed, selected and extracted as what it is.
    #[test]
    fn a_real_orphans_folder_is_a_folder_like_any_other() {
        let (_dir, case, source) = case_with_source("FILES-REAL-ORPHANS");
        let conn = case.connection();
        let at = |address: &str, path: &str, is_dir: bool| NewFile {
            address: address.into(),
            is_dir,
            ..file(path)
        };
        let ids = upsert_files(
            conn,
            source,
            None,
            &[
                at("n:5", "/", true),
                at("n:6", "/[orphans]", true),
                at("n:7", "/[orphans]/mine.txt", false),
                at(crate::inventory::ORPHANS_ADDRESS, "/[orphans] (2)", true),
            ],
        )
        .unwrap();
        let lost = upsert_files(
            conn,
            source,
            Some(ids[3]),
            &[at("n:9", "/[orphans] (2)/lost.txt", false)],
        )
        .unwrap()[0];
        assert_eq!(
            orphans_bucket(conn, source).unwrap(),
            Some((ids[3], "/[orphans] (2)".to_string()))
        );
        let under = |dir: &str| -> Vec<String> {
            list_files_under(conn, source, dir, false, false)
                .unwrap()
                .into_iter()
                .map(|f| f.path)
                .collect()
        };
        assert_eq!(under("/"), ["/[orphans]", "/[orphans]/mine.txt"]);
        assert_eq!(under("/[orphans]"), ["/[orphans]/mine.txt"]);
        assert!(list_orphans_under(conn, source, "/[orphans]", false)
            .unwrap()
            .is_empty());
        let bucket: Vec<String> = list_orphans_under(conn, source, "/[orphans] (2)", false)
            .unwrap()
            .into_iter()
            .map(|f| f.path)
            .collect();
        assert_eq!(bucket, ["/[orphans] (2)/lost.txt"]);
        let picked = |a: &str| -> Vec<i64> {
            selection_files(&in_hand(conn), source, &[a])
                .unwrap()
                .into_iter()
                .collect()
        };
        assert_eq!(picked("n:5"), [ids[2]]);
        assert_eq!(picked("n:6"), [ids[2]]);
        assert_eq!(picked(crate::inventory::ORPHANS_ADDRESS), [lost]);
        let meta = |p: &str| -> Vec<String> {
            extraction_meta(&in_hand(conn), source, false, Some(&[p.to_string()]))
                .unwrap()
                .into_values()
                .map(|m| m.path)
                .collect()
        };
        assert_eq!(meta("/"), ["/[orphans]/mine.txt"]);
        assert_eq!(meta("/[orphans]"), ["/[orphans]/mine.txt"]);
        assert_eq!(meta("/[orphans] (2)"), ["/[orphans] (2)/lost.txt"]);
    }

    /// A case inventoried before v56 holds NTFS's folder under its old
    /// address, sometimes beside the new one a later inventory added: the
    /// bucket is the one the orphans are filed under.
    #[test]
    fn the_bucket_is_found_under_its_old_address_too() {
        use crate::filesystem::ntfs::{OLD_ORPHANS_FOLDER_ADDRESS, ORPHANS_FOLDER_ADDRESS};
        let (_dir, case, source) = case_with_source("FILES-OLD-BUCKET");
        let conn = case.connection();
        let at = |address: &str, path: &str, is_dir: bool| NewFile {
            address: address.into(),
            is_dir,
            ..file(path)
        };
        let old = upsert_files(
            conn,
            source,
            None,
            &[at(OLD_ORPHANS_FOLDER_ADDRESS, "/[orphans]", true)],
        )
        .unwrap()[0];
        assert_eq!(
            orphans_bucket(conn, source).unwrap().map(|b| b.0),
            Some(old)
        );
        upsert_files(
            conn,
            source,
            Some(old),
            &[at("n:1", "/[orphans]/a.txt", false)],
        )
        .unwrap();
        // A later inventory added the new one, empty: the old one still holds them.
        let new = upsert_files(
            conn,
            source,
            None,
            &[at(ORPHANS_FOLDER_ADDRESS, "/[orphans]", true)],
        )
        .unwrap()[0];
        assert_eq!(
            orphans_bucket(conn, source).unwrap().map(|b| b.0),
            Some(old)
        );
        // Filed under the new one, it is the new one.
        upsert_files(
            conn,
            source,
            Some(new),
            &[at("n:1", "/[orphans]/a.txt", false)],
        )
        .unwrap();
        assert_eq!(
            orphans_bucket(conn, source).unwrap().map(|b| b.0),
            Some(new)
        );
    }

    /// The root selected takes the volume's files -- never the recovered
    /// orphans (kept under their old paths) nor the carved files: each is a
    /// branch of its own, taken when it is the one selected.
    #[test]
    fn the_root_selected_leaves_orphans_and_carving_out() {
        let (_dir, case, source) = case_with_source("FILES-ROOT-BRANCHES");
        let conn = case.connection();
        let at = |address: &str, path: &str, is_dir: bool| NewFile {
            address: address.into(),
            is_dir,
            ..file(path)
        };
        let ids = upsert_files(
            conn,
            source,
            None,
            &[
                at("n:5", "/", true),
                at("n:6", "/a.txt", false),
                at("orphans", "/[orphans]", true),
                at("carve:dir:jpeg", "/[carving] (2)/jpeg", true),
                at("carve:10:10", "/[carving] (2)/jpeg/x.jpg", false),
                // A real folder of the volume named `[carving]`: the carving
                // took `[carving] (2)`.
                at("n:7", "/[carving]", true),
                at("n:8", "/[carving]/mine.txt", false),
                at("carve:dir:[carving]", "/[carving] (2)", true),
            ],
        )
        .unwrap();
        let lost = upsert_files(
            conn,
            source,
            Some(ids[2]),
            &[at("n:9", "/[orphans]/lost.txt", false)],
        )
        .unwrap()[0];
        let picked = |a: &str| -> Vec<i64> {
            let mut p: Vec<i64> = selection_files(&in_hand(conn), source, &[a])
                .unwrap()
                .into_iter()
                .collect();
            p.sort();
            p
        };
        assert_eq!(picked("n:5"), [ids[1], ids[6]]);
        assert_eq!(picked("orphans"), [lost]);
        assert_eq!(picked("carve:dir:jpeg"), [ids[4]]);
        assert_eq!(picked("n:7"), [ids[6]]);
        assert_eq!(picked("carve:dir:[carving]"), [ids[4]]);

        // Extraction: an orphan goes under `[orphans]`, never beside the
        // root's files; the root alone takes neither branch.
        let metas = |under: Option<&[String]>| -> Vec<String> {
            let mut p: Vec<String> = extraction_meta(&in_hand(conn), source, false, under)
                .unwrap()
                .into_values()
                .map(|m| m.path)
                .collect();
            p.sort();
            p
        };
        assert_eq!(
            metas(None),
            [
                "/[carving] (2)/jpeg/x.jpg",
                "/[carving]/mine.txt",
                "/[orphans]/lost.txt",
                "/a.txt"
            ]
        );
        let sel = |addresses: &[&str]| -> Vec<String> {
            selection_paths(&in_hand(conn), source, addresses)
                .unwrap()
                .into_iter()
                .map(|(p, _)| p)
                .collect()
        };
        assert_eq!(
            metas(Some(&sel(&["n:5"]))),
            ["/[carving]/mine.txt", "/a.txt"]
        );
        assert_eq!(metas(Some(&sel(&["n:7"]))), ["/[carving]/mine.txt"]);
        assert_eq!(metas(Some(&sel(&["orphans"]))), ["/[orphans]/lost.txt"]);
        assert_eq!(sel(&["n:9"]), ["/[orphans]/lost.txt"]);
        assert_eq!(metas(Some(&sel(&["n:9"]))), ["/[orphans]/lost.txt"]);
        assert_eq!(
            metas(Some(&sel(&["carve:dir:jpeg"]))),
            ["/[carving] (2)/jpeg/x.jpg"]
        );
        assert_eq!(
            metas(Some(&sel(&["carve:dir:[carving]"]))),
            ["/[carving] (2)/jpeg/x.jpg"]
        );
    }

    /// Extraction's metadata for a selection: the selected paths and what
    /// lies below them (`/AB` is not below `/A`), files and folders apart;
    /// an element at any depth is recognized as one.
    #[test]
    fn extraction_meta_reads_a_selection_only() {
        let (_dir, case, source) = case_with_source("FILES-EXTRACT");
        let conn = case.connection();
        let dir = |path: &str| NewFile {
            is_dir: true,
            ..file(path)
        };
        upsert_files(
            conn,
            source,
            None,
            &[
                dir("/A"),
                file("/A/x"),
                dir("/A/sub"),
                file("/AB"),
                file("/z"),
            ],
        )
        .unwrap();
        let paths = |m: std::collections::HashMap<i64, ExtractionMeta>| {
            let mut v: Vec<String> = m.into_values().map(|m| m.path).collect();
            v.sort();
            v
        };
        let under = ["/A".to_string(), "/z".to_string()];
        assert_eq!(
            paths(extraction_meta(&in_hand(conn), source, false, Some(&under)).unwrap()),
            ["/A/x", "/z"]
        );
        assert_eq!(
            paths(extraction_meta(&in_hand(conn), source, true, Some(&under)).unwrap()),
            ["/A", "/A/sub"]
        );
        assert_eq!(
            extraction_meta(&in_hand(conn), source, false, None)
                .unwrap()
                .len(),
            3
        );
        let containers: std::collections::HashSet<String> = ["/d/a.zip".to_string()].into();
        assert!(under_container("/d/a.zip/sub/deep.txt", &containers));
        assert!(!under_container("/d/a.zip", &containers));
        assert!(!under_container("/d/a.zipx/b", &containers));
    }

    /// The recursive view: every depth below the folder, nothing beside it
    /// (`/AB` is not under `/A`), the whole volume from `/` without the
    /// root's own row; attributes kept, and not lost to a mark resolved
    /// from the browser (which doesn't know them).
    #[test]
    fn list_files_under_reads_a_subtree() {
        let (_dir, case, source) = case_with_source("FILES-UNDER");
        let conn = case.connection();
        let with_attrs = |path: &str, attrs: &str| NewFile {
            attributes: Some(attrs.to_string()),
            ..file(path)
        };
        upsert_files(
            conn,
            source,
            None,
            &[
                file("/"),
                with_attrs("/A", ""),
                with_attrs("/A/x.txt", "hidden, system"),
                file("/A/sub/deep.docx"),
                file("/AB/y.txt"),
                file("/z.bin"),
                NewFile {
                    address: "carve:dir:[carving]".into(),
                    ..file("/[carving]")
                },
                NewFile {
                    address: "carve:dir:jpeg".into(),
                    ..file("/[carving]/jpeg")
                },
                NewFile {
                    address: "carve:10:10".into(),
                    ..file("/[carving]/jpeg/a.jpg")
                },
            ],
        )
        .unwrap();
        resolve_file_ref(conn, source, &file("/A/x.txt")).unwrap();

        let paths = |dir: &str| -> Vec<String> {
            let mut p: Vec<String> = list_files_under(conn, source, dir, false, false)
                .unwrap()
                .into_iter()
                .map(|f| f.path)
                .collect();
            p.sort();
            p
        };
        assert_eq!(paths("/A"), ["/A/sub/deep.docx", "/A/x.txt"]);
        assert_eq!(paths("/A/sub"), ["/A/sub/deep.docx"]);
        // `[carving]` is a branch of its own, not under the root.
        assert_eq!(
            paths("/"),
            ["/A", "/A/sub/deep.docx", "/A/x.txt", "/AB/y.txt", "/z.bin"]
        );
        assert_eq!(
            paths("/[carving]"),
            ["/[carving]/jpeg", "/[carving]/jpeg/a.jpg"]
        );
        let x = list_files_under(conn, source, "/A", false, false)
            .unwrap()
            .into_iter()
            .find(|f| f.path == "/A/x.txt")
            .unwrap();
        assert_eq!(x.attributes.as_deref(), Some("hidden, system"));
    }

    /// `files_only` leaves out the folder rows -- a file's own path still
    /// carries its parent chain, so a deep file is not lost without them.
    #[test]
    fn files_only_drops_the_folder_rows_not_the_files() {
        let (_dir, case, source) = case_with_source("FILES-ONLY");
        let conn = case.connection();
        let dir = |path: &str| NewFile {
            is_dir: true,
            ..file(path)
        };
        upsert_files(
            conn,
            source,
            None,
            &[
                dir("/"),
                dir("/A"),
                dir("/A/sub"),
                file("/A/sub/deep.docx"),
                file("/A/x.txt"),
                file("/z.bin"),
            ],
        )
        .unwrap();
        let paths = |files_only: bool| -> Vec<String> {
            let mut p: Vec<String> = list_files_under(conn, source, "/", false, files_only)
                .unwrap()
                .into_iter()
                .map(|f| f.path)
                .collect();
            p.sort();
            p
        };
        assert_eq!(
            paths(false),
            ["/A", "/A/sub", "/A/sub/deep.docx", "/A/x.txt", "/z.bin"]
        );
        assert_eq!(
            paths(true),
            ["/A/sub/deep.docx", "/A/x.txt", "/z.bin"],
            "folders gone, files (and their full path) untouched"
        );
    }

    /// The recursive view of the volume's root leaves out the recovered orphans
    /// (they have ordinary-looking paths, only their parent link says what they
    /// are) and, when asked, the elements files carry.
    #[test]
    fn the_root_view_has_no_orphans_and_can_drop_embedded_elements() {
        let (_dir, case, source) = case_with_source("ROOT-VIEW");
        let conn = case.connection();
        let dir = |p: &str| NewFile {
            is_dir: true,
            ..file(p)
        };
        let root = upsert_files(conn, source, None, &[dir("/")]).unwrap()[0];
        let bucket = upsert_files(
            conn,
            source,
            Some(root),
            &[NewFile {
                address: crate::inventory::ORPHANS_ADDRESS.into(),
                ..dir("/[orphans]")
            }],
        )
        .unwrap()[0];
        let orphans = upsert_files(
            conn,
            source,
            Some(bucket),
            &[file("/lost.txt"), dir("/folder")],
        )
        .unwrap();
        upsert_files(conn, source, Some(orphans[1]), &[file("/folder/inner.txt")]).unwrap();
        let embedded = |path: &str, address: &str| NewFile {
            address: address.into(),
            ..file(path)
        };
        upsert_files(
            conn,
            source,
            Some(root),
            &[
                file("/real.txt"),
                file("/mail.mbox"),
                embedded("/mail.mbox/1 hello/pic.png", "test:/mail.mbox!emb:1"),
                embedded("/doc.docx/media/a.png", "test:/doc.docx!emb:2"),
                file("/archive.zip/inside.txt"),
            ],
        )
        .unwrap();
        let paths = |exclude: bool| -> Vec<String> {
            let mut p: Vec<String> = list_files_under(conn, source, "/", exclude, false)
                .unwrap()
                .into_iter()
                .map(|f| f.path)
                .collect();
            p.sort();
            p
        };
        assert_eq!(
            paths(false),
            [
                "/archive.zip/inside.txt",
                "/doc.docx/media/a.png",
                "/mail.mbox",
                "/mail.mbox/1 hello/pic.png",
                "/real.txt"
            ]
        );
        assert_eq!(
            paths(true),
            ["/archive.zip/inside.txt", "/mail.mbox", "/real.txt"]
        );
        // The bucket still lists its own content.
        let bucket_view = list_orphans_under(conn, source, "/[orphans]", false).unwrap();
        assert!(bucket_view.iter().any(|f| f.name == "lost.txt"));
    }

    /// Recovered entries stored with a module's hint (`/lost.txt`, a case
    /// from before v60): the recursive view of the bucket, and of
    /// a recovered folder in it, follows the parent links and rebuilds the
    /// paths the browser shows.
    #[test]
    fn list_orphans_under_follows_parent_links() {
        let (_dir, case, source) = case_with_source("ORPHANS-UNDER");
        let conn = case.connection();
        let dir = |p: &str| NewFile {
            is_dir: true,
            ..file(p)
        };
        let root = upsert_files(conn, source, None, &[dir("/")]).unwrap()[0];
        let bucket = upsert_files(
            conn,
            source,
            Some(root),
            &[NewFile {
                address: crate::inventory::ORPHANS_ADDRESS.into(),
                ..dir("/[orphans]")
            }],
        )
        .unwrap()[0];
        let sub = upsert_files(
            conn,
            source,
            Some(bucket),
            &[file("/lost.txt"), dir("/folder")],
        )
        .unwrap()[1];
        upsert_files(conn, source, Some(sub), &[file("/deep.txt")]).unwrap();
        // A live file with the same hint path must not leak in.
        upsert_files(conn, source, Some(root), &[file("/live/lost.txt")]).unwrap();

        let paths = |d: &str| -> Vec<String> {
            let mut p: Vec<String> = list_orphans_under(conn, source, d, false)
                .unwrap()
                .into_iter()
                .map(|f| f.path)
                .collect();
            p.sort();
            p
        };
        assert_eq!(
            paths("/[orphans]"),
            [
                "/[orphans]/folder",
                "/[orphans]/folder/deep.txt",
                "/[orphans]/lost.txt"
            ]
        );
        assert_eq!(paths("/[orphans]/folder"), ["/[orphans]/folder/deep.txt"]);
        assert!(paths("/[orphans]/missing").is_empty());
        // `files_only`: the recursion still walks `folder` to rebuild
        // `deep.txt`'s path, only the folder's own row is left out.
        let mut only: Vec<String> = list_orphans_under(conn, source, "/[orphans]", true)
            .unwrap()
            .into_iter()
            .map(|f| f.path)
            .collect();
        only.sort();
        assert_eq!(only, ["/[orphans]/folder/deep.txt", "/[orphans]/lost.txt"]);
    }

    /// `/A` holds a subfolder, a plain file, a file with a child (fork) and
    /// a deleted subfolder; `/B` is empty; `/C` was never inventoried.
    #[test]
    fn dir_child_counts_come_from_the_file_table() {
        let (_dir, case, source) = case_with_source("FILES-COUNTS");
        let conn = case.connection();
        let dir = |p: &str| NewFile {
            is_dir: true,
            ..file(p)
        };
        let ids = upsert_files(conn, source, None, &[dir("/A"), dir("/B")]).unwrap();
        let (a, _) = (ids[0], ids[1]);
        let mut gone = dir("/A/gone");
        gone.is_deleted = true;
        let kids = upsert_files(
            conn,
            source,
            Some(a),
            &[dir("/A/sub"), file("/A/x.txt"), file("/A/doc"), gone],
        )
        .unwrap();
        upsert_files(conn, source, Some(kids[2]), &[file("/A/doc/:rsrc")]).unwrap();

        let counts = |deleted| {
            let mut c: Vec<_> =
                dir_child_counts(conn, source, &["test:/A", "test:/B", "test:/C"], deleted)
                    .unwrap()
                    .into_iter()
                    .map(|c| (c.address, c.total, c.subdirs))
                    .collect();
            c.sort();
            c
        };
        // Live view: only `sub` counts -- not the deleted folder, and not
        // `doc`, a *file* with a child (the tree never shows files); /C has
        // no row at all.
        assert_eq!(
            counts(false),
            [("test:/A".to_string(), 4, 1), ("test:/B".to_string(), 0, 0)]
        );
        // Under [orphans], deleted entries are what's being browsed.
        assert_eq!(counts(true)[0], ("test:/A".to_string(), 4, 2));
    }

    #[test]
    fn resolving_the_same_entry_twice_returns_the_same_row() {
        let (_dir, case, source) = case_with_source("FILES-1");
        let conn = case.connection();

        let mut report = file("/DIR/report.pdf");
        report.size_bytes = Some(1024);
        let a = resolve_file_ref(conn, source, &report).unwrap();
        report.size_bytes = Some(2048);
        let b = resolve_file_ref(conn, source, &report).unwrap();
        assert_eq!(
            a, b,
            "same (source_id, address) must resolve to the same row"
        );
    }

    /// Two deleted entries listed under the same name and path, told apart
    /// only by their address -- two rows, two independent sets of marks.
    #[test]
    fn same_named_entries_get_distinct_rows_and_marks() {
        let (_dir, case, source) = case_with_source("FILES-7");
        let conn = case.connection();
        let mut first = file("/DIR/_ONE.TXT");
        first.address = "fat:4200".into();
        let mut second = first.clone();
        second.address = "fat:4220".into();

        let ids = upsert_files(conn, source, None, &[first, second]).unwrap();
        assert_ne!(ids[0], ids[1]);
        let tag = crate::case::tags::resolve_tag(conn, "Important", None).unwrap();
        tag_file(conn, ids[1], tag).unwrap();

        let marks = list_file_marks(conn, source).unwrap();
        assert_eq!(marks.len(), 1);
        assert_eq!(marks[0].address.as_deref(), Some("fat:4220"));
    }

    /// The inventory writes a directory at a time; re-running it (an
    /// interrupted inventory resumes from scratch) changes nothing, and
    /// children point at their parent's row.
    #[test]
    fn inventory_upserts_are_idempotent_and_link_parents() {
        let (_dir, case, source) = case_with_source("FILES-8");
        let conn = case.connection();
        assert!(!inventory_finished(conn, source).unwrap());
        start_inventory(conn, source).unwrap();

        let root = upsert_files(conn, source, None, &[file("/")]).unwrap()[0];
        let dir = upsert_files(conn, source, Some(root), &[file("/DIR")]).unwrap()[0];
        let kids =
            upsert_files(conn, source, Some(dir), &[file("/DIR/a"), file("/DIR/b")]).unwrap();
        let again =
            upsert_files(conn, source, Some(dir), &[file("/DIR/a"), file("/DIR/b")]).unwrap();
        assert_eq!(kids, again);

        let parent_of = |id: i64| -> Option<i64> {
            conn.query_row(
                "SELECT parent_file_id FROM file_ref WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(parent_of(kids[0]), Some(dir));
        assert_eq!(parent_of(dir), Some(root));
        // Marking an entry from the browser (no parent known) keeps its link.
        resolve_file_ref(conn, source, &file("/DIR/a")).unwrap();
        assert_eq!(parent_of(kids[0]), Some(dir));

        // Built from the dates while they were written: out of date once they all are.
        conn.execute(
            "INSERT INTO timeline_source (source_id, family, stamp) VALUES (?1, 'file', 'x')",
            [source],
        )
        .unwrap();
        finish_inventory(conn, source, 4).unwrap();
        assert!(inventory_finished(conn, source).unwrap());
        let stamps = conn.query_row("SELECT COUNT(*) FROM timeline_source", [], |r| r.get(0));
        assert_eq!(stamps, Ok(0));
    }

    /// A pre-v7 mark (path only, no address) is adopted by the first entry
    /// written at that path: same row, same tags -- no duplicate.
    #[test]
    fn a_pre_v7_mark_is_adopted_by_its_entry() {
        let (_dir, case, source) = case_with_source("FILES-9");
        let conn = case.connection();
        conn.execute(
            "INSERT INTO file_ref (source_id, path, name_kept) VALUES (?1, '/old.txt', 'old.txt')",
            [source],
        )
        .unwrap();
        let legacy = conn.last_insert_rowid();
        let tag = crate::case::tags::resolve_tag(conn, "Ancien", None).unwrap();
        tag_file(conn, legacy, tag).unwrap();

        let mut entry = file("/old.txt");
        entry.address = "fat:9000".into();
        let ids = upsert_files(conn, source, None, &[entry.clone(), file("/other.txt")]).unwrap();
        assert_eq!(ids[0], legacy);
        assert_eq!(list_file_tags(conn, ids[0]).unwrap().len(), 1);
        // A second entry at that same path gets its own row.
        entry.address = "fat:9020".into();
        assert_ne!(resolve_file_ref(conn, source, &entry).unwrap(), legacy);
    }

    #[test]
    fn tag_a_file_then_list_and_untag() {
        let (_dir, case, source) = case_with_source("FILES-2");
        let conn = case.connection();

        let file = resolve_file_ref(conn, source, &file("/evidence.docx")).unwrap();
        let important = crate::case::tags::resolve_tag(conn, "Important", Some("#d1242f")).unwrap();
        tag_file(conn, file, important).unwrap();
        // Idempotent.
        tag_file(conn, file, important).unwrap();

        let tags = list_file_tags(conn, file).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].name, "Important");

        untag_file(conn, file, important).unwrap();
        assert!(list_file_tags(conn, file).unwrap().is_empty());

        // Re-applying after removal resurrects the row.
        tag_file(conn, file, important).unwrap();
        assert_eq!(list_file_tags(conn, file).unwrap().len(), 1);
    }

    #[test]
    fn list_files_by_tag_spans_every_source() {
        let (_dir, case, source_a) = case_with_source("FILES-3");
        let conn = case.connection();
        let host_b = crate::case::hosts::create_host(conn, "PC-B").unwrap();
        let source_b = add_source(
            conn,
            &NewSource {
                host_id: host_b,
                display_name: "other.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/other.dd"),
                ..Default::default()
            },
        )
        .unwrap();

        let tag = crate::case::tags::resolve_tag(conn, "À revoir", None).unwrap();
        let file_a = resolve_file_ref(conn, source_a, &file("/a.txt")).unwrap();
        let file_b = resolve_file_ref(conn, source_b, &file("/b.txt")).unwrap();
        tag_file(conn, file_a, tag).unwrap();
        tag_file(conn, file_b, tag).unwrap();

        let tagged = list_files_by_tag(conn, tag).unwrap();
        assert_eq!(tagged.len(), 2);
        assert!(tagged.iter().any(|f| f.source_display_name == "disk.dd"));
        assert!(tagged.iter().any(|f| f.source_display_name == "other.dd"));
    }

    #[test]
    fn a_deleted_source_takes_its_files_out_of_the_artefacts_lists() {
        let (_dir, case, source) = case_with_source("FILES-6");
        let conn = case.connection();

        let tag = crate::case::tags::resolve_tag(conn, "Important", None).unwrap();
        let file = resolve_file_ref(conn, source, &file("/gone.txt")).unwrap();
        tag_file(conn, file, tag).unwrap();
        add_file_note(conn, file, "note").unwrap();
        assert_eq!(list_files_by_tag(conn, tag).unwrap().len(), 1);
        assert_eq!(list_noted_files(conn).unwrap().len(), 1);

        crate::case::sources::soft_delete(conn, source).unwrap();
        assert!(list_files_by_tag(conn, tag).unwrap().is_empty());
        assert!(list_noted_files(conn).unwrap().is_empty());
    }

    #[test]
    fn notes_are_a_thread_and_noted_files_report_the_right_count() {
        let (_dir, case, source) = case_with_source("FILES-4");
        let conn = case.connection();

        let file = resolve_file_ref(conn, source, &file("/notes-me.txt")).unwrap();
        let a = add_file_note(conn, file, "première observation")
            .unwrap()
            .id;
        add_file_note(conn, file, "seconde observation").unwrap();

        let notes = list_file_notes(conn, file).unwrap();
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].body, "première observation");

        let noted = list_noted_files(conn).unwrap();
        assert_eq!(noted.len(), 1);
        assert_eq!(noted[0].note_count, 2);

        soft_delete_file_note(conn, a).unwrap();
        let notes = list_file_notes(conn, file).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(list_noted_files(conn).unwrap()[0].note_count, 1);
    }

    #[test]
    fn list_file_marks_covers_tagged_and_noted_files_only() {
        let (_dir, case, source) = case_with_source("FILES-5");
        let conn = case.connection();

        let tagged = resolve_file_ref(conn, source, &file("/tagged.txt")).unwrap();
        let noted = resolve_file_ref(conn, source, &file("/noted.txt")).unwrap();
        let both = resolve_file_ref(conn, source, &file("/both.txt")).unwrap();
        let untouched = resolve_file_ref(conn, source, &file("/plain.txt")).unwrap();
        let _ = untouched;

        let t1 = crate::case::tags::resolve_tag(conn, "A", None).unwrap();
        let t2 = crate::case::tags::resolve_tag(conn, "B", None).unwrap();
        tag_file(conn, tagged, t1).unwrap();
        tag_file(conn, both, t1).unwrap();
        tag_file(conn, both, t2).unwrap();
        add_file_note(conn, noted, "note").unwrap();
        add_file_note(conn, both, "note").unwrap();

        let marks = list_file_marks(conn, source).unwrap();
        assert_eq!(marks.len(), 3, "the untouched file must be absent");

        let by_path = |p: &str| marks.iter().find(|m| m.path.as_deref() == Some(p)).unwrap();
        assert_eq!(by_path("/tagged.txt").tags.len(), 1);
        assert_eq!(by_path("/tagged.txt").note_count, 0);
        assert_eq!(by_path("/noted.txt").tags.len(), 0);
        assert_eq!(by_path("/noted.txt").note_count, 1);
        assert_eq!(by_path("/both.txt").tags.len(), 2);
        assert_eq!(by_path("/both.txt").note_count, 1);
    }

    /// The volume-sized sparse `$BadClus:$Bad` is neither counted nor listed
    /// for a treatment (it made a 1.8 TB volume's hashing weigh 3.2 TB); the
    /// count agrees with the list, and uses the partial index.
    #[test]
    fn a_treatment_leaves_the_bad_cluster_stream_alone() {
        let (_dir, case, source) = case_with_source("T");
        let big = |path: &str, size: i64| NewFile {
            size_bytes: Some(size),
            ..file(path)
        };
        upsert_files(
            case.connection(),
            source,
            None,
            &[big("/a.txt", 10), big("/$BadClus/:$Bad", 1 << 40)],
        )
        .unwrap();
        let listed = list_files_for_treatment(&in_hand(case.connection()), source, false).unwrap();
        assert_eq!(listed.iter().map(|f| f.size).sum::<u64>(), 10);
        assert_eq!(
            treatable_sources(&in_hand(case.connection())).unwrap(),
            vec![(source, listed.len() as u64)]
        );
        let plan: String = case
            .connection()
            .query_row(
                "EXPLAIN QUERY PLAN SELECT source_id, COUNT(*) FROM file_ref
                 WHERE is_dir = 0 AND is_virtual = 0 AND deleted_on IS NULL
                   AND address IS NOT NULL GROUP BY source_id",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("idx_file_ref_treatable"), "{plan}");
    }
}
