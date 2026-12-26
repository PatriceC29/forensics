//! Case management (cahier des charges §6) — the on-disk, SQLite-backed
//! container that owns a case's sources, hosts, traitement results, tags,
//! and journal (see `schema.rs` for the full DDL and the rationale behind
//! each table group).
//!
//! Structurally separate from [`crate::datasource::DataSource`]: a case
//! never implements `DataSource` and is never registered with
//! `SourceProviderRegistry`. It's the container that *owns* zero-or-more
//! open `DataSource`s plus their metadata, not a source of bytes itself.
//!
//! "Enregistrer"/"Fermer sans enregistrer" (§6.3) are modeled as one
//! long-lived SQLite transaction spanning the whole editing session:
//! `create`/`open` issue `BEGIN`, `save` commits and immediately starts a
//! fresh one (so saving mid-session doesn't end it), and `close` either
//! commits or rolls back everything since the last save.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::Connection;
use thiserror::Error;

pub mod artifact_query;
pub mod battery;
pub mod carving;
pub mod certificates;
pub mod compact;
pub mod file_hashes;
pub mod file_refs;
pub mod file_thumbnails;
pub mod file_types;
pub mod fulltext;
pub mod hash_matches;
pub mod hosts;
pub mod item_tags;
pub mod journal;
pub(crate) mod like;
pub mod mail;
pub mod mail_query;
pub mod messenger;
pub mod parts;
pub mod perceptual;
pub mod raw_search;
pub mod relocation;
pub mod reset;
pub mod schema;
pub mod secrets;
pub mod source_hashes;
pub mod source_unlocks;
pub mod sources;
pub mod tags;
pub mod text_search;
pub mod thumbnail_origins;
pub mod timeline;
pub mod ui_state;

/// What the status bar counts that takes reading whole tables: the files of
/// the sources, the documents of the content index (files, mail,
/// artefacts), the sources the index lacks something of.
#[derive(Debug, Clone)]
pub struct CommittedFigures {
    pub files: i64,
    pub documents: u64,
    pub stale: Vec<fulltext::Stale>,
}

/// [`CommittedFigures`] of the case file as last saved, read through a
/// connection of its own -- never the case's, so the case is not held while
/// the tables are counted (a cold case on a slow disk: 90 s, every command
/// waiting; 2026-12-14). What is not saved yet is not counted: the caller
/// reads the case itself then ([`Case::has_unsaved_changes`]).
pub fn committed_figures(case_file: &Path) -> Result<CommittedFigures, CaseError> {
    let conn = Connection::open_with_flags(case_file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let counts = fulltext::counts(&conn, None)?;
    Ok(CommittedFigures {
        files: file_refs::count_files(&conn)?,
        documents: counts.files + counts.mail + counts.artifacts + counts.messengers,
        stale: fulltext::stale(&conn)?,
    })
}

/// The schema version a case file carries and the one this build writes --
/// `(found, current)`. A read-only peek: nothing is opened for writing,
/// nothing is migrated, so the window can tell the user an update is coming
/// before `Case::open` makes it (it commits at once and cannot be undone).
pub fn schema_versions(file_path: &Path) -> Result<(i64, i64), CaseError> {
    let conn = Connection::open_with_flags(file_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let found: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    Ok((found, schema::SCHEMA_VERSION))
}
pub mod usage_periods;
pub mod windows_artifacts;

/// Applied to every connection this module opens (`conn`, `journal_conn`,
/// each to its own file — see `Case`'s own doc comment for why they're
/// separate files rather than two connections to one). rusqlite sets no
/// busy timeout by default; this covers genuine brief contention (another
/// process, or one of this app's own short-lived connections like a
/// migration step, momentarily holding a file's writer lock) so the loser
/// only has to wait a moment instead of failing immediately.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The case connection's page cache, in KiB (SQLite's default: 2 MiB). The
/// session is one long transaction: what no longer fits is spilled to the WAL,
/// and every page written again is written there again. Measured 2026-12-14
/// on a 17 GB case, 25 batches of 1000 messages into the content index: WAL
/// 0.26 -> 0.03 GiB, 23 -> 13 s; a batch under Windows took up to 9 minutes.
const CASE_CACHE_KIB: i64 = 256 * 1024;

/// What the WAL is cut back to once applied to the case. Without it the
/// file kept its largest size: 59 GB after a run of 138 million artefacts.
const WAL_SIZE_LIMIT: i64 = 64 * 1024 * 1024;

/// The connection to a case, whose planner has no statistics (`ANALYZE`): it
/// takes every table for a large one, and a query's plan never changes with
/// what the case holds nor with a save. A query that has a choice of indexes
/// names its own (`INDEXED BY`, `CROSS JOIN`).
///
/// Those of 2026-12-21 to 25 are dropped, not brought up to date: a table
/// they say is empty -- it was when they were made, or they were made wrong --
/// is read whole for each row looked up in it, and one query holds the case
/// for hours.
fn connect(file_path: &Path) -> Result<Connection, CaseError> {
    let conn = Connection::open(file_path)?;
    // Of a case only: another base, chosen by mistake, is left as it is.
    if !conn.table_exists(None, "case_info")? || !conn.table_exists(None, "sqlite_stat1")? {
        return Ok(conn);
    }
    conn.execute_batch("DROP TABLE sqlite_stat1; DROP TABLE IF EXISTS sqlite_stat4")?;
    // The planner keeps what it has read of them until the connection ends.
    drop(conn);
    Ok(Connection::open(file_path)?)
}

/// The case connection's settings, at create and open.
fn tune(conn: &Connection) -> Result<(), CaseError> {
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "cache_size", -CASE_CACHE_KIB)?;
    conn.pragma_update(None, "journal_size_limit", WAL_SIZE_LIMIT)?;
    // A COMMIT would copy the whole WAL into the case, whoever waits for it:
    // `apply_wal` does, beside it.
    conn.pragma_update(None, "wal_autocheckpoint", 0)?;
    Ok(())
}

/// `Case::open`'s own retry count/backoff for a lock traced live
/// (2026-08-25) to `backupd`/`backupd-helper` (Time Machine) actively
/// running during every reproduction: a local snapshot briefly stalls
/// filesystem access below SQLite's own locking, invisible to both `lsof`
/// and an external `BEGIN IMMEDIATE` probe loop (neither ever caught
/// another process actually holding the file). Exponential backoff
/// starting at 100ms across seven attempts (~6.3s worst case) comfortably
/// outlasts a snapshot pause without making a genuinely different failure
/// feel stuck for long. Matches `AppState::with_case_retrying`'s own
/// backoff (src-tauri) for every other case-write command.
const OPEN_RETRY_ATTEMPTS: u32 = 7;
const OPEN_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(100);

/// Whether `err` is SQLite reporting the file busy/locked (as opposed to,
/// say, corruption or a schema mismatch) — the only class `Case::open`'s
/// retry loop and the frontend's "Réessayer"/"Forcer le déverrouillage"
/// recovery apply to. Public so `open_case` (src-tauri) can tag a
/// still-locked failure distinguishably for the UI instead of the
/// frontend pattern-matching SQLite's own English wording.
pub fn is_locked(err: &CaseError) -> bool {
    matches!(
        err,
        CaseError::Sqlite(rusqlite::Error::SqliteFailure(e, _))
            if matches!(e.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

/// `SQLITE_BUSY_SNAPSHOT` (extended code 517, under the same basic
/// `SQLITE_BUSY` class `is_locked` already matches) — a different failure
/// from ordinary lock contention: `conn`'s deferred transaction pinned a
/// read snapshot at its first statement, and some other connection to the
/// same file committed writes after that but before `conn`'s own first
/// write, leaving `conn` unable to become the writer without seeing changes
/// it never read. Traced live (2026-08-25) to `journal_conn` sharing
/// `conn`'s file under the pre-split (schema v3) layout — since fixed by
/// giving the journal its own file entirely (see `Case`'s doc comment), so
/// this shouldn't fire from that cause anymore; kept as defense in depth
/// for any other connection someone points at the case file directly (e.g.
/// an external `sqlite3` client during debugging). Retrying the same write
/// against this error never succeeds no matter how long the wait — it
/// fails again in microseconds every time, since the stale snapshot never
/// refreshes on its own. Only `refresh_snapshot` (a fresh `BEGIN`) fixes
/// it. Public so `with_case_retrying` (src-tauri) can special-case this
/// recovery.
pub fn is_busy_snapshot(err: &CaseError) -> bool {
    matches!(
        err,
        CaseError::Sqlite(rusqlite::Error::SqliteFailure(e, _)) if e.extended_code == 517
    )
}

#[derive(Debug, Error)]
pub enum CaseError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid case reference: {0}")]
    InvalidReference(String),
    #[error("a case already exists at {}", .0.display())]
    AlreadyExists(PathBuf),
    #[error("case schema version {found} is newer than this app supports ({supported})")]
    SchemaTooNew { found: i64, supported: i64 },
    #[error("case schema version {found} is older than this app writes ({supported}) and there is no migration path yet")]
    SchemaTooOld { found: i64, supported: i64 },
    #[error("more than {0} rows of one kind: not drawn")]
    TooManyRows(usize),
}

/// `<reference>.sqlite`'s journal lives alongside it, in its own file --
/// `<reference>.journal.sqlite`. See `Case`'s own doc comment for why: a
/// second connection to the *same* file as `conn` (the original layout,
/// through schema version 3) meant `conn`'s long-lived transaction could
/// starve every journal write for the rest of a session the moment it
/// became the WAL's writer, silently, since `record()`'s caller only ever
/// logs the failure and moves on.
fn journal_file_path(file_path: &Path) -> PathBuf {
    let mut name = file_path.file_stem().unwrap_or_default().to_os_string();
    name.push(".journal.sqlite");
    file_path.with_file_name(name)
}

/// `path` with `suffix` appended (`-wal`, `-shm`, or nothing).
fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// `force_unlock`'s refusal: a lock error (`is_locked`).
fn still_in_use(path: &Path) -> CaseError {
    CaseError::Sqlite(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
        Some(format!(
            "{} is still in use by another program; close it first",
            path.display()
        )),
    ))
}

/// SQLite found the file or its WAL damaged.
fn is_damaged(err: &CaseError) -> bool {
    matches!(
        err,
        CaseError::Sqlite(rusqlite::Error::SqliteFailure(e, _))
            if matches!(e.code, rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
    )
}

/// Asks SQLite to apply `path`'s WAL to it and empty it: `Ok(false)` when a
/// connection elsewhere still prevents it. A file that doesn't exist (no
/// journal yet) has nothing to apply.
fn checkpoint(path: &Path) -> Result<bool, CaseError> {
    if !path.exists() {
        return Ok(true);
    }
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    Ok(busy == 0)
}

/// Copies what the case's WAL holds into its file, from a connection of its
/// own: the slow part of a save (4 GiB of it: 13 s on one machine, 25 s on
/// another), during which the case is read and written as usual
/// ([`Case::save`] does it in place). What is committed meanwhile is left for
/// the next save.
pub fn apply_wal(path: &Path) -> Result<(), CaseError> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))?;
    Ok(())
}

#[derive(Debug)]
pub struct Case {
    conn: Connection,
    /// Dedicated connection to its own file (`journal_file_path`), separate
    /// from `conn`'s file entirely — always autocommit, never touched by
    /// `conn`'s BEGIN/COMMIT/ROLLBACK, so an entry is never lost to "Fermer
    /// sans enregistrer". Deliberately a different *file*, not just a
    /// different connection to the same one: two connections sharing a WAL
    /// file are still one writer at a time, and `conn` holding that lock
    /// for a whole editing session used to starve this one the moment it
    /// became the writer (see `journal_file_path`'s doc comment) — a
    /// separate file has no such lock in common with `conn` at all. See
    /// `journal` module doc for more.
    journal_conn: Connection,
    file_path: PathBuf,
    reference: String,
    /// The case's own display timezone (§6.6, IANA zone name), cached like
    /// `reference` -- safe to cache rather than re-query because nothing in
    /// this pass ever changes it after `create`/`open` (no "edit case
    /// settings" surface yet, only per-source overrides, which live on
    /// `source` rows instead).
    display_timezone: Option<String>,
    /// The content index's words (`<case>.words`), committed with the case.
    words: std::sync::Arc<fulltext::words::Words>,
    /// `conn`'s change count when the case was last committed (opened,
    /// saved): a different count, there is something not saved.
    saved_changes: u64,
}

impl Drop for Case {
    fn drop(&mut self) {
        fulltext::unregister(&self.conn, &self.words);
    }
}

impl Case {
    /// Creates a new case named `reference` at
    /// `<cases_root>/<reference>/<reference>.sqlite`. Fails if that
    /// directory already exists — creating a case never silently reuses or
    /// overwrites one (§6.3).
    pub fn create(
        cases_root: &Path,
        reference: &str,
        fields: &BTreeMap<String, String>,
        display_timezone: Option<&str>,
    ) -> Result<Case, CaseError> {
        validate_reference(reference)?;
        let dir = cases_root.join(reference);
        if dir.exists() {
            return Err(CaseError::AlreadyExists(dir));
        }
        fs::create_dir_all(&dir)?;
        let file_path = dir.join(format!("{reference}.sqlite"));

        let mut conn = Connection::open(&file_path)?;
        tune(&conn)?;
        schema::apply(&conn)?;

        let now = crate::dates::now();
        {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO case_info (id, reference, display_timezone, created_on, app_version) VALUES (1, ?1, ?2, ?3, ?4)",
                rusqlite::params![reference, display_timezone, now, env!("CARGO_PKG_VERSION")],
            )?;
            for (name, value) in fields {
                tx.execute(
                    "INSERT INTO case_field (name, value) VALUES (?1, ?2)",
                    rusqlite::params![name, value],
                )?;
            }
            tx.commit()?;
        }
        let journal_conn = Connection::open(journal_file_path(&file_path))?;
        journal_conn.busy_timeout(BUSY_TIMEOUT)?;
        schema::ensure_journal_schema(&journal_conn)?;
        let words = fulltext::register(&conn, &file_path)?;
        conn.execute_batch("BEGIN")?;
        let saved_changes = conn.total_changes();

        Ok(Case {
            conn,
            journal_conn,
            file_path,
            reference: reference.to_string(),
            display_timezone: display_timezone.map(String::from),
            words,
            saved_changes,
        })
    }

    /// Opens an existing case file, refusing a schema newer than this app
    /// understands. Observed in practice (2026-08-25): a `SQLITE_BUSY`/
    /// `SQLITE_LOCKED` on open clears on its own within a fraction of a
    /// second (no other process still held the file each time it was
    /// checked immediately after) — `BUSY_TIMEOUT` alone doesn't help here
    /// since these come from an early read (`PRAGMA user_version`, the
    /// `case_info` row) before any lock-aware statement has a chance to
    /// wait, so this retries the whole open a few times, silently, before
    /// giving up. `open_case` (src-tauri) surfaces a still-locked failure
    /// to the UI as a distinguishable error so it can offer a manual retry
    /// (and, as a last resort, `force_unlock`).
    pub fn open(file_path: &Path) -> Result<Case, CaseError> {
        let mut last_err = None;
        let mut delay = OPEN_RETRY_INITIAL_DELAY;
        for attempt in 0..OPEN_RETRY_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(delay);
                delay *= 2;
            }
            match Self::try_open(file_path) {
                Ok(case) => return Ok(case),
                Err(e) if is_locked(&e) => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_err.expect("loop only exits via return once OPEN_RETRY_ATTEMPTS > 0"))
    }

    fn try_open(file_path: &Path) -> Result<Case, CaseError> {
        let conn = connect(file_path)?;
        tune(&conn)?;
        let journal_conn = Connection::open(journal_file_path(file_path))?;
        journal_conn.busy_timeout(BUSY_TIMEOUT)?;
        schema::ensure_journal_schema(&journal_conn)?;
        // Still in autocommit mode here (no BEGIN yet) -- a pre-split (v3)
        // file's migration below commits on its own, permanently, rather
        // than becoming part of `conn`'s rollback-able session transaction.
        schema::check_version_and_migrate(&conn, &journal_conn)?;
        let (reference, display_timezone): (String, Option<String>) = conn.query_row(
            "SELECT reference, display_timezone FROM case_info WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let words = fulltext::register(&conn, file_path)?;
        conn.execute_batch("BEGIN")?;
        let saved_changes = conn.total_changes();
        Ok(Case {
            conn,
            journal_conn,
            file_path: file_path.to_path_buf(),
            reference,
            display_timezone,
            words,
            saved_changes,
        })
    }

    /// Last-resort manual recovery for a case that still won't open after
    /// `open`'s own retries. The `-wal` file holds transactions already
    /// committed ("Enregistrer" commits into it) that SQLite has not yet
    /// copied into the case file: deleting it loses them, even with no other
    /// connection left. So, for the case and then its journal:
    /// 1. SQLite itself is asked to apply the WAL (`wal_checkpoint(TRUNCATE)`),
    ///    which loses nothing: when it can, the case opens with everything
    ///    that was committed;
    /// 2. refused because another connection is still using the file: an
    ///    error, nothing touched (that connection's work would be lost) --
    ///    the user closes the other instance first;
    /// 3. only the sidecars of a file SQLite reports damaged
    ///    (`SQLITE_CORRUPT`/`NOTADB`) are removed -- copied first, before
    ///    SQLite opened anything, with the case's files, into a new folder
    ///    beside it; any other failure (disk full, I/O, rights) is returned
    ///    as is -- it says nothing about the WAL.
    ///
    /// Returns the folder of that copy when one was made. A deliberate,
    /// explicit user action, never automatic.
    pub fn force_unlock(file_path: &Path) -> Result<Option<PathBuf>, CaseError> {
        // Copied before SQLite opens anything: opening a file can already
        // reset a WAL it finds unusable. Kept only if something is removed.
        let copy = Self::back_up_files(file_path, &["-wal", "-shm"])?;
        let discard = |e: CaseError| {
            let _ = fs::remove_dir_all(&copy);
            e
        };
        let mut removed = false;
        for target in [file_path.to_path_buf(), journal_file_path(file_path)] {
            match checkpoint(&target) {
                Ok(true) => {}
                Ok(false) => return Err(discard(still_in_use(&target))),
                Err(e) if is_locked(&e) => return Err(discard(still_in_use(&target))),
                Err(e) if is_damaged(&e) => {
                    // SQLite may have reset them already: the copy is kept
                    // either way.
                    removed = true;
                    for suffix in ["-wal", "-shm"] {
                        match fs::remove_file(sidecar(&target, suffix)) {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(CaseError::Io(e)),
                        }
                    }
                }
                Err(e) => return Err(discard(e)),
            }
        }
        if !removed {
            let _ = fs::remove_dir_all(&copy);
            return Ok(None);
        }
        // With the case files themselves, the copy is the case as it was.
        Self::copy_files(file_path, &copy, &[""])?;
        Ok(Some(copy))
    }

    /// A new folder beside the case, `<case>-deverrouillage-<date>[-n]`
    /// (never one that already exists), with the case's and its journal's
    /// files ending in `suffixes` that exist.
    fn back_up_files(file_path: &Path, suffixes: &[&str]) -> Result<PathBuf, CaseError> {
        let stem = file_path.file_stem().unwrap_or_default().to_string_lossy();
        let stamp = crate::dates::file_stamp();
        let mut n = 1;
        let dir = loop {
            let name = if n == 1 {
                format!("{stem}-deverrouillage-{stamp}")
            } else {
                format!("{stem}-deverrouillage-{stamp}-{n}")
            };
            let dir = file_path.with_file_name(name);
            match fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
                Err(e) => return Err(CaseError::Io(e)),
            }
        };
        if let Err(e) = Self::copy_files(file_path, &dir, suffixes) {
            let _ = fs::remove_dir_all(&dir);
            return Err(e);
        }
        Ok(dir)
    }

    fn copy_files(file_path: &Path, dir: &Path, suffixes: &[&str]) -> Result<(), CaseError> {
        for target in [file_path.to_path_buf(), journal_file_path(file_path)] {
            for suffix in suffixes {
                let from = sidecar(&target, suffix);
                let Some(name) = from.file_name() else {
                    continue;
                };
                match fs::copy(&from, dir.join(name)) {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    // Windows: another instance's locks keep its `-shm` from being
                    // read (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION).
                    Err(e) if cfg!(windows) && matches!(e.raw_os_error(), Some(32 | 33)) => {
                        return Err(still_in_use(&target));
                    }
                    Err(e) => return Err(CaseError::Io(e)),
                }
            }
        }
        Ok(())
    }

    /// Commits everything since the last save/open, then starts a fresh
    /// transaction so the editing session continues -- and has the case's
    /// file take it all, in place. An open case that others wait for goes
    /// through the three steps itself, the second without holding it.
    pub fn save(&mut self) -> Result<(), CaseError> {
        self.commit()?;
        if let Err(e) = apply_wal(&self.file_path) {
            tracing::debug!("WAL not applied after a save: {e}");
        }
        self.cut_wal()
    }

    /// The first step of a save, and all its safety: what was written is
    /// committed, in the WAL. Short, but for the words written since they
    /// were last committed (`words`, [`fulltext::words::Words::refresh`]).
    pub fn commit(&mut self) -> Result<(), CaseError> {
        fulltext::commit_with_case(&self.conn, &self.words)?;
        self.conn.execute_batch("COMMIT; BEGIN")?;
        self.saved_changes = self.conn.total_changes();
        Ok(())
    }

    /// The last step, once [`apply_wal`] is done: the WAL cut to nothing --
    /// its size then says what was written since this save (`wal_bytes`).
    /// Not when something was written meanwhile: it is not saved yet, and may
    /// never be ("Fermer sans enregistrer"). Nor waited for when someone reads
    /// the case.
    pub fn cut_wal(&mut self) -> Result<(), CaseError> {
        if self.has_unsaved_changes() {
            return Ok(());
        }
        self.conn.execute_batch("COMMIT")?;
        let _ = self.conn.busy_timeout(Duration::ZERO);
        let cut = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        let _ = self.conn.busy_timeout(BUSY_TIMEOUT);
        if let Err(e) = cut {
            tracing::debug!("WAL not cut after a save: {e}");
        }
        self.conn.execute_batch("BEGIN")?;
        Ok(())
    }

    /// The content index's words, to commit them before [`Case::commit`] and
    /// without the case: what is left for it is then nothing much.
    pub fn words(&self) -> std::sync::Arc<fulltext::words::Words> {
        self.words.clone()
    }

    /// Whether the case holds changes not saved yet: what a reading of the
    /// file by another connection ([`committed_figures`]) would not see.
    pub fn has_unsaved_changes(&self) -> bool {
        self.conn.total_changes() != self.saved_changes
    }

    /// Ends the editing session: commits (`save = true`) or discards
    /// everything since the last save (`save = false` — §6.3's "fermer sans
    /// enregistrer").
    pub fn close(self, save: bool) -> Result<(), CaseError> {
        if save {
            fulltext::commit_with_case(&self.conn, &self.words)?;
            self.conn.execute_batch("COMMIT")?;
        } else {
            self.conn.execute_batch("ROLLBACK")?;
            self.words.rollback()?;
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.file_path
    }

    /// The size of the case's WAL: what was written since the last save is
    /// in it, and every read goes through it.
    pub fn wal_bytes(&self) -> u64 {
        let mut wal = self.file_path.as_os_str().to_owned();
        wal.push("-wal");
        fs::metadata(wal).map_or(0, |m| m.len())
    }

    pub fn reference(&self) -> &str {
        &self.reference
    }

    /// The case's own display timezone (§6.6), if set. `None` means no
    /// explicit zone has been chosen for this case -- callers fall back to
    /// whatever the display layer does by default (currently the web
    /// engine's own timezone, until one is configured somewhere).
    pub fn display_timezone(&self) -> Option<&str> {
        self.display_timezone.as_deref()
    }

    /// The seam the sibling `case::*` modules (`hosts`, `sources`, `tags`,
    /// ... — added in later Phase 3 steps) build on: each of their
    /// functions is a free function taking `&Connection` rather than a
    /// method on `Case`.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Recovery for `is_busy_snapshot` — see its doc comment for why this is
    /// only ever needed (and only ever safe) before `conn`'s first write of
    /// the session: nothing from this session is uncommitted on `conn` yet,
    /// so rolling back loses nothing, and the fresh `BEGIN` re-pins `conn`'s
    /// snapshot at the current WAL tip instead of the stale one.
    pub fn refresh_snapshot(&self) -> Result<(), CaseError> {
        self.conn.execute_batch("ROLLBACK; BEGIN;")?;
        Ok(())
    }

    /// Records a journal entry (§21) — commits immediately via
    /// `journal_conn`, so it survives even "Fermer sans enregistrer".
    pub fn record_journal_entry(
        &self,
        level: &str,
        event: &str,
        fields_json: &str,
    ) -> Result<(), CaseError> {
        journal::record(
            &self.journal_conn,
            &journal::NewEntry {
                level,
                event,
                fields: fields_json,
            },
        )
    }

    /// Every journal entry recorded in this case, newest first.
    pub fn journal_entries(&self) -> Result<Vec<journal::JournalRow>, CaseError> {
        journal::list(&self.journal_conn)
    }
}

fn validate_reference(reference: &str) -> Result<(), CaseError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.contains(['/', '\\']) {
        return Err(CaseError::InvalidReference(reference.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three steps of a save, something written between the first and the
    /// last: it is neither saved nor lost, and the WAL waits for the next one.
    #[test]
    fn what_is_written_during_a_save_is_not_saved_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut case = Case::create(dir.path(), "STEPS", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        let add = |case: &Case, name: &str| {
            let sql = "INSERT INTO case_field (name, value) VALUES (?1, 'x')";
            case.connection().execute(sql, [name]).unwrap();
        };
        // What another connection sees: what is saved.
        let saved = || -> i64 {
            Connection::open(&path)
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM case_field WHERE name LIKE 'zz_%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        case.save().unwrap();
        add(&case, "zz_1");
        case.commit().unwrap();
        assert!(!case.has_unsaved_changes());
        // Someone goes on working while the WAL is applied.
        add(&case, "zz_2");
        apply_wal(&path).unwrap();
        case.cut_wal().unwrap();
        assert!(case.has_unsaved_changes());
        assert!(case.wal_bytes() > 0);
        assert_eq!(saved(), 1);
        case.save().unwrap();
        assert_eq!((saved(), case.wal_bytes()), (2, 0));
        // "Fermer sans enregistrer" after such a save drops only the rest.
        add(&case, "zz_3");
        case.close(false).unwrap();
        assert_eq!(saved(), 2);
    }

    /// A commit applies nothing of the WAL (`apply_wal` does): it held the
    /// case for seconds.
    #[test]
    fn a_commit_does_not_apply_the_wal() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TUNED", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.close(true).unwrap();
        let case = Case::open(&path).unwrap();
        let auto: i64 = case
            .connection()
            .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
            .unwrap();
        assert_eq!(auto, 0);
    }

    #[test]
    fn is_locked_recognizes_busy_and_locked_but_not_other_sqlite_errors() {
        let busy = CaseError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            None,
        ));
        assert!(is_locked(&busy));

        let locked = CaseError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
            None,
        ));
        assert!(is_locked(&locked));

        let corrupt = CaseError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            None,
        ));
        assert!(!is_locked(&corrupt));
        assert!(!is_locked(&CaseError::InvalidReference("x".into())));
    }

    #[test]
    fn force_unlock_copies_the_case_aside_and_it_still_opens() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-FORCE-UNLOCK", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.close(true).unwrap();

        // A real case always has -wal/-shm sidecars right after a write
        // (WAL mode) -- writing a fresh one here keeps the test independent
        // of exactly when SQLite happens to have flushed them away.
        let wal = {
            let mut p = path.as_os_str().to_owned();
            p.push("-wal");
            std::path::PathBuf::from(p)
        };
        let shm = {
            let mut p = path.as_os_str().to_owned();
            p.push("-shm");
            std::path::PathBuf::from(p)
        };
        std::fs::write(&wal, b"not a real wal file, just needs to exist").unwrap();
        std::fs::write(&shm, b"same here").unwrap();
        assert!(wal.exists());
        assert!(shm.exists());

        // SQLite makes nothing of that WAL and loses nothing: no copy needed.
        assert_eq!(Case::force_unlock(&path).unwrap(), None);
        Case::open(&path).unwrap().close(false).unwrap();
        // Force-unlocking a case with no sidecars at all is not an error.
        assert_eq!(Case::force_unlock(&path).unwrap(), None);
    }

    /// Only a file SQLite reports damaged has its sidecars removed, and only
    /// after every file of the case is copied aside (Codex's review of the
    /// audit fixes: any failure used to remove a valid WAL).
    #[test]
    fn force_unlock_removes_sidecars_only_of_a_damaged_file_and_copies_them_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("BROKEN.sqlite");
        std::fs::write(&path, vec![0x5au8; 4096]).unwrap();
        std::fs::write(sidecar(&path, "-wal"), b"whatever was there").unwrap();
        let backup = Case::force_unlock(&path).unwrap().expect("a copy");
        assert!(!sidecar(&path, "-wal").exists());
        assert_eq!(
            std::fs::read(backup.join("BROKEN.sqlite-wal")).unwrap(),
            b"whatever was there"
        );
        assert!(backup.join("BROKEN.sqlite").exists());
    }

    /// The SQLite linked in carries the fix of the "WAL-reset" bug (3.51.3,
    /// sqlite.org/wal.html#the_wal_reset_bug; audit 2026-10-30, A13).
    #[test]
    fn the_linked_sqlite_has_the_wal_reset_fix() {
        let version: String = Connection::open_in_memory()
            .unwrap()
            .query_row("SELECT sqlite_version()", [], |r| r.get(0))
            .unwrap();
        let parts: Vec<u32> = version.split('.').map(|p| p.parse().unwrap()).collect();
        assert!(parts >= vec![3, 51, 3], "SQLite {version}");
    }

    /// A save is a commit into the WAL: the case's files as a crash leaves
    /// them (copied while it is open) still hold it after a forced unlock --
    /// it used to delete the WAL and that save with it (audit 2026-10-30, A07).
    /// A save lets SQLite apply the WAL and write it again from its start: what a
    /// long treatment that saves as it goes counts on (held in one transaction,
    /// a 72-hour indexing left a 40 GB WAL).
    #[test]
    fn a_save_lets_the_wal_be_reused() {
        let dir = tempfile::tempdir().unwrap();
        let mut case = Case::create(dir.path(), "WAL", &BTreeMap::new(), None).unwrap();
        let wal = dir.path().join("WAL").join("WAL.sqlite-wal");
        let write = |case: &Case, n: usize| {
            let blob = vec![7u8; 4096];
            for i in 0..n {
                case.connection()
                    .execute(
                        "INSERT INTO case_field (name, value) VALUES (?1, ?2)",
                        rusqlite::params![format!("f{i}-{}", rand_tag()), blob.clone()],
                    )
                    .unwrap();
            }
        };
        fn rand_tag() -> u128 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        }
        for _ in 0..6 {
            write(&case, 2000);
            case.save().unwrap();
            // Applied and cut: its size says what was written since the save.
            assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
        }
        // Not under someone reading the case: the save is made all the same, at
        // once, and the next one catches up.
        let reader = Connection::open(case.path()).unwrap();
        reader
            .execute_batch("BEGIN; SELECT COUNT(*) FROM case_field;")
            .unwrap();
        write(&case, 10);
        let t = std::time::Instant::now();
        case.save().unwrap();
        assert!(t.elapsed() < BUSY_TIMEOUT);
        assert!(case.wal_bytes() > 0);
        drop(reader);
        case.save().unwrap();
        assert_eq!(case.wal_bytes(), 0);
    }

    #[test]
    fn force_unlock_keeps_what_was_saved_in_the_wal() {
        let dir = tempfile::tempdir().unwrap();
        let mut case = Case::create(dir.path(), "SAVED", &BTreeMap::new(), None).unwrap();
        // Someone reading the case: what is saved stays in the WAL.
        let reader = Connection::open(case.path()).unwrap();
        reader
            .execute_batch("BEGIN; SELECT COUNT(*) FROM case_field;")
            .unwrap();
        let conn = case.connection();
        conn.execute(
            "INSERT INTO case_field (name, value) VALUES ('saved', 'yes')",
            [],
        )
        .unwrap();
        case.save().unwrap();

        let crashed = tempfile::tempdir().unwrap();
        for entry in std::fs::read_dir(dir.path().join("SAVED")).unwrap() {
            let entry = entry.unwrap();
            // The content index's folder: not what this is about.
            if entry.path().is_dir() {
                continue;
            }
            std::fs::copy(entry.path(), crashed.path().join(entry.file_name())).unwrap();
        }
        let path = crashed.path().join("SAVED.sqlite");
        assert!(std::fs::metadata(sidecar(&path, "-wal")).unwrap().len() > 0);
        drop(reader);

        // The case still open and writing: SQLite can't apply the WAL under
        // it, and nothing is removed (its session's work would go with it).
        case.connection()
            .execute(
                "INSERT INTO case_field (name, value) VALUES ('open', 'yes')",
                [],
            )
            .unwrap();
        let err = Case::force_unlock(case.path()).unwrap_err();
        assert!(is_locked(&err), "{err}");
        assert!(sidecar(case.path(), "-wal").exists());
        case.close(false).unwrap();

        Case::force_unlock(&path).unwrap();
        let reopened = Case::open(&path).unwrap();
        let value: String = reopened
            .connection()
            .query_row(
                "SELECT value FROM case_field WHERE name = 'saved'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(value, "yes");
        reopened.close(false).unwrap();
    }

    #[test]
    fn create_applies_schema_and_sets_version() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-001", &BTreeMap::new(), None).unwrap();

        let version: i64 = case
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);

        let table_count: i64 = case
            .connection()
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='case_info'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(table_count, 1);
        case.close(false).unwrap();
    }

    #[test]
    fn journal_entry_survives_close_without_saving() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-JOURNAL", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.record_journal_entry("INFO", "source_opened", r#"{"source_id":1}"#)
            .unwrap();
        // Also touch the regular (rollback-able) transaction, to prove the
        // journal entry survives independently of it, not just because
        // nothing else happened to roll back.
        case.connection()
            .execute(
                "INSERT INTO case_field (name, value) VALUES ('scratch', 'x')",
                [],
            )
            .unwrap();
        case.close(false).unwrap();

        let reopened = Case::open(&path).unwrap();
        let entries = reopened.journal_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, "source_opened");
        let scratch_count: i64 = reopened
            .connection()
            .query_row(
                "SELECT count(*) FROM case_field WHERE name = 'scratch'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            scratch_count, 0,
            "the unrelated edit should still roll back"
        );
        reopened.close(false).unwrap();
    }

    #[test]
    fn the_saved_figures_are_counted_apart_and_what_is_unsaved_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let mut case = Case::create(dir.path(), "FIGURES", &BTreeMap::new(), None).unwrap();
        assert!(!case.has_unsaved_changes());
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC").unwrap();
        let source = sources::add_source(
            conn,
            &sources::NewSource {
                host_id: host,
                display_name: "a.E01",
                backend_kind: "e01_image",
                origin_path: Some("/tmp/x"),
                ..Default::default()
            },
        )
        .unwrap();
        let add = |conn: &Connection, address: &str| {
            conn.execute(
                "INSERT INTO file_ref (source_id, address, name_kept, path) VALUES (?1, ?2, 'f', '/f')",
                rusqlite::params![source, address],
            )
            .unwrap();
        };
        add(conn, "a:1");
        assert!(case.has_unsaved_changes());
        case.save().unwrap();
        assert!(!case.has_unsaved_changes());
        // Unsaved: not what another connection reads.
        add(case.connection(), "a:2");
        assert!(case.has_unsaved_changes());
        let figures = committed_figures(case.path()).unwrap();
        assert_eq!(figures.files, 1);
        case.save().unwrap();
        assert_eq!(committed_figures(case.path()).unwrap().files, 2);
    }

    #[test]
    fn the_kept_counts_follow_every_write_and_a_migration_fills_them() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "COUNTS", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC").unwrap();
        let source = sources::add_source(
            conn,
            &sources::NewSource {
                host_id: host,
                display_name: "a.E01",
                backend_kind: "e01_image",
                ..Default::default()
            },
        )
        .unwrap();
        let run = |sql: &str| {
            conn.execute_batch(&sql.replace("?S", &source.to_string()))
                .unwrap()
        };
        let files = || file_refs::count_files(conn).unwrap();
        run(
            "INSERT INTO file_ref (source_id, address, path, is_dir) VALUES
               (?S, 'a', '/a', 0), (?S, 'b', '/b', 0), (?S, 'd', '/d', 1)",
        );
        assert_eq!(files(), 2);
        // The inventory's upsert turning a file into a folder, and back.
        run(
            "INSERT INTO file_ref (source_id, address, path, is_dir) VALUES (?S, 'b', '/b', 1)
             ON CONFLICT(source_id, address) DO UPDATE SET is_dir = excluded.is_dir",
        );
        assert_eq!(files(), 1);
        run("UPDATE file_ref SET is_dir = 0 WHERE address = 'd'");
        assert_eq!(files(), 2);
        run("DELETE FROM file_ref WHERE address = 'a'");
        assert_eq!(files(), 1);

        run(
            "INSERT INTO fulltext_doc (source_id, kind, file_id, created_on) VALUES
               (?S, 'file', 1, 'x'), (?S, 'file', 2, 'x'), (?S, 'mail', 0, 'x')",
        );
        let docs = || fulltext::counts(conn, Some(source)).unwrap();
        assert_eq!((docs().files, docs().mail), (2, 1));
        run("UPDATE fulltext_doc SET kind = 'mail' WHERE file_id = 2");
        run("DELETE FROM fulltext_doc WHERE file_id = 1");
        assert_eq!((docs().files, docs().mail), (0, 2));

        run(
            r#"INSERT INTO windows_artifact (source_id, kind, data, created_on) VALUES
               (?S, 'browsers.history', '{"web_browser":"Firefox"}', 'x'),
               (?S, 'browsers.history', '{"web_browser":"Firefox"}', 'x'),
               (?S, 'browsers.history', '{"web_browser":"Edge"}', 'x'),
               (?S, 'prefetch', '{}', 'x')"#,
        );
        run(r#"UPDATE windows_artifact SET deleted_on = 'now'
               WHERE id = (SELECT MIN(id) FROM windows_artifact)"#);
        run(r#"DELETE FROM windows_artifact WHERE data = '{"web_browser":"Edge"}'"#);
        let browsers = windows_artifacts::browser_counts(conn).unwrap();
        assert_eq!(
            browsers,
            [(
                source,
                "Firefox".to_string(),
                "browsers.history".to_string(),
                1
            )]
        );

        // A case of v64 gets them from its rows.
        let kept: Vec<(String, i64, String, String, i64)> = {
            let mut stmt = conn
                .prepare("SELECT * FROM row_count WHERE n <> 0 ORDER BY 1, 2, 3, 4")
                .unwrap();
            stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };
        run("DROP TABLE row_count; PRAGMA user_version = 64;");
        let path = case.path().to_path_buf();
        case.close(true).unwrap();
        let reopened = Case::open(&path).unwrap();
        let mut stmt = reopened
            .connection()
            .prepare("SELECT * FROM row_count WHERE n <> 0 ORDER BY 1, 2, 3, 4")
            .unwrap();
        let filled: Vec<(String, i64, String, String, i64)> = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(filled, kept);
    }

    #[test]
    fn a_created_or_opened_case_gets_its_large_page_cache() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "CACHE", &BTreeMap::new(), None).unwrap();
        let cache = |c: &Case| -> i64 {
            c.connection()
                .query_row("PRAGMA cache_size", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(cache(&case), -CASE_CACHE_KIB);
        let path = case.path().to_path_buf();
        case.close(true).unwrap();
        let reopened = Case::open(&path).unwrap();
        assert_eq!(cache(&reopened), -CASE_CACHE_KIB);
        let limit: i64 = reopened
            .connection()
            .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(limit, WAL_SIZE_LIMIT);
    }

    /// A query's plan is the same whatever the case holds and whenever it was
    /// saved: no statistics are made, and those an earlier version left are
    /// dropped at opening. Those written on 24 and 25 December said every table
    /// was empty: each digest stored read the whole table, and what a
    /// comparison asks first, every file for each digest, held the case for
    /// hours -- no window, no tree, no journal.
    #[test]
    fn a_case_has_no_statistics_and_drops_those_it_was_given() {
        const STORE: &str = "DELETE FROM file_hash WHERE file_id = 1 AND algorithm = 'MD5'";
        const COMPARE: &str = "SELECT COUNT(DISTINCT h.file_id) FROM file_hash h
             JOIN file_ref f ON f.id = h.file_id WHERE f.deleted_on IS NULL";
        // How many tables `sql` reads from end to end.
        let scans = |conn: &Connection, sql: &str| -> usize {
            conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .filter(|step| step.as_ref().unwrap().starts_with("SCAN"))
                .count()
        };
        let stats = |conn: &Connection| conn.table_exists(None, "sqlite_stat1").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut case = Case::create(dir.path(), "STATS", &BTreeMap::new(), None).unwrap();
        let host = hosts::create_host(case.connection(), "PC").unwrap();
        let source = sources::add_source(
            case.connection(),
            &sources::NewSource {
                host_id: host,
                display_name: "d.E01",
                backend_kind: "e01_image",
                ..Default::default()
            },
        )
        .unwrap();
        let file = file_refs::NewFile {
            address: "fat:1".into(),
            ..Default::default()
        };
        let ids = file_refs::upsert_files(case.connection(), source, None, &[file]).unwrap();
        file_hashes::store_hash(case.connection(), ids[0], "MD5", "00").unwrap();
        case.save().unwrap();
        assert!(!stats(case.connection()));
        let path = case.path().to_path_buf();
        case.close(true).unwrap();

        let earlier = || {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "ANALYZE;
                 UPDATE sqlite_stat1 SET stat = '0' || substr(stat, instr(stat, ' '))",
            )
            .unwrap();
        };
        earlier();
        let conn = Connection::open(&path).unwrap();
        assert!(stats(&conn));
        assert_eq!((scans(&conn, STORE), scans(&conn, COMPARE)), (1, 2));
        drop(conn);

        let case = Case::open(&path).unwrap();
        assert!(!stats(case.connection()));
        assert!(!case.has_unsaved_changes());
        let conn = case.connection();
        assert_eq!((scans(conn, STORE), scans(conn, COMPARE)), (0, 1));
        case.close(true).unwrap();
        assert!(!stats(&Connection::open(&path).unwrap()));

        let other = Connection::open(dir.path().join("other.sqlite")).unwrap();
        other
            .execute_batch("CREATE TABLE t (a UNIQUE); INSERT INTO t VALUES (1); ANALYZE")
            .unwrap();
        assert!(Case::open(&dir.path().join("other.sqlite")).is_err());
        assert!(stats(&other), "a base that is no case is left as it is");
    }

    /// `journal_conn`'s own file can still see brief contention -- from an
    /// external tool pointed at it directly, say -- and `BUSY_TIMEOUT`
    /// should let a journal write wait that out rather than fail instantly.
    /// (This used to simulate `conn` itself as the brief writer, back when
    /// `journal_conn` shared `conn`'s file; now that the journal has its
    /// own file entirely -- see `Case`'s doc comment -- `conn` can't
    /// contend with it at all, so the writer here is a generic external
    /// connection to the journal file instead.)
    #[test]
    fn journal_write_waits_out_a_brief_concurrent_writer_instead_of_failing_instantly() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-BUSY-TIMEOUT", &BTreeMap::new(), None).unwrap();
        let path = journal_file_path(case.path());

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let barrier2 = barrier.clone();
        let holder = std::thread::spawn(move || {
            let mut conn = rusqlite::Connection::open(&path).unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO journal_entry (logged_on, level, event, fields) \
                 VALUES ('2026-01-01T00:00:00Z', 'INFO', 'other_writer', '{}')",
                [],
            )
            .unwrap();
            barrier2.wait();
            std::thread::sleep(Duration::from_millis(300));
            tx.commit().unwrap();
        });

        barrier.wait();
        case.record_journal_entry("INFO", "test_event", "{}")
            .unwrap();
        holder.join().unwrap();

        assert_eq!(case.journal_entries().unwrap().len(), 2);
    }

    /// Regression test for the bug this file's own history records (see
    /// `Case`'s doc comment): before the journal got its own file, `conn`
    /// holding the WAL writer lock for a whole session made every later
    /// `journal_conn` write fail, silently, for the rest of that session.
    /// Giving the journal its own file removes the shared lock entirely, so
    /// a journal write here must keep succeeding long after `conn` has
    /// written (and never committed) something of its own.
    #[test]
    fn journal_conn_still_works_after_conn_holds_the_writer_lock() {
        let dir = tempfile::tempdir().unwrap();
        let case =
            Case::create(dir.path(), "TEST-JOURNAL-NO-STARVE", &BTreeMap::new(), None).unwrap();

        // conn's own first write this session -- grabs its file's WAL
        // writer lock and (by design) never releases it until `save`.
        case.connection()
            .execute(
                "INSERT INTO case_field (name, value) VALUES ('scratch', 'x')",
                [],
            )
            .unwrap();

        case.record_journal_entry("INFO", "test_event", "{}")
            .expect(
                "journal_conn's own file has no lock in common with conn's, so this must succeed",
            );
        assert_eq!(case.journal_entries().unwrap().len(), 1);

        case.close(false).unwrap();
    }

    /// Proves `is_busy_snapshot`/`refresh_snapshot` still work as defense in
    /// depth for a genuinely stale `conn` snapshot -- simulated here with a
    /// second, independent connection to `conn`'s own file (standing in for,
    /// say, an external tool) rather than `journal_conn`, since the journal
    /// no longer shares a file with `conn` at all (see `Case`'s doc
    /// comment).
    #[test]
    fn refresh_snapshot_recovers_a_conn_left_stale_by_an_intervening_external_write() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-SNAPSHOT-STALE", &BTreeMap::new(), None).unwrap();

        // Pin conn's read snapshot (mirrors a dedup lookup before any add).
        let _: i64 = case
            .connection()
            .query_row("SELECT count(*) FROM case_field", [], |row| row.get(0))
            .unwrap();

        // A second connection to the same file commits after conn's
        // snapshot was pinned, but before conn's own first write.
        {
            let other = rusqlite::Connection::open(case.path()).unwrap();
            other
                .execute(
                    "INSERT INTO case_field (name, value) VALUES ('other', 'y')",
                    [],
                )
                .unwrap();
        }

        let stale_write = case.connection().execute(
            "INSERT INTO case_field (name, value) VALUES ('scratch', 'x')",
            [],
        );
        assert!(
            stale_write.is_err(),
            "conn's snapshot should be stale here, reproducing the traced bug"
        );

        case.refresh_snapshot().unwrap();
        case.connection()
            .execute(
                "INSERT INTO case_field (name, value) VALUES ('scratch', 'x')",
                [],
            )
            .expect("the write should succeed once conn's snapshot is refreshed");

        case.close(false).unwrap();
    }

    #[test]
    fn close_without_saving_discards_changes_since_open() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-002", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .execute(
                "INSERT INTO case_field (name, value) VALUES ('scratch', 'x')",
                [],
            )
            .unwrap();
        case.close(false).unwrap();

        let reopened = Case::open(&path).unwrap();
        let count: i64 = reopened
            .connection()
            .query_row(
                "SELECT count(*) FROM case_field WHERE name = 'scratch'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        reopened.close(false).unwrap();
    }

    #[test]
    fn close_with_saving_persists_changes() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-003", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .execute(
                "INSERT INTO case_field (name, value) VALUES ('scratch', 'x')",
                [],
            )
            .unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let value: String = reopened
            .connection()
            .query_row(
                "SELECT value FROM case_field WHERE name = 'scratch'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(value, "x");
        reopened.close(false).unwrap();
    }

    #[test]
    fn the_results_computed_from_compressed_ntfs_files_are_dropped_once() {
        use crate::case::file_refs::{upsert_files, NewFile};
        use crate::case::sources::{add_source, NewSource};
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "NTFS-LZ", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let source = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        let file = |address: &str, is_dir: bool, attributes: &str| NewFile {
            address: address.into(),
            name: address.into(),
            path: format!("/{address}"),
            is_dir,
            attributes: Some(attributes.into()),
            ..Default::default()
        };
        let ids = upsert_files(
            conn,
            source,
            None,
            &[
                file("ntfs:10-1", false, "archive, compressed"),
                file("ntfs:10-1!zip:1", false, "archive"),
                file("ntfs:11-1", false, "archive"),
                file("ntfs:12-1", true, "directory, compressed"),
                file("hfs:9", false, "compressed"),
            ],
        )
        .unwrap();
        for id in &ids {
            conn.execute(
                "INSERT INTO file_hash (file_id, algorithm, digest, computed_on) VALUES (?1, 'md5', 'x', 'now')",
                [id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO file_type (file_id, label, category, status, computed_on) VALUES (?1, 'l', 'c', 's', 'now')",
                [id],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO fulltext_run (source_id, kind, through, indexed_on) VALUES (?1, 'file', 5, 'now')",
            [source],
        )
        .unwrap();
        // The field a case that has not been looked at yet lacks.
        conn.execute(
            "DELETE FROM case_field WHERE name = 'ntfs_compressed_results_dropped'",
            [],
        )
        .unwrap();
        assert_eq!(
            schema::drop_results_of_compressed_ntfs_files(conn).unwrap(),
            2
        );
        let left: Vec<i64> = conn
            .prepare("SELECT file_id FROM file_hash ORDER BY file_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        // The compressed file and its archive entry lost theirs; a plain file, a
        // folder and a non-NTFS file kept them.
        assert_eq!(left, [ids[2], ids[3], ids[4]]);
        let types: i64 = conn
            .query_row("SELECT COUNT(*) FROM file_type", [], |r| r.get(0))
            .unwrap();
        assert_eq!(types, 3);
        let runs: i64 = conn
            .query_row("SELECT COUNT(*) FROM fulltext_run", [], |r| r.get(0))
            .unwrap();
        assert_eq!(runs, 0, "the content index of the source is reported stale");
        // Once: the second call, with results made since, leaves them alone.
        assert_eq!(
            schema::drop_results_of_compressed_ntfs_files(conn).unwrap(),
            0
        );
    }

    /// The files of a phone's ZIP an earlier build inventoried, with the ZIP's own dates, are listed again, and
    /// what the Timeline has of them is out of date; no other volume is.
    #[test]
    fn a_phones_zip_inventoried_with_the_zips_dates_is_listed_again() {
        use crate::case::file_refs::{
            finish_inventory, inventory_finished, start_inventory, upsert_files, NewFile,
        };
        use crate::case::sources::{add_source, NewSource};
        let dir = tempfile::tempdir().unwrap();
        let mut case = Case::create(dir.path(), "TEST-ZIP-DATES", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "phone").unwrap();
        let sources = [
            ("zip:d:filesystem1", false),
            ("zip:d:filesystem2/mobile", false),
            ("zip:d:Dump", false),
            ("zip:d:holidays", false),
            ("zip:d:filesystem1", true),
        ]
        .map(|(folder, by_this_reader)| {
            let source = add_source(
                conn,
                &NewSource {
                    host_id: host,
                    display_name: folder,
                    backend_kind: "local_file",
                    origin_path: Some(&format!("/tmp/{folder}{by_this_reader}.zip")),
                    ..Default::default()
                },
            )
            .unwrap();
            let file = NewFile {
                address: folder.into(),
                name: folder.into(),
                path: format!("/{folder}"),
                is_dir: true,
                ..Default::default()
            };
            upsert_files(conn, source, None, &[file]).unwrap();
            start_inventory(conn, source).unwrap();
            finish_inventory(conn, source, 1).unwrap();
            if !by_this_reader {
                // An earlier build only writes when it ended, be it after this reader's run.
                conn.execute(
                    "UPDATE volume_inventory SET finished_on = '2027-01-01T10:00:00+00:00'
                     WHERE source_id = ?1",
                    [source],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO timeline_source (source_id, family, stamp) VALUES (?1, 'file', 'x')",
                [source],
            )
            .unwrap();
            source
        });
        case.save().unwrap();
        case.close(true).unwrap();
        let case = Case::open(&path).unwrap();
        let conn = case.connection();
        let finished = sources.map(|id| inventory_finished(conn, id).unwrap());
        assert_eq!(finished, [false, false, false, true, true]);
        let up_to_date = sources.map(|id| {
            conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM timeline_source WHERE source_id = ?1)",
                [id],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
        });
        assert_eq!(up_to_date, finished);
    }

    /// `FORENSICS_CASE_COPY`: a COPY of a real case (`<name>.sqlite` and its
    /// journal): what opening it drops of the results computed from compressed
    /// NTFS files.
    #[test]
    #[ignore]
    fn real_case_copy_drops_the_stale_results() {
        let Ok(path) = std::env::var("FORENSICS_CASE_COPY") else {
            return;
        };
        let path = std::path::PathBuf::from(path);
        let count = |case: &Case, sql: &str| -> i64 {
            case.connection().query_row(sql, [], |r| r.get(0)).unwrap()
        };
        let case = Case::open(&path).unwrap();
        let compressed = count(
            &case,
            "SELECT COUNT(*) FROM file_ref WHERE address LIKE 'ntfs:%' AND is_dir = 0 AND attributes LIKE '%compressed%'",
        );
        let hashes = count(&case, "SELECT COUNT(*) FROM file_hash");
        let field: String = case
            .connection()
            .query_row(
                "SELECT value FROM case_field WHERE name = 'ntfs_compressed_results_dropped'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        println!(
            "compressed NTFS files {compressed}, files affected {field}, digests left {hashes}"
        );
    }

    #[test]
    fn open_refuses_a_schema_from_the_future() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-004", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .pragma_update(None, "user_version", schema::SCHEMA_VERSION + 1)
            .unwrap();
        case.close(true).unwrap();

        let err = Case::open(&path).unwrap_err();
        assert!(matches!(err, CaseError::SchemaTooNew { .. }));
    }

    #[test]
    fn open_refuses_a_schema_older_than_supported() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-004B", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        // Versions 3 to `SCHEMA_VERSION - 1` each have a migration step
        // (journal split, source tags, ui_state, file table, source dates),
        // so this reaches back to one with no path at all.
        case.connection()
            .pragma_update(None, "user_version", 2)
            .unwrap();
        case.close(true).unwrap();

        let err = Case::open(&path).unwrap_err();
        assert!(matches!(err, CaseError::SchemaTooOld { .. }));
    }

    /// Reproduces opening a real pre-split (schema v3) case file: main file
    /// has `journal_entry` (with data) inline, no separate journal file
    /// exists yet. `Case::open` should migrate it in place -- move the rows
    /// to a new journal file, drop the table from the main file, bump the
    /// version -- rather than refusing the file or losing the history.
    #[test]
    fn migration_upgrades_a_pre_journal_split_file_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.close(true).unwrap();

        // Roll the file back to exactly what a pre-split (v3) case looked
        // like: journal_entry living in the main file, no journal file.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE journal_entry (
                   id        INTEGER PRIMARY KEY,
                   logged_on TEXT NOT NULL,
                   level     TEXT NOT NULL,
                   event     TEXT NOT NULL,
                   source_id INTEGER,
                   run_id    INTEGER,
                   fields    TEXT NOT NULL
                 );
                 INSERT INTO journal_entry (logged_on, level, event, fields)
                   VALUES ('2026-01-01T00:00:00Z', 'INFO', 'legacy_event', '{}');
                 ALTER TABLE source DROP COLUMN created_on;
                 ALTER TABLE source DROP COLUMN modified_on;
                 ALTER TABLE source DROP COLUMN accessed_on;",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 3).unwrap();
        }
        // `Case::create` above already made a (empty) journal file, same as
        // any post-split case would have -- remove it so this genuinely
        // reproduces a pre-split file, which never had one.
        let journal_path = journal_file_path(&path);
        for suffix in ["", "-wal", "-shm"] {
            let mut sidecar = journal_path.as_os_str().to_owned();
            sidecar.push(suffix);
            let _ = fs::remove_file(&sidecar);
        }
        assert!(!journal_path.exists());

        let reopened = Case::open(&path).unwrap();

        let version: i64 = reopened
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);

        let old_table_count: i64 = reopened
            .connection()
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='journal_entry'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            old_table_count, 0,
            "the main file should no longer have journal_entry"
        );

        let entries = reopened.journal_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, "legacy_event");

        reopened.close(false).unwrap();
    }

    /// The same upgrade stopped after the rows reached the journal file but
    /// before the old table was dropped: run again, it does not copy them a
    /// second time.
    #[test]
    fn a_journal_split_run_again_copies_nothing_twice() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-2", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.close(true).unwrap();
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE journal_entry (
                   id INTEGER PRIMARY KEY, logged_on TEXT NOT NULL, level TEXT NOT NULL,
                   event TEXT NOT NULL, source_id INTEGER, run_id INTEGER, fields TEXT NOT NULL);
                 INSERT INTO journal_entry (logged_on, level, event, fields)
                   VALUES ('2026-01-01T00:00:00Z', 'INFO', 'legacy_event', '{}');
                 ALTER TABLE source DROP COLUMN created_on;
                 ALTER TABLE source DROP COLUMN modified_on;
                 ALTER TABLE source DROP COLUMN accessed_on;",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 3).unwrap();
            // What the first, interrupted run had already copied.
            let journal = rusqlite::Connection::open(journal_file_path(&path)).unwrap();
            journal
                .execute(
                    "INSERT INTO journal_entry (logged_on, level, event, fields)
                     VALUES ('2026-01-01T00:00:00Z', 'INFO', 'legacy_event', '{}')",
                    [],
                )
                .unwrap();
        }
        let reopened = Case::open(&path).unwrap();
        let legacy = reopened
            .journal_entries()
            .unwrap()
            .into_iter()
            .filter(|e| e.event == "legacy_event")
            .count();
        assert_eq!(legacy, 1);
        reopened.close(false).unwrap();
    }

    /// A v4 case file (journal already split, but no `source_tag` /
    /// `source_note` yet) should gain those two tables in place on open and
    /// come out at `SCHEMA_VERSION`, without losing anything.
    #[test]
    fn migration_adds_source_tag_tables_to_a_v4_file() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V4", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .execute_batch(
                "DROP TABLE source_tag; DROP TABLE source_note;
                 ALTER TABLE source DROP COLUMN created_on;
                 ALTER TABLE source DROP COLUMN modified_on;
                 ALTER TABLE source DROP COLUMN accessed_on;",
            )
            .unwrap();
        case.connection()
            .pragma_update(None, "user_version", 4)
            .unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();

        let version: i64 = reopened
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);

        let table_count: i64 = reopened
            .connection()
            .query_row(
                "SELECT count(*) FROM sqlite_master
                 WHERE type = 'table' AND name IN ('source_tag', 'source_note')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(table_count, 2);

        reopened.close(false).unwrap();
    }

    /// A v11 file with tags in the old orange/amber (and one custom colour):
    /// the two old palette values follow the palette, nothing else moves.
    #[test]
    fn migration_recolors_the_old_orange_and_amber_tags() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V11", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .execute_batch(
                "INSERT INTO tag (name, color) VALUES
                   ('a', '#bc4c00'), ('b', '#9a6700'), ('c', '#0969da'), ('d', NULL);",
            )
            .unwrap();
        case.connection()
            .pragma_update(None, "user_version", 11)
            .unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let colors: Vec<Option<String>> = ["a", "b", "c", "d"]
            .iter()
            .map(|name| {
                reopened
                    .connection()
                    .query_row("SELECT color FROM tag WHERE name = ?1", [name], |r| {
                        r.get(0)
                    })
                    .unwrap()
            })
            .collect();
        assert_eq!(
            colors,
            [
                Some("#ff7a00".to_string()),
                Some("#ffc800".to_string()),
                Some("#0969da".to_string()),
                None
            ]
        );
        let version: i64 = reopened
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
        reopened.close(false).unwrap();
    }

    /// A v15 file (no `source` lookup indexes): the v16 step adds them.
    #[test]
    fn migration_adds_the_source_lookup_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V15", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .execute_batch(
                "DROP INDEX idx_source_origin; DROP TABLE file_hash; PRAGMA user_version = 15;",
            )
            .unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        // ...and, one step later (v17), the per-file digest table.
        let has_file_hash: bool = reopened
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'file_hash')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(has_file_hash);
        let has_index: bool = reopened
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master
                   WHERE type = 'index' AND name = 'idx_source_origin')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(has_index);
        let version: i64 = reopened
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
        reopened.close(false).unwrap();
    }

    /// A v14 file (`file_type` exists, but shipped without an index on its
    /// own `file_id` -- caught live on a real, large case: the
    /// identification treatment's per-file `UPDATE ... WHERE file_id = ?`
    /// had no way to find that row but a full table scan, one full scan
    /// more expensive per call as the table grew). The dedicated v15 step
    /// must add it without needing the table rebuilt.
    #[test]
    fn migration_adds_the_missing_file_type_index() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V14", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .pragma_update(None, "user_version", 14)
            .unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let has_index: bool = reopened
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master
                   WHERE type = 'index' AND name = 'idx_file_type_file')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(has_index);
        let version: i64 = reopened
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
        reopened.close(false).unwrap();
    }

    /// A v40 file (before the perceptual hashes) gets their tables and the
    /// match columns, and keeps the matches it had.
    #[test]
    fn migration_adds_the_perceptual_tables_to_a_v40_file() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V40", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        let conn = case.connection();
        conn.execute_batch(
            "DROP TABLE file_perceptual;
             DROP TABLE file_perceptual_state;
             ALTER TABLE file_hash_match DROP COLUMN distance;
             ALTER TABLE file_hash_match DROP COLUMN orientation;",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 40).unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        for table in ["file_perceptual", "file_perceptual_state"] {
            let has: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                    [table],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(has, "{table}");
        }
        let columns: i64 = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('file_hash_match')
                 WHERE name IN ('distance', 'orientation')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(columns, 2);
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
        reopened.close(false).unwrap();
    }

    /// A v46 file (before the instant messages in the content index) has the
    /// three tables that name a kind of document refused `messenger`: they
    /// are rebuilt to accept it, with the rows they held.
    /// A v60 file whose `case_secret` was rebuilt once already: SQLite keeps
    /// its name quoted (`CREATE TABLE "case_secret"`), and v61's rebuild,
    /// which looked for `CREATE TABLE case_secret`, made a second table of
    /// that name and failed (2026-12-14). It widens it now,
    /// the secret kept.
    #[test]
    fn migration_widens_a_secret_table_whose_name_sqlite_quotes() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "QUOTED", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        let conn = case.connection();
        conn.execute_batch(
            "CREATE TABLE case_secret_old (
               id          INTEGER PRIMARY KEY,
               kind        TEXT NOT NULL CHECK (kind IN ('password', 'recovery_key', 'bek')),
               label       TEXT NOT NULL,
               secret_data BLOB NOT NULL,
               created_on  TEXT NOT NULL,
               deleted_on  TEXT
             );
             INSERT INTO case_secret_old (kind, label, secret_data, created_on)
               VALUES ('password', 'kept', x'00', 'now');
             DROP TABLE case_secret;
             ALTER TABLE case_secret_old RENAME TO case_secret;",
        )
        .unwrap();
        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name = 'case_secret'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sql.starts_with("CREATE TABLE \"case_secret\""), "{sql}");
        conn.pragma_update(None, "user_version", 60).unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        let kept: String = conn
            .query_row("SELECT label FROM case_secret", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, "kept");
        conn.execute(
            "INSERT INTO case_secret (kind, label, secret_data, created_on)
             VALUES ('keyfile', 'k', x'00', 'now')",
            [],
        )
        .unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
        reopened.close(false).unwrap();
    }

    #[test]
    fn migration_lets_the_index_hold_instant_messages_in_a_v46_file() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V46", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let source = crate::case::sources::add_source(
            conn,
            &crate::case::sources::NewSource {
                host_id: host,
                display_name: "a.E01",
                backend_kind: "e01_image",
                origin_path: Some("/tmp/x"),
                ..Default::default()
            },
        )
        .unwrap();
        for table in ["text_search_hit", "fulltext_doc", "fulltext_run"] {
            let sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute_batch(&format!(
                "DROP TABLE {table}; {}",
                sql.replace(", 'messenger'", "")
            ))
            .unwrap();
        }
        let refused = conn.execute(
            "INSERT INTO fulltext_run (source_id, kind, through, indexed_on) VALUES (?1, 'messenger', 1, 'now')",
            [source],
        );
        assert!(refused.is_err());
        conn.execute(
            "INSERT INTO fulltext_doc (id, source_id, kind, ref, title, created_on)
             VALUES (7, ?1, 'artifact', 'r', 'kept', 'now')",
            [source],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO fulltext_run (source_id, kind, through, indexed_on) VALUES (?1, 'mail', 3, 'now')",
            [source],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 46).unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        // v63 then leaves the FTS5 index: its documents and what the runs
        // covered go, to be indexed again (into Tantivy).
        let left: i64 = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM fulltext_doc) + (SELECT COUNT(*) FROM fulltext_run)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
        crate::case::fulltext::record_run(conn, source, crate::case::fulltext::Kind::Messenger, 5)
            .unwrap();
        conn.execute(
            "INSERT INTO fulltext_doc (source_id, kind, ref, title, created_on)
             VALUES (?1, 'messenger', '1', 'new', 'now')",
            [source],
        )
        .unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
        reopened.close(false).unwrap();
    }

    /// A genuine v6 file: `file_ref` keyed on `(source_id, path)`, with a
    /// tagged row. v7 rebuilds it as the file table without losing the
    /// row, its id or its tag; the address stays unknown (NULL) until the
    /// volume's inventory re-attaches it.
    #[test]
    fn migration_rebuilds_file_ref_as_the_file_table_keeping_ids_and_marks() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V6", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC-A").unwrap();
        let source = sources::add_source(
            conn,
            &sources::NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "raw_image",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        conn.execute_batch(&format!(
            "DROP TABLE file_ref; DROP TABLE volume_inventory;
             CREATE TABLE file_ref (
               id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL REFERENCES source(id),
               path TEXT, fs_node_id INTEGER, size_bytes INTEGER, deleted_on TEXT,
               UNIQUE (source_id, path));
             INSERT INTO file_ref (id, source_id, path, fs_node_id, size_bytes)
               VALUES (42, {source}, '/DIR/report.pdf', 7, 1024);
             INSERT INTO tag (id, name) VALUES (1, 'Important');
             INSERT INTO file_tag (tag_id, file_id, tagged_on) VALUES (1, 42, 'x');
             ALTER TABLE source DROP COLUMN created_on;
             ALTER TABLE source DROP COLUMN modified_on;
             ALTER TABLE source DROP COLUMN accessed_on;"
        ))
        .unwrap();
        conn.pragma_update(None, "user_version", 6).unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
        let (name, path_col, address, size): (String, String, Option<String>, i64) = conn
            .query_row(
                "SELECT name, path, address, size_bytes FROM file_ref WHERE id = 42",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            (name.as_str(), path_col.as_str(), address, size),
            ("report.pdf", "/DIR/report.pdf", None, 1024)
        );
        assert_eq!(file_refs::list_file_tags(conn, 42).unwrap().len(), 1);
        assert!(!file_refs::inventory_finished(conn, source).unwrap());
        // The children's `REFERENCES file_ref(id)` still name the rebuilt
        // table, and nothing dangles.
        let file_tag_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name = 'file_tag'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            file_tag_sql.contains("REFERENCES file_ref(id)"),
            "{file_tag_sql}"
        );
        let dangling: i64 = conn
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(dangling, 0);
        reopened.close(false).unwrap();
    }

    /// A genuine v7 file: `source` has no `created_on`/`modified_on`/
    /// `accessed_on` yet. The migration is purely additive -- an existing
    /// row survives untouched (its dates simply `NULL`, never captured
    /// before this version existed), and the columns exist afterwards.
    #[test]
    fn migration_adds_source_date_columns_to_a_v7_file() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V7", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC-A").unwrap();
        let source = sources::add_source(
            conn,
            &sources::NewSource {
                host_id: host,
                display_name: "notes.txt",
                backend_kind: "local_file",
                origin_path: Some("/tmp/notes.txt"),
                ..Default::default()
            },
        )
        .unwrap();
        conn.execute_batch(
            "ALTER TABLE source DROP COLUMN created_on;
             ALTER TABLE source DROP COLUMN modified_on;
             ALTER TABLE source DROP COLUMN accessed_on;",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 7).unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);

        let (created, modified, accessed): (Option<i64>, Option<i64>, Option<i64>) = conn
            .query_row(
                "SELECT created_on, modified_on, accessed_on FROM source WHERE id = ?1",
                [source],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((created, modified, accessed), (None, None, None));
        reopened.close(false).unwrap();
    }

    #[test]
    fn create_refuses_an_existing_case_directory() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-005", &BTreeMap::new(), None).unwrap();
        case.close(true).unwrap();

        let err = Case::create(dir.path(), "TEST-005", &BTreeMap::new(), None).unwrap_err();
        assert!(matches!(err, CaseError::AlreadyExists(_)));
    }

    #[test]
    fn display_timezone_is_stored_at_create_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(
            dir.path(),
            "TEST-TZ",
            &BTreeMap::new(),
            Some("Europe/Paris"),
        )
        .unwrap();
        assert_eq!(case.display_timezone(), Some("Europe/Paris"));
        let path = case.path().to_path_buf();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        assert_eq!(reopened.display_timezone(), Some("Europe/Paris"));
        reopened.close(false).unwrap();
    }

    #[test]
    fn display_timezone_is_none_when_not_set() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-TZ-NONE", &BTreeMap::new(), None).unwrap();
        assert_eq!(case.display_timezone(), None);
        case.close(false).unwrap();
    }

    #[test]
    fn create_stores_case_fields() {
        let dir = tempfile::tempdir().unwrap();
        let mut fields = BTreeMap::new();
        fields.insert("analyste".to_string(), "J. Dupont".to_string());
        let case = Case::create(dir.path(), "TEST-006", &fields, None).unwrap();

        let value: String = case
            .connection()
            .query_row(
                "SELECT value FROM case_field WHERE name = 'analyste'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(value, "J. Dupont");
        case.close(false).unwrap();
    }

    #[test]
    fn create_rejects_invalid_reference() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Case::create(dir.path(), "", &BTreeMap::new(), None),
            Err(CaseError::InvalidReference(_))
        ));
        assert!(matches!(
            Case::create(dir.path(), "../escape", &BTreeMap::new(), None),
            Err(CaseError::InvalidReference(_))
        ));
    }

    /// A v47 file has no `att_key`: the migration adds it, and a message written
    /// afterwards keeps its attachment's key.
    #[test]
    fn migration_adds_the_attachment_key_to_a_v47_file() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V47", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .execute_batch("ALTER TABLE messenger_message DROP COLUMN att_key;")
            .unwrap();
        case.connection()
            .pragma_update(None, "user_version", 47)
            .unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        let has: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('messenger_message') WHERE name = 'att_key'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has, 1);
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
    }

    /// A case brought down to `version` by dropping `columns` of
    /// `messenger_message`, reopened: the migration puts them back.
    fn migration_restores(version: i64, columns: &[&str]) {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        for column in columns {
            case.connection()
                .execute_batch(&format!(
                    "ALTER TABLE messenger_message DROP COLUMN {column};"
                ))
                .unwrap();
        }
        case.connection()
            .pragma_update(None, "user_version", version)
            .unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        for column in columns {
            let has: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('messenger_message') WHERE name = ?1",
                    [column],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(has, 1, "{column}");
        }
        let now: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(now, schema::SCHEMA_VERSION);
    }

    /// A v52 file has no `messenger_picture`: the migration creates it.
    #[test]
    fn migration_adds_the_picture_table_to_a_v52_file() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V52", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        case.connection()
            .execute_batch("DROP TABLE messenger_picture;")
            .unwrap();
        case.connection()
            .pragma_update(None, "user_version", 52)
            .unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        let has: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'messenger_picture')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(has);
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
    }

    /// A v59 file kept the module's hint (`/name`) as the path of a deleted
    /// file or an orphan: each now takes its folder's, an orphan's below
    /// `/[orphans]`, never the root's.
    #[test]
    fn migration_files_unreachable_rows_under_their_folder() {
        use crate::case::file_refs::{upsert_files, NewFile};
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-MIGRATE-V59", &BTreeMap::new(), None).unwrap();
        let path = case.path().to_path_buf();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC").unwrap();
        let src = sources::add_source(
            conn,
            &sources::NewSource {
                host_id: host,
                display_name: "a.dd",
                backend_kind: "raw_image",
                ..Default::default()
            },
        )
        .unwrap();
        let at = |address: &str, name: &str, path: &str, is_dir: bool| NewFile {
            address: address.into(),
            name: name.into(),
            path: path.into(),
            is_dir,
            ..Default::default()
        };
        let up =
            |parent: Option<i64>, f: NewFile| upsert_files(conn, src, parent, &[f]).unwrap()[0];
        let root = up(None, at("r", "/", "/", true));
        let live = up(Some(root), at("u", "Users", "/Users", true));
        let gone = up(Some(live), at("g", "old.txt", "/old.txt", false));
        let top = up(Some(root), at("t", "top.txt", "/top.txt", false));
        let bucket = up(Some(root), at("o", "[orphans]", "/[orphans]", true));
        let odir = up(Some(bucket), at("d", "dir", "/dir", true));
        let deep = up(Some(odir), at("x", "x.txt", "/x.txt", false));
        let inode = up(Some(bucket), at("i", "y", "inode 12", false));
        conn.pragma_update(None, "user_version", 59).unwrap();
        case.close(true).unwrap();

        let reopened = Case::open(&path).unwrap();
        let conn = reopened.connection();
        let path_of = |id: i64| -> String {
            conn.query_row("SELECT path FROM file_ref WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap()
        };
        assert_eq!(path_of(gone), "/Users/old.txt");
        assert_eq!(path_of(top), "/top.txt");
        assert_eq!(path_of(odir), "/[orphans]/dir");
        assert_eq!(path_of(deep), "/[orphans]/dir/x.txt");
        assert_eq!(path_of(inode), "/[orphans]/y");
    }

    #[test]
    fn migration_adds_the_miniature_to_a_v53_file() {
        migration_restores(53, &["att_thumb_data"]);
    }

    #[test]
    fn migration_adds_forwarded_to_a_v51_file() {
        migration_restores(51, &["forwarded"]);
    }

    #[test]
    fn migration_adds_receipts_to_a_v50_file() {
        migration_restores(50, &["receipts", "forwarded"]);
    }

    #[test]
    fn migration_adds_edits_to_a_v49_file() {
        migration_restores(49, &["edits", "receipts", "forwarded"]);
    }

    #[test]
    fn migration_adds_quote_and_reactions_to_a_v48_file() {
        migration_restores(
            48,
            &["quote", "reactions", "edits", "receipts", "forwarded"],
        );
    }
}
