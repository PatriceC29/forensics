//! "Compacter le cas": the case file rewritten without its free pages, its
//! tables and indexes laid out in order, in pages of 16 KiB.
//!
//! SQLite never gives back what a deletion frees (`auto_vacuum` is off): a
//! re-run of a treatment, the content index dropped by v63, a source removed
//! left cases half empty (2.2 GB of 3.3 measured). The copy is made beside the
//! case (`VACUUM INTO`), checked (`integrity_check`), then put in its place by
//! a rename: until then the case is untouched, and an interrupted or failed
//! compaction leaves it as it was. Only on a closed case: `VACUUM` cannot run
//! inside the session's transaction, and the file is replaced -- so the case is
//! locked for this connection alone from start to rename: another instance that
//! has it open refuses the compaction, one that would open it is refused. (It
//! would go on writing into the replaced file: its saves, lost.)

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rusqlite::Connection;

use super::{is_locked, sidecar, still_in_use, CaseError, BUSY_TIMEOUT};

/// The pages of a compacted case (SQLite's default, kept until now: 4 KiB).
/// Fewer, larger reads for the long scans of a big table.
const PAGE_SIZE: i64 = 16 * 1024;

/// Compaction is proposed when free pages are at least this share of the
/// file...
const PROPOSE_SHARE: u64 = 4; // 1/4
/// ... and at least this many bytes: a small case is not worth the wait.
const PROPOSE_MIN_BYTES: u64 = 64 * 1024 * 1024;

/// What a compaction of a case would give, and what it needs.
#[derive(Debug, Clone)]
pub struct Room {
    pub file_bytes: u64,
    /// The pages nothing uses: what the compaction gives back.
    pub free_bytes: u64,
    /// About the size of the copy, made beside the case before it replaces it.
    pub needed_bytes: u64,
    /// Space left on the case's disk, when the system says.
    pub disk_free_bytes: Option<u64>,
}

impl Room {
    /// Whether to propose the compaction when the case opens.
    pub fn proposed(&self) -> bool {
        self.free_bytes >= PROPOSE_MIN_BYTES && self.free_bytes * PROPOSE_SHARE >= self.file_bytes
    }

    fn enough_disk(&self) -> bool {
        self.disk_free_bytes
            .is_none_or(|free| free >= self.needed_bytes)
    }
}

/// Where a compaction is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The case's WAL applied to it, before the copy reads it.
    Checkpoint,
    /// The copy written: `(written, expected)` bytes.
    Copy,
    /// The copy checked.
    Check,
}

#[derive(Debug, Clone)]
pub struct Compacted {
    pub before_bytes: u64,
    pub after_bytes: u64,
}

/// [`Room`] of the case file, read without opening it for writing.
pub fn room(case_file: &Path) -> Result<Room, CaseError> {
    let conn = Connection::open_with_flags(case_file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    room_of(&conn, case_file)
}

fn room_of(conn: &Connection, case_file: &Path) -> Result<Room, CaseError> {
    let pragma = |name: &str| -> Result<u64, CaseError> {
        let n: i64 = conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))?;
        Ok(n.max(0) as u64)
    };
    let (page, pages, free) = (
        pragma("page_size")?,
        pragma("page_count")?,
        pragma("freelist_count")?,
    );
    Ok(Room {
        file_bytes: fs::metadata(case_file)?.len(),
        free_bytes: free * page,
        needed_bytes: pages.saturating_sub(free) * page,
        disk_free_bytes: case_file.parent().and_then(disk_free),
    })
}

/// The copy's name while it is made: beside the case, on the same disk, so
/// the rename that puts it in place is atomic.
fn copy_path(case_file: &Path) -> PathBuf {
    sidecar(case_file, ".compacting")
}

fn remove_copy(copy: &Path) {
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let _ = fs::remove_file(sidecar(copy, suffix));
    }
}

/// Compacts the closed case `case_file`. `cancel` stops it (the case left as
/// it was, the copy removed); `progress` is told where it is, every half
/// second.
pub fn compact(
    case_file: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(Stage, u64, u64) + Sync),
) -> Result<Compacted, CaseError> {
    let copy = copy_path(case_file);
    // A copy left by a compaction the application did not finish: ours, and
    // never in use (the case is replaced only after the copy is complete).
    remove_copy(&copy);
    let result = compact_into(case_file, &copy, cancel, progress);
    if result.is_err() {
        remove_copy(&copy);
    }
    result
}

fn compact_into(
    case_file: &Path,
    copy: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(Stage, u64, u64) + Sync),
) -> Result<Compacted, CaseError> {
    let before_bytes = fs::metadata(case_file)?.len();
    let conn = Connection::open(case_file)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // Taken by the first read, kept until `conn` closes. A checkpoint alone does
    // not see an instance that has the case open and is idle.
    conn.pragma_update(Some("main"), "locking_mode", "EXCLUSIVE")?;
    progress(Stage::Checkpoint, 0, 0);
    // The WAL applied and emptied: it must not outlive the file it belongs
    // to (SQLite would apply it to the copy put in its place).
    let busy = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(CaseError::from);
    match busy {
        Ok(0) => {}
        Ok(_) => return Err(still_in_use(case_file)),
        Err(e) if is_locked(&e) => return Err(still_in_use(case_file)),
        Err(e) => return Err(e),
    }
    let room = room_of(&conn, case_file)?;
    if !room.enough_disk() {
        return Err(CaseError::Io(std::io::Error::other(format!(
            "not enough free space beside the case: {} bytes needed, {} free",
            room.needed_bytes,
            room.disk_free_bytes.unwrap_or(0)
        ))));
    }
    conn.pragma_update(None, "page_size", PAGE_SIZE)?;
    let target = copy.to_string_lossy().into_owned();
    watched(
        &conn,
        cancel,
        || {
            progress(
                Stage::Copy,
                fs::metadata(copy).map_or(0, |m| m.len()),
                room.needed_bytes,
            )
        },
        || conn.execute("VACUUM INTO ?1", [&target]).map(|_| ()),
    )?;

    let checked = Connection::open(copy)?;
    let verdict: String = watched(
        &checked,
        cancel,
        || progress(Stage::Check, 0, 0),
        || checked.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0)),
    )?;
    if verdict != "ok" {
        return Err(CaseError::Io(std::io::Error::other(format!(
            "the compacted copy failed its check ({verdict}); the case was left as it was"
        ))));
    }
    // `VACUUM INTO` writes a rollback-journal file; the case is in WAL.
    checked.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
    drop(checked);
    // `VACUUM INTO` does not sync what it writes. (Opened for writing: Windows
    // syncs no other file.)
    fs::OpenOptions::new().write(true).open(copy)?.sync_all()?;
    if cancel.load(Ordering::Relaxed) {
        return Err(cancelled());
    }
    replace(conn, copy, case_file)?;
    Ok(Compacted {
        before_bytes,
        after_bytes: fs::metadata(case_file)?.len(),
    })
}

/// `copy` put in the place of `case_file`, which `conn` holds locked.
#[cfg(unix)]
fn replace(conn: Connection, copy: &Path, case_file: &Path) -> Result<(), CaseError> {
    // Empty since the checkpoint.
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(sidecar(case_file, suffix));
    }
    fs::rename(copy, case_file)?;
    // The replaced file stays locked for as long as an instance that opened it
    // before the rename may still be waiting for it (`BUSY_TIMEOUT`): it gives
    // up, and opens the new one when it tries again.
    std::thread::spawn(move || {
        std::thread::sleep(BUSY_TIMEOUT + Duration::from_secs(1));
        drop(conn);
    });
    Ok(())
}

/// `copy` put in the place of `case_file`, which `conn` holds locked. An open
/// file cannot be replaced: the lock is let go just before, and an instance that
/// opens the case at that very moment makes the rename fail, nothing changed.
#[cfg(windows)]
fn replace(conn: Connection, copy: &Path, case_file: &Path) -> Result<(), CaseError> {
    // Closing removes the case's WAL, empty since the checkpoint.
    conn.close().map_err(|(_, e)| e)?;
    fs::rename(copy, case_file).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => still_in_use(case_file),
        _ => CaseError::Io(e),
    })
}

fn cancelled() -> CaseError {
    CaseError::Io(std::io::Error::new(
        std::io::ErrorKind::Interrupted,
        "compaction cancelled",
    ))
}

/// `work` on `conn`, `tick` called every half second meanwhile, and `work`
/// interrupted once `cancel` is set.
fn watched<T>(
    conn: &Connection,
    cancel: &AtomicBool,
    tick: impl Fn() + Sync,
    work: impl FnOnce() -> rusqlite::Result<T>,
) -> Result<T, CaseError> {
    let interrupt = conn.get_interrupt_handle();
    let done = AtomicBool::new(false);
    let result = std::thread::scope(|s| {
        let watcher = s.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                tick();
                if cancel.load(Ordering::Relaxed) {
                    interrupt.interrupt();
                }
                std::thread::park_timeout(Duration::from_millis(500));
            }
        });
        let result = work();
        done.store(true, Ordering::Relaxed);
        watcher.thread().unpark();
        result
    });
    if cancel.load(Ordering::Relaxed) {
        return Err(cancelled());
    }
    Ok(result?)
}

/// Bytes free for this user on the disk holding `dir`.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // the field types differ between systems
fn disk_free(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: a zeroed `statvfs` is a valid value, filled by the call.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated, `stat` a live, writable struct.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some(stat.f_bavail as u64 * stat.f_frsize as u64)
}

/// Bytes free for this user on the disk holding `dir`.
#[cfg(windows)]
fn disk_free(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut free = 0u64;
    // SAFETY: `wide` is NUL-terminated and outlives the call; `free` is live.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free), None, None) }.ok()?;
    Some(free)
}

#[cfg(test)]
mod tests;
