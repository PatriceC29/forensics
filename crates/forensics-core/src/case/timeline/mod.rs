//! The Timeline: every date of the case (files, artefacts, mail, instant
//! messages) as an event on one axis.
//!
//! The events are an index of their own, `<case>.timeline` beside the case
//! file (as `<case>.words`): an SQLite database read through its own
//! connections, so a chart never waits for the case a treatment holds, and the
//! case does not grow. It is derived data -- missing or damaged, it is built
//! again from the rows of the case ([`build`]); no evidence is read.
//!
//! **What an event is**: one date of one row -- a file has up to three, an
//! artefact one per dated column ([`catalog`]). It holds only numbers (when,
//! what kind of date, which row, which source, which user): what a line of the
//! table shows is read from the case ([`rows`]).
//!
//! **Whether it is up to date**: a build writes a stamp in the case
//! (`timeline_source`, one per source and [`Family`]) and in the index. They
//! differ when the case was closed without saving, or when what replaces the
//! rows dropped it ([`build::changed`]: an inventory, Mail, the messengers);
//! rows added or removed since show in the family's head ([`build::head`]).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rusqlite::{Connection, OpenFlags};

use super::{CaseError, BUSY_TIMEOUT};

pub mod build;
pub mod catalog;
pub mod dates;
pub mod filter;
pub mod query;
pub mod rows;
pub mod views;
pub mod zones;

/// The layout of the index and the way dates are read: another one, and it is
/// built again.
const INDEX_VERSION: i64 = 1;

/// The tables an event comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    File,
    Artifact,
    Mail,
    Messenger,
}

impl Family {
    pub const ALL: [Family; 4] = [
        Family::File,
        Family::Artifact,
        Family::Mail,
        Family::Messenger,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Family::File => "file",
            Family::Artifact => "artifact",
            Family::Mail => "mail",
            Family::Messenger => "messenger",
        }
    }

    pub fn parse(s: &str) -> Option<Family> {
        Family::ALL.into_iter().find(|f| f.as_str() == s)
    }

    /// The family of an event type (`file.created`, `prefetch.last_run`...).
    pub fn of_type(name: &str) -> Family {
        match name {
            "file.created" | "file.modified" | "file.accessed" => Family::File,
            "mail.date" => Family::Mail,
            "messenger.sent" | "messenger.call" => Family::Messenger,
            _ => Family::Artifact,
        }
    }
}

/// Seconds of a counted slot: every zone's offset since 1980 is a whole
/// number of them, so its days, hours and quarters are sums of slots.
pub const SLOT: i64 = 900;

const TABLES: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE etype (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE who (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
-- local: 0, ts is UTC; 1, ts is the clock of a machine whose zone isn't known.
CREATE TABLE event (
  local INTEGER NOT NULL, ts INTEGER NOT NULL, ns INTEGER NOT NULL,
  type INTEGER NOT NULL, ref INTEGER NOT NULL,
  source INTEGER NOT NULL, who INTEGER NOT NULL,
  PRIMARY KEY (local, ts, ns, type, ref)
) WITHOUT ROWID;
CREATE TABLE slot (
  local INTEGER NOT NULL, q INTEGER NOT NULL, source INTEGER NOT NULL,
  type INTEGER NOT NULL, who INTEGER NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (local, q, source, type, who)
) WITHOUT ROWID;
CREATE TABLE odd (
  source INTEGER NOT NULL, type INTEGER NOT NULL, ref INTEGER NOT NULL,
  reason INTEGER NOT NULL, ts INTEGER, local INTEGER NOT NULL,
  PRIMARY KEY (source, type, ref)
) WITHOUT ROWID;
CREATE TABLE coverage (
  source INTEGER NOT NULL, family TEXT NOT NULL,
  stamp TEXT NOT NULL, head TEXT NOT NULL, built_on TEXT NOT NULL,
  events INTEGER NOT NULL, odd INTEGER NOT NULL, undated INTEGER NOT NULL,
  PRIMARY KEY (source, family)
) WITHOUT ROWID;
";

/// The Timeline of a case.
pub struct Index {
    path: PathBuf,
    reader: Mutex<query::Reader>,
}

/// Where a case's Timeline is: `<case>.timeline` beside `<case>.sqlite`.
pub fn file_of(case_file: &Path) -> PathBuf {
    case_file.with_extension("timeline")
}

fn connect(path: &Path) -> Result<Connection, CaseError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    Ok(conn)
}

/// Opened with the tables this version writes; `false`: another version's.
fn prepared(path: &Path) -> Result<(Connection, bool), CaseError> {
    let conn = connect(path)?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let tables: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))?;
    if tables == 0 {
        conn.execute_batch("PRAGMA page_size = 16384; PRAGMA journal_mode = WAL;")?;
        conn.execute_batch(&format!(
            "BEGIN IMMEDIATE; {TABLES} PRAGMA user_version = {INDEX_VERSION}; COMMIT;"
        ))?;
        return Ok((conn, true));
    }
    Ok((conn, version == INDEX_VERSION))
}

/// Removes an index and what SQLite keeps beside it.
fn remove(path: &Path) -> Result<(), CaseError> {
    for suffix in ["", "-wal", "-shm"] {
        match std::fs::remove_file(super::sidecar(path, suffix)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(CaseError::Io(e)),
            _ => {}
        }
    }
    Ok(())
}

impl Index {
    /// Whether the case has one.
    pub fn exists(case_file: &Path) -> bool {
        file_of(case_file).exists()
    }

    /// Opens the case's index, made empty when there is none, when it is
    /// another version's or when it cannot be read: all of it can be built
    /// again.
    pub fn open(case_file: &Path) -> Result<Index, CaseError> {
        let path = file_of(case_file);
        let conn = match prepared(&path) {
            Ok((conn, true)) => conn,
            Err(e) if super::is_locked(&e) => return Err(e),
            Ok((conn, false)) => {
                drop(conn);
                remove(&path)?;
                prepared(&path)?.0
            }
            Err(e) => {
                tracing::warn!("timeline index unreadable, made again: {e}");
                remove(&path)?;
                prepared(&path)?.0
            }
        };
        Ok(Index {
            path,
            reader: Mutex::new(query::Reader::new(conn)),
        })
    }

    /// The connection the questions are asked through, one at a time.
    pub fn reader(&self) -> std::sync::MutexGuard<'_, query::Reader> {
        self.reader.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What it holds of each source, through a connection of its own: a question
    /// being answered keeps [`Self::reader`], and nobody waits for it with the
    /// case in hand.
    pub fn built(&self) -> Result<build::Built, CaseError> {
        build::Built::read(&connect(&self.path)?)
    }

    /// Bytes on the disk.
    pub fn size(&self) -> u64 {
        ["", "-wal"]
            .iter()
            .filter_map(|s| std::fs::metadata(super::sidecar(&self.path, s)).ok())
            .map(|m| m.len())
            .sum()
    }
}

#[cfg(test)]
mod tests;
