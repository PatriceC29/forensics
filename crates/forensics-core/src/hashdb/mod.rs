//! Hash databases ("Bases de hashs"): sets of known digests -- notable
//! (to find) or irrelevant (to filter out) -- kept by the application, not by
//! a case, in the folder set in Réglages.
//!
//! **A base is a folder of sorted fixed-size records** (`<id>.fhdb`), the
//! way dedicated forensic tools keep hash sets rather than in a general
//! database -- nothing but the digests is stored (an NSRL-sized set of 74 M
//! MD5+SHA-1 pairs is 2.7 GB, against ~6.4 GB as SQLite), it is built by
//! external sort with sequential I/O only (`sorted`), and a lookup is a
//! binary search (~27 reads for 74 M entries):
//! - `meta.json`: name, category, algorithms, counts, dates;
//! - `entries.bin`: every entry -- one digest, or the pair of a two-algorithm
//!   base (both required) -- sorted, unique;
//! - `second.bin` (two algorithms): the second algorithm's distinct digests,
//!   sorted -- what a lookup by that algorithm alone searches;
//! - `added.bin`: entries added by hand since the last import, unsorted
//!   (small: scanned), merged into `entries.bin` by the next import.
//!
//! **A base of perceptual hashes** (`crate::perceptual`: PDQ, pHash, dHash,
//! aHash) is the same folder -- one algorithm, fixed-size records, sorted and
//! unique, the same import, entries by hand and export -- but a lookup is a
//! distance, not an equality ([`HashDb::find_similar`]): it reads the whole
//! base into memory once (32 bytes an entry for PDQ) and scans it.
//!
//! The folder's name is an opaque id: renaming a base never touches it.
//! Bases of the first, SQLite-based format (`<id>.hashdb` files) are
//! converted in the background ([`legacy`]). CSV is only the exchange format
//! ([`csv`]).

pub mod csv;
pub mod legacy;
mod sorted;

#[cfg(test)]
mod tests;

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::ForensicsError;
use std::sync::{Mutex, OnceLock};

use sorted::{fence_path, for_each, SortedFile, SortedWriter};

pub use csv::{analyze_csv, CsvAnalysis, CsvColumn, ImportPlan, ImportReport};

/// Extension of a base's folder.
pub const EXTENSION: &str = "fhdb";
/// `meta.format`: what marks a folder as one of these.
const FORMAT: &str = "forensics-hashdb";
const VERSION: u32 = 2;

const META: &str = "meta.json";
const ENTRIES: &str = "entries.bin";
const SECOND: &str = "second.bin";
const ADDED: &str = "added.bin";

fn db_err(e: impl std::fmt::Display) -> ForensicsError {
    ForensicsError::HashDb(e.to_string())
}

/// What a base's digests mean when a file matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Notable,
    Irrelevant,
    Uncategorized,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Notable => "notable",
            Self::Irrelevant => "irrelevant",
            Self::Uncategorized => "uncategorized",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "notable" => Some(Self::Notable),
            "irrelevant" => Some(Self::Irrelevant),
            "uncategorized" => Some(Self::Uncategorized),
            _ => None,
        }
    }
}

/// A base, as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDbInfo {
    /// Its folder's stem -- stable, whatever the base is renamed to.
    pub id: String,
    pub name: String,
    pub category: Category,
    /// One or two, distinct, names from `hash::all_algorithms`.
    pub algorithms: Vec<String>,
    /// Distinct digests per algorithm, in `algorithms`' order.
    pub counts: Vec<u64>,
    /// Entries: equal to `counts[0]` for a one-algorithm base.
    pub entries: u64,
    pub created_on: String,
    pub modified_on: String,
}

/// `meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Meta {
    format: String,
    version: u32,
    name: String,
    category: String,
    algorithms: Vec<String>,
    entries: u64,
    counts: Vec<u64>,
    created_on: String,
    modified_on: String,
}

/// Digest length in bytes of `algorithm`, `None` for an unknown one --
/// measured on the hasher itself rather than kept in a second table.
pub fn digest_len(algorithm: &str) -> Option<usize> {
    if let Some(p) = crate::perceptual::algorithm(algorithm) {
        return Some(p.bytes());
    }
    let hasher = crate::hash::algorithm(algorithm)?.new_hasher();
    Some(hasher.finalize_hex().len() / 2)
}

/// Whether `algorithm` is a perceptual hash (compared by distance) rather
/// than a digest of the bytes.
pub fn is_perceptual(algorithm: &str) -> bool {
    crate::perceptual::algorithm(algorithm).is_some()
}

/// `text` as the raw digest of `algorithm`: hexadecimal of exactly the
/// algorithm's length, case-insensitive, surrounding blanks ignored.
pub fn parse_digest(algorithm: &str, text: &str) -> Option<Vec<u8>> {
    decode_hex(text, digest_len(algorithm)?)
}

/// `text` (surrounding blanks ignored) as exactly `len` bytes of hex.
fn decode_hex(text: &str, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    decode_hex_into(text, len, &mut out).then_some(out)
}

/// [`decode_hex`] appending to `out` (left unchanged when invalid).
fn decode_hex_into(text: &str, len: usize, out: &mut Vec<u8>) -> bool {
    let text = text.trim().as_bytes();
    if text.len() != len * 2 {
        return false;
    }
    let start = out.len();
    for p in text.chunks_exact(2) {
        let nibble = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
        match (nibble(p[0]), nibble(p[1])) {
            (Some(h), Some(l)) => out.push(h << 4 | l),
            _ => {
                out.truncate(start);
                return false;
            }
        }
    }
    true
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Checks a base's algorithm list: one or two known ones, distinct.
fn check_algorithms(algorithms: &[String]) -> Result<(), ForensicsError> {
    if algorithms.is_empty() || algorithms.len() > 2 {
        return Err(db_err("une base a un ou deux algorithmes"));
    }
    if algorithms.len() == 2 && algorithms[0] == algorithms[1] {
        return Err(db_err(
            "les deux algorithmes d'une base doivent être différents",
        ));
    }
    for a in algorithms {
        if digest_len(a).is_none() {
            return Err(db_err(format!("algorithme inconnu : {a}")));
        }
    }
    // A distance means nothing across algorithms, nor against a digest.
    if algorithms.len() == 2 && algorithms.iter().any(|a| is_perceptual(a)) {
        return Err(db_err(
            "une empreinte perceptuelle ne se combine avec aucun autre algorithme",
        ));
    }
    Ok(())
}

/// A base id is a folder stem this module made: never a path.
fn check_id(id: &str) -> Result<(), ForensicsError> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(db_err(format!("identifiant de base invalide : {id}")));
    }
    Ok(())
}

fn base_dir(dir: &Path, id: &str) -> Result<PathBuf, ForensicsError> {
    check_id(id)?;
    Ok(dir.join(format!("{id}.{EXTENSION}")))
}

/// Writes `meta` atomically (temporary file, then rename).
/// The description of a base being published (see [`publish_pending`]).
const META_NEXT: &str = "meta.json.next";
/// Present while a new version of a base is being put in place.
const PENDING: &str = "commit.pending";

/// Puts in place a version of the base whose files are complete beside it
/// (`*.tmp`, their indexes, [`META_NEXT`]) -- marked by [`PENDING`]: every
/// rename done once, in an order that never pairs a file with another
/// version's index, the hand-added entries (now merged) dropped, then the
/// marker. Done again from the start it finishes what is left (a rename
/// already made is skipped).
fn publish_pending(base: &Path) -> Result<(), ForensicsError> {
    let gone_ok = |r: std::io::Result<()>| match r {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(ForensicsError::Io(e)),
        _ => Ok(()),
    };
    for (tmp, path) in [
        (base.join("entries.bin.tmp"), base.join(ENTRIES)),
        (base.join("second.bin.tmp"), base.join(SECOND)),
    ] {
        if !tmp.exists() {
            continue;
        }
        // The old index goes first: cut short between the two renames, a
        // file is left with no index (rebuilt from it on opening), never
        // with another version's -- whose lookups would miss entries.
        gone_ok(std::fs::remove_file(fence_path(&path)))?;
        std::fs::rename(&tmp, &path).map_err(ForensicsError::Io)?;
        gone_ok(std::fs::rename(fence_path(&tmp), fence_path(&path)))?;
    }
    gone_ok(std::fs::remove_file(base.join(ADDED)))?;
    gone_ok(std::fs::rename(base.join(META_NEXT), base.join(META)))?;
    gone_ok(std::fs::remove_file(base.join(PENDING)))
}

fn write_meta(base: &Path, meta: &Meta) -> Result<(), ForensicsError> {
    let tmp = base.join("meta.json.tmp");
    let json = serde_json::to_vec_pretty(meta).map_err(db_err)?;
    std::fs::write(&tmp, json).map_err(ForensicsError::Io)?;
    std::fs::rename(&tmp, base.join(META)).map_err(ForensicsError::Io)
}

/// Every base in `dir`, by name. A folder that isn't a readable base is
/// skipped (and logged), never fatal for the others. Bases of the first
/// (SQLite) format aren't listed: see [`legacy::pending`].
pub fn list(dir: &Path) -> Result<Vec<HashDbInfo>, ForensicsError> {
    let mut out = Vec::new();
    let read = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(ForensicsError::Io(e)),
    };
    for entry in read.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(EXTENSION) || !path.is_dir() {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        match HashDb::open(dir, id) {
            Ok(db) => out.push(db.info),
            Err(e) => tracing::warn!("hash database {} skipped: {e}", path.display()),
        }
    }
    out.sort_by_key(|i| i.name.to_lowercase());
    Ok(out)
}

/// Creates an empty base in `dir` (created if needed).
pub fn create(
    dir: &Path,
    name: &str,
    algorithms: &[String],
    category: Category,
) -> Result<HashDbInfo, ForensicsError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(db_err("une base doit avoir un nom"));
    }
    check_algorithms(algorithms)?;
    std::fs::create_dir_all(dir).map_err(ForensicsError::Io)?;
    let stamp = SystemTime::now();
    let nanos = stamp.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut id = format!("{nanos:x}");
    // `create_dir` (not `_all`) fails on anything already there.
    let base = loop {
        let base = base_dir(dir, &id)?;
        match std::fs::create_dir(&base) {
            Ok(()) => break base,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => id.push('0'),
            Err(e) => return Err(ForensicsError::Io(e)),
        }
    };
    let now = crate::dates::rfc3339(stamp);
    let meta = Meta {
        format: FORMAT.to_string(),
        version: VERSION,
        name: name.to_string(),
        category: category.as_str().to_string(),
        algorithms: algorithms.to_vec(),
        entries: 0,
        counts: vec![0; algorithms.len()],
        created_on: now.clone(),
        modified_on: now,
    };
    if let Err(e) = write_meta(&base, &meta) {
        let _ = std::fs::remove_dir_all(&base);
        return Err(e);
    }
    Ok(HashDb::open(dir, &id)?.info)
}

/// Deletes base `id` of `dir` for good.
pub fn delete(dir: &Path, id: &str) -> Result<(), ForensicsError> {
    // Opened first: never delete a folder that isn't one of ours.
    let db = HashDb::open(dir, id)?;
    std::fs::remove_dir_all(&db.base).map_err(ForensicsError::Io)
}

/// Whether an addition was new.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    New,
    Duplicate,
}

/// What [`HashDb::find_similar`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Similar {
    /// The entry's hash.
    pub hash: Vec<u8>,
    /// Bits that differ.
    pub distance: u32,
    /// Which orientation of the file's picture was the closest (0: as is).
    pub orientation: usize,
}

/// What [`HashDb::add_entries`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddReport {
    pub added: u64,
    /// Already in the base, or given twice.
    pub duplicates: u64,
}

/// Entries added at once past which [`HashDb::add_entries`] merges them
/// into the sorted files instead of appending them.
const APPEND_MAX: usize = 10_000;

/// An open base.
pub struct HashDb {
    base: PathBuf,
    meta: Meta,
    pub info: HashDbInfo,
    /// Digest length of each algorithm, in bytes (measured once).
    lens: Vec<usize>,
    /// Opened on first lookup and kept: a base is searched many times.
    entries: OnceLock<SortedFile>,
    second: OnceLock<SortedFile>,
    /// Every entry end to end (a perceptual base's scan), read on first use.
    flat: OnceLock<Vec<u8>>,
    added_cache: Mutex<Option<std::sync::Arc<Vec<Vec<u8>>>>>,
}

/// An import in progress: rows fed in any order ([`HashDb::stage`]), then
/// merged with the base ([`HashDb::commit`]).
pub(crate) struct Staging {
    entries: SortedWriter,
    second: Option<SortedWriter>,
    pub(crate) staged: u64,
}

impl HashDb {
    pub fn open(dir: &Path, id: &str) -> Result<Self, ForensicsError> {
        let base = base_dir(dir, id)?;
        // A version stopped half-way into place is finished first.
        if base.join(PENDING).exists() {
            publish_pending(&base)?;
        }
        let json = match std::fs::read(base.join(META)) {
            Ok(j) => j,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(db_err(format!("base introuvable : {id}")))
            }
            Err(e) => return Err(ForensicsError::Io(e)),
        };
        let meta: Meta = serde_json::from_slice(&json).map_err(db_err)?;
        if meta.format != FORMAT {
            return Err(db_err("ce dossier n'est pas une base de hashs"));
        }
        if meta.version > VERSION {
            return Err(db_err(
                "base créée par une version plus récente de l'application",
            ));
        }
        check_algorithms(&meta.algorithms)?;
        let lens = meta
            .algorithms
            .iter()
            .map(|a| digest_len(a).unwrap_or(0))
            .collect();
        let info = HashDbInfo {
            id: id.to_string(),
            name: meta.name.clone(),
            category: Category::parse(&meta.category).unwrap_or(Category::Uncategorized),
            algorithms: meta.algorithms.clone(),
            counts: meta.counts.clone(),
            entries: meta.entries,
            created_on: meta.created_on.clone(),
            modified_on: meta.modified_on.clone(),
        };
        Ok(Self {
            base,
            meta,
            info,
            lens,
            entries: OnceLock::new(),
            second: OnceLock::new(),
            flat: OnceLock::new(),
            added_cache: Mutex::new(None),
        })
    }

    /// The perceptual algorithm of this base, `None` for a base of digests.
    pub fn perceptual(&self) -> Option<crate::perceptual::Algorithm> {
        self.info
            .algorithms
            .first()
            .and_then(|a| crate::perceptual::algorithm(a))
    }

    /// Every entry end to end, `rec` bytes each: the sorted file and the
    /// entries added by hand since.
    fn flat(&self) -> Result<&[u8], ForensicsError> {
        if let Some(f) = self.flat.get() {
            return Ok(f);
        }
        // Sized by the files themselves, never by `meta.json`'s count (a base
        // copied or damaged may say anything); growth does the rest.
        let on_disk: u64 = [ENTRIES, ADDED]
            .iter()
            .filter_map(|n| std::fs::metadata(self.base.join(n)).ok())
            .map(|m| m.len())
            .sum();
        let mut all = Vec::with_capacity(
            usize::try_from(on_disk.min(self.info.entries.saturating_mul(self.rec() as u64)))
                .unwrap_or(0),
        );
        let mut push = |r: &[u8]| -> std::io::Result<()> {
            all.extend_from_slice(r);
            Ok(())
        };
        for_each(&self.base.join(ENTRIES), self.rec(), &mut push).map_err(ForensicsError::Io)?;
        for_each(&self.base.join(ADDED), self.rec(), &mut push).map_err(ForensicsError::Io)?;
        Ok(self.flat.get_or_init(|| all))
    }

    /// The entry of a perceptual base closest to any of `variants` (a file's
    /// hash in each orientation) within `max` bits, or `None`; an error for a
    /// base of digests.
    pub fn find_similar(
        &self,
        variants: &[Vec<u8>],
        max: u32,
    ) -> Result<Option<Similar>, ForensicsError> {
        let Some(algorithm) = self.perceptual() else {
            return Err(db_err(
                "cette base n'est pas une base d'empreintes perceptuelles",
            ));
        };
        if variants.iter().any(|v| v.len() != algorithm.bytes()) {
            return Ok(None);
        }
        let flat = self.flat()?;
        Ok(
            crate::perceptual::nearest(flat, variants, max).map(|(i, distance, orientation)| {
                let len = algorithm.bytes();
                Similar {
                    hash: flat[i * len..(i + 1) * len].to_vec(),
                    distance,
                    orientation,
                }
            }),
        )
    }

    /// Bytes of one entry (both digests of a pair).
    fn rec(&self) -> usize {
        self.lens.iter().sum()
    }

    fn save(&mut self) -> Result<(), ForensicsError> {
        let now = crate::dates::now();
        self.meta.modified_on = now.clone();
        self.meta.name = self.info.name.clone();
        self.meta.category = self.info.category.as_str().to_string();
        self.meta.entries = self.info.entries;
        self.meta.counts = self.info.counts.clone();
        write_meta(&self.base, &self.meta)?;
        self.info.modified_on = now;
        Ok(())
    }

    /// Renames / recategorizes it (its algorithms are fixed: its digests
    /// are of them).
    pub fn update(&mut self, name: &str, category: Category) -> Result<(), ForensicsError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(db_err("une base doit avoir un nom"));
        }
        self.info.name = name.to_string();
        self.info.category = category;
        self.save()
    }

    /// `values` (one hex digest per algorithm) appended to `out` as an
    /// entry, or why not.
    fn row_into(&self, values: &[&str], out: &mut Vec<u8>) -> Result<(), String> {
        if values.len() != self.info.algorithms.len() {
            return Err(format!(
                "{} empreinte(s) attendue(s)",
                self.info.algorithms.len()
            ));
        }
        let start = out.len();
        for ((a, v), &len) in self.info.algorithms.iter().zip(values).zip(&self.lens) {
            if !decode_hex_into(v, len, out) {
                out.truncate(start);
                return Err(format!("empreinte {a} invalide"));
            }
        }
        Ok(())
    }

    fn row(&self, values: &[&str]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(self.rec());
        self.row_into(values, &mut out)?;
        Ok(out)
    }

    /// Entries added by hand since the last import (read once, then
    /// shared: a comparison searches them for every file).
    fn added(&self) -> Result<std::sync::Arc<Vec<Vec<u8>>>, ForensicsError> {
        let mut cache = self.added_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(added) = cache.as_ref() {
            return Ok(std::sync::Arc::clone(added));
        }
        let mut out = Vec::new();
        for_each(&self.base.join(ADDED), self.rec(), &mut |r| {
            out.push(r.to_vec());
            Ok(())
        })
        .map_err(ForensicsError::Io)?;
        let out = std::sync::Arc::new(out);
        *cache = Some(std::sync::Arc::clone(&out));
        Ok(out)
    }

    /// `entries.bin` (`k == 0`) or `second.bin` (`k == 1`), open for lookups.
    fn sorted(&self, k: usize) -> Result<&SortedFile, ForensicsError> {
        let (cell, file, rec) = if k == 0 {
            (&self.entries, ENTRIES, self.rec())
        } else {
            (&self.second, SECOND, self.lens[1])
        };
        if let Some(f) = cell.get() {
            return Ok(f);
        }
        let f = SortedFile::open(&self.base.join(file), rec).map_err(ForensicsError::Io)?;
        Ok(cell.get_or_init(|| f))
    }

    /// Forgets what was read: the files changed.
    fn reset_lookups(&mut self) {
        self.entries = OnceLock::new();
        self.second = OnceLock::new();
        self.flat = OnceLock::new();
        *self.added_cache.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// Whether the base holds a digest of algorithm `k` (0 or 1) equal to
    /// `digest` (raw bytes).
    fn has_digest(&self, k: usize, digest: &[u8]) -> Result<bool, ForensicsError> {
        let in_added = self.added()?.iter().any(|r| {
            let at = if k == 0 { 0 } else { self.lens[0] };
            &r[at..at + self.lens[k]] == digest
        });
        if in_added {
            return Ok(true);
        }
        self.sorted(k)?
            .contains_prefix(digest)
            .map_err(ForensicsError::Io)
    }

    fn has_entry(&self, record: &[u8]) -> Result<bool, ForensicsError> {
        Ok(self.added()?.iter().any(|r| r == record)
            || self
                .sorted(0)?
                .contains_prefix(record)
                .map_err(ForensicsError::Io)?)
    }

    /// Adds one entry by hand: one valid digest per algorithm of the base.
    pub fn add(&mut self, values: &[&str]) -> Result<Added, ForensicsError> {
        let record = self.row(values).map_err(db_err)?;
        if self.has_entry(&record)? {
            return Ok(Added::Duplicate);
        }
        let mut new_counts = Vec::with_capacity(self.lens.len());
        let mut at = 0;
        for (k, &len) in self.lens.iter().enumerate() {
            new_counts.push(!self.has_digest(k, &record[at..at + len])?);
            at += len;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.base.join(ADDED))
            .map_err(ForensicsError::Io)?;
        f.write_all(&record).map_err(ForensicsError::Io)?;
        f.sync_all().map_err(ForensicsError::Io)?;
        self.reset_lookups();
        self.info.entries += 1;
        for (count, new) in self.info.counts.iter_mut().zip(new_counts) {
            *count += u64::from(new);
        }
        self.save()?;
        Ok(Added::New)
    }

    /// Adds several entries at once (digests of files of a case, say): one
    /// valid digest per algorithm of the base in each row. A few are
    /// appended like [`Self::add`] (with one sync, not one per entry); more
    /// than [`APPEND_MAX`] are merged like an import, since entries added by
    /// hand are searched linearly until the next one.
    pub fn add_entries(&mut self, rows: &[Vec<String>]) -> Result<AddReport, ForensicsError> {
        let mut records = Vec::with_capacity(rows.len());
        for values in rows {
            let values: Vec<&str> = values.iter().map(String::as_str).collect();
            records.push(self.row(&values).map_err(db_err)?);
        }
        if records.len() > APPEND_MAX {
            let mut staging = self.staging();
            for record in &records {
                if let Err(e) = self.stage(&mut staging, record) {
                    self.remove_temporary_files();
                    return Err(e);
                }
            }
            let added = self
                .commit(staging)
                .inspect_err(|_| self.remove_temporary_files())?;
            return Ok(AddReport {
                added,
                duplicates: records.len() as u64 - added,
            });
        }
        let mut seen = std::collections::HashSet::new();
        let mut new = Vec::new();
        let mut duplicates = 0;
        for record in records {
            if !seen.insert(record.clone()) || self.has_entry(&record)? {
                duplicates += 1;
            } else {
                new.push(record);
            }
        }
        if new.is_empty() {
            return Ok(AddReport {
                added: 0,
                duplicates,
            });
        }
        // Distinct digests per algorithm that the base didn't have yet.
        let mut new_counts = vec![0u64; self.lens.len()];
        let mut seen_digests = vec![std::collections::HashSet::new(); self.lens.len()];
        for record in &new {
            let mut at = 0;
            for (k, &len) in self.lens.iter().enumerate() {
                let digest = &record[at..at + len];
                if seen_digests[k].insert(digest.to_vec()) && !self.has_digest(k, digest)? {
                    new_counts[k] += 1;
                }
                at += len;
            }
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.base.join(ADDED))
            .map_err(ForensicsError::Io)?;
        for record in &new {
            f.write_all(record).map_err(ForensicsError::Io)?;
        }
        f.sync_all().map_err(ForensicsError::Io)?;
        self.reset_lookups();
        self.info.entries += new.len() as u64;
        for (count, n) in self.info.counts.iter_mut().zip(new_counts) {
            *count += n;
        }
        self.save()?;
        Ok(AddReport {
            added: new.len() as u64,
            duplicates,
        })
    }

    /// The base's match for a file whose known digests are `digests`
    /// (algorithm name -> hex): with every algorithm of the base known, the
    /// whole entry must match (both digests of a pair); with only one of a
    /// pair's, that one alone. `(algorithm, digest)` of what matched --
    /// `MD5+SHA-1` / `<md5>+<sha1>` for a pair -- or `None`.
    pub fn find(
        &self,
        digests: &std::collections::HashMap<String, String>,
    ) -> Result<Option<(String, String)>, ForensicsError> {
        let known: Vec<Option<&String>> = self
            .info
            .algorithms
            .iter()
            .map(|a| digests.get(a))
            .collect();
        if known.iter().all(Option::is_some) {
            let values: Vec<&str> = known.iter().flatten().map(|v| v.as_str()).collect();
            let Ok(record) = self.row(&values) else {
                return Ok(None);
            };
            return Ok(self.has_entry(&record)?.then(|| {
                (
                    self.info.algorithms.join("+"),
                    values.join("+").to_lowercase(),
                )
            }));
        }
        for (k, value) in known.iter().enumerate() {
            let Some(value) = value else { continue };
            let Some(digest) = decode_hex(value, self.lens[k]) else {
                continue;
            };
            if self.has_digest(k, &digest)? {
                return Ok(Some((
                    self.info.algorithms[k].clone(),
                    value.to_lowercase(),
                )));
            }
        }
        Ok(None)
    }

    /// Whether `values` (one per algorithm) is an entry of the base.
    pub fn contains(&self, values: &[&str]) -> Result<bool, ForensicsError> {
        let record = self.row(values).map_err(db_err)?;
        self.has_entry(&record)
    }

    /// Removes what an import cut short (the app quit, a full disk) left
    /// in the base's folder: sorted runs and half-written files, gigabytes
    /// for a big base.
    pub(crate) fn remove_temporary_files(&self) {
        let Ok(read) = std::fs::read_dir(&self.base) else {
            return;
        };
        for entry in read.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.ends_with(".tmp") || name.ends_with(".tmp.idx") {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Starts an import (see [`Staging`]) -- clearing what an earlier one
    /// cut short left behind.
    pub(crate) fn staging(&self) -> Staging {
        self.remove_temporary_files();
        Staging {
            entries: SortedWriter::new(self.rec(), &self.base, "entries"),
            second: (self.lens.len() == 2)
                .then(|| SortedWriter::new(self.lens[1], &self.base, "second")),
            staged: 0,
        }
    }

    /// Feeds one valid entry (raw bytes, both digests of a pair).
    pub(crate) fn stage(&self, s: &mut Staging, record: &[u8]) -> Result<(), ForensicsError> {
        s.entries.push(record).map_err(ForensicsError::Io)?;
        if let Some(second) = &mut s.second {
            second
                .push(&record[self.lens[0]..])
                .map_err(ForensicsError::Io)?;
        }
        s.staged += 1;
        Ok(())
    }

    /// Merges what was staged -- and the entries added by hand -- into the
    /// base: new sorted files written beside the old ones, then swapped in.
    /// Returns how many entries were new.
    pub(crate) fn commit(&mut self, mut s: Staging) -> Result<u64, ForensicsError> {
        for record in self.added()?.iter() {
            self.stage(&mut s, record)?;
            s.staged -= 1; // already counted in the base
        }
        let entries_path = self.base.join(ENTRIES);
        let entries_tmp = self.base.join("entries.bin.tmp");
        let first = self.lens[0];
        let mut distinct_first = 0u64;
        let mut previous: Vec<u8> = Vec::with_capacity(first);
        let total = s
            .entries
            .finish(&[&entries_path], &entries_tmp, &mut |r| {
                if distinct_first == 0 || previous[..] != r[..first] {
                    distinct_first += 1;
                    previous.clear();
                    previous.extend_from_slice(&r[..first]);
                }
                Ok(())
            })
            .map_err(ForensicsError::Io)?;
        let mut counts = vec![if self.lens.len() == 2 {
            distinct_first
        } else {
            total
        }];
        let second_tmp = self.base.join("second.bin.tmp");
        if let Some(second) = s.second {
            let second_path = self.base.join(SECOND);
            counts.push(
                second
                    .finish(&[&second_path], &second_tmp, &mut |_| Ok(()))
                    .map_err(ForensicsError::Io)?,
            );
        }
        // Readers of the old files are dropped before they're replaced.
        self.reset_lookups();
        // Published whole or not at all: the new files are complete on disk
        // (and the new description beside them); the marker then says so, and
        // whoever finds it -- this call, or the next opening after a stop
        // half-way -- finishes the renames. Without it the old base stands.
        let before = self.info.entries;
        self.meta.entries = total;
        self.meta.counts = counts.clone();
        self.meta.modified_on = crate::dates::now();
        let next = serde_json::to_vec_pretty(&self.meta).map_err(db_err)?;
        std::fs::write(self.base.join(META_NEXT), next).map_err(ForensicsError::Io)?;
        File::create(self.base.join(PENDING))
            .and_then(|f| f.sync_all())
            .map_err(ForensicsError::Io)?;
        publish_pending(&self.base)?;
        self.info.entries = total;
        self.info.counts = counts;
        self.info.modified_on = self.meta.modified_on.clone();
        Ok(total.saturating_sub(before))
    }

    /// Writes the base as CSV to `out`: a header of its algorithm names,
    /// then one row per entry, lowercase hex. Returns the entries written.
    pub fn export_csv(&self, out: &Path) -> Result<u64, ForensicsError> {
        let file = File::create_new(out).map_err(ForensicsError::Io)?;
        let mut w = std::io::BufWriter::new(file);
        writeln!(w, "{}", self.info.algorithms.join(",")).map_err(ForensicsError::Io)?;
        let first = self.lens[0];
        let mut n = 0u64;
        let mut write = |r: &[u8]| -> std::io::Result<()> {
            if r.len() > first {
                writeln!(w, "{},{}", hex(&r[..first]), hex(&r[first..]))?;
            } else {
                writeln!(w, "{}", hex(r))?;
            }
            n += 1;
            Ok(())
        };
        for_each(&self.base.join(ENTRIES), self.rec(), &mut write).map_err(ForensicsError::Io)?;
        for_each(&self.base.join(ADDED), self.rec(), &mut write).map_err(ForensicsError::Io)?;
        w.flush().map_err(ForensicsError::Io)?;
        Ok(n)
    }
}

/// A file name for base `name` in `dir`, never one already there:
/// `NSRL.csv`, else `NSRL (2).csv`...
pub fn export_path(dir: &Path, name: &str) -> PathBuf {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let stem = if stem.trim_matches(['.', ' ']).is_empty() {
        "base".to_string()
    } else {
        stem
    };
    let mut path = dir.join(format!("{stem}.csv"));
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{stem} ({n}).csv"));
        n += 1;
    }
    path
}
