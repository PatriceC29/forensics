//! File carving (spec §14): files recovered from raw bytes, whatever the
//! filesystem is -- or is not. Internal engine: every known **header** is looked
//! for in the whole source (Aho-Corasick over 8 MiB slices, on all cores), then
//! each candidate, **in the order of the source**, is read by its format's
//! *validator*, which walks the file's own structure (a JPEG's markers, a PNG's
//! chunks, a ZIP's central directory, an OLE file's allocation table, a gzip's
//! deflate stream...) and gives its **exact size** or refuses it. A candidate
//! inside a file already carved is not read (a picture inside a PDF, the next
//! entry of a ZIP, an EXIF thumbnail): carving it would only repeat bytes the
//! viewers and "Inclure le contenu" already reach, and walking every ZIP entry
//! to its end would read the archive once per entry.
//!
//! The reference signatures are this project's own (magic numbers are facts);
//! the formats' layouts are the public ones. A file the source cut short (no
//! end where its structure says there is one) is **not** carved: what is given
//! is whole, which is what a validator can vouch for.
//!
//! Nothing here writes anywhere: an item is a place in the source
//! (`offset`, `size`), which `filesystem::carved::CarvedFs` presents as a file.

mod extra;
mod formats;
mod reader;
mod types;

use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::job::CancellationToken;

use formats::FORMATS;

/// One file found: where, how long, and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarvedItem {
    pub offset: u64,
    pub size: u64,
    /// The folder it is listed in (`jpeg`, `pdf`, `docx`...).
    pub kind: String,
    /// The extension it is given.
    pub extension: String,
}

pub trait CarvingEngine: Send + Sync {
    fn name(&self) -> &'static str;
    fn scan(&self, source: &dyn DataSource) -> Result<Vec<CarvedItem>, ForensicsError>;
}

/// The engine of this project: the formats of [`FORMATS`].
pub struct SignatureEngine;

impl CarvingEngine for SignatureEngine {
    fn name(&self) -> &'static str {
        "signatures"
    }

    fn scan(&self, source: &dyn DataSource) -> Result<Vec<CarvedItem>, ForensicsError> {
        scan(
            source,
            0..source.len(),
            &Options::default(),
            &CancellationToken::new(),
            &|_| {},
        )
        .map(|r| r.items)
    }
}

/// A type of file that can be looked for: what the user picks from, listed
/// under its category (the file browser's: `images`, `documents`, `archives`...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeInfo {
    /// The folder its files are listed in; what [`Options::types`] names.
    pub kind: &'static str,
    pub label: &'static str,
    pub extensions: &'static str,
    pub category: &'static str,
}

/// Every type the engine can give, in the order they are offered.
pub fn types() -> Vec<TypeInfo> {
    types::KINDS
        .iter()
        .map(|k| TypeInfo {
            kind: k.kind,
            label: k.label,
            extensions: k.extensions,
            category: k.category,
        })
        .collect()
}

/// What a scan may do.
#[derive(Debug, Clone)]
pub struct Options {
    /// Threads of the search for headers.
    pub threads: usize,
    /// A file starts at a multiple of this (a filesystem gives its files whole
    /// sectors, at least): a header anywhere else is chance, which is most of
    /// what a search for a short signature finds. 1 looks everywhere.
    pub align: u64,
    /// Items kept at most: a source of noise with a short signature would
    /// otherwise fill the case. The report says it stopped there.
    pub max_items: usize,
    /// The types looked for, by [`TypeInfo::kind`]; `None` is all of them. A
    /// format is searched when one of its types is wanted; what its validator
    /// finds of another type is left out.
    pub types: Option<Vec<String>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            threads: 4,
            align: 512,
            max_items: 1_000_000,
            types: None,
        }
    }
}

/// How far a scan is.
#[derive(Debug, Clone, Copy)]
pub enum Progress {
    /// Looking for headers: bytes read of the range.
    Searching { done: u64, total: u64 },
    /// Reading the candidates: done of all, and the files found so far.
    Validating { done: u64, total: u64, found: u64 },
}

/// What a scan gives.
#[derive(Debug, Default)]
pub struct Report {
    pub items: Vec<CarvedItem>,
    /// Bytes of the range that could not be read (a bad area of the image).
    pub unreadable: u64,
    /// The scan stopped at [`Options::max_items`].
    pub truncated: bool,
}

/// The bytes one thread reads at a time.
const SLICE: u64 = 8 << 20;
/// Bytes read past a slice, so a header cut by its edge is still seen and its
/// cheap pre-check has what it needs.
const OVERLAP: u64 = 64;
/// Candidates kept at most (a header found by chance in noise).
const MAX_CANDIDATES: usize = 20_000_000;

struct Matcher {
    automaton: AhoCorasick,
    /// Pattern index to (format index, bytes the file starts before the match).
    owners: Vec<(usize, u64)>,
}

fn matcher() -> &'static Matcher {
    static M: OnceLock<Matcher> = OnceLock::new();
    M.get_or_init(|| {
        let mut patterns: Vec<&[u8]> = Vec::new();
        let mut owners = Vec::new();
        for (i, f) in FORMATS.iter().enumerate() {
            for p in f.patterns {
                patterns.push(p);
                owners.push((i, f.before));
            }
        }
        Matcher {
            automaton: AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .build(&patterns)
                .expect("the carving signatures build"),
            owners,
        }
    })
}

/// Finds the files in `range` of `source`: headers first (parallel, cheap), then
/// every candidate read by its validator in source order.
pub fn scan(
    source: &dyn DataSource,
    range: Range<u64>,
    options: &Options,
    cancel: &CancellationToken,
    progress: &(dyn Fn(Progress) + Sync),
) -> Result<Report, ForensicsError> {
    let end = range.end.min(source.len());
    let range = range.start.min(end)..end;
    let total = range.end - range.start;
    let mut report = Report::default();

    // 1. Headers.
    let threads = if source.sequential() {
        1
    } else {
        options.threads.max(1)
    };
    let next = AtomicU64::new(range.start);
    let done = AtomicU64::new(0);
    let unreadable = AtomicU64::new(0);
    let dropped = std::sync::atomic::AtomicBool::new(false);
    let found: std::sync::Mutex<Vec<(u64, u16)>> = std::sync::Mutex::new(Vec::new());
    let m = matcher();
    let wanted = |kind: &str| {
        options
            .types
            .as_ref()
            .is_none_or(|t| t.iter().any(|k| k == kind))
    };
    let enabled: Vec<bool> = FORMATS
        .iter()
        .map(|f| types::of_format(f.name).any(|k| wanted(k.kind)))
        .collect();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                if cancel.is_cancelled() {
                    return;
                }
                let start = next.fetch_add(SLICE, Ordering::Relaxed);
                if start >= range.end {
                    return;
                }
                let stop = (start + SLICE).min(range.end);
                let read_end = (stop + OVERLAP).min(range.end);
                let mut local: Vec<(u64, u16)> = Vec::new();
                match source.read_range(start..read_end) {
                    Ok(bytes) => {
                        for hit in m.automaton.find_overlapping_iter(&bytes) {
                            // A header starting in the overlap is the next slice's.
                            if hit.start() as u64 >= stop - start {
                                continue;
                            }
                            let (format, before) = m.owners[hit.pattern().as_usize()];
                            if !enabled[format] {
                                continue;
                            }
                            let Some(at) = (start + hit.start() as u64).checked_sub(before) else {
                                continue;
                            };
                            if at < range.start || at % options.align.max(1) != 0 {
                                continue;
                            }
                            if (FORMATS[format].precheck)(&bytes[hit.start()..]) {
                                local.push((at, format as u16));
                            }
                        }
                    }
                    Err(_) => {
                        unreadable.fetch_add(stop - start, Ordering::Relaxed);
                    }
                }
                if !local.is_empty() {
                    let mut all = found.lock().unwrap_or_else(|e| e.into_inner());
                    let room = MAX_CANDIDATES.saturating_sub(all.len());
                    if local.len() > room {
                        // Headers left aside: the scan is not complete, and says so.
                        local.truncate(room);
                        dropped.store(true, Ordering::Relaxed);
                    }
                    all.append(&mut local);
                }
                let now = done.fetch_add(stop - start, Ordering::Relaxed) + (stop - start);
                progress(Progress::Searching { done: now, total });
            });
        }
    });
    if cancel.is_cancelled() {
        return Err(ForensicsError::Cancelled);
    }
    report.unreadable = unreadable.into_inner();
    report.truncated |= dropped.into_inner();
    let mut candidates = found.into_inner().unwrap_or_else(|e| e.into_inner());
    candidates.sort_unstable();
    candidates.dedup();

    // 2. Validation, in the source's order, nothing read inside a file found.
    let all = candidates.len() as u64;
    let mut reader = reader::Reader::new(source);
    let mut covered = range.start;
    for (i, &(at, format)) in candidates.iter().enumerate() {
        if i % 256 == 0 {
            if cancel.is_cancelled() {
                return Err(ForensicsError::Cancelled);
            }
            progress(Progress::Validating {
                done: i as u64,
                total: all,
                found: report.items.len() as u64,
            });
        }
        if at < covered {
            continue;
        }
        let f = &FORMATS[usize::from(format)];
        // A validator that panics on a damaged source loses its candidate, not the scan.
        let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            (f.validate)(&mut reader, at)
        }))
        .ok()
        .flatten();
        let Some(found) = verdict else {
            continue;
        };
        // A type not asked for is skipped as a file of it would be: its bytes
        // are not looked into again.
        if !wanted(found.kind) {
            if !found.weak && found.size > 0 && at.saturating_add(found.size) <= end {
                covered = at + found.size;
            }
            continue;
        }
        if found.size == 0 || at.saturating_add(found.size) > end {
            continue;
        }
        if !found.weak {
            covered = at + found.size;
        }
        report.items.push(CarvedItem {
            offset: at,
            size: found.size,
            kind: found.kind.to_string(),
            extension: found.extension.to_string(),
        });
        if report.items.len() >= options.max_items {
            report.truncated = true;
            break;
        }
    }
    progress(Progress::Validating {
        done: all,
        total: all,
        found: report.items.len() as u64,
    });
    Ok(report)
}

#[cfg(test)]
mod tests;
