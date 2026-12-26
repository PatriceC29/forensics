//! Extraction (spec §18, phase 8): files of a volume copied out to a folder
//! the examiner chooses, with their tree, names and timestamps where the
//! destination allows, a digest computed while copying, and a report of
//! everything done (`write_report`).
//!
//! - **Names are made portable**, whatever the destination: characters no
//!   common file system accepts (`<>:"/\|?*`, controls), Windows' reserved
//!   names, trailing dots and spaces, over-long names -- each replaced, the
//!   original kept in the report. Two files landing on one name get
//!   ` (2)`, ` (3)`... never an overwrite.
//! - **Elements of a file** (streams, forks, an archive's contents: rows
//!   below a file in the file table) go into a `<file>_elements` folder
//!   next to it -- a file can't also be a folder.
//! - **What can't be read is zero-filled and said so**, never a reason to
//!   stop (a bad sector of the evidence).
//! - **Timestamps**: modified and accessed everywhere, created where the
//!   platform sets it (macOS, Windows); a time recorded in local time (FAT,
//!   exFAT) is taken as this machine's local time -- the digits shown stay
//!   the recorded ones.

use std::collections::HashSet;
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::TimeBasis;
use crate::hash::{HashAlgorithm, RunningHash};
use crate::job::CancellationToken;

mod archive;
pub mod list;
pub use archive::{ArchiveKind, ArchiveSink, Prepared, PREPARE_MAX};

/// A name component's bytes at most (common file systems allow 255).
const MAX_NAME: usize = 200;
/// The suffix of the folder holding a file's elements.
pub const ELEMENTS_SUFFIX: &str = "_elements";

/// Where extracted files go, relative to the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// From each selected item down (a selected folder keeps its name).
    FromSelection,
    /// The whole path from the volume's root.
    FullPath,
    /// Every file directly in the destination.
    Flat,
}

impl Layout {
    pub fn parse(s: &str) -> Layout {
        match s {
            "full" => Layout::FullPath,
            "flat" => Layout::Flat,
            _ => Layout::FromSelection,
        }
    }
}

/// `name` as a portable file name; `true` if it had to change.
pub fn sanitize(name: &str) -> (String, bool) {
    let mut out: String = name
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
                || (c as u32) < 0x20
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    // Windows drops trailing dots and spaces.
    let kept = out.trim_end_matches(['.', ' ']).len();
    if kept < out.len() && kept > 0 {
        out.truncate(kept);
        out.push('_');
    }
    // Nothing left once Windows has dropped them (`...`, `  `): a name of
    // its own, never the folder itself.
    if out.trim_end_matches(['.', ' ']).is_empty() {
        out = "_".into();
    }
    let stem = out.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        out.insert(0, '_');
    }
    if out.len() > MAX_NAME {
        // Shortened, its extension kept.
        let ext = out
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|e| e.len() <= 16)
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let mut cut = MAX_NAME - ext.len();
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out = format!("{}{ext}", &out[..cut]);
    }
    let changed = out != name;
    (out, changed)
}

/// How a volume's files map to destination paths.
pub struct Plan {
    root: PathBuf,
    layout: Layout,
    /// The selected items (`FromSelection`); none: the whole volume.
    selected: Vec<String>,
    /// Files that have elements below them.
    containers: HashSet<String>,
    claims: Mutex<Claims>,
}

/// What a plan has given out so far.
#[derive(Default)]
struct Claims {
    /// Destination paths, files and folders alike, lowercased: a destination
    /// on macOS or Windows doesn't tell `A.txt` from `a.txt`.
    used: HashSet<String>,
    /// Each volume folder's destination folder (and whether it had to be
    /// renamed), by its volume path: `/A:B` and `/A?B` both sanitize to
    /// `A_B`, but they are two folders and get two (audit 2026-10-30, A09).
    dirs: std::collections::HashMap<String, (PathBuf, bool)>,
}

impl Claims {
    /// `wanted`, or `wanted (2)`, `(3)`… -- never a path already given out,
    /// nor (`on_disk`) one already there.
    fn claim(&mut self, wanted: PathBuf, on_disk: bool) -> PathBuf {
        let mut candidate = wanted.clone();
        let mut n = 2;
        let key = |p: &Path| p.to_string_lossy().to_lowercase();
        while self.used.contains(&key(&candidate)) || (on_disk && candidate.exists()) {
            let stem = wanted
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let name = match wanted.extension() {
                Some(ext) => format!("{stem} ({n}).{}", ext.to_string_lossy()),
                None => format!("{stem} ({n})"),
            };
            candidate = wanted.with_file_name(name);
            n += 1;
        }
        self.used.insert(key(&candidate));
        candidate
    }
}

impl Plan {
    pub fn new(
        root: PathBuf,
        layout: Layout,
        selected: Vec<String>,
        containers: HashSet<String>,
    ) -> Plan {
        Plan {
            root,
            layout,
            selected,
            containers,
            claims: Mutex::new(Claims::default()),
        }
    }

    /// The folder (relative path components, sanitized) for volume path
    /// `path` itself, and whether a name had to change.
    fn components(&self, path: &str) -> (Vec<String>, bool) {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        // Index of the first component kept.
        let start = match self.layout {
            Layout::Flat => parts.len().saturating_sub(1),
            Layout::FullPath => 0,
            Layout::FromSelection => self
                .selected
                .iter()
                .filter(|s| {
                    path == s.as_str() || path.starts_with(&format!("{}/", s.trim_end_matches('/')))
                })
                .map(|s| {
                    s.split('/')
                        .filter(|p| !p.is_empty())
                        .count()
                        .saturating_sub(1)
                })
                .min()
                .unwrap_or(0),
        };
        let mut out = Vec::new();
        let mut changed = false;
        let mut prefix = String::new();
        for (i, part) in parts.iter().enumerate() {
            prefix.push('/');
            prefix.push_str(part);
            if i < start {
                continue;
            }
            let (mut name, c) = sanitize(part);
            changed |= c;
            let is_container = i + 1 < parts.len() && self.containers.contains(&prefix);
            if self.layout == Layout::Flat
                && i > 0
                && self
                    .containers
                    .contains(&prefix[..prefix.len() - part.len() - 1])
            {
                // Flat: an element is named after its file.
                let (parent, _) = sanitize(parts[i - 1]);
                name = format!("{parent}_{name}");
            }
            if is_container {
                name.push_str(ELEMENTS_SUFFIX);
            }
            out.push(name);
        }
        (out, changed)
    }

    /// The destination of the file at volume path `path` (claimed: never
    /// given out twice, never an existing file, never a folder's name), and
    /// whether its name or folder names had to change -- sanitized or made
    /// unique.
    pub fn file_target(&self, path: &str) -> (PathBuf, bool) {
        self.resolve(path, true)
    }

    /// The destination folder of a volume folder: the same one for every
    /// file below it, never another folder's or a file's.
    pub fn dir_target(&self, path: &str) -> PathBuf {
        self.resolve(path, false).0
    }

    fn resolve(&self, path: &str, file: bool) -> (PathBuf, bool) {
        let (names, mut changed) = self.components(path);
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let skipped = parts.len() - names.len();
        // An archive's plan (empty root) has nothing on disk to avoid.
        let on_disk = !self.root.as_os_str().is_empty();
        let mut claims = self.claims.lock().unwrap_or_else(|p| p.into_inner());
        let mut target = self.root.clone();
        let mut prefix = String::new();
        for (i, part) in parts.iter().enumerate() {
            prefix.push('/');
            prefix.push_str(part);
            let Some(name) = i.checked_sub(skipped).map(|k| &names[k]) else {
                continue;
            };
            if file && i + 1 == parts.len() {
                let wanted = target.join(name);
                let got = claims.claim(wanted.clone(), on_disk);
                changed |= got != wanted;
                return (got, changed);
            }
            let (dir, renamed) = match claims.dirs.get(&prefix) {
                Some(known) => known.clone(),
                None => {
                    let wanted = target.join(name);
                    let got = claims.claim(wanted.clone(), on_disk);
                    let renamed = got != wanted;
                    claims.dirs.insert(prefix.clone(), (got.clone(), renamed));
                    (got, renamed)
                }
            };
            changed |= renamed;
            target = dir;
        }
        if file {
            // No name at all (the volume's root as a file).
            let wanted = target.join("_");
            let got = claims.claim(wanted, on_disk);
            return (got, changed);
        }
        (target, changed)
    }
}

/// A copy: its size, the bytes that couldn't be read (zero-filled), and
/// the digests of what was written.
#[derive(Debug, Clone, Default)]
pub struct Copied {
    pub bytes: u64,
    pub unreadable: u64,
    pub digests: Vec<(String, String)>,
}

/// Reads a source to its end for a copy: unreadable stretches zero-filled
/// (counted), every byte digested and reported, cancellation honored.
pub(crate) struct CopyReader<'a> {
    source: &'a dyn DataSource,
    offset: u64,
    hashers: Vec<Box<dyn RunningHash>>,
    algorithms: &'a [&'a dyn HashAlgorithm],
    unreadable: u64,
    cancel: &'a CancellationToken,
    on_bytes: &'a mut dyn FnMut(u64),
}

impl<'a> CopyReader<'a> {
    pub(crate) fn new(
        source: &'a dyn DataSource,
        algorithms: &'a [&'a dyn HashAlgorithm],
        cancel: &'a CancellationToken,
        on_bytes: &'a mut dyn FnMut(u64),
    ) -> Self {
        CopyReader {
            source,
            offset: 0,
            hashers: algorithms.iter().map(|a| a.new_hasher()).collect(),
            algorithms,
            unreadable: 0,
            cancel,
            on_bytes,
        }
    }

    pub(crate) fn done(self) -> Copied {
        Copied {
            bytes: self.offset,
            unreadable: self.unreadable,
            digests: self
                .algorithms
                .iter()
                .zip(self.hashers)
                .map(|(a, h)| (a.name().to_string(), h.finalize_hex()))
                .collect(),
        }
    }
}

impl CopyReader<'_> {
    /// `buf` filled from `self.offset` whatever happens: a failed or short
    /// read is retried sector by sector (the acquisition's own retry), what
    /// still fails is zeros, counted.
    fn fill(&mut self, buf: &mut [u8]) {
        if let Ok(n) = self.source.read_at(self.offset, buf) {
            if n == buf.len() {
                return;
            }
        }
        let mut failures = Vec::new();
        let data = crate::acquisition::retry_sector_by_sector(
            self.source,
            self.offset,
            buf.len(),
            &mut failures,
            self.cancel,
        );
        // Shorter when cancelled: the next `read` reports it.
        buf[..data.len()].copy_from_slice(&data);
        buf[data.len()..].fill(0);
        self.unreadable += failures.iter().map(|f| f.length).sum::<u64>();
    }
}

impl std::io::Read for CopyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(std::io::Error::other("cancelled"));
        }
        let want = (self.source.len().saturating_sub(self.offset)).min(buf.len() as u64) as usize;
        if want == 0 {
            return Ok(0);
        }
        self.fill(&mut buf[..want]);
        for h in self.hashers.iter_mut() {
            h.update(&buf[..want]);
        }
        self.offset += want as u64;
        (self.on_bytes)(want as u64);
        Ok(want)
    }
}

/// All zeros (eight bytes at a time).
fn is_zero(buf: &[u8]) -> bool {
    let words = buf.chunks_exact(8);
    let tail = words.remainder();
    words
        .map(|w| u64::from_ne_bytes(w.try_into().unwrap_or([1; 8])))
        .all(|w| w == 0)
        && tail.iter().all(|&b| b == 0)
}

/// A failed copy's error: cancellation if that's why.
pub(crate) fn copy_error(e: std::io::Error, cancel: &CancellationToken) -> ForensicsError {
    if cancel.is_cancelled() {
        ForensicsError::Cancelled
    } else {
        e.into()
    }
}

/// Copies `source` to a new file `dest` (its folder created), digesting
/// what it writes. A cancelled copy removes its partial file.
pub fn copy(
    source: &dyn DataSource,
    dest: &Path,
    algorithms: &[&dyn HashAlgorithm],
    buf: &mut [u8],
    cancel: &CancellationToken,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<Copied, ForensicsError> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)?;
    let mut out = std::io::BufWriter::with_capacity(1 << 20, file);
    let mut reader = CopyReader::new(source, algorithms, cancel, on_bytes);
    let result = (|| -> std::io::Result<()> {
        // Zeros are skipped, not written: a hole where the destination
        // supports them (a volume-sized sparse `$BadClus:$Bad` isn't
        // 127 GB of disk), the same bytes either way.
        let mut hole = false;
        loop {
            let n = std::io::Read::read(&mut reader, buf)?;
            if n == 0 {
                break;
            }
            if is_zero(&buf[..n]) {
                out.seek(std::io::SeekFrom::Current(n as i64))?;
                hole = true;
            } else {
                out.write_all(&buf[..n])?;
                hole = false;
            }
        }
        out.flush()?;
        if hole {
            // A trailing hole is only a position: the length says it.
            out.get_ref().set_len(reader.offset)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        drop(out);
        let _ = std::fs::remove_file(dest);
        return Err(copy_error(e, cancel));
    }
    Ok(reader.done())
}

/// A recorded time (`YYYY-MM-DD HH:MM:SS`, as the file table keeps them).
pub fn parse_time(s: &str, basis: TimeBasis) -> Option<SystemTime> {
    use crate::dates::{Fall, Zone};
    let naive = crate::dates::secs_of(s.get(..19)?)?;
    let at = match basis {
        TimeBasis::Utc => naive,
        TimeBasis::Local => match Zone::system().of_local(naive) {
            (_, Fall::Missing) => return None,
            (at, _) => at,
        },
    };
    let span = Duration::from_secs(at.unsigned_abs());
    if at < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(span)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(span)
    }
}

/// Sets a file's or folder's timestamps; what the platform can't set is
/// left alone.
pub fn set_times(
    path: &Path,
    created: Option<SystemTime>,
    modified: Option<SystemTime>,
    accessed: Option<SystemTime>,
) -> std::io::Result<()> {
    if created.is_none() && modified.is_none() && accessed.is_none() {
        return Ok(());
    }
    let mut times = std::fs::FileTimes::new();
    if let Some(m) = modified {
        times = times.set_modified(m);
    }
    if let Some(a) = accessed {
        times = times.set_accessed(a);
    }
    #[cfg(target_os = "macos")]
    if let Some(c) = created {
        use std::os::macos::fs::FileTimesExt;
        times = times.set_created(c);
    }
    #[cfg(windows)]
    if let Some(c) = created {
        use std::os::windows::fs::FileTimesExt;
        times = times.set_created(c);
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = created;
    let mut opts = std::fs::OpenOptions::new();
    if path.is_dir() {
        // A folder is opened as such (Windows needs the backup-semantics
        // flag, and write access to change its times).
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.write(true).custom_flags(0x0200_0000);
        }
        #[cfg(not(windows))]
        opts.read(true);
    } else {
        opts.write(true);
    }
    opts.open(path)?.set_times(times)
}

/// One line of the extraction report.
#[derive(Debug, Clone, Default)]
pub struct ReportRow {
    pub source: String,
    pub path: String,
    pub address: String,
    /// Relative to the destination; empty when nothing was written.
    pub exported: String,
    pub renamed: bool,
    pub size: u64,
    pub deleted: bool,
    pub created: String,
    pub modified: String,
    pub accessed: String,
    pub time_basis: String,
    pub attributes: String,
    pub digests: Vec<(String, String)>,
    /// `exported`, `partial` (some of it unreadable), `error: ...`.
    pub status: String,
}

/// The report's file name, dated (never over an earlier run's).
fn report_file_name(french: bool) -> String {
    let stamp = crate::dates::file_stamp();
    if french {
        format!("rapport_extraction_{stamp}.csv")
    } else {
        format!("extraction_report_{stamp}.csv")
    }
}

/// A report file this run created and keeps open: every rewrite goes
/// through the same handle, never through its path again -- a file put in
/// its place meanwhile (a link to evidence) is never what gets written.
pub struct ReservedReport {
    pub path: PathBuf,
    file: Mutex<std::fs::File>,
}

impl ReservedReport {
    /// `path` created here; `AlreadyExists` if anything is there.
    pub fn create(path: PathBuf) -> std::io::Result<ReservedReport> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok(ReservedReport {
            path,
            file: Mutex::new(file),
        })
    }

    /// The report as it stands now, replacing what was written before.
    pub fn write(
        &self,
        algorithms: &[String],
        rows: &[ReportRow],
        french: bool,
    ) -> std::io::Result<()> {
        let mut file = self.file.lock().unwrap_or_else(|p| p.into_inner());
        file.set_len(0)?;
        file.rewind()?;
        let mut out = std::io::BufWriter::new(&mut *file);
        write_report(&mut out, algorithms, rows, french)?;
        out.flush()
    }
}

/// A new report file in `dir`: two runs in the same second get two reports
/// (`…_2.csv`), and no file already there is ever replaced (audit
/// 2026-10-30, A10).
pub fn reserve_report(dir: &Path, french: bool) -> std::io::Result<ReservedReport> {
    reserve_named(dir, &report_file_name(french))
}

fn reserve_named(dir: &Path, name: &str) -> std::io::Result<ReservedReport> {
    let stem = name.trim_end_matches(".csv");
    for n in 1..1000 {
        let path = if n == 1 {
            dir.join(name)
        } else {
            dir.join(format!("{stem}_{n}.csv"))
        };
        match ReservedReport::create(path) {
            Ok(report) => return Ok(report),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no free report name",
    ))
}

/// The report as CSV (`;`-separated, UTF-8 with a byte order mark: what a
/// spreadsheet opens as is), headers in French or English.
fn write_report(
    out: &mut impl Write,
    algorithms: &[String],
    rows: &[ReportRow],
    french: bool,
) -> std::io::Result<()> {
    let quote = |s: &str| {
        // A cell a spreadsheet would run as a formula (names come from the
        // evidence: `=HYPERLINK(...)`) is kept as text.
        let s = &if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
            format!("'{s}")
        } else {
            s.to_string()
        };
        if s.contains([';', '"', '\n', '\r']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    out.write_all(b"\xEF\xBB\xBF")?;
    let mut headers: Vec<String> = if french {
        [
            "Source",
            "Chemin d'origine",
            "Adresse",
            "Fichier extrait",
            "Nom modifié",
            "Taille",
            "Supprimé",
            "Créé",
            "Modifié",
            "Accédé",
            "Base horaire",
            "Attributs",
        ]
    } else {
        [
            "Source",
            "Original path",
            "Address",
            "Extracted file",
            "Name changed",
            "Size",
            "Deleted",
            "Created",
            "Modified",
            "Accessed",
            "Time basis",
            "Attributes",
        ]
    }
    .iter()
    .map(|s| s.to_string())
    .collect();
    headers.extend(algorithms.iter().cloned());
    headers.push(if french { "Statut" } else { "Status" }.into());
    writeln!(
        out,
        "{}",
        headers
            .iter()
            .map(|h| quote(h))
            .collect::<Vec<_>>()
            .join(";")
    )?;
    let yes_no = |b: bool| {
        if b {
            if french {
                "oui"
            } else {
                "yes"
            }
        } else {
            ""
        }
    };
    for r in rows {
        let mut cells = vec![
            r.source.clone(),
            r.path.clone(),
            r.address.clone(),
            r.exported.clone(),
            yes_no(r.renamed).to_string(),
            r.size.to_string(),
            yes_no(r.deleted).to_string(),
            r.created.clone(),
            r.modified.clone(),
            r.accessed.clone(),
            r.time_basis.clone(),
            r.attributes.clone(),
        ];
        for a in algorithms {
            cells.push(
                r.digests
                    .iter()
                    .find(|(n, _)| n == a)
                    .map(|(_, d)| d.clone())
                    .unwrap_or_default(),
            );
        }
        cells.push(r.status.clone());
        writeln!(
            out,
            "{}",
            cells.iter().map(|c| quote(c)).collect::<Vec<_>>().join(";")
        )?;
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::file_source::FileDataSource;

    #[test]
    fn names_are_made_portable() {
        assert_eq!(sanitize("doc.txt"), ("doc.txt".into(), false));
        assert_eq!(sanitize(":Zone.Identifier").0, "_Zone.Identifier");
        assert_eq!(sanitize("a<b>c?.txt").0, "a_b_c_.txt");
        assert_eq!(sanitize("CON").0, "_CON");
        assert_eq!(sanitize("com1.log").0, "_com1.log");
        assert_eq!(sanitize("trailing. ").0, "trailing_");
        assert_eq!(sanitize("..").0, "_");
        assert_eq!(sanitize("...").0, "_");
        assert_eq!(sanitize("   ").0, "_");
        assert_eq!(sanitize(". .").0, "_");
        let long = format!("{}.jpeg", "é".repeat(300));
        let (s, changed) = sanitize(&long);
        assert!(changed && s.len() <= MAX_NAME && s.ends_with(".jpeg"));
    }

    #[test]
    fn paths_follow_the_layout() {
        let containers: HashSet<String> = ["/docs/a.txt".to_string()].into();
        let root = std::env::temp_dir().join("forensics-export-test-none");
        let sel = Plan::new(
            root.clone(),
            Layout::FromSelection,
            vec!["/docs".into()],
            containers.clone(),
        );
        assert_eq!(sel.dir_target("/docs/sub"), root.join("docs/sub"));
        assert_eq!(
            sel.file_target("/docs/a.txt/:Zone.Identifier").0,
            root.join("docs/a.txt_elements/_Zone.Identifier")
        );
        let full = Plan::new(
            root.clone(),
            Layout::FullPath,
            Vec::new(),
            containers.clone(),
        );
        assert_eq!(full.dir_target("/docs/sub"), root.join("docs/sub"));
        let flat = Plan::new(root.clone(), Layout::Flat, Vec::new(), containers);
        assert_eq!(flat.file_target("/docs/sub/b.txt").0, root.join("b.txt"));
        // The same name twice: the second is numbered.
        assert_eq!(flat.file_target("/other/b.txt").0, root.join("b (2).txt"));
        assert_eq!(
            flat.file_target("/docs/a.txt/:Zone.Identifier").0,
            root.join("a.txt__Zone.Identifier")
        );
    }

    fn test_meta() -> crate::datasource::SourceMetadata {
        crate::datasource::SourceMetadata {
            display_name: "test".into(),
            backend_kind: crate::datasource::BackendKind::LocalFile,
            origin_path: None,
            size: 0,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        }
    }

    /// Claims `len` bytes; reads fail in `bad`, and stop at `real` (a
    /// source shorter than it says).
    struct Damaged {
        data: Vec<u8>,
        len: u64,
        bad: std::ops::Range<u64>,
        meta: crate::datasource::SourceMetadata,
    }

    impl DataSource for Damaged {
        fn len(&self) -> u64 {
            self.len
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let end = offset + buf.len() as u64;
            if offset < self.bad.end && end > self.bad.start {
                return Err(std::io::Error::other("bad sector"));
            }
            let real = self.data.len() as u64;
            if offset >= real {
                return Ok(0);
            }
            let n = (real - offset).min(buf.len() as u64) as usize;
            buf[..n].copy_from_slice(&self.data[offset as usize..offset as usize + n]);
            Ok(n)
        }
        fn metadata(&self) -> &crate::datasource::SourceMetadata {
            &self.meta
        }
        fn block_size_hint(&self) -> u32 {
            512
        }
    }

    #[test]
    fn damage_costs_only_what_is_unreadable() {
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 200 + 1) as u8).collect();
        let source = Damaged {
            data: data.clone(),
            len: 10_000,
            bad: 1024..1536,
            meta: test_meta(),
        };
        let dir = std::env::temp_dir().join(format!("forensics-damage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dest = dir.join("out.bin");
        let mut buf = vec![0u8; 4096];
        let copied = copy(
            &source,
            &dest,
            &[],
            &mut buf,
            &CancellationToken::new(),
            &mut |_| {},
        )
        .unwrap();
        // One bad sector, and the 1808 bytes the source claims but lacks.
        assert_eq!(copied.unreadable, 512 + (10_000 - 8192));
        let out = std::fs::read(&dest).unwrap();
        assert_eq!(out.len(), 10_000);
        assert_eq!(&out[..1024], &data[..1024]);
        assert!(out[1024..1536].iter().all(|&b| b == 0));
        assert_eq!(&out[1536..8192], &data[1536..]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zeros_become_holes_of_the_same_length() {
        let mut data = vec![0u8; 3 * 4096];
        data[4096] = 7;
        let source = Damaged {
            len: data.len() as u64,
            data: data.clone(),
            bad: 0..0,
            meta: test_meta(),
        };
        let dir = std::env::temp_dir().join(format!("forensics-holes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dest = dir.join("out.bin");
        let mut buf = vec![0u8; 4096];
        copy(
            &source,
            &dest,
            &[],
            &mut buf,
            &CancellationToken::new(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_cells_never_run_as_formulas() {
        let dir = std::env::temp_dir().join(format!("forensics-csv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("r.csv");
        let _ = std::fs::remove_file(&path);
        let row = ReportRow {
            path: "/=HYPERLINK(\"x\")".into(),
            exported: "=cmd".into(),
            ..Default::default()
        };
        ReservedReport::create(path.clone())
            .unwrap()
            .write(&[], &[row], false)
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(";'=cmd;"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_differing_by_case_are_numbered() {
        let plan = Plan::new(PathBuf::new(), Layout::Flat, Vec::new(), HashSet::new());
        assert_eq!(plan.file_target("/a/A.txt").0, PathBuf::from("A.txt"));
        assert_eq!(plan.file_target("/b/a.txt").0, PathBuf::from("a (2).txt"));
    }

    #[test]
    fn a_copy_digests_and_keeps_times() {
        let dir = std::env::temp_dir().join(format!("forensics-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dest = dir.join("sub/out.bin");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("in.bin"), b"hello").unwrap();
        let source = FileDataSource::open(&dir.join("in.bin")).unwrap();
        let sha = crate::hash::algorithm("SHA-256").unwrap();
        let mut buf = vec![0u8; 3];
        let copied = copy(
            &source,
            &dest,
            &[sha.as_ref()],
            &mut buf,
            &CancellationToken::new(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello");
        assert_eq!(
            copied.digests[0].1,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let t = parse_time("2020-05-06 07:08:09", TimeBasis::Utc).unwrap();
        set_times(&dest, Some(t), Some(t), Some(t)).unwrap();
        assert_eq!(std::fs::metadata(&dest).unwrap().modified().unwrap(), t);
        // Never over an existing file.
        assert!(copy(
            &source,
            &dest,
            &[],
            &mut buf,
            &CancellationToken::new(),
            &mut |_| {}
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two runs reporting into one folder under the same name (the same
    /// second) each keep their report; a report rewritten goes to its own
    /// file even if its path now names another (audit 2026-10-30, A10, and
    /// Codex's review of its fix).
    #[test]
    fn two_reports_under_one_name_are_two_files_each_written_through_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let first = reserve_named(dir.path(), "r.csv").unwrap();
        first.write(&[], &[], true).unwrap();
        let written = std::fs::read(&first.path).unwrap();
        let second = reserve_named(dir.path(), "r.csv").unwrap();
        let third = reserve_named(dir.path(), "r.csv").unwrap();
        assert_eq!(second.path, dir.path().join("r_2.csv"));
        assert_eq!(third.path, dir.path().join("r_3.csv"));
        assert_eq!(std::fs::read(&first.path).unwrap(), written);
        #[cfg(unix)]
        {
            let evidence = dir.path().join("evidence.dd");
            std::fs::write(&evidence, b"evidence").unwrap();
            std::fs::remove_file(&second.path).unwrap();
            std::os::unix::fs::symlink(&evidence, &second.path).unwrap();
            second.write(&[], &[], true).unwrap();
            assert_eq!(std::fs::read(&evidence).unwrap(), b"evidence");
        }
    }

    /// `/A:B` (a file) and `/A?B/child` both sanitize to `A_B`: two
    /// destinations, whichever comes first, and a renamed one says so
    /// (audit 2026-10-30, A09).
    #[test]
    fn names_that_sanitize_alike_get_their_own_destinations() {
        for file_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let plan = Plan::new(
                dir.path().to_path_buf(),
                Layout::FullPath,
                Vec::new(),
                HashSet::new(),
            );
            let (file, child) = if file_first {
                let file = plan.file_target("/A:B").0;
                (file, plan.file_target("/A?B/child").0)
            } else {
                let child = plan.file_target("/A?B/child").0;
                (plan.file_target("/A:B").0, child)
            };
            assert_ne!(Some(file.as_path()), child.parent());
            // The same folder for everything below it.
            assert_eq!(plan.dir_target("/A?B"), child.parent().unwrap());
            assert_eq!(plan.file_target("/A?B/other").0.parent(), child.parent());
            std::fs::write(&file, b"f").unwrap();
            std::fs::create_dir_all(child.parent().unwrap()).unwrap();
            std::fs::write(&child, b"c").unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let plan = Plan::new(
            dir.path().to_path_buf(),
            Layout::FullPath,
            Vec::new(),
            HashSet::new(),
        );
        assert!(!plan.file_target("/normal.txt").1);
        let (second, renamed) = plan.file_target("/NORMAL.txt");
        assert!(renamed);
        assert_eq!(second.file_name().unwrap(), "NORMAL (2).txt");
    }
}
