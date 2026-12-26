//! Volume inventory (§9, "instantané de volume"): every file and directory
//! of a mounted volume written into the case's file table
//! (`case::file_refs`), each under its entry address -- the precise,
//! durable identity tags, notes and (later) treatment results hang off.
//!
//! Bridges `filesystem` (what's on the volume) and `case` (where it's
//! recorded) without either depending on the other. Where the rows actually
//! go is the caller's [`InventorySink`]: the app writes each directory in
//! its own short case transaction step, so a long inventory never holds the
//! case for its whole run.

use std::collections::HashMap;

use crate::case::file_refs::NewFile;
use crate::filesystem::container::compose_all;
use crate::filesystem::{
    join_path, walk_dirs, DirEntry, FileSystem, UnreachableEntry, UsageAccumulator, UsagePeriod,
};
use crate::job::CancellationToken;

/// Address of the synthetic bucket deleted/orphaned entries with no live
/// parent are filed under (§9) -- never a real filesystem address (every
/// real one carries a `<scheme>:` prefix; this deliberately doesn't), so it
/// can never collide with one, on any filesystem module, now or later.
/// Named after Sleuth Kit/Autopsy's own equivalent ("$OrphanFiles" there), a term
/// examiners already recognize, rather than inventing a French label for a
/// synthetic forensic construct like FAT/exFAT/NTFS's own "$"-prefixed
/// metadata files are never translated either.
pub const ORPHANS_ADDRESS: &str = "orphans";
const ORPHANS_NAME: &str = "[orphans]";

/// Whether `address` is a volume's orphans folder: this synthetic bucket, or
/// the one NTFS lists at its root -- told by its address, never by its name
/// (`[orphans]`, or `[orphans] (2)`... when a real folder of the root bears
/// it).
pub fn is_orphans_bucket(address: &str) -> bool {
    use crate::filesystem::ntfs::{OLD_ORPHANS_FOLDER_ADDRESS, ORPHANS_FOLDER_ADDRESS};
    [
        ORPHANS_ADDRESS,
        ORPHANS_FOLDER_ADDRESS,
        OLD_ORPHANS_FOLDER_ADDRESS,
    ]
    .contains(&address)
}

/// Max entries per `InventorySink::write_dir` call during the tree walk --
/// see the call site's own doc comment (a directory bigger than this is
/// written in several short case-lock steps instead of one long one).
const TREE_WRITE_CHUNK: usize = 500;

/// Where an inventory's rows go, one directory at a time.
pub trait InventorySink {
    /// Writes `files` under `parent_file_id`, returning their row ids in
    /// order (see `file_refs::upsert_files`).
    fn write_dir(
        &mut self,
        parent_file_id: Option<i64>,
        files: &[NewFile],
    ) -> Result<Vec<i64>, String>;
}

/// Which step of the inventory is running -- shown as its own progress
/// dialog. `Tree` is the directory walk that builds the tree; `Orphans` is
/// the whole-volume pass for deleted/orphaned entries (NTFS: every MFT
/// record).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InventoryPhase {
    /// Whole-volume read of the filesystem's own structures (NTFS: every
    /// MFT record) -- only when the module has one
    /// ([`FileSystem::has_unreachable_scan`]); runs first so the slow part
    /// gets its own progress bar.
    Scan,
    Tree,
    Orphans,
}

/// One progress report. `found` is the running row count; `processed` /
/// `total` (both `Some` or both `None`) is how far a step of known size has
/// got -- only the orphan scan has one (records examined of the MFT's total).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryProgress {
    pub phase: InventoryPhase,
    /// 1-based position of this step among `steps` (3 with a scan phase,
    /// else 2).
    pub step: u8,
    pub steps: u8,
    pub found: u64,
    pub processed: Option<u64>,
    pub total: Option<u64>,
}

impl InventoryProgress {
    fn new(phase: InventoryPhase, step: u8, steps: u8, found: u64) -> Self {
        Self {
            phase,
            step,
            steps,
            found,
            processed: None,
            total: None,
        }
    }
}

/// Where a finished whole-volume scan is kept between runs (the on-disk scan
/// cache, `crate::scan_cache`). Every method is best effort: a store that
/// can't load or save just means the scan runs again.
pub trait ScanStore {
    fn load(&self) -> Option<Vec<UnreachableEntry>>;
    fn store(&self, entries: &[UnreachableEntry]);
    /// Forget what's stored -- a forced rescan must not be answered from it.
    fn clear(&self);
}

#[derive(Debug, Clone, PartialEq)]
pub struct InventoryOutcome {
    /// Rows written, the root included.
    pub found: u64,
    pub cancelled: bool,
    /// The volume's usage period, gathered by the tree walk itself (the same
    /// rules as `scan_usage_period`). `None` unless the walk ran to the end.
    pub usage_period: Option<UsagePeriod>,
}

/// Walks `fs` (root first, parents before children -- `walk_dirs`) and
/// writes every entry through `sink`: the root as its own row, then each
/// directory's listing with `parent_file_id` pointing at the directory's
/// row. `.`/`..` are pointers, not files, and are left out; deleted and
/// virtual entries are real rows. `progress` gets the running count after
/// each directory. Once the walk finishes cleanly, a second pass
/// ([`FileSystem::scan_unreachable`], a no-op on FAT/exFAT) files in
/// whatever a live tree walk structurally can't show: a deleted file goes
/// under its still-live parent (already in the tree above, so already
/// written) when known, or, along with a genuine orphan, under one
/// synthetic `[orphans]` bucket row created the first time it's needed.
/// Stops at the first sink error (returned) or on `cancel`.
pub fn inventory_volume(
    fs: &dyn FileSystem,
    sink: &mut dyn InventorySink,
    cancel: &CancellationToken,
    scan_store: Option<&dyn ScanStore>,
    progress: &mut dyn FnMut(InventoryProgress),
) -> Result<InventoryOutcome, String> {
    let root_address = fs.root_address();
    let root = NewFile {
        address: root_address.clone(),
        name: "/".to_string(),
        path: "/".to_string(),
        is_dir: true,
        ..Default::default()
    };
    let root_id = sink.write_dir(None, std::slice::from_ref(&root))?[0];
    // Row id of every directory written so far, by address -- how a
    // directory's own listing finds its parent row when the walk reaches it.
    let mut dir_ids = HashMap::from([(root_address, root_id)]);
    // Path of every directory written, by row id: an entry step 3 files
    // under it takes it, never a guess of its own.
    let mut dir_paths: HashMap<i64, String> = HashMap::from([(root_id, "/".to_string())]);
    let mut own_orphans_id = None;
    // The folder the volume lists its orphans in, by its name at the root.
    let own_orphans = fs.orphans_folder();
    // The root's own names: a bucket of our own takes one none of them has.
    let mut root_names: Vec<String> = Vec::new();
    let mut found = 1u64;
    // The volume's own objects seen so far (the root included) -- what
    // `estimated_entries` counts, and so what the tree step's bar is measured
    // against. Not `found`, which also counts the elements *inside* files (a
    // resource fork is an extended attribute, not one of the volume's
    // objects): against `found`, a system volume whose 247 000 forks pushed
    // it past its own estimate showed progress "beyond 100 %".
    let mut walked = 1u64;
    let mut failure = None;
    let mut usage = UsageAccumulator::default();

    // Step 1 (only for a module with a whole-volume scan): read the
    // filesystem's own structures once, up front, keeping what a live walk
    // can't show for step 3. Its own known size (records/inodes) drives a
    // real progress bar.
    let has_scan = fs.has_unreachable_scan();
    let steps: u8 = if has_scan { 3 } else { 2 };
    let mut unreachable = Vec::new();
    if has_scan {
        if let Some(cached) = scan_store.and_then(|store| store.load()) {
            // Same volume already scanned: no MFT/inode read at all. The
            // step still reports, as instantly complete, so the dialog's
            // numbering doesn't change.
            let n = cached.len() as u64;
            progress(InventoryProgress {
                phase: InventoryPhase::Scan,
                step: 1,
                steps,
                found: n,
                processed: Some(n),
                total: Some(n),
            });
            fs.preload_unreachable(cached.clone());
            unreachable = cached;
        } else {
            let scanned = std::cell::Cell::new(0u64);
            let report = std::cell::RefCell::new(&mut *progress);
            fs.scan_unreachable_with_progress(
                &mut |u| {
                    if cancel.is_cancelled() {
                        return false;
                    }
                    unreachable.push(u);
                    scanned.set(scanned.get() + 1);
                    true
                },
                &mut |processed, total| {
                    (report.borrow_mut())(InventoryProgress {
                        phase: InventoryPhase::Scan,
                        step: 1,
                        steps,
                        found: scanned.get(),
                        processed: Some(processed),
                        total: Some(total),
                    });
                },
            );
            if !cancel.is_cancelled() {
                if let Some(store) = scan_store {
                    store.store(&unreachable);
                }
            }
        }
    }
    let tree_step = if has_scan { 2 } else { 1 };
    let estimate = fs.estimated_entries();

    if !cancel.is_cancelled() {
        walk_dirs(fs, &mut |dir| {
            if cancel.is_cancelled() {
                return false;
            }
            usage.add_dir(dir.path, dir.entries);
            let Some(&parent_id) = dir_ids.get(dir.address) else {
                return true;
            };
            let entries: Vec<&DirEntry> = dir
                .entries
                .iter()
                .filter(|e| e.name != "." && e.name != "..")
                .collect();
            if parent_id == root_id {
                root_names.extend(entries.iter().map(|e| e.name.clone()));
            }
            let files: Vec<NewFile> = entries.iter().map(|e| new_file(dir.path, e)).collect();
            // One `sink.write_dir` call per (bounded) chunk, not per
            // directory: a single real-world directory can hold tens of
            // thousands of entries (a flat Downloads/Mail/cache folder),
            // and `write_dir` holds the app's one case-wide lock for its
            // whole call (caught live, 2026-09-27: a big "Données" volume
            // made every other command stall for as long as its biggest
            // directory's upsert took). Chunking keeps each lock hold
            // short regardless of directory size, preserving the "app
            // writes each directory in its own *short* case transaction
            // step" invariant this module's own doc comment promises.
            for (chunk, source) in files
                .chunks(TREE_WRITE_CHUNK)
                .zip(entries.chunks(TREE_WRITE_CHUNK))
            {
                if cancel.is_cancelled() {
                    return false;
                }
                match sink.write_dir(Some(parent_id), chunk) {
                    Ok(ids) => {
                        for ((file, entry), id) in chunk.iter().zip(source).zip(ids) {
                            if file.is_dir {
                                dir_ids.insert(file.address.clone(), id);
                                dir_paths.insert(id, file.path.clone());
                                // The volume's own root "[orphans]"
                                // folder (NTFS lists one) is where the
                                // orphans go: the tree reads its counts by
                                // that row's address.
                                if parent_id == root_id
                                    && file.is_virtual
                                    && own_orphans.as_deref() == Some(file.name.as_str())
                                {
                                    own_orphans_id = Some(id);
                                }
                                continue;
                            }
                            // The elements inside a file (a resource fork)
                            // hang off the file's own row.
                            let inside = child_files(fs, entry, &file.path);
                            if inside.is_empty() {
                                continue;
                            }
                            match sink.write_dir(Some(id), &inside) {
                                Ok(_) => found += inside.len() as u64,
                                Err(e) => {
                                    failure = Some(e);
                                    return false;
                                }
                            }
                        }
                        found += chunk.len() as u64;
                        walked += chunk.len() as u64;
                        // An estimate is only a guess (a sealed system volume's
                        // counters ran 12 % under the real count): once the
                        // walk has passed it, the bar turns indeterminate --
                        // next to the running count -- rather than sit at a
                        // made-up 100 %.
                        let within = estimate.filter(|&e| walked <= e);
                        progress(InventoryProgress {
                            processed: within.map(|_| walked),
                            total: within,
                            ..InventoryProgress::new(InventoryPhase::Tree, tree_step, steps, found)
                        });
                    }
                    Err(e) => {
                        failure = Some(e);
                        return false;
                    }
                }
            }
            true
        });
    }

    if failure.is_none() && !cancel.is_cancelled() && !unreachable.is_empty() {
        // Step 3. Live directories already written above, keyed by their
        // own address; an unreachable *directory* written below is added
        // here too as it's written. Scan order (MFT record order) is not
        // parent-before-child, so entries are first linked to their deleted
        // parents the module's own way and ordered parents first: otherwise
        // a child scanned before its parent fell to the orphans bucket, and
        // every recovered folder showed empty in the tree's counts.
        fs.link_unreachable(&mut unreachable);
        let unreachable = parents_first(unreachable);
        let mut orphans_id = own_orphans_id;
        let total = unreachable.len() as u64;
        for (i, u) in unreachable.into_iter().enumerate() {
            if cancel.is_cancelled() {
                break;
            }
            let parent_id = match u.parent_address.as_deref().and_then(|a| dir_ids.get(a)) {
                Some(&id) => id,
                None => match orphans_id {
                    Some(id) => id,
                    None => {
                        let compare = fs.name_compare();
                        let name = std::iter::once(ORPHANS_NAME.to_string())
                            .chain((2u64..).map(|i| format!("{ORPHANS_NAME} ({i})")))
                            .find(|n| !root_names.iter().any(|r| compare.eq(r, n)))
                            .unwrap_or_default();
                        let bucket = NewFile {
                            address: ORPHANS_ADDRESS.to_string(),
                            path: format!("/{name}"),
                            name,
                            is_dir: true,
                            is_virtual: true,
                            ..Default::default()
                        };
                        match sink.write_dir(Some(root_id), std::slice::from_ref(&bucket)) {
                            Ok(ids) => {
                                found += 1;
                                orphans_id = Some(ids[0]);
                                dir_paths.insert(ids[0], bucket.path.clone());
                                ids[0]
                            }
                            Err(e) => {
                                failure = Some(e);
                                break;
                            }
                        }
                    }
                },
            };
            let file = unreachable_file(&u, dir_paths.get(&parent_id).map(String::as_str));
            match sink.write_dir(Some(parent_id), std::slice::from_ref(&file)) {
                Ok(ids) => {
                    if file.is_dir {
                        dir_paths.insert(ids[0], file.path.clone());
                        dir_ids.insert(file.address, ids[0]);
                    }
                    found += 1;
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
            let done = i as u64 + 1;
            if done.is_multiple_of(500) || done == total {
                progress(InventoryProgress {
                    phase: InventoryPhase::Orphans,
                    step: 3,
                    steps,
                    found,
                    processed: Some(done),
                    total: Some(total),
                });
            }
        }
    }

    match failure {
        Some(e) => Err(e),
        None => {
            let cancelled = cancel.is_cancelled();
            Ok(InventoryOutcome {
                found,
                cancelled,
                // A walk stopped by cancellation saw only part of the tree.
                usage_period: (!cancelled).then(|| usage.into_period()),
            })
        }
    }
}

/// The file-table row for `entry`, listed in directory `dir` -- also what
/// marking a single entry from the browser writes, so both land on the same
/// row.
pub fn new_file(dir: &str, entry: &DirEntry) -> NewFile {
    NewFile {
        path: join_path(dir, &entry.name),
        ..from_entry(entry)
    }
}

/// The rows for the elements *inside* the file `entry` (listed at
/// `file_path`): its resource fork, its alternate data streams -- read from
/// its container, addressed `<file address>!<inner address>`, filed under
/// `<file path>/<name>`.
///
/// An **archive's** entries are deliberately left out: a volume can hold
/// thousands of archives, so their contents are browsed on demand and
/// inventoried only by an explicit treatment (`TODO-elements-enfants.md`).
/// Best effort like the rest of the walk: a container that can't be opened
/// or listed simply yields no rows -- it must not cost the file's siblings
/// (§22), and a deleted file's container isn't attempted.
fn child_files(fs: &dyn FileSystem, entry: &DirEntry, file_path: &str) -> Vec<NewFile> {
    let Some(children) = entry.children else {
        return Vec::new();
    };
    // Never an archive's entries: `open_container` only returns a file's
    // own elements (streams, forks) -- archives are expanded on demand only.
    if children.count == Some(0) || entry.deleted {
        return Vec::new();
    }
    let Ok(Some(container)) = fs.open_container(&entry.address) else {
        return Vec::new();
    };
    let Ok(listing) = container.read_dir("/") else {
        return Vec::new();
    };
    compose_all(&entry.address, listing)
        .iter()
        .map(|e| new_file(file_path, e))
        .collect()
}

/// `entries` reordered so an unreachable directory comes before every
/// entry whose `parent_address` is it, directly or not (stable otherwise).
/// A parent chain is followed at most `MAX_DEPTH` hops: a corrupt cycle
/// just stops counting.
fn parents_first(entries: Vec<UnreachableEntry>) -> Vec<UnreachableEntry> {
    const MAX_DEPTH: usize = 256;
    let index: HashMap<&str, usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, u)| u.entry.is_dir)
        .map(|(i, u)| (u.entry.address.as_str(), i))
        .collect();
    let depth: Vec<usize> = entries
        .iter()
        .map(|u| {
            let mut d = 0;
            let mut parent = u.parent_address.as_deref();
            while let Some(&i) = parent.and_then(|p| index.get(p)) {
                d += 1;
                if d >= MAX_DEPTH {
                    break;
                }
                parent = entries[i].parent_address.as_deref();
            }
            d
        })
        .collect();
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| depth[i]);
    let mut slots: Vec<Option<UnreachableEntry>> = entries.into_iter().map(Some).collect();
    order.into_iter().filter_map(|i| slots[i].take()).collect()
}

/// The file-table row for an entry [`FileSystem::scan_unreachable`] found,
/// filed in the folder at `dir` (its live parent, a recovered folder, the
/// `[orphans]` bucket): its path is that folder's -- an orphan's below
/// `/[orphans]`, never beside the root's files. Its own `path_hint` (`/name`)
/// only when the folder's path is unknown.
fn unreachable_file(u: &UnreachableEntry, dir: Option<&str>) -> NewFile {
    match dir {
        Some(dir) => new_file(dir, &u.entry),
        None => NewFile {
            path: u.path_hint.clone(),
            ..from_entry(&u.entry)
        },
    }
}

fn from_entry(entry: &DirEntry) -> NewFile {
    NewFile {
        address: entry.address.clone(),
        name: entry.name.clone(),
        path: String::new(),
        is_dir: entry.is_dir,
        is_deleted: entry.deleted,
        is_virtual: entry.virtual_file,
        fs_node_id: i64::try_from(entry.node_id).ok(),
        size_bytes: i64::try_from(entry.logical_size).ok(),
        created: entry.created.clone(),
        modified: entry.modified.clone(),
        accessed: entry.accessed.clone(),
        attributes: Some(entry.attributes.join(", ")),
        time_basis: entry.time_basis.map(|b| {
            match b {
                crate::filesystem::TimeBasis::Utc => "utc",
                crate::filesystem::TimeBasis::Local => "local",
            }
            .to_string()
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::{DataSource, SourceMetadata};
    use crate::error::ForensicsError;
    use crate::filesystem::{FsInfo, NameCompare};
    use std::cell::RefCell;
    use std::sync::Arc;

    fn entry(name: &str, address: &str, deleted: bool) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: name.to_string(),
            is_dir: false,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: address.to_string(),
        }
    }

    /// A stub volume with no live entries at all: `walk_dirs` writes only
    /// the root, and `scan_unreachable` reports one file recovered under
    /// its still-live parent (the root itself) and one genuine orphan --
    /// enough to exercise the second pass without a real filesystem.
    /// `.0`: the volume lists its own root "[orphans]" folder (NTFS); `.1`:
    /// its root has a real folder named `[orphans]`.
    struct FakeFs(bool, bool);

    impl FileSystem for FakeFs {
        fn name_compare(&self) -> NameCompare {
            NameCompare::Insensitive
        }

        fn info(&self) -> Result<FsInfo, ForensicsError> {
            unimplemented!()
        }
        fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            if path != "/" {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            if self.1 {
                out.push(DirEntry {
                    is_dir: true,
                    ..entry("[ORPHANS]", "fake:real", false)
                });
            }
            if self.0 {
                out.push(DirEntry {
                    is_dir: true,
                    virtual_file: true,
                    ..entry(ORPHANS_NAME, "fake:virtual:orphans", false)
                });
            }
            Ok(out)
        }
        fn orphans_folder(&self) -> Option<String> {
            self.0.then(|| ORPHANS_NAME.to_string())
        }
        fn open_file(&self, _path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            unimplemented!()
        }
        fn read_dir_raw(
            &self,
            _path: &str,
            _address: Option<&str>,
        ) -> Result<Vec<DirEntry>, ForensicsError> {
            unimplemented!()
        }
        fn root_address(&self) -> String {
            "fake:root".to_string()
        }
        fn has_unreachable_scan(&self) -> bool {
            true
        }
        fn scan_unreachable(&self, sink: &mut dyn FnMut(UnreachableEntry) -> bool) {
            let deleted = UnreachableEntry {
                entry: entry("recovered.txt", "fake:1", true),
                parent_address: Some("fake:root".to_string()),
                path_hint: "/recovered.txt".to_string(),
            };
            if !sink(deleted) {
                return;
            }
            let orphan = UnreachableEntry {
                entry: entry("lost.txt", "fake:2", false),
                parent_address: None,
                path_hint: "/lost.txt".to_string(),
            };
            sink(orphan);
        }
    }

    /// A volume with one directory of three files and (optionally) a
    /// cheap entry count, like HFS+/APFS.
    struct CountedFs(Option<u64>);

    impl FileSystem for CountedFs {
        fn name_compare(&self) -> NameCompare {
            NameCompare::Insensitive
        }
        fn info(&self) -> Result<FsInfo, ForensicsError> {
            unimplemented!()
        }
        fn read_dir(&self, _path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            Ok((1..=3)
                .map(|i| entry(&format!("f{i}"), &format!("c:{i}"), false))
                .collect())
        }
        fn open_file(&self, _path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            unimplemented!()
        }
        fn read_dir_raw(
            &self,
            _path: &str,
            _address: Option<&str>,
        ) -> Result<Vec<DirEntry>, ForensicsError> {
            unimplemented!()
        }
        fn root_address(&self) -> String {
            "c:root".to_string()
        }
        fn estimated_entries(&self) -> Option<u64> {
            self.0
        }
    }

    fn tree_progress(estimate: Option<u64>) -> Vec<(Option<u64>, Option<u64>)> {
        let mut seen = Vec::new();
        inventory_volume(
            &CountedFs(estimate),
            &mut VecSink::default(),
            &CancellationToken::new(),
            None,
            &mut |p| {
                if p.phase == InventoryPhase::Tree {
                    seen.push((p.processed, p.total));
                }
            },
        )
        .unwrap();
        seen
    }

    #[test]
    fn a_filesystem_with_an_entry_count_gets_a_determinate_tree_step() {
        // An estimate of 100 holds: root + 3 files = 4 of 100.
        assert!(tree_progress(Some(100))
            .iter()
            .all(|&(p, t)| (p, t) == (Some(4), Some(100))));
        // An estimate the walk has passed (2 < 4) is simply wrong: the bar
        // goes indeterminate instead of showing a made-up 100 %.
        assert!(tree_progress(Some(2))
            .iter()
            .all(|&(p, t)| p.is_none() && t.is_none()));
    }

    #[test]
    fn a_filesystem_without_a_count_keeps_an_indeterminate_tree_step() {
        assert!(tree_progress(None)
            .iter()
            .all(|&(p, t)| p.is_none() && t.is_none()));
    }

    #[derive(Default)]
    struct VecSink {
        next_id: RefCell<i64>,
        rows: RefCell<Vec<(Option<i64>, NewFile)>>,
    }

    impl InventorySink for VecSink {
        fn write_dir(
            &mut self,
            parent: Option<i64>,
            files: &[NewFile],
        ) -> Result<Vec<i64>, String> {
            let mut ids = Vec::new();
            for f in files {
                let mut next = self.next_id.borrow_mut();
                *next += 1;
                ids.push(*next);
                self.rows.borrow_mut().push((parent, f.clone()));
            }
            Ok(ids)
        }
    }

    /// A volume with a single directory of `n` entries -- big enough, in
    /// the test below, to span several `TREE_WRITE_CHUNK`-sized writes.
    struct BigDirFs(usize);

    impl FileSystem for BigDirFs {
        fn name_compare(&self) -> NameCompare {
            NameCompare::Insensitive
        }
        fn info(&self) -> Result<FsInfo, ForensicsError> {
            unimplemented!()
        }
        fn read_dir(&self, _path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            Ok((0..self.0)
                .map(|i| entry(&format!("f{i}"), &format!("b:{i}"), false))
                .collect())
        }
        fn open_file(&self, _path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            unimplemented!()
        }
        fn read_dir_raw(
            &self,
            _path: &str,
            _address: Option<&str>,
        ) -> Result<Vec<DirEntry>, ForensicsError> {
            unimplemented!()
        }
        fn root_address(&self) -> String {
            "b:root".to_string()
        }
    }

    /// Same as `VecSink`, plus the size of every `write_dir` call it saw --
    /// what the test below needs to check chunking, without `VecSink`
    /// itself (used by every other test here) having to carry that along.
    #[derive(Default)]
    struct ChunkTrackingSink {
        inner: VecSink,
        call_sizes: RefCell<Vec<usize>>,
    }

    impl InventorySink for ChunkTrackingSink {
        fn write_dir(
            &mut self,
            parent: Option<i64>,
            files: &[NewFile],
        ) -> Result<Vec<i64>, String> {
            self.call_sizes.borrow_mut().push(files.len());
            self.inner.write_dir(parent, files)
        }
    }

    #[test]
    fn a_directory_bigger_than_the_chunk_size_is_written_in_several_short_calls() {
        let n = TREE_WRITE_CHUNK * 2 + 7;
        let mut sink = ChunkTrackingSink::default();
        let outcome = inventory_volume(
            &BigDirFs(n),
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();

        assert_eq!(outcome.found, n as u64 + 1); // + the root itself
        let sizes = sink.call_sizes.into_inner();
        // Root (1) + 3 chunks of the big directory (chunk, chunk, remainder).
        assert_eq!(sizes, vec![1, TREE_WRITE_CHUNK, TREE_WRITE_CHUNK, 7]);
        assert!(sizes.iter().all(|&s| s <= TREE_WRITE_CHUNK));
    }

    /// A root holding three files: `fork` (a resource fork inside),
    /// `zipped` (an archive) and `gone` (a deleted file that claims a fork).
    struct ForkFs;

    impl FileSystem for ForkFs {
        fn name_compare(&self) -> NameCompare {
            NameCompare::Insensitive
        }
        fn info(&self) -> Result<FsInfo, ForensicsError> {
            unimplemented!()
        }
        fn read_dir(&self, _path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            use crate::filesystem::{ChildInfo, ChildKind};
            let with = |name: &str, addr: &str, kind, deleted| {
                let mut e = entry(name, addr, deleted);
                e.created = Some(
                    match name {
                        "fork" => "2020-01-01 00:00:00",
                        "zipped" => "2019-05-05 00:00:00",
                        _ => "2018-08-08 00:00:00",
                    }
                    .to_string(),
                );
                e.modified = Some(
                    match name {
                        "zipped" => "2023-03-03 00:00:00",
                        _ => "2021-01-01 00:00:00",
                    }
                    .to_string(),
                );
                e.children = Some(ChildInfo {
                    kind,
                    count: Some(1),
                });
                e
            };
            Ok(vec![
                with("fork", "x:1", ChildKind::ResourceFork, false),
                with("zipped", "x:2", ChildKind::Archive, false),
                with("gone", "x:3", ChildKind::ResourceFork, true),
            ])
        }
        fn open_file(&self, _path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            unimplemented!()
        }
        fn read_dir_raw(
            &self,
            _path: &str,
            _address: Option<&str>,
        ) -> Result<Vec<DirEntry>, ForensicsError> {
            unimplemented!()
        }
        fn root_address(&self) -> String {
            "x:root".to_string()
        }
        /// Exactly the volume's own objects: the root and its three files.
        fn estimated_entries(&self) -> Option<u64> {
            Some(4)
        }
        /// A module's own elements only: an archive is never one of them
        /// (archives are opened by `ContainerFs`, on demand).
        fn open_container(
            &self,
            address: &str,
        ) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
            if address == "x:2" {
                return Ok(None);
            }
            use crate::filesystem::container::{
                element_metadata, SharedSource, StaticContainer, StaticEntry,
            };
            let source: Arc<dyn DataSource> = Arc::new(SharedSource(Arc::new(NoBytes(
                element_metadata(":rsrc".into(), 0, true),
            ))));
            Ok(Some(Box::new(StaticContainer::new(vec![StaticEntry {
                raw: Vec::new(),
                name: ":rsrc".to_string(),
                address: "rsrc".to_string(),
                attributes: vec!["resource fork"],
                source,
                nested: None,
            }]))))
        }
    }

    struct NoBytes(SourceMetadata);

    impl DataSource for NoBytes {
        fn len(&self) -> u64 {
            0
        }
        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
        fn metadata(&self) -> &SourceMetadata {
            &self.0
        }
    }

    /// The bar is measured on the volume's own objects, not on the rows
    /// written: the fork's row makes `found` 5 against an estimate of 4, yet
    /// the bar must never read past 100 % (it did, on a real system volume
    /// whose 247 000 forks outnumbered the estimate's slack).
    #[test]
    fn elements_inside_files_do_not_push_the_bar_past_its_estimate() {
        let mut sink = VecSink::default();
        let mut seen = Vec::new();
        let outcome = inventory_volume(
            &ForkFs,
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |p| {
                if p.phase == InventoryPhase::Tree {
                    seen.push((p.processed, p.total, p.found));
                }
            },
        )
        .unwrap();
        assert_eq!(outcome.found, 5);
        assert!(!seen.is_empty());
        for (processed, total, _) in &seen {
            assert_eq!((*processed, *total), (Some(4), Some(4)));
        }
        assert_eq!(
            seen.last().unwrap().2,
            5,
            "the count still includes the fork"
        );
    }

    #[test]
    fn the_elements_inside_a_file_hang_off_its_own_row() {
        let mut sink = VecSink::default();
        let outcome = inventory_volume(
            &ForkFs,
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();
        let rows = sink.rows.into_inner();
        // Root + 3 files + the one fork: not the archive's entries (browsed
        // on demand, inventoried by an explicit treatment), and not a
        // deleted file's container.
        assert_eq!(outcome.found, 5);
        assert_eq!(rows.len(), 5);
        let id_of = |name: &str| rows.iter().position(|(_, f)| f.name == name).unwrap() as i64 + 1;
        let (parent, fork) = rows.iter().find(|(_, f)| f.name == ":rsrc").unwrap();
        assert_eq!(*parent, Some(id_of("fork")), "filed under its file");
        assert_eq!(fork.path, "/fork/:rsrc");
        assert_eq!(
            fork.address, "x:1!rsrc",
            "the file's address, `!`, the fork's"
        );
    }

    /// The inventory's own walk yields the usage period -- the very one the
    /// explicit scan finds -- so it needs no second pass over the volume; a
    /// walk stopped by cancellation saw only part of the tree and reports none.
    #[test]
    fn the_walk_yields_the_usage_period_the_scan_would_find() {
        let mut sink = VecSink::default();
        let outcome = inventory_volume(
            &ForkFs,
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();
        let period = outcome.usage_period.expect("a complete walk");
        assert_eq!(period, crate::filesystem::scan_usage_period(&ForkFs));
        // A deleted entry still counts, an element inside a file does not.
        let oldest = period.oldest_created.unwrap();
        assert_eq!(
            (oldest.path.as_str(), oldest.timestamp.as_str()),
            ("/gone", "2018-08-08 00:00:00")
        );
        let newest = period.newest_modified.unwrap();
        assert_eq!(
            (newest.path.as_str(), newest.timestamp.as_str()),
            ("/zipped", "2023-03-03 00:00:00")
        );

        let cancel = CancellationToken::new();
        cancel.cancel();
        let cancelled =
            inventory_volume(&ForkFs, &mut VecSink::default(), &cancel, None, &mut |_| {}).unwrap();
        assert!(cancelled.cancelled && cancelled.usage_period.is_none());
    }

    #[test]
    fn deleted_files_are_filed_under_their_live_parent_and_orphans_get_a_bucket() {
        let fs = FakeFs(false, false);
        let mut sink = VecSink::default();
        let outcome =
            inventory_volume(&fs, &mut sink, &CancellationToken::new(), None, &mut |_| {}).unwrap();

        // Root + recovered.txt + [orphans] bucket + lost.txt.
        assert_eq!(outcome.found, 4);
        // VecSink hands out ids in write order, starting at 1 -- row index
        // + 1 is that row's own id, used below to check "lost.txt" is
        // parented to the bucket's row rather than just checking it exists.
        let rows = sink.rows.into_inner();
        let id_of = |name: &str| rows.iter().position(|(_, f)| f.name == name).unwrap() as i64 + 1;
        let root_id = id_of("/");

        let recovered = rows
            .iter()
            .find(|(_, f)| f.name == "recovered.txt")
            .unwrap();
        assert_eq!(recovered.0, Some(root_id));
        assert!(recovered.1.is_deleted);

        let bucket = rows.iter().find(|(_, f)| f.name == ORPHANS_NAME).unwrap();
        assert_eq!(bucket.0, Some(root_id));
        assert!(bucket.1.is_dir);
        assert!(bucket.1.is_virtual);
        assert_eq!(bucket.1.address, ORPHANS_ADDRESS);
        let bucket_id = id_of(ORPHANS_NAME);

        let lost = rows.iter().find(|(_, f)| f.name == "lost.txt").unwrap();
        assert_eq!(lost.0, Some(bucket_id));
        // Each under its folder's path: an orphan never beside the root's files.
        assert_eq!(recovered.1.path, "/recovered.txt");
        assert_eq!(lost.1.path, "/[orphans]/lost.txt");
    }

    /// A real folder of the root named `[orphans]` (in any case, on a volume
    /// that ignores it) keeps its path: the bucket takes the next free name,
    /// its address saying what it is.
    #[test]
    fn a_real_orphans_folder_keeps_its_path() {
        let mut sink = VecSink::default();
        inventory_volume(
            &FakeFs(false, true),
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();
        let rows = sink.rows.into_inner();
        let bucket = rows
            .iter()
            .find(|(_, f)| f.address == ORPHANS_ADDRESS)
            .unwrap();
        assert_eq!(bucket.1.path, "/[orphans] (2)");
        assert!(is_orphans_bucket(&bucket.1.address));
        let lost = rows.iter().find(|(_, f)| f.name == "lost.txt").unwrap();
        assert_eq!(lost.1.path, "/[orphans] (2)/lost.txt");
        let real = rows.iter().find(|(_, f)| f.address == "fake:real").unwrap();
        assert_eq!(real.1.path, "/[ORPHANS]");
    }

    /// A deleted folder's contents scanned before the folder itself (MFT
    /// order) still end up under it, not in the orphans bucket.
    #[test]
    fn a_child_scanned_before_its_deleted_folder_is_filed_under_it() {
        struct ChildFirst;
        impl FileSystem for ChildFirst {
            fn name_compare(&self) -> NameCompare {
                NameCompare::Insensitive
            }
            fn info(&self) -> Result<FsInfo, ForensicsError> {
                unimplemented!()
            }
            fn read_dir(&self, _: &str) -> Result<Vec<DirEntry>, ForensicsError> {
                Ok(Vec::new())
            }
            fn open_file(&self, _: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
                unimplemented!()
            }
            fn read_dir_raw(
                &self,
                _: &str,
                _: Option<&str>,
            ) -> Result<Vec<DirEntry>, ForensicsError> {
                unimplemented!()
            }
            fn root_address(&self) -> String {
                "fake:root".to_string()
            }
            fn has_unreachable_scan(&self) -> bool {
                true
            }
            fn scan_unreachable(&self, sink: &mut dyn FnMut(UnreachableEntry) -> bool) {
                let deep = UnreachableEntry {
                    entry: entry("deep.txt", "fake:3", true),
                    parent_address: Some("fake:sub".to_string()),
                    path_hint: "/deep.txt".to_string(),
                };
                let sub = UnreachableEntry {
                    entry: DirEntry {
                        is_dir: true,
                        ..entry("sub", "fake:sub", true)
                    },
                    parent_address: Some("fake:dir".to_string()),
                    path_hint: "/sub".to_string(),
                };
                let dir = UnreachableEntry {
                    entry: DirEntry {
                        is_dir: true,
                        ..entry("dir", "fake:dir", true)
                    },
                    parent_address: None,
                    path_hint: "/dir".to_string(),
                };
                for u in [deep, sub, dir] {
                    if !sink(u) {
                        return;
                    }
                }
            }
        }
        let mut sink = VecSink::default();
        inventory_volume(
            &ChildFirst,
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();
        let rows = sink.rows.into_inner();
        let id_of = |name: &str| rows.iter().position(|(_, f)| f.name == name).unwrap() as i64 + 1;
        let parent_of = |name: &str| rows.iter().find(|(_, f)| f.name == name).unwrap().0;
        assert_eq!(parent_of("sub"), Some(id_of("dir")));
        assert_eq!(parent_of("deep.txt"), Some(id_of("sub")));
        assert_eq!(parent_of("dir"), Some(id_of(ORPHANS_NAME)));
        let path_of = |name: &str| &rows.iter().find(|(_, f)| f.name == name).unwrap().1.path;
        assert_eq!(path_of("deep.txt"), "/[orphans]/dir/sub/deep.txt");
    }

    /// A volume that lists its own "[orphans]" folder gets its orphans
    /// filed under that very row -- no second, synthetic one the left
    /// tree (which asks for counts by the listed folder's address) never
    /// finds.
    #[test]
    fn orphans_go_under_the_volume_own_orphans_folder() {
        let mut sink = VecSink::default();
        inventory_volume(
            &FakeFs(true, false),
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();
        let rows = sink.rows.into_inner();
        let buckets: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(_, (_, f))| f.name == ORPHANS_NAME)
            .collect();
        assert_eq!(buckets.len(), 1);
        let (index, (_, bucket)) = buckets[0];
        assert_eq!(bucket.address, "fake:virtual:orphans");
        let lost = rows.iter().find(|(_, f)| f.name == "lost.txt").unwrap();
        assert_eq!(lost.0, Some(index as i64 + 1));
    }

    #[derive(Default)]
    struct MemStore {
        held: RefCell<Option<Vec<UnreachableEntry>>>,
        loads: RefCell<u32>,
    }

    impl ScanStore for MemStore {
        fn load(&self) -> Option<Vec<UnreachableEntry>> {
            *self.loads.borrow_mut() += 1;
            self.held.borrow().clone()
        }
        fn store(&self, entries: &[UnreachableEntry]) {
            *self.held.borrow_mut() = Some(entries.to_vec());
        }
        fn clear(&self) {
            *self.held.borrow_mut() = None;
        }
    }

    /// A first run scans and stores; the second is answered from the store
    /// (the scan isn't asked at all) and files exactly the same rows.
    #[test]
    fn a_second_inventory_is_served_from_the_scan_store_without_scanning() {
        let store = MemStore::default();
        let run = |store: &MemStore| {
            let mut sink = VecSink::default();
            let mut scan_progress = 0u32;
            let outcome = inventory_volume(
                &FakeFs(false, false),
                &mut sink,
                &CancellationToken::new(),
                Some(store),
                &mut |p| {
                    if p.phase == InventoryPhase::Scan && p.processed != p.total {
                        scan_progress += 1;
                    }
                },
            )
            .unwrap();
            (outcome.found, sink.rows.into_inner().len(), scan_progress)
        };
        let first = run(&store);
        assert!(
            store.held.borrow().is_some(),
            "the first run stores its scan"
        );
        let second = run(&store);
        assert_eq!((first.0, first.1), (second.0, second.1));
        assert_eq!(second.2, 0, "no scan progress on a cache hit");
    }

    #[test]
    fn a_cancelled_inventory_stores_no_scan() {
        let store = MemStore::default();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut sink = VecSink::default();
        let _ = inventory_volume(
            &FakeFs(false, false),
            &mut sink,
            &cancel,
            Some(&store),
            &mut |_| {},
        );
        assert!(store.held.borrow().is_none());
    }

    /// `FORENSICS_INVENTORY_ORPHANS=<image.E01>`: inventories the biggest NTFS
    /// volume of the image into memory and sets what the case's file table
    /// would hold directly under `[orphans]` against what the volume's own
    /// listing of `[orphans]` shows (the tree's): the same names, folders
    /// invented for the gone parents included. Prints the figures.
    #[test]
    #[ignore]
    fn real_orphans_are_filed_as_the_listing_shows_them() {
        use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
        use crate::filesystem::FileSystemRegistry;
        use std::collections::BTreeSet;
        use std::sync::Arc;
        let Ok(path) = std::env::var("FORENSICS_INVENTORY_ORPHANS") else {
            return;
        };
        let image: Arc<dyn DataSource> =
            Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
        // The image's biggest NTFS partition, else the image itself (a bare volume).
        let found = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .unwrap();
        println!(
            "partitions: {:?}",
            found.as_ref().map(|(n, p)| (n, p.len()))
        );
        let part = found.as_ref().and_then(|(_, parts)| {
            parts
                .iter()
                .inspect(|p| {
                    println!(
                        "partition {:?} {} {:?}",
                        p.name, p.size, p.detected_filesystem
                    )
                })
                .filter(|p| {
                    p.detected_filesystem
                        .as_deref()
                        .is_some_and(|f| f.to_ascii_lowercase().contains("ntfs"))
                })
                .max_by_key(|p| p.size)
        });
        let view: Arc<dyn DataSource> = match part {
            Some(p) => Arc::new(PartitionViewSource::new(
                image.clone(),
                p.start,
                p.size,
                "p".into(),
            )),
            None => image.clone(),
        };
        let fs = FileSystemRegistry::with_defaults()
            .mount(view)
            .unwrap()
            .unwrap();
        let mut sink = VecSink::default();
        let started = std::time::Instant::now();
        inventory_volume(
            fs.as_ref(),
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();
        println!("inventory in {:?}", started.elapsed());
        let rows = sink.rows.into_inner();
        let bucket = rows
            .iter()
            .position(|(_, f)| is_orphans_bucket(&f.address))
            .unwrap() as i64
            + 1;
        let table: BTreeSet<(String, bool)> = rows
            .iter()
            .filter(|(p, _)| *p == Some(bucket))
            .map(|(_, f)| (f.name.clone(), f.is_dir))
            .collect();
        let live: BTreeSet<(String, bool)> = fs
            .read_dir(&format!("/{}", fs.orphans_folder().unwrap()))
            .unwrap()
            .into_iter()
            .filter(|e| e.name != "." && e.name != "..")
            .map(|e| (e.name, e.is_dir))
            .collect();
        let unknown = |s: &BTreeSet<(String, bool)>| {
            s.iter()
                .filter(|(n, _)| n.starts_with("Unknown directory"))
                .count()
        };
        println!(
            "under [orphans]: file table {} ({} invented folders), listing {} ({} invented)",
            table.len(),
            unknown(&table),
            live.len(),
            unknown(&live)
        );
        let only_table: Vec<_> = table.difference(&live).take(10).collect();
        let only_live: Vec<_> = live.difference(&table).take(10).collect();
        println!(
            "only in the table: {} e.g. {only_table:?}",
            table.difference(&live).count()
        );
        println!(
            "only in the listing: {} e.g. {only_live:?}",
            live.difference(&table).count()
        );
        assert_eq!(table, live, "the file table and the listing differ");
    }

    /// `FORENSICS_INVENTORY_SUFFIX=<image.E01>|<suffix>`: the entries whose name
    /// ends with `suffix` that the inventory writes (the file table, what the
    /// recursive view reads) against those a walk of the volume itself finds.
    #[test]
    #[ignore]
    fn real_the_table_holds_what_the_volume_lists() {
        use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
        use crate::filesystem::FileSystemRegistry;
        use std::collections::BTreeSet;
        use std::sync::Arc;
        let Ok(spec) = std::env::var("FORENSICS_INVENTORY_SUFFIX") else {
            return;
        };
        let mut fields = spec.split('|');
        let path = fields.next().unwrap();
        let suffix = fields.next().unwrap().to_lowercase();
        // The partition by its number (from 1), else the biggest NTFS one.
        let number: Option<usize> = fields.next().and_then(|n| n.parse().ok());
        let image: Arc<dyn DataSource> =
            Arc::new(EwfDataSource::open(std::path::Path::new(path)).unwrap());
        let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .unwrap()
            .unwrap();
        for (i, p) in parts.iter().enumerate() {
            println!(
                "partition {}: {:?} {} bytes, {:?}",
                i + 1,
                p.name,
                p.size,
                p.detected_filesystem
            );
        }
        let part = match number {
            Some(n) => &parts[n - 1],
            None => parts
                .iter()
                .filter(|p| {
                    p.detected_filesystem
                        .as_deref()
                        .is_some_and(|f| f.to_ascii_lowercase().contains("ntfs"))
                })
                .max_by_key(|p| p.size)
                .unwrap(),
        };
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            part.start,
            part.size,
            "p".into(),
        ));
        let fs = FileSystemRegistry::with_defaults()
            .mount(view)
            .unwrap()
            .unwrap();
        let mut sink = VecSink::default();
        inventory_volume(
            fs.as_ref(),
            &mut sink,
            &CancellationToken::new(),
            None,
            &mut |_| {},
        )
        .unwrap();
        let rows = sink.rows.into_inner();
        let table: BTreeSet<String> = rows
            .iter()
            .filter(|(_, f)| f.name.to_lowercase().ends_with(&suffix))
            .map(|(_, f)| f.path.clone())
            .collect();
        // The walk: every folder listed, as the tree does.
        let mut live = BTreeSet::new();
        let mut stack = vec!["/".to_string()];
        let mut listed = 0u64;
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs.read_dir(&dir) else {
                println!("  not listable: {dir}");
                continue;
            };
            for e in entries {
                if e.name == "." || e.name == ".." || (dir == "/" && is_orphans_bucket(&e.address))
                {
                    continue;
                }
                listed += 1;
                let p = if dir == "/" {
                    format!("/{}", e.name)
                } else {
                    format!("{dir}/{}", e.name)
                };
                if e.name.to_lowercase().ends_with(&suffix) {
                    live.insert(p.clone());
                }
                if e.is_dir {
                    stack.push(p);
                }
            }
        }
        println!(
            "'{suffix}': the table holds {}, the walk of the volume {} ({listed} entries, {} rows in the table)",
            table.len(),
            live.len(),
            rows.len()
        );
        for p in live.difference(&table).take(25) {
            println!("  only in the walk: {p}");
        }
        for p in table.difference(&live).take(10) {
            println!("  only in the table: {p}");
        }
    }
}
