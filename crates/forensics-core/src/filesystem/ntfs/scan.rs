//! Deleted and orphaned files (`FileSystem::scan_unreachable`): the
//! multithreaded walk over every MFT record, `[orphans]` and its listing,
//! and whether a record still reaches the root. Moved out of `mod.rs` as is.

use super::*;

impl NtfsFs {
    /// Every entry [`Self::scan_unreachable`] finds, unfiltered. Memoized
    /// for the volume's whole open session once the app installs a cache
    /// (see [`FileSystem::install_unreachable_cache`]); memoized for this
    /// one mount otherwise.
    pub(super) fn scan(&self) -> &UnreachableScan {
        match &self.unreachable_cache {
            // The whole point of the cache: a fresh `NtfsFs` per command
            // still only pays for the scan once per open volume, not once
            // per listing/navigation -- see `install_unreachable_cache`'s
            // own doc comment.
            Some(cache) => {
                cache.get_or_init(|| UnreachableScan::new(self.scan_unreachable_to_vec()))
            }
            None => self
                .local_scan
                .get_or_init(|| UnreachableScan::new(self.scan_unreachable_to_vec())),
        }
    }

    /// `[orphans]`'s top-level listing and every recovered directory's
    /// reconstructed contents, both derived from one scan and then reused
    /// for the volume's whole open session -- see [`UnreachableScan`] for
    /// why deriving them per listing is not an option.
    ///
    /// Everything this needs (including [`Self::record_is_live`]'s own MFT
    /// reads) therefore runs exactly once per volume, inside the
    /// initializer. Nothing reached from here may call back into this
    /// method: re-entering a `OnceLock` initializer deadlocks.
    pub(super) fn orphan_views(&self) -> &UnreachableViews {
        self.scan().views(|entries| self.derive_views(entries))
    }

    /// The views of a scan that has **already finished** -- `None` while it
    /// has not (never starts it: a directory listing must not wait for a
    /// whole-volume scan).
    pub(super) fn views_if_ready(&self) -> Option<&UnreachableViews> {
        let scan = match &self.unreachable_cache {
            Some(cache) => cache.get(),
            None => self.local_scan.get(),
        }?;
        Some(scan.views(|entries| self.derive_views(entries)))
    }

    fn derive_views(&self, entries: &[UnreachableEntry]) -> UnreachableViews {
        let mut children: std::collections::HashMap<u64, Vec<DirEntry>> =
            std::collections::HashMap::new();
        for u in entries {
            let Some(parent) = u.parent_address.as_deref().and_then(parse_address) else {
                continue;
            };
            children.entry(parent).or_default().push(u.entry.clone());
        }
        for group in children.values_mut() {
            Self::disambiguate_orphan_names(group);
        }
        let (mut top_level, mut under_live) = self.top_level_unreachable(entries);
        Self::disambiguate_orphan_names(&mut top_level);
        for group in under_live.values_mut() {
            Self::disambiguate_orphan_names(group);
        }
        UnreachableViews {
            top_level,
            children,
            under_live,
        }
    }

    pub(super) fn scan_unreachable_to_vec(&self) -> Vec<UnreachableEntry> {
        let mut found = Vec::new();
        self.scan_unreachable(&mut |u| {
            found.push(u);
            true
        });
        found
    }

    /// The root-only virtual `[orphans]` folder's own listing: what has
    /// no known place, like X-Ways' "Path Unknown" -- a deleted file whose
    /// parent is known and still there is in that directory's listing
    /// ([`FileSystem::deleted_children`]).
    ///
    /// **Only the top of each recovered subtree is listed here** -- an entry
    /// whose own recorded parent is *also* among the ones this same scan
    /// found is left out, since it surfaces again once that parent (already
    /// listed) is opened, its children reconstructed by
    /// [`Self::children_of`] rather than found here too. Left flat, every
    /// one of a recovered directory's own (possibly many) descendants would
    /// otherwise show up side by side with it right here, rather than
    /// nested the way a real recovered subtree should read.
    pub(super) fn list_orphans(&self) -> Vec<DirEntry> {
        let mut out = self.orphan_views().top_level.clone();
        out.push(DirEntry {
            time_basis: None,
            children: None,
            name: "..".to_string(),
            is_dir: true,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: FileSystem::root_address(self),
        });
        Self::sort_orphan_listing(&mut out);
        out
    }

    /// Reconstructs `record`'s own recovered children -- every entry the
    /// scan recorded with `record` as its own immediate parent. This, not a
    /// real $I30 lookup, is how a recovered directory's contents are
    /// rebuilt: deleting a directory tree clears every one of its children
    /// out of its own $INDEX_ROOT/$INDEX_ALLOCATION at the same time
    /// (exactly like deleting a single file clears just that one entry), so
    /// the directory's own index reads back genuinely empty once recovered
    /// -- see [`Self::resolve_orphan_path`]'s own doc comment. A lookup into
    /// the already-grouped [`Self::orphan_views`], so a burst of these (the
    /// left-hand tree asks one per child node the moment a recovered folder
    /// is expanded) costs no more than the rows it actually returns.
    pub(super) fn children_of(&self, record: u64) -> Vec<DirEntry> {
        self.orphan_views()
            .children
            .get(&record)
            .cloned()
            .unwrap_or_default()
    }

    /// Disambiguates sibling names that happen to collide -- unlike a real
    /// directory's $I30 (which enforces per-directory name uniqueness),
    /// `[orphans]` merges many otherwise-unrelated recovered subtrees
    /// found anywhere on the volume, so two distinct recovered files or
    /// folders can genuinely share the same name (e.g. two different
    /// `123.0.2420.65` version folders from different points in time).
    /// Left alone, both build the exact same path segment in the frontend
    /// tree/browser (selecting one highlights both, `joinFsPath` produces
    /// one indistinguishable `path`), and [`Self::resolve_orphan_path`]'s
    /// own first-match-by-name lookup would always resolve to the same one
    /// regardless of which the user actually clicked. Suffixing every
    /// entry in a colliding group with its own record number -- the same
    /// convention already used for `"Unnamed file (record N)"`/`"Unknown
    /// directory (record N)"` -- makes every sibling name unique again,
    /// which both that lookup and the frontend's name-based path identity
    /// already assume. Applied once per sibling group while
    /// [`Self::orphan_views`] derives them, so every later listing and every
    /// path lookup sees the same already-unique names.
    ///
    /// Not reflected in [`UnreachableEntry::path_hint`], which the case
    /// inventory (`inventory.rs`) consumes straight from the streaming scan
    /// without ever going through these views: a case-side row's identity is
    /// its `address`, so two same-named rows there are distinct records that
    /// merely *read* alike, not a collision.
    pub(super) fn disambiguate_orphan_names(entries: &mut [DirEntry]) {
        let mut counts: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
        for e in entries.iter() {
            *counts.entry(e.name.as_str()).or_insert(0) += 1;
        }
        let colliding: std::collections::HashSet<String> = counts
            .into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(name, _)| name.to_string())
            .collect();
        if colliding.is_empty() {
            return;
        }
        for e in entries.iter_mut() {
            if colliding.contains(&e.name) {
                e.name = format!("{} (record {})", e.name, e.node_id);
            }
        }
    }

    /// Builds the `[orphans]` top-level listing from a scan's full
    /// results (and, apart, the entries to file under a live directory):
    /// every found entry with no recorded parent at all (a genuine
    /// orphan, or a nameless deleted file -- see `scan_unreachable`'s own
    /// doc comment) shown directly, one whose recorded parent turns out to
    /// still be live **and the same directory** (same sequence number: the
    /// common case, most deleted files' parent directories are perfectly
    /// fine) returned in the second map by that directory's record, to be
    /// listed in it, and one
    /// synthetic "Unknown directory" bucket (this same class of record is
    /// what a real X-Ways export, §24, surfaced in the first place -- under
    /// its own "Directory with ID `<n>`" label, not reused here) for every
    /// *distinct* parent record that's neither found nor live.
    /// That directory's own record can be fully gone or reused while its
    /// children's smaller, far more numerous records still survive intact
    /// -- a directory losing its own $FILE_NAME doesn't take its children's
    /// down with it -- so inferring its former existence from its children,
    /// rather than requiring its own record to still resolve, is what
    /// recovers this common case at all. An entry whose parent *was* found
    /// (real or synthetic) is left out here -- it surfaces once that parent
    /// is opened ([`Self::children_of`]), not flattened in here alongside
    /// it. One extra MFT read per *distinct* candidate missing parent (never
    /// per entry) decides live vs. missing.
    pub(super) fn top_level_unreachable(
        &self,
        found: &[UnreachableEntry],
    ) -> (Vec<DirEntry>, std::collections::HashMap<u64, Vec<DirEntry>>) {
        // Folders only: a child whose recorded parent's slot now holds a *file*
        // (reused after the folder went) has no parent to surface under -- left
        // out as if it had one, it showed nowhere (33 such on a real volume).
        let found_records: std::collections::HashSet<u64> = found
            .iter()
            .filter(|u| u.entry.is_dir)
            .map(|u| u.entry.node_id)
            .collect();
        let mut live_cache: std::collections::HashMap<(u64, u16), bool> =
            std::collections::HashMap::new();
        let mut under_live: std::collections::HashMap<u64, Vec<DirEntry>> =
            std::collections::HashMap::new();
        let mut out = Vec::new();
        let mut missing_parents = Vec::new();
        let mut seen_missing = std::collections::HashSet::new();
        for u in found {
            let Some((parent_record, parent_seq)) =
                u.parent_address.as_deref().and_then(parse_address_seq)
            else {
                out.push(u.entry.clone());
                continue;
            };
            if found_records.contains(&parent_record) {
                continue; // surfaces via `children_of` once that parent is opened
            }
            let is_live = *live_cache
                .entry((parent_record, parent_seq))
                .or_insert_with(|| self.record_is_live(parent_record, Some(parent_seq)));
            if is_live {
                // Its parent is known and still there: it belongs in that
                // directory's listing (`FileSystem::deleted_children`), not
                // here -- this folder is for what has no known place.
                under_live
                    .entry(parent_record)
                    .or_default()
                    .push(u.entry.clone());
            } else if seen_missing.insert(parent_record) {
                missing_parents.push(parent_record);
            }
        }
        out.extend(missing_parents.into_iter().map(Self::unknown_directory));
        (out, under_live)
    }

    /// The folder invented for the children of a parent that is gone, named
    /// after its record: in the `[orphans]` listing, and -- through
    /// [`FileSystem::link_unreachable`] -- in the case's file table.
    pub(super) fn unknown_directory(record: u64) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: format!("Unknown directory (record {record})"),
            is_dir: true,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: record,
            clusters_used: 0,
            deleted: true,
            recovery_status: None,
            virtual_file: true,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: make_address(record, 0),
        }
    }

    /// One MFT record's verdict for [`Self::scan_unreachable`]: `None` when
    /// the normal tree walk already covers it (or it was never a file at
    /// all), otherwise the entry to recover. Takes the reader it should use
    /// rather than locking one, so several of these can run at once, each on
    /// its own cursor.
    pub(super) fn scan_record(
        &self,
        fs: &mut DataSourceCursor<'static>,
        record: u64,
        bitmap: Option<&[u8]>,
        cluster_size: u64,
        reachable: &mut std::collections::HashMap<u64, bool>,
    ) -> Option<UnreachableEntry> {
        let file = match self.inner.ntfs.file(fs, record) {
            Ok(f) => f,
            // Never allocated, or too corrupt to even parse as a File
            // Record -- not a recoverable entry, skip.
            Err(_) => return None,
        };
        let seq = file.sequence_number();
        let deleted = !file.flags().contains(NtfsFileFlags::IN_USE);

        // Prefers a long name over a short 8.3 one when both exist, same as
        // a normal directory listing (`read_dir`'s own dedup).
        let Some(name) = best_name(&file, fs) else {
            // No surviving $FILE_NAME. A record still IN_USE with no name is
            // NTFS-internal bookkeeping (a reserved metadata slot and the
            // like -- every volume, even freshly formatted, has some), never
            // a recoverable prior file -- skip. A genuinely deleted
            // *directory* with no name is instead inferred, if warranted, as
            // a synthetic "Unknown directory" bucket purely from its own
            // (named) children's parent references
            // (`top_level_unreachable`) -- its own record can be fully
            // gone/reused while its smaller, more numerous children's
            // records still survive, so requiring this record itself to
            // still resolve would miss exactly the common case. A deleted
            // *file* with no name is only surfaced when
            // $STANDARD_INFORMATION (independent of $FILE_NAME) still proves
            // it was a real, once-populated file -- a real X-Ways export
            // (§24) is what surfaced this class of record in the first
            // place: its own placeholder only ever shows real dates, never a
            // blank record.
            if !deleted || file.is_directory() {
                return None;
            }
            let info = file.info().ok()?;
            // Also require an actual unnamed $DATA attribute -- an
            // attribute-list extension record (a real MFT record some other
            // file's overflow attributes spill into, not an independent file
            // of its own) can carry a real $STANDARD_INFORMATION without
            // ever having been a file -- some formatting tools' own MFT
            // bookkeeping leaves records exactly like this lying around
            // (observed directly building this module's own real-fixture
            // tests), and without this check they'd show up as phantom
            // recovered files.
            // Only its presence matters here, not what it parses to.
            let _ = file.data(fs, "")?;
            let mut entry = Self::to_dir_entry_nameless(record, seq, false, Some(&info));
            entry.deleted = true;
            entry.recovery_status = recovery_status_for(&file, fs, bitmap, cluster_size);
            entry
                .filesystem_metadata
                .extend(self.owner_group_fields(&info));
            entry
                .filesystem_metadata
                .extend(extra_attribute_metadata_fields(&file, fs));
            let path_hint = format!("/{}", entry.name);
            return Some(UnreachableEntry {
                entry,
                parent_address: None,
                path_hint,
            });
        };

        // Still linked -- if its parent chain reaches the root through live
        // records, a normal `read_dir` walk already covers it; only a
        // genuine orphan needs recovering here.
        if !deleted && reaches_root(&self.inner.ntfs, fs, &name, reachable) {
            return None;
        }

        let recovery_status = deleted
            .then(|| recovery_status_for(&file, fs, bitmap, cluster_size))
            .flatten();

        // The record's own recorded parent, whatever its current state --
        // `inventory.rs` checks liveness itself (a miss in its own live-tree
        // index falls back to the orphans bucket), and `list_orphans` uses
        // it the other way around, to fold a recovered subtree's own
        // children out of the top-level listing (see its own doc comment). A
        // record number by itself, without also matching the claimed
        // sequence number, never resolves to anything either caller already
        // knows about, so a reused slot is harmless here.
        let parent_ref = name.parent_directory_reference();
        let parent_address = Some(make_address(
            parent_ref.file_record_number(),
            parent_ref.sequence_number(),
        ));
        let mut entry = self.to_dir_entry_from_key(record, seq, &name);
        entry.deleted = deleted;
        entry.recovery_status = recovery_status;
        // Unlike an ordinary live listing, this scan already has `file` open
        // for every record -- see `Self::fix_up_size_from_data`'s own doc
        // comment for why that makes the extra read affordable here,
        // unconditionally, not just for `$`-prefixed files. Same reasoning
        // for `$STANDARD_INFORMATION`'s own NTFS 3.x extras below -- cheap
        // here, unlike `to_dir_entry_from_key`'s own ordinary $FILE_NAME-only
        // listing path, which deliberately never reads it (§9: reading a
        // fresh record per row would regress every plain directory listing).
        entry
            .filesystem_metadata
            .extend(self.full_record_metadata_fields(&file, fs));
        if !entry.is_dir {
            self.fix_up_size_from_data_with_reader(fs, &file, &mut entry);
        }
        let path_hint = format!("/{}", name.name().to_string_lossy());
        Some(UnreachableEntry {
            entry,
            parent_address,
            path_hint,
        })
    }

    /// Whether `record` still resolves to an in-use (live) MFT record --
    /// [`Self::top_level_unreachable`]'s own way to tell an ordinary deleted
    /// file's perfectly-fine live parent (leave it be, `read_dir` already
    /// covers it) apart from a genuinely gone/reused one (synthesize a
    /// bucket for it instead).
    /// Whether `record` is in use and, given `seq`, is still the record
    /// that sequence number named: a slot freed and reused by another
    /// directory is not the parent a deleted file recorded.
    pub(super) fn record_is_live(&self, record: u64, seq: Option<u16>) -> bool {
        self.inner
            .with_reader(|fs| {
                Ok(self
                    .inner
                    .ntfs
                    .file(fs, record)
                    .map(|f| {
                        f.flags().contains(NtfsFileFlags::IN_USE)
                            && seq.is_none_or(|s| f.sequence_number() == s)
                    })
                    .unwrap_or(false))
            })
            .unwrap_or(false)
    }

    /// `[orphans]` itself (`rest` empty) or a path descending into a
    /// recovered subtree -- [`Self::resolve_orphan_path`] locates the
    /// directory, [`Self::children_of`] reconstructs its contents, and
    /// [`Self::parent_dir_entry`] supplies the same kind of synthesized
    /// `".."` every other directory gets.
    pub(super) fn read_orphans_dir(&self, rest: &[&str]) -> Result<Vec<DirEntry>, ForensicsError> {
        if rest.is_empty() {
            return Ok(self.list_orphans());
        }
        let record = self.resolve_orphan_path(rest)?;
        Ok(self.list_recovered_dir(record))
    }

    /// The listing of a recovered directory: its reconstructed children and
    /// a `".."`.
    pub(super) fn list_recovered_dir(&self, record: u64) -> Vec<DirEntry> {
        let mut out = self.children_of(record);
        // ".." -- the record's own real recorded parent when it still
        // resolves and has one (same as any other directory); back to
        // `[orphans]` itself otherwise, which covers a synthetic "Unknown
        // directory" bucket (no real record behind it at all) the same way
        // it covers a real one with no further parent information of its
        // own.
        let dotdot = self
            .inner
            .with_reader(|fs| Ok(self.inner.ntfs.file(fs, record).ok()))
            .ok()
            .flatten()
            .and_then(|dir| self.parent_dir_entry(&dir));
        out.push(dotdot.unwrap_or_else(|| DirEntry {
            time_basis: None,
            children: None,
            name: "..".to_string(),
            is_dir: true,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: ORPHANS_FOLDER_ADDRESS.to_string(),
        }));
        Self::sort_orphan_listing(&mut out);
        out
    }

    pub(super) fn sort_orphan_listing(out: &mut [DirEntry]) {
        out.sort_by(|a, b| {
            crate::filesystem::dot_rank(&a.name)
                .cmp(&crate::filesystem::dot_rank(&b.name))
                .then_with(|| b.is_dir.cmp(&a.is_dir))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
    }

    /// "[orphans]" (§9's virtual-file convention, matching FAT/exFAT's
    /// own root-only virtual entries) -- always listed, even when empty,
    /// since knowing whether it *would* be empty needs the same expensive
    /// scan [`Self::list_orphans`] only runs once the user opens it. Named
    /// after Sleuth Kit/Autopsy's own equivalent, the same convention
    /// `inventory.rs`'s synthetic case-side bucket already uses.
    pub(super) fn orphans_folder_entry(&self) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: self.orphans_name().to_string(),
            is_dir: true,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: true,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: ORPHANS_FOLDER_ADDRESS.to_string(),
        }
    }

    /// How many File Record slots the MFT has -- its own $DATA attribute's
    /// length divided by the record size, exactly what [`Self::scan_unreachable`]
    /// iterates over.
    pub(super) fn total_mft_records(&self) -> Result<u64, ForensicsError> {
        self.inner
            .with_reader(|fs| {
                let mft_file = self
                    .inner
                    .ntfs
                    .file(fs, KnownNtfsFileRecordNumber::MFT as u64)?;
                let data = mft_file
                    .data(fs, "")
                    .ok_or_else(|| not_found(mft_file.position(), NtfsAttributeType::Data))??;
                let attribute = data.to_attribute()?;
                Ok(attribute.value_length() / self.inner.ntfs.file_record_size() as u64)
            })
            .map_err(ntfs_err)
    }

    /// The raw walk over every MFT record -- no caching, so it is safe to
    /// call from inside the cache's own `get_or_init` (`scan_unreachable_to_vec`).
    /// Runs on several threads (see [`Self::scan_mft_records_with`]); the
    /// result is the same, in the same record order, as a single-threaded
    /// walk.
    pub(super) fn scan_mft_records(
        &self,
        sink: &mut dyn FnMut(UnreachableEntry) -> bool,
        progress: &mut dyn FnMut(u64, u64),
    ) {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, MAX_SCAN_WORKERS);
        self.scan_mft_records_with(SCAN_BLOCK_RECORDS, workers, sink, progress);
    }

    /// The MFT is cut into blocks of `block` consecutive records; `workers`
    /// threads claim blocks in order, each reading through its *own* cursor
    /// (and its own reachability memo -- one entry per directory, cheap to
    /// duplicate), so nothing is shared but the read-only volume. Finished
    /// blocks go back to this thread through a bounded channel and are
    /// re-sequenced, so `sink` sees entries exactly in record order and
    /// `progress` never runs ahead of what's been delivered. A `false` from
    /// `sink` (cancellation) stops the workers at their next block.
    pub(super) fn scan_mft_records_with(
        &self,
        block: u64,
        workers: usize,
        sink: &mut dyn FnMut(UnreachableEntry) -> bool,
        progress: &mut dyn FnMut(u64, u64),
    ) {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let Ok(total) = self.total_mft_records() else {
            return;
        };
        // Read once, reused for every deleted file's own recovery-status
        // check below (`recovery_status_for`) -- a full $Bitmap re-read per
        // record would multiply an already expensive scan. An unreadable
        // $Bitmap just leaves every entry's `recovery_status` unset rather
        // than failing the whole scan.
        let bitmap = self.read_bitmap().ok();
        let bitmap = bitmap.as_deref();
        let cluster_size = self.inner.ntfs.cluster_size().max(1) as u64;
        let block = block.max(1);
        let blocks = total.div_ceil(block);
        let workers = workers.clamp(1, blocks.max(1) as usize);
        let next = AtomicU64::new(0);
        let stop = AtomicBool::new(false);
        let (tx, rx) = std::sync::mpsc::sync_channel::<(u64, Vec<UnreachableEntry>)>(workers * 2);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                let tx = tx.clone();
                let (next, stop) = (&next, &stop);
                scope.spawn(move || {
                    let mut fs = self.inner.new_cursor();
                    // Shared by every record's own reachability check -- see
                    // `reaches_root`, where this is what keeps the check from
                    // dominating the whole scan.
                    let mut reachable = std::collections::HashMap::new();
                    while !stop.load(Ordering::Relaxed) {
                        let b = next.fetch_add(1, Ordering::Relaxed);
                        if b >= blocks {
                            break;
                        }
                        let mut found = Vec::new();
                        for record in b * block..((b + 1) * block).min(total) {
                            // A crafted record that trips a panic inside the
                            // `ntfs` crate costs that record, not the scan.
                            let scanned =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    self.scan_record(
                                        &mut fs,
                                        record,
                                        bitmap,
                                        cluster_size,
                                        &mut reachable,
                                    )
                                }));
                            if let Ok(Some(entry)) = scanned {
                                found.push(entry);
                            }
                        }
                        if tx.send((b, found)).is_err() {
                            break; // the receiver stopped listening
                        }
                    }
                });
            }
            drop(tx);

            let mut pending = std::collections::BTreeMap::new();
            let mut wanted = 0u64;
            'receive: for (b, found) in rx {
                pending.insert(b, found);
                while let Some(found) = pending.remove(&wanted) {
                    for entry in found {
                        if !sink(entry) {
                            stop.store(true, Ordering::Relaxed);
                            break 'receive;
                        }
                    }
                    wanted += 1;
                    progress((wanted * block).min(total), total);
                }
            }
            // Leaving the loop early drops `rx`, which unblocks any worker
            // still waiting to send; the scope then joins them all.
        });
    }
}

/// Whether `name`'s parent chain reaches the root directory through
/// entirely in-use records -- if it does, a normal `read_dir` tree walk
/// already reaches this file/directory, and [`NtfsFs::scan_unreachable`]
/// has nothing to add for it. `depth`-capped so a corrupt parent reference
/// (self-loop, or a cycle among a few records) can't recurse forever.
/// Whether the file `name` belongs to still hangs off the root through
/// live directories -- if it does, an ordinary tree walk already lists it
/// and [`NtfsFs::scan_unreachable`] has nothing to recover.
///
/// `memo` is what makes this affordable, and it is not an optimization
/// detail: without it this runs once per *live file* on the volume and
/// re-reads the same handful of ancestors every time. Measured on a real
/// 118 GB Windows volume, that was 1 050 464 ancestor reads for 220 502
/// files -- 74 % of the whole scan -- where the distinct ancestors number
/// in the thousands (every file under `\Windows\System32\drivers` walks
/// the exact same four directories). Keyed by record, it collapses to one
/// read per directory for the whole scan.
pub(super) fn reaches_root(
    ntfs: &Ntfs,
    fs: &mut DataSourceCursor<'static>,
    name: &NtfsFileName,
    memo: &mut std::collections::HashMap<u64, bool>,
) -> bool {
    record_reaches_root(
        ntfs,
        fs,
        name.parent_directory_reference().file_record_number(),
        0,
        memo,
    )
}

pub(super) fn record_reaches_root(
    ntfs: &Ntfs,
    fs: &mut DataSourceCursor<'static>,
    record: u64,
    depth: u32,
    memo: &mut std::collections::HashMap<u64, bool>,
) -> bool {
    // Bounds a parent chain that loops back on itself (a corrupt or
    // deliberately crafted volume). A `false` recorded at the limit is
    // only ever reached through such a cycle, where `false` is also the
    // right answer, so memoizing it is safe.
    const MAX_DEPTH: u32 = 64;
    if depth > MAX_DEPTH {
        return false;
    }
    if let Some(&known) = memo.get(&record) {
        return known;
    }
    let reached = if record == KnownNtfsFileRecordNumber::RootDirectory as u64 {
        ntfs.file(fs, record)
            .map(|f| f.flags().contains(NtfsFileFlags::IN_USE))
            .unwrap_or(false)
    } else {
        match ntfs.file(fs, record) {
            Ok(file) if file.flags().contains(NtfsFileFlags::IN_USE) => {
                match file.name(fs, None, None) {
                    Some(Ok(name)) => record_reaches_root(
                        ntfs,
                        fs,
                        name.parent_directory_reference().file_record_number(),
                        depth + 1,
                        memo,
                    ),
                    _ => false,
                }
            }
            _ => false,
        }
    };
    memo.insert(record, reached);
    reached
}
