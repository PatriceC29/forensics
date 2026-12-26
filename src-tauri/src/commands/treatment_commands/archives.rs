use super::*;

// --- Archive content inclusion ------------------------------------------------

/// Archive levels followed inside one archive (a zip in a tar.gz in a zip...).
pub(super) const MAX_ARCHIVE_DEPTH: u32 = 4;
/// Rows one archive (nested ones included) may add to the file table.
pub(super) const MAX_ARCHIVE_ROWS: usize = 200_000;

/// "Inclure le contenu des archives" -- X-Ways' "explore archives": every
/// archive's files and folders (nested archives too) added to the case's
/// file table under the archive's own row, so the other treatments (types,
/// hashes) and tags reach them. Browsing an archive never needs this (it is
/// decoded on demand); this is what makes its content *case data*, and
/// only for the sources the examiner picks.
#[derive(Default)]
pub(super) struct ArchiveInclusion {
    /// Files larger than this (bytes) are left alone: neither counted nor opened.
    pub(super) max_size: Option<u64>,
}

/// One row to write: the index of its parent row in the same list (`None`:
/// the archive file itself), and the row.
pub(super) type ArchiveRows = Vec<(Option<usize>, file_refs::NewFile)>;

pub(super) enum ArchiveOutcome {
    /// Not an archive (no hint, no signature) -- most files.
    Skipped,
    /// Recognized, its tree listed (possibly empty).
    Included(ArchiveRows),
    /// Looked like one but couldn't be opened or listed, and why.
    Failed(String),
    /// A Windows Search index: the items that carry a thumbnail cache id
    /// ("Inclure les fichiers incorporés" reads it to name the original of
    /// each Explorer thumbnail).
    SearchIndex(Vec<forensics_core::windows_search::IndexedItem>),
}

/// `fs`'s tree (an opened archive) as rows under `parent` (an index into
/// `out`, `None` for the outer file), its addresses composed with `base`,
/// its paths under `base_path`; nested archives followed.
///
/// **A nested archive is recognised by its extension only**, never by
/// reading each member: inside a compressed archive (a 952 MB WhatsApp
/// `Media.tar` deflated in a phone's ZIP), the members' first bytes are
/// scattered through one decompressed stream walked folder by folder, and
/// reading them restarted decompression from the start for each -- the run
/// never ended (caught on the ZIP of an iPhone, 2026-10-02). Cancellation
/// is checked at every entry.
///
/// **The nested archives are opened once the listing is done, in the
/// archive's own order** (its items' index), not in folder order: inside a
/// stream, each read behind its decoder restarted it from the start -- the
/// 1 GB `install.tar` of a WSL package, full of `.gz`, restarted 1 024 times
/// in 7 minutes and the run seemed stuck (2026-10-19). In
/// order, the decoder moves forward; reading an archive again just after
/// (opening it, then listing it) is served by what the stream keeps or a
/// decoder left behind it (`StreamSource`), never a copy on disk.
pub(super) fn archive_rows(
    fs: &dyn FileSystem,
    base: &str,
    base_path: &str,
    parent: Option<usize>,
    depth: u32,
    cancel: &CancellationToken,
    out: &mut ArchiveRows,
) {
    use forensics_core::filesystem::archive::{looks_like_archive, open, BOMB_ATTRIBUTE};
    use forensics_core::filesystem::container::compose_address;
    let items = items_counter();
    // (archive's order, row, path inside, its entry, address, path)
    let mut nested = Vec::new();
    let mut stack = vec![("/".to_string(), parent)];
    while let Some((dir, dir_row)) = stack.pop() {
        let Ok(entries) = fs.read_dir(&dir) else {
            continue;
        };
        for e in entries {
            if out.len() >= MAX_ARCHIVE_ROWS || cancel.is_cancelled() {
                return;
            }
            let inner = if dir == "/" {
                format!("/{}", e.name)
            } else {
                format!("{dir}/{}", e.name)
            };
            let address = compose_address(base, &e.address);
            let path = format!("{base_path}{inner}");
            let row = forensics_core::inventory::new_file(base_path, &e);
            let index = out.len();
            out.push((
                dir_row,
                file_refs::NewFile {
                    address: address.clone(),
                    path: path.clone(),
                    ..row
                },
            ));
            if let Some(items) = &items {
                items.store(out.len() as u64, std::sync::atomic::Ordering::Relaxed);
            }
            if e.is_dir {
                stack.push((inner, Some(index)));
                continue;
            }
            if depth + 1 < MAX_ARCHIVE_DEPTH
                && looks_like_archive(&e.name)
                && !e.attributes.contains(&BOMB_ATTRIBUTE)
            {
                nested.push((item_order(&e.address), index, inner, e, address, path));
            }
        }
    }
    nested.sort_by_key(|n| n.0);
    for (_, index, inner, e, address, path) in nested {
        if out.len() >= MAX_ARCHIVE_ROWS || cancel.is_cancelled() {
            return;
        }
        // A nested archive: followed, its tree under its row.
        let Ok(source) = fs.open_entry(&inner, Some(&e.address)) else {
            continue;
        };
        if let Ok(Some(fs)) = open(Arc::from(source), Some(&e.name)) {
            archive_rows(
                fs.as_ref(),
                &address,
                &path,
                Some(index),
                depth + 1,
                cancel,
                out,
            );
        }
    }
}

/// Where an archive's entry lies in the archive: the index ending its
/// address (`tar:12`, `emb:3`); an address without one goes last.
fn item_order(address: &str) -> u64 {
    address
        .rsplit(':')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Runs `work` on a thread of its own while this one reports, at most every
/// 200 ms, through `on_bytes`, the bytes `read` has counted since: the archive
/// decoders and the document readers give no progress, so the bytes taken
/// from the file (`CountingSource`) stand for it. A byte read twice counts
/// twice; `Treatment`'s caller caps a file's total at its weight.
pub(super) fn with_read_progress<R: Send>(
    read: &Arc<std::sync::atomic::AtomicU64>,
    on_bytes: &mut dyn FnMut(u64),
    stack_size: usize,
    work: impl FnOnce() -> R + Send,
) -> R {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::{channel, RecvTimeoutError};
    // The archive is read on a thread of its own: it counts in the file's name.
    let items = items_counter();
    let mut reported = 0u64;
    let mut report = |on_bytes: &mut dyn FnMut(u64)| {
        let now = read.load(Ordering::Relaxed);
        if now > reported {
            on_bytes(now - reported);
            reported = now;
        }
    };
    let token = forensics_core::job::current();
    std::thread::scope(|scope| {
        // The worker says it is done: a file read in a moment costs no wait
        // here, a long one is reported every 200 ms.
        let (done, finished) = channel::<()>();
        let worker = std::thread::Builder::new()
            .stack_size(stack_size)
            .spawn_scoped(scope, move || {
                set_items_counter(items);
                let out = forensics_core::job::with_current(token.as_ref(), work);
                let _ = done.send(());
                out
            });
        // The system refusing a thread is not about the evidence: the file's
        // treatment fails like any other panic (the engine reports it).
        let handle = worker.expect("worker thread");
        // Until done, or the worker panicked (its sender dropped).
        while let Err(RecvTimeoutError::Timeout) =
            finished.recv_timeout(std::time::Duration::from_millis(200))
        {
            report(on_bytes);
        }
        report(on_bytes);
        handle
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e))
    })
}

/// Writes the rows of an archive's or a document's elements under the
/// file's own row.
pub(super) fn store_element_rows(
    case: &Case,
    file_id: i64,
    out: &ArchiveOutcome,
) -> Result<(), CaseError> {
    let rows = match out {
        ArchiveOutcome::Included(rows) => rows,
        ArchiveOutcome::Failed(why) => {
            log::warn!("archive inclusion: file {file_id} not readable as an archive: {why}");
            return Ok(());
        }
        ArchiveOutcome::Skipped | ArchiveOutcome::SearchIndex(_) => return Ok(()),
    };
    if rows.is_empty() {
        return Ok(());
    }
    let conn = case.connection();
    let source = file_refs::source_of(conn, file_id)?;
    // One upsert per run of siblings (rows sharing a parent are listed
    // together); a parent always precedes its children, so its id is
    // known by then.
    let mut ids: Vec<i64> = Vec::with_capacity(rows.len());
    let mut start = 0;
    while start < rows.len() {
        let parent = rows[start].0;
        let end = start
            + rows[start..]
                .iter()
                .take_while(|(p, _)| *p == parent)
                .count();
        let siblings: Vec<file_refs::NewFile> =
            rows[start..end].iter().map(|(_, r)| r.clone()).collect();
        let parent_id = parent.map_or(file_id, |i| ids[i]);
        ids.extend(file_refs::upsert_files(
            conn,
            source,
            Some(parent_id),
            &siblings,
        )?);
        start = end;
    }
    Ok(())
}

impl Treatment for ArchiveInclusion {
    fn reads_whole_content(&self) -> bool {
        true
    }
    type Out = ArchiveOutcome;
    fn name(&self) -> &'static str {
        "archive_inclusion"
    }
    fn size_limit(&self) -> Option<u64> {
        self.max_size
    }
    fn adds_rows(&self) -> bool {
        true
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({ "max_size": self.max_size })
    }
    fn done(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<std::collections::HashSet<i64>, CaseError> {
        file_refs::archives_included(case, source_row)
    }
    /// The archives just included become browsable.
    fn finished(
        &self,
        state: &AppState,
        source_row: i64,
        _cancel: &CancellationToken,
    ) -> Result<(), String> {
        crate::commands::filesystem_commands::refresh_included_archives(state, source_row);
        Ok(())
    }
    fn buffer_len(&self) -> usize {
        forensics_core::filesystem::archive::SNIFF_LEN
    }
    /// What an archive costs is reading it: its size. The other files are
    /// opened for a glance (1), so a big archive is a visible step of the bar.
    fn weight(&self, file: &FileForTreatment) -> u64 {
        if forensics_core::filesystem::archive::looks_like_archive(&file.name) {
            file.size.max(1)
        } else {
            1
        }
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        _buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> ArchiveOutcome {
        use forensics_core::filesystem::archive;
        let Ok(source) = fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) else {
            return ArchiveOutcome::Skipped;
        };
        let head = source
            .read_range(0..archive::SNIFF_LEN as u64)
            .unwrap_or_default();
        if !archive::looks_like_archive(&file.name) && !archive::sniff(&head) {
            return ArchiveOutcome::Skipped;
        }
        let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counted: Arc<dyn forensics_core::datasource::DataSource> =
            Arc::new(CountingSource::new(Arc::from(source), read.clone()));
        with_read_progress(&read, on_bytes, self.stack_size(), move || {
            match archive::open(counted, Some(&file.name)) {
                Ok(Some(fs)) => {
                    let mut rows = Vec::new();
                    archive_rows(
                        fs.as_ref(),
                        &file.address,
                        &file.path,
                        None,
                        0,
                        cancel,
                        &mut rows,
                    );
                    ArchiveOutcome::Included(rows)
                }
                // A `.zip` that isn't one: nothing to include.
                Ok(None) => ArchiveOutcome::Skipped,
                Err(e) => ArchiveOutcome::Failed(e.to_string()),
            }
        })
    }
    fn store(&self, case: &Case, file_id: i64, out: &ArchiveOutcome) -> Result<(), CaseError> {
        store_element_rows(case, file_id, out)
    }
    fn rows(&self, out: &ArchiveOutcome) -> usize {
        match out {
            ArchiveOutcome::Included(rows) => rows.len().max(1),
            _ => 1,
        }
    }
    fn tally(&self, out: &ArchiveOutcome) -> String {
        match out {
            ArchiveOutcome::Skipped => "not_archive".into(),
            ArchiveOutcome::Included(rows) => {
                if rows.len() >= MAX_ARCHIVE_ROWS {
                    "included_capped".into()
                } else {
                    "included".into()
                }
            }
            ArchiveOutcome::Failed(_) => "unreadable_archive".into(),
            ArchiveOutcome::SearchIndex(_) => "not_archive".into(),
        }
    }
}
