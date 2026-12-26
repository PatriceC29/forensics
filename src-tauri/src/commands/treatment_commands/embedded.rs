use super::*;

/// "Inclure les fichiers incorporés": what a document or a cache carries
/// inside itself -- the pictures, objects and macros of an Office document,
/// the thumbnails of a `Thumbs.db` -- added to the case under the file's
/// own row, with the metadata its container knew about each (original
/// path of a packaged file, a thumbnail's source file and date...).
#[derive(Default)]
pub(super) struct EmbeddedInclusion {
    /// Files larger than this (bytes) are left alone: neither counted nor opened.
    pub(super) max_size: Option<u64>,
}

/// Whether `address` names something inside a file (an archive's entry, an
/// embedded file: `<file>!zip:3`) rather than a file of the volume: what
/// follows the `!` is `<prefix>:...`. An NTFS stream may have a `!` in its
/// name (`ntfs:12-1:data:a!b`): the `b` after it is no element address.
fn is_element_address(address: &str) -> bool {
    address
        .split(forensics_core::filesystem::container::ADDRESS_SEP)
        .skip(1)
        .any(|inner| {
            inner.split_once(':').is_some_and(|(prefix, _)| {
                !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_alphanumeric())
            })
        })
}

impl Treatment for EmbeddedInclusion {
    fn reads_whole_content(&self) -> bool {
        true
    }
    type Out = ArchiveOutcome;
    /// A file inside an archive (a composed address) is opened only when its
    /// name says it may hold embedded content (`embedded::looks_embedded`):
    /// each one costs the archive's decoding, and a folder holding one
    /// 44 000-entry cabinet made a run of 44 000 files -- every picture and
    /// script in it opened to look at its first 16 bytes. (A file of the
    /// volume itself is still recognised by its signature, whatever its
    /// name.)
    fn wanted(&self, file: &FileForTreatment) -> bool {
        !is_element_address(&file.address)
            || forensics_core::filesystem::embedded::looks_embedded(&file.name)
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
    fn name(&self) -> &'static str {
        "embedded_inclusion"
    }
    fn done(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<std::collections::HashSet<i64>, CaseError> {
        let mut done = file_refs::embedded_included(case, source_row)?;
        // A search index already read counts as done too.
        done.extend(once(case, |conn| {
            thumbnail_origins::indexes_read(conn, source_row)
        })?);
        Ok(done)
    }
    /// What was just included becomes browsable.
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
        forensics_core::filesystem::embedded::SNIFF_LEN
    }
    /// A document that may carry elements is read to find them: its size
    /// (a mailbox of several GB is a long step); the other files cost a glance.
    fn weight(&self, file: &FileForTreatment) -> u64 {
        if forensics_core::filesystem::embedded::looks_embedded(&file.name) {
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
        let Ok(source) = fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) else {
            return ArchiveOutcome::Skipped;
        };
        // Windows' search index (SQLite, with its write-ahead log beside it).
        if file.name.eq_ignore_ascii_case("windows.db") {
            let wal = fs
                .open_file(&format!("{}-wal", file.path))
                .ok()
                .map(|w| Arc::from(w) as Arc<dyn DataSource>);
            let source: Arc<dyn DataSource> = Arc::from(source);
            return match forensics_core::sqlite::Database::open(source, wal) {
                Ok(db) if forensics_core::windows_search::is_index(&db) => {
                    match forensics_core::windows_search::thumbnail_items(&db) {
                        Ok(items) => ArchiveOutcome::SearchIndex(items),
                        Err(e) => ArchiveOutcome::Failed(e.to_string()),
                    }
                }
                _ => ArchiveOutcome::Skipped,
            };
        }
        // The same index before Windows 11 22H2: an ESE database.
        if file.name.eq_ignore_ascii_case("windows.edb") {
            let source: Arc<dyn DataSource> = Arc::from(source);
            // The transaction logs lie beside the database: replayed in memory.
            let dir = file.path.rsplit_once('/').map_or("", |(d, _)| d);
            let siblings = |name: &str| -> Option<Arc<dyn DataSource>> {
                fs.open_file(&format!("{dir}/{name}"))
                    .ok()
                    .map(|s| Arc::from(s) as Arc<dyn DataSource>)
            };
            return match forensics_core::ese::Database::open_with_logs(source, &siblings) {
                Ok(db) if forensics_core::windows_search::is_ese_index(&db) => {
                    match forensics_core::windows_search::thumbnail_items_ese(&db) {
                        Ok(items) => ArchiveOutcome::SearchIndex(items),
                        Err(e) => ArchiveOutcome::Failed(e.to_string()),
                    }
                }
                _ => ArchiveOutcome::Skipped,
            };
        }
        included_elements(Arc::from(source), file, cancel, on_bytes, self.stack_size())
    }
    fn store(&self, case: &Case, file_id: i64, out: &ArchiveOutcome) -> Result<(), CaseError> {
        if let ArchiveOutcome::SearchIndex(items) = out {
            return thumbnail_origins::replace_for_index(case.connection(), file_id, items);
        }
        store_element_rows(case, file_id, out)
    }
    fn rows(&self, out: &ArchiveOutcome) -> usize {
        match out {
            ArchiveOutcome::Included(rows) => rows.len().max(1),
            ArchiveOutcome::SearchIndex(items) => items.len().max(1),
            _ => 1,
        }
    }
    fn tally(&self, out: &ArchiveOutcome) -> String {
        match out {
            ArchiveOutcome::Skipped => "nothing_embedded".into(),
            ArchiveOutcome::Included(_) => "included".into(),
            ArchiveOutcome::SearchIndex(_) => "search_index".into(),
            ArchiveOutcome::Failed(_) => "unreadable".into(),
        }
    }
}

/// The embedded elements of `file` (opened as `source`) as the rows to write
/// under its own row; `Skipped` when it carries none. Shared by "Inclure les
/// fichiers incorporés" and the treatments that include their own files'
/// elements ("Navigateurs web").
pub(super) fn included_elements(
    source: Arc<dyn DataSource>,
    file: &FileForTreatment,
    cancel: &CancellationToken,
    on_bytes: &mut dyn FnMut(u64),
    stack_size: usize,
) -> ArchiveOutcome {
    use forensics_core::filesystem::embedded;
    let head = source
        .read_range(0..embedded::SNIFF_LEN as u64)
        .unwrap_or_default();
    if !embedded::candidate(&file.name, &head) {
        return ArchiveOutcome::Skipped;
    }
    let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counted: Arc<dyn forensics_core::datasource::DataSource> =
        Arc::new(CountingSource::new(source, read.clone()));
    with_read_progress(&read, on_bytes, stack_size, move || {
        match embedded::open(counted, Some(&file.name)) {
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
            Ok(None) => ArchiveOutcome::Skipped,
            Err(e) => ArchiveOutcome::Failed(e.to_string()),
        }
    })
}
