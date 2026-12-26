use super::*;

// --- Extraction ----------------------------------------------------------------

/// "Extraire" (spec §18): files copied out to a folder the examiner
/// chooses, through `forensics_core::export` -- portable names, the tree
/// the chosen layout keeps, timestamps restored, a digest of every copy
/// (also stored in the case, like "Calcul des hashs des fichiers": it was
/// read whole anyway) and a CSV report next to the files. Folders are
/// created (empty ones of a selection too) and dated once their files are
/// written, writing into a folder changing its own times. Into an archive
/// instead (`archive`, ZIP or 7z), the same layout and times go in the
/// archive's own entries, the report next to it. A run over several
/// sources puts each in a folder of its own (named after it): two volumes'
/// `/Windows` never mix.
pub(super) struct Extraction {
    pub(super) destination: std::path::PathBuf,
    /// Into this archive (at `destination`) rather than a folder.
    pub(super) archive: Option<ExtractionArchive>,
    pub(super) layout: export::Layout,
    pub(super) include_deleted: bool,
    pub(super) include_elements: bool,
    pub(super) french: bool,
    pub(super) algorithms: Vec<Box<dyn HashAlgorithm>>,
    pub(super) selection: Option<Vec<String>>,
    pub(super) report: export::ReservedReport,
    /// Several sources: each in its own folder.
    pub(super) per_source_folder: bool,
    /// The folder names given out so far, lowercased.
    pub(super) source_folders: std::sync::Mutex<std::collections::HashSet<String>>,
    /// File row -> its source row and what's kept of it; taken out as each
    /// file is extracted.
    pub(super) files:
        std::sync::Mutex<std::collections::HashMap<i64, (i64, file_refs::ExtractionMeta)>>,
    pub(super) sources: std::sync::Mutex<std::collections::HashMap<i64, Arc<ExtractionSource>>>,
    pub(super) rows: std::sync::Mutex<Vec<export::ReportRow>>,
}

/// The archive an extraction writes, created on first use (a run refused
/// before it starts leaves no empty file behind) and finished at the end.
pub(super) struct ExtractionArchive {
    pub(super) path: std::path::PathBuf,
    pub(super) kind: export::ArchiveKind,
    pub(super) sink: std::sync::Mutex<ArchiveSlot>,
}

pub(super) enum ArchiveSlot {
    Pending,
    Open(export::ArchiveSink),
    Closed,
    Failed(String),
}

impl ExtractionArchive {
    pub(super) fn new(path: std::path::PathBuf, kind: export::ArchiveKind) -> Self {
        ExtractionArchive {
            path,
            kind,
            sink: std::sync::Mutex::new(ArchiveSlot::Pending),
        }
    }

    /// Runs `f` on the archive, creating it first if needed.
    // ponytail: one writer -- appends are serialized; compression of files
    // up to `PREPARE_MAX` runs outside this lock (`ArchiveKind::prepare`).
    fn with_sink<R>(
        &self,
        f: impl FnOnce(&mut export::ArchiveSink) -> Result<R, ForensicsError>,
    ) -> Result<R, ForensicsError> {
        let mut slot = self.sink.lock().unwrap_or_else(|p| p.into_inner());
        if matches!(*slot, ArchiveSlot::Pending) {
            *slot = match export::ArchiveSink::create(&self.path, self.kind) {
                Ok(sink) => ArchiveSlot::Open(sink),
                Err(e) => ArchiveSlot::Failed(e.to_string()),
            };
        }
        match &mut *slot {
            ArchiveSlot::Open(sink) => f(sink),
            ArchiveSlot::Failed(e) => Err(ForensicsError::Unsupported(e.clone())),
            _ => Err(ForensicsError::Unsupported("archive already closed".into())),
        }
    }

    /// Writes the archive's directory (an empty archive if nothing was
    /// added: the run still has its output). `Err`: the archive could not be
    /// created or finished -- it is not a usable archive (audit 2026-10-30,
    /// A08).
    pub(super) fn finish(&self) -> Result<(), String> {
        let _ = self.with_sink(|_| Ok(()));
        let mut slot = self.sink.lock().unwrap_or_else(|p| p.into_inner());
        match std::mem::replace(&mut *slot, ArchiveSlot::Closed) {
            ArchiveSlot::Open(sink) => sink.finish().map_err(|e| e.to_string()),
            ArchiveSlot::Failed(e) => Err(e),
            ArchiveSlot::Pending | ArchiveSlot::Closed => Ok(()),
        }
    }
}

pub(super) struct ExtractionSource {
    pub(super) name: String,
    pub(super) plan: export::Plan,
    /// The folders to recreate.
    pub(super) dirs: Vec<file_refs::ExtractionMeta>,
    /// The volume's own time basis (a row may carry its own).
    pub(super) basis: std::sync::OnceLock<TimeBasis>,
}

pub(super) fn basis_label(b: TimeBasis) -> &'static str {
    match b {
        TimeBasis::Utc => "UTC",
        TimeBasis::Local => "LT",
    }
}

impl Extraction {
    /// One file copied, as its report row.
    fn copy_one(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> export::ReportRow {
        let (row, meta) = self
            .files
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&file.id)
            .unwrap_or_default();
        let source = self
            .sources
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&row)
            .cloned();
        let path = if file.path.is_empty() {
            format!("/{}", file.name)
        } else {
            file.path.clone()
        };
        let mut out = export::ReportRow {
            path: path.clone(),
            address: file.address.clone(),
            size: file.size,
            deleted: meta.deleted,
            created: meta.created.clone().unwrap_or_default(),
            modified: meta.modified.clone().unwrap_or_default(),
            accessed: meta.accessed.clone().unwrap_or_default(),
            attributes: meta.attributes.clone().unwrap_or_default(),
            ..Default::default()
        };
        let Some(source) = source else {
            out.status = "error: source".into();
            return out;
        };
        out.source = source.name.clone();
        let volume = *source
            .basis
            .get_or_init(|| fs.info().map(|i| i.time_basis).unwrap_or(TimeBasis::Utc));
        let (basis, times) = Self::times(&meta, volume);
        out.time_basis = basis_label(basis).into();
        let (target, renamed) = source.plan.file_target(&path);
        out.renamed = renamed;
        let content = match fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) {
            Ok(c) => c,
            Err(e) => {
                out.status = format!("error: {e}");
                return out;
            }
        };
        let algorithms: Vec<&dyn HashAlgorithm> =
            self.algorithms.iter().map(|a| a.as_ref()).collect();
        let copied = match &self.archive {
            Some(archive) => {
                let name = archive_name(&target);
                out.exported = name.clone();
                if content.len() <= export::PREPARE_MAX {
                    // Compressed here, on this worker; only the append waits.
                    archive
                        .kind
                        .prepare(
                            &name,
                            content.as_ref(),
                            times,
                            &algorithms,
                            cancel,
                            on_bytes,
                        )
                        .and_then(|(prepared, copied)| {
                            archive.with_sink(|sink| sink.push(prepared))?;
                            Ok(copied)
                        })
                } else {
                    archive.with_sink(|sink| {
                        sink.add_file(
                            &name,
                            content.as_ref(),
                            times,
                            &algorithms,
                            buf,
                            cancel,
                            on_bytes,
                        )
                    })
                }
            }
            None => {
                out.exported = target
                    .strip_prefix(&self.destination)
                    .unwrap_or(&target)
                    .to_string_lossy()
                    .into_owned();
                export::copy(
                    content.as_ref(),
                    &target,
                    &algorithms,
                    buf,
                    cancel,
                    on_bytes,
                )
                .inspect(|_| {
                    let [c, m, a] = times;
                    let _ = export::set_times(&target, c, m, a);
                })
            }
        };
        match copied {
            Ok(copied) => {
                out.size = copied.bytes;
                out.digests = copied.digests;
                out.status = if copied.unreadable > 0 {
                    format!(
                        "partial: {} unreadable bytes zero-filled",
                        copied.unreadable
                    )
                } else {
                    "exported".into()
                };
            }
            Err(e) => {
                out.exported.clear();
                out.status = format!("error: {e}");
            }
        }
        out
    }

    fn times(
        meta: &file_refs::ExtractionMeta,
        volume: TimeBasis,
    ) -> (TimeBasis, [Option<std::time::SystemTime>; 3]) {
        let basis = match meta.time_basis.as_deref() {
            Some("local") => TimeBasis::Local,
            Some("utc") => TimeBasis::Utc,
            _ => volume,
        };
        let t = |s: &Option<String>| s.as_deref().and_then(|s| export::parse_time(s, basis));
        (
            basis,
            [t(&meta.created), t(&meta.modified), t(&meta.accessed)],
        )
    }

    /// A folder name for source `name`, unique in this run.
    fn source_folder(&self, name: &str) -> String {
        let (base, _) = export::sanitize(name);
        let mut used = self
            .source_folders
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut candidate = base.clone();
        let mut n = 2;
        while !used.insert(candidate.to_lowercase()) {
            candidate = format!("{base} ({n})");
            n += 1;
        }
        candidate
    }

    /// Where this source's files go: the destination folder, or the
    /// archive's root -- in a folder of the source's own when several are
    /// extracted.
    fn source_root(&self, name: &str) -> std::path::PathBuf {
        let mut root = if self.archive.is_some() {
            std::path::PathBuf::new()
        } else {
            self.destination.clone()
        };
        if self.per_source_folder {
            root.push(self.source_folder(name));
        }
        root
    }
}

impl Treatment for Extraction {
    fn reads_whole_content(&self) -> bool {
        true
    }
    type Out = export::ReportRow;
    fn name(&self) -> &'static str {
        "file_extraction"
    }
    fn buffer_len(&self) -> usize {
        HASH_BUFFER
    }
    fn weight(&self, file: &FileForTreatment) -> u64 {
        file.size
    }
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        let name: String = once(case, |conn| {
            Ok(conn.query_row(
                "SELECT display_name FROM source WHERE id = ?1",
                [source_row],
                |r| r.get(0),
            )?)
        })
        .unwrap_or_else(|_| format!("source {source_row}"));
        let selected: Vec<String> = match &self.selection {
            Some(addresses) => {
                let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
                file_refs::selection_paths(case, source_row, &addresses)?
                    .into_iter()
                    .map(|(p, _)| p)
                    .collect()
            }
            None => Vec::new(),
        };
        // A selection's rows only, never the whole volume's.
        let under = self.selection.as_ref().map(|_| selected.as_slice());
        let containers = file_refs::container_paths(case, source_row)?;
        let keep = |m: &file_refs::ExtractionMeta| {
            (self.include_deleted || !m.deleted)
                && (self.include_elements || !file_refs::under_container(&m.path, &containers))
        };
        let metas = file_refs::extraction_meta(case, source_row, false, under)?;
        let dirs: Vec<file_refs::ExtractionMeta> = if self.layout == export::Layout::Flat {
            Vec::new()
        } else {
            file_refs::extraction_meta(case, source_row, true, under)?
                .into_values()
                .filter(|d| keep(d))
                .collect()
        };
        let layout = if self.selection.is_none() && self.layout == export::Layout::FromSelection {
            export::Layout::FullPath
        } else {
            self.layout
        };
        let mut files = self.files.lock().unwrap_or_else(|p| p.into_inner());
        for (id, meta) in metas {
            if keep(&meta) {
                files.insert(id, (source_row, meta));
            }
        }
        drop(files);
        let plan = export::Plan::new(self.source_root(&name), layout, selected, containers);
        self.sources
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                source_row,
                Arc::new(ExtractionSource {
                    name,
                    plan,
                    dirs,
                    basis: std::sync::OnceLock::new(),
                }),
            );
        Ok(())
    }
    fn only(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<Option<std::collections::HashSet<i64>>, CaseError> {
        let _ = case;
        let files = self.files.lock().unwrap_or_else(|p| p.into_inner());
        Ok(Some(
            files
                .iter()
                .filter(|(_, (row, _))| *row == source_row)
                .map(|(id, _)| *id)
                .collect(),
        ))
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> export::ReportRow {
        let out = self.copy_one(fs, file, buf, cancel, on_bytes);
        // In the report as soon as it is on disk, whatever becomes of its
        // digests in the case (Codex's review of the audit fixes).
        self.rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(out.clone());
        out
    }
    fn store(&self, case: &Case, file_id: i64, out: &export::ReportRow) -> Result<(), CaseError> {
        // A complete copy's digests are the file's: kept in the case too.
        if out.status == "exported" && out.size > 0 {
            for (algorithm, digest) in &out.digests {
                file_hashes::store_hash(case.connection(), file_id, algorithm, digest)?;
            }
        }
        Ok(())
    }
    fn tally(&self, out: &export::ReportRow) -> String {
        out.status.split(':').next().unwrap_or("").to_string()
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "destination": self.destination.to_string_lossy(),
            "archive": self.archive.as_ref().map(|a| format!("{:?}", a.kind)),
            "report": self.report.path.to_string_lossy(),
            "layout": format!("{:?}", self.layout),
            "include_deleted": self.include_deleted,
            "include_elements": self.include_elements,
            "algorithms": self.algorithms.iter().map(|a| a.name()).collect::<Vec<_>>(),
        })
    }
    fn finished(
        &self,
        _state: &AppState,
        source_row: i64,
        _cancel: &CancellationToken,
    ) -> Result<(), String> {
        // Folders: created (a selected empty one too), then dated -- after
        // their files, whose writing changed their times. Deepest first:
        // dating a folder never touches its parent's times.
        let source = self
            .sources
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&source_row);
        if let Some(source) = source {
            let volume = source.basis.get().copied().unwrap_or(TimeBasis::Utc);
            let mut dirs: Vec<&file_refs::ExtractionMeta> = source.dirs.iter().collect();
            dirs.sort_by_key(|d| std::cmp::Reverse(d.path.matches('/').count()));
            match &self.archive {
                Some(archive) => {
                    let _ = archive.with_sink(|sink| {
                        for d in dirs {
                            let (_, times) = Self::times(d, volume);
                            let name = archive_name(&source.plan.dir_target(&d.path));
                            // One folder that can't be added (a path too
                            // long for ZIP) doesn't cost the others.
                            if !name.is_empty() {
                                let _ = sink.add_dir(&name, times);
                            }
                        }
                        Ok(())
                    });
                }
                None => {
                    for d in &dirs {
                        let _ = std::fs::create_dir_all(source.plan.dir_target(&d.path));
                    }
                    for d in dirs {
                        let (_, [c, m, a]) = Self::times(d, volume);
                        let _ = export::set_times(&source.plan.dir_target(&d.path), c, m, a);
                    }
                }
            }
        }
        self.finished_report_only();
        Ok(())
    }
    fn conclude(&self) -> (Option<String>, Option<String>) {
        let failure = self.archive.as_ref().and_then(|archive| {
            let e = archive.finish().err()?;
            log::warn!("extraction archive not finished: {e}");
            // The report says so: nothing in it is a usable copy.
            for row in self
                .rows
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter_mut()
                .filter(|r| r.status == "exported" || r.status.starts_with("partial"))
            {
                row.status = format!("error: archive not finished ({e})");
            }
            self.finished_report_only();
            Some(format!(
                "archive non terminée, inutilisable : {} ({e})",
                archive.path.display()
            ))
        });
        let output = self
            .report
            .path
            .exists()
            .then(|| self.report.path.to_string_lossy().into_owned());
        (output, failure)
    }
}

/// A destination path relative to an archive's (empty) root, as an entry
/// name.
pub(super) fn archive_name(target: &std::path::Path) -> String {
    target
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

impl Extraction {
    /// The report, rewritten with everything so far (a run over several
    /// sources, or one cut short, still has one).
    pub(super) fn finished_report_only(&self) {
        let mut rows = self.rows.lock().unwrap_or_else(|p| p.into_inner()).clone();
        rows.sort_by(|a, b| (&a.source, &a.path).cmp(&(&b.source, &b.path)));
        let names: Vec<String> = self
            .algorithms
            .iter()
            .map(|a| a.name().to_string())
            .collect();
        if let Err(e) = self.report.write(&names, &rows, self.french) {
            log::warn!("extraction report not written: {e}");
        }
    }
}
