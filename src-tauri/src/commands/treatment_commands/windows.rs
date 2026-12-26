use super::*;

/// "Artefacts Windows": reads the operating system's own files -- prefetch,
/// jump lists, scheduled tasks, the activity timeline... -- into the
/// interpreted records of the Artefacts tab (`windows_artifact`). The files
/// are found by path in the case's file table; a run *replaces* the rows of
/// its kinds for each source it covers (never duplicates, never touches
/// another kind).
#[derive(Default)]
pub(super) struct WindowsArtifacts {
    /// The artefacts asked for (ids of `forensics_core::artifacts::CATALOG`,
    /// groups already expanded, only those with a reader).
    pub(super) kinds: Vec<&'static str>,
    /// Which events of the logs to keep (the window's channel / id fields).
    pub(super) events: forensics_core::artifacts::EventFilter,
    pub(super) events_text: (String, String),
    /// The events' texts of the volume being read (`event_messages`): made
    /// by its first log, dropped once its results are written.
    pub(super) messages:
        std::sync::Mutex<Option<Arc<forensics_core::event_messages::MessageCache>>>,
    /// The folders the change journal being read has named so far.
    pub(super) journal_dirs: std::sync::Mutex<windows_artifacts::JournalDirs>,
    /// Which treatment this run is: "Artefacts Windows", "Navigateurs web" or
    /// "Artefacts macOS" are the same engine and the same table, each a treatment
    /// of its own (its name in the journal).
    pub(super) family: Family,
    /// "Navigateurs web" only: the embedded elements of the browsers' files
    /// (pictures a site kept, the bodies of its caches) are included too --
    /// the files whose elements the case has already are left alone, so a
    /// second run with no artefact chosen is the complement of a first one.
    pub(super) embed: bool,
    /// The files whose elements the case already has, of every source of the
    /// run (`prepare`).
    pub(super) included: std::sync::Mutex<std::collections::HashSet<i64>>,
}

/// The treatments that run the artefact engine.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Family {
    #[default]
    Windows,
    Browsers,
    Macos,
    Ios,
    Android,
    Linux,
    Memory,
    Dvr,
}

/// What reading one file gave.
pub(super) enum WindowsOutcome {
    Rows(Vec<forensics_core::case::windows_artifacts::NewArtifact>),
    /// The file's rows and its embedded elements ([`WindowsArtifacts::embed`]).
    WithElements(
        Vec<forensics_core::case::windows_artifacts::NewArtifact>,
        ArchiveOutcome,
    ),
    /// Every row went out in parts (`process_parts`): nothing left to write.
    Streamed,
    Failed(String),
}

impl WindowsArtifacts {
    /// The file's artefact rows (some sent in parts).
    fn read_artifacts(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        _buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
        part: &mut dyn FnMut(WindowsOutcome),
    ) -> WindowsOutcome {
        use forensics_core::artifacts;
        let Some(role) = artifacts::classify(&file.path) else {
            return WindowsOutcome::Rows(Vec::new());
        };
        let source = match fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) {
            Ok(s) => Arc::<dyn DataSource>::from(s),
            Err(e) => return WindowsOutcome::Failed(e.to_string()),
        };
        let dir = file
            .path
            .rsplit_once('/')
            .map_or("", |(d, _)| d)
            .to_string();
        // A name beside the file, or -- starting with `/` -- a path of the volume, or the
        // phone's keychain, wherever the extraction put it.
        let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
            use forensics_core::messenger::ios_keychain;
            let path = if name == ios_keychain::BESIDE {
                ios_keychain::files_for(fs, &file.path).into_iter().next()?
            } else if name.starts_with('/') {
                name.to_string()
            } else {
                format!("{dir}/{name}")
            };
            // A folder: what it holds, a name a line.
            if let Some(folder) = path.strip_suffix('/') {
                let names: Vec<String> = fs
                    .read_dir(folder)
                    .ok()?
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                let list = forensics_core::datasource::memory::BytesSource::new(
                    names.join("\n").into_bytes(),
                );
                return Some(Arc::new(list));
            }
            fs.open_file(&path)
                .ok()
                .map(|s| Arc::from(s) as Arc<dyn DataSource>)
        };
        let wanted: std::collections::HashSet<&str> = self.kinds.iter().copied().collect();
        let input = artifacts::Input {
            path: &file.path,
            source,
            sibling: &sibling,
        };
        let origin = |mut rows: Vec<forensics_core::case::windows_artifacts::NewArtifact>| {
            for r in &mut rows {
                r.origin_file_id = Some(file.id);
                r.origin_path = Some(file.path.clone());
            }
            rows
        };
        // A memory image's bytes are searched by several threads, the treatment's
        // cancellation asked between chunks and the bytes counted as they go.
        if let artifacts::Role::Memory(kind) = role {
            return match artifacts::memory::read_parts(
                kind,
                &input,
                &wanted,
                &|| cancel.is_cancelled(),
                on_bytes,
                &mut |p| super::say_phase(p.key, p.done, p.total),
            ) {
                Ok(rows) => WindowsOutcome::Rows(origin(rows)),
                Err(e) => WindowsOutcome::Failed(e),
            };
        }
        if role == artifacts::Role::DvrLog {
            return match artifacts::dvr::read_with(&input, &|| cancel.is_cancelled(), on_bytes) {
                Ok(rows) => WindowsOutcome::Rows(origin(rows)),
                Err(e) => WindowsOutcome::Failed(e),
            };
        }
        let mut sent = false;
        let events = if role == artifacts::Role::EventLog {
            let cache = self
                .messages
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_insert_with(Default::default)
                .clone();
            self.events.with_messages(cache)
        } else {
            self.events.clone()
        };
        match artifacts::read_parts(role, &input, &wanted, &events, &mut |rows| {
            sent = true;
            part(WindowsOutcome::Rows(origin(rows)))
        }) {
            Ok(rows) if rows.is_empty() && sent => WindowsOutcome::Streamed,
            Ok(rows) => WindowsOutcome::Rows(origin(rows)),
            Err(e) => WindowsOutcome::Failed(e),
        }
    }
    fn store_rows(
        &self,
        case: &Case,
        file_id: i64,
        rows: &[forensics_core::case::windows_artifacts::NewArtifact],
    ) -> Result<(), CaseError> {
        if rows.is_empty() {
            return Ok(());
        }
        let conn = case.connection();
        let source = file_refs::source_of(conn, file_id)?;
        // The change journal gives a folder's record, not its path, and a
        // `Zone.Identifier` has no dates: both looked up in the file table,
        // as the batch is stored.
        if rows.iter().any(|r| {
            matches!(
                r.kind.as_str(),
                "usn_journal" | "timestomp" | "logfile" | "zone_identifier"
            )
        }) {
            let mut rows = rows.to_vec();
            let mut dirs = self
                .journal_dirs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            windows_artifacts::resolve_usn_parents(conn, source, &mut rows, &mut dirs)?;
            windows_artifacts::resolve_zone_files(conn, source, &mut rows)?;
            windows_artifacts::resolve_logfile_files(conn, source, &mut rows)?;
            windows_artifacts::drop_servicing_timestomps(&mut rows);
            return windows_artifacts::insert(conn, source, &rows);
        }
        windows_artifacts::insert(conn, source, rows)
    }

    /// The responses a browser's cache keeps inside its block files (`data_2`,
    /// `data_3`) written as those files' elements, from the case's rows alone:
    /// a file whose elements the case already has is left alone (a messenger's
    /// cache never holds a browser's bodies: `http_block_bodies` keeps the
    /// browsers' own).
    fn include_block_bodies(
        &self,
        case: &Case,
        source_row: i64,
        cancel: &CancellationToken,
    ) -> Result<(), CaseError> {
        use forensics_core::filesystem::archive::ArchiveFs;
        use forensics_core::filesystem::embedded;
        let conn = case.connection();
        let mut by_file: std::collections::BTreeMap<
            String,
            Vec<(String, forensics_core::crypto::attachment_keys::Entry)>,
        > = Default::default();
        for b in windows_artifacts::http_block_bodies(conn, Some(source_row))? {
            by_file.entry(b.path).or_default().push((b.name, b.entry));
        }
        let included = file_refs::embedded_included(&parts::in_hand(conn), source_row)?;
        for (path, entries) in by_file {
            if cancel.is_cancelled() {
                break;
            }
            let Some(file_refs::FoundFile {
                id: file_id,
                address: Some(address),
                ..
            }) = file_refs::find_by_path(conn, source_row, &path)?
            else {
                continue;
            };
            if included.contains(&file_id) {
                continue;
            }
            let fs = ArchiveFs::new(embedded::PREFIX, embedded::block_items(&entries));
            let mut rows = Vec::new();
            archive_rows(&fs, &address, &path, None, 0, cancel, &mut rows);
            store_element_rows(case, file_id, &ArchiveOutcome::Included(rows))?;
        }
        Ok(())
    }

    /// Whether `file`'s embedded elements are to be included by this run.
    fn wants_elements(&self, file: &FileForTreatment) -> bool {
        self.embed
            && forensics_core::artifacts::browser_carries_elements(&file.path)
            && !self
                .included
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&file.id)
    }
}

impl Treatment for WindowsArtifacts {
    type Out = WindowsOutcome;
    fn name(&self) -> &'static str {
        match self.family {
            Family::Windows => "windows_artifacts",
            Family::Browsers => "browser_artifacts",
            Family::Macos => "macos_artifacts",
            Family::Ios => "ios_artifacts",
            Family::Android => "android_artifacts",
            Family::Linux => "linux_artifacts",
            Family::Memory => "memory_artifacts",
            Family::Dvr => "dvr_artifacts",
        }
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "artifacts": self.kinds,
            "event_channels": self.events_text.0,
            "event_ids": self.events_text.1,
            "embedded": self.embed,
        })
    }
    fn buffer_len(&self) -> usize {
        1
    }
    /// A memory image's bytes are read, and counted as they go: they weigh what they
    /// are. Every other file counts for one.
    fn weight(&self, file: &FileForTreatment) -> u64 {
        use forensics_core::artifacts::{self, memory::Kind};
        match artifacts::classify(&file.path) {
            Some(artifacts::Role::Memory(Kind::Memory))
                if self.family == Family::Memory
                    && file.name.eq_ignore_ascii_case("Physical memory.bin") =>
            {
                file.size.max(1)
            }
            // A recorder's reserved blocks: gigabytes read in pieces, counted as they go.
            Some(artifacts::Role::DvrLog) => file.size.max(1),
            _ => 1,
        }
    }
    /// What it includes adds elements under their files.
    fn adds_rows(&self) -> bool {
        self.embed
    }
    fn clear_some(&self, case: &Connection, source_row: i64) -> Result<bool, CaseError> {
        windows_artifacts::clear_some(case, source_row, |k| self.kinds.contains(&k))
    }
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        *self
            .journal_dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Default::default();
        if self.embed {
            // Added to, never replaced: `prepare` runs for every source first.
            self.included
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(file_refs::embedded_included(case, source_row)?);
        }
        once(case, |conn| {
            windows_artifacts::replace_kinds(conn, source_row, &self.kinds).map(|_| ())
        })
    }
    fn only(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<Option<std::collections::HashSet<i64>>, CaseError> {
        let candidates = file_refs::paths_matching(
            case,
            source_row,
            forensics_core::artifacts::PATH_PREFILTERS,
        )?;
        let mut only: std::collections::HashSet<i64> = candidates
            .into_iter()
            .filter(|(_, path)| {
                forensics_core::artifacts::classify(path)
                    .is_some_and(|role| role.kinds().iter().any(|k| self.kinds.contains(k)))
            })
            .map(|(id, _)| id)
            .collect();
        // The browsers' files that carry elements, not yet included.
        if self.embed {
            let included = self
                .included
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            only.extend(
                file_refs::paths_matching(
                    case,
                    source_row,
                    forensics_core::artifacts::BROWSER_ELEMENT_PREFILTERS,
                )?
                .into_iter()
                .filter(|(id, path)| {
                    !included.contains(id)
                        && forensics_core::artifacts::browser_carries_elements(path)
                })
                .map(|(id, _)| id),
            );
        }
        Ok(Some(only))
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> WindowsOutcome {
        let mut parts = Vec::new();
        let last = self.process_parts(fs, file, buf, cancel, on_bytes, &mut |p| parts.push(p));
        let mut rows = Vec::new();
        for p in parts.into_iter().chain([last]) {
            match p {
                WindowsOutcome::Rows(r) => rows.extend(r),
                WindowsOutcome::WithElements(r, elements) => {
                    rows.extend(r);
                    return WindowsOutcome::WithElements(rows, elements);
                }
                WindowsOutcome::Streamed => {}
                failed => return failed,
            }
        }
        WindowsOutcome::Rows(rows)
    }
    /// The file's artefact rows, then -- when this run includes them -- its
    /// embedded elements, given with what is left of its rows.
    fn process_parts(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
        part: &mut dyn FnMut(WindowsOutcome),
    ) -> WindowsOutcome {
        let last = if self.kinds.is_empty() {
            WindowsOutcome::Rows(Vec::new())
        } else {
            self.read_artifacts(fs, file, buf, cancel, on_bytes, part)
        };
        if !self.wants_elements(file) {
            return last;
        }
        let rows = match last {
            WindowsOutcome::Rows(r) => r,
            WindowsOutcome::Failed(why) => {
                tracing::warn!(file_id = file.id, "artefacts: file not read: {why}");
                Vec::new()
            }
            _ => Vec::new(),
        };
        let elements = match fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) {
            Ok(source) => super::embedded::included_elements(
                Arc::from(source),
                file,
                cancel,
                on_bytes,
                self.stack_size(),
            ),
            Err(e) => ArchiveOutcome::Failed(e.to_string()),
        };
        WindowsOutcome::WithElements(rows, elements)
    }
    fn store(&self, case: &Case, file_id: i64, out: &WindowsOutcome) -> Result<(), CaseError> {
        match out {
            WindowsOutcome::Rows(rows) => self.store_rows(case, file_id, rows),
            WindowsOutcome::WithElements(rows, elements) => {
                self.store_rows(case, file_id, rows)?;
                store_element_rows(case, file_id, elements)
            }
            WindowsOutcome::Streamed => Ok(()),
            WindowsOutcome::Failed(why) => {
                tracing::warn!(file_id, "windows artefacts: file not read: {why}");
                Ok(())
            }
        }
    }
    fn finished(
        &self,
        state: &AppState,
        source_row: i64,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        // The next source is another volume, with its own message files.
        *self
            .messages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        // The responses a browser's cache keeps inside its block files: published
        // with the case's keys, then -- asked to include -- written as the
        // elements of those files (from the case alone); then all that was just
        // included becomes browsable.
        if self.kinds.contains(&"browsers.http_cache") || self.embed {
            if let Err(e) = state.with_case_retrying(|case| {
                forensics_core::case::messenger::publish_attachment_keys(case.connection());
                if self.embed {
                    self.include_block_bodies(case, source_row, cancel)?;
                }
                Ok::<_, CaseError>(())
            }) {
                tracing::warn!(
                    source_row,
                    "page cache: bodies in block files not listed: {e}"
                );
            }
        }
        if self.embed {
            crate::commands::filesystem_commands::refresh_included_archives(state, source_row);
        }
        // **Every password an artefact gave in the clear joins the case's secrets**
        // (the browsers' saved logins, the Credential Manager and the Vault, the
        // Wi-Fi pass phrases of Windows, Android, Linux, macOS's keychains...): every
        // other module that needs a password tries them (`case::secrets`). What
        // counts as one is `windows_artifacts::discovered_passwords`'s to say.
        let password_kinds = windows_artifacts::password_kinds(&self.kinds);
        if !password_kinds.is_empty() {
            match state.with_case_retrying(|case| {
                let found = windows_artifacts::discovered_passwords(
                    case.connection(),
                    source_row,
                    &password_kinds,
                )?;
                forensics_core::case::secrets::add_discovered_passwords(case.connection(), &found)
            }) {
                Ok(0) => {}
                Ok(added) => crate::journal::case_secrets_discovered(state, added, self.name()),
                Err(e) => tracing::warn!(source_row, "passwords found not kept: {e}"),
            }
        }
        // The key files `/etc/crypttab` names, found on the volume: they join the case's
        // secrets and open the LUKS volumes they are for.
        if self.kinds.contains(&"linux.crypttab") {
            match state.with_case_retrying(|case| {
                let found = windows_artifacts::discovered_keyfiles(case.connection(), source_row)?;
                forensics_core::case::secrets::add_discovered_keyfiles(case.connection(), &found)
            }) {
                Ok(0) => {}
                Ok(added) => crate::journal::case_secrets_discovered(state, added, self.name()),
                Err(e) => tracing::warn!(source_row, "key files found not kept: {e}"),
            }
        }
        // The certificates of an iPhone's keychain, with their private keys: they
        // join the case's certificates, whose keys open what they encrypted (EFS).
        if self.kinds.contains(&"ios.keychain") {
            match state.with_case_retrying(|case| {
                let found =
                    windows_artifacts::discovered_certificates(case.connection(), source_row)?;
                forensics_core::case::certificates::add_discovered(case.connection(), &found)
            }) {
                Ok(0) => {}
                Ok(added) => {
                    crate::journal::case_certificates_discovered(state, added, self.name())
                }
                Err(e) => tracing::warn!(source_row, "certificates found not kept: {e}"),
            }
        }
        // The keys of an iOS vault's pictures (Photo Vault, KeepSafe): what opens them in the browser.
        if self
            .kinds
            .contains(&forensics_core::artifacts::ios_photo_vault::KIND)
            || self
                .kinds
                .contains(&forensics_core::artifacts::ios_keepsafe::KIND)
        {
            if let Err(e) = state.with_case_retrying(|case| {
                forensics_core::case::messenger::publish_attachment_keys(case.connection());
                Ok::<_, forensics_core::case::CaseError>(())
            }) {
                tracing::warn!(source_row, "vault: picture keys not published: {e}");
            }
        }
        // Voice recordings and the searches they led to, paired by time -- from
        // what is stored, so reading only one of the two still refreshes it.
        if self
            .kinds
            .iter()
            .any(|k| matches!(*k, "cortana.voice" | "cortana.web"))
        {
            if let Err(e) = state.with_case_retrying(|case| {
                windows_artifacts::link_voice_searches(case.connection(), source_row)
            }) {
                tracing::warn!(
                    source_row,
                    "cortana: recordings not paired with searches: {e}"
                );
            }
        }
        Ok(())
    }
    fn rows(&self, out: &WindowsOutcome) -> usize {
        match out {
            WindowsOutcome::Rows(r) => r.len().max(1),
            WindowsOutcome::WithElements(r, ArchiveOutcome::Included(e)) => {
                (r.len() + e.len()).max(1)
            }
            WindowsOutcome::WithElements(r, _) => r.len().max(1),
            WindowsOutcome::Streamed | WindowsOutcome::Failed(_) => 1,
        }
    }
    fn tally(&self, out: &WindowsOutcome) -> String {
        match out {
            WindowsOutcome::WithElements(_, ArchiveOutcome::Included(_)) => "included".into(),
            WindowsOutcome::WithElements(r, _) if r.is_empty() => "nothing_embedded".into(),
            WindowsOutcome::WithElements(..) => "read".into(),
            WindowsOutcome::Rows(r) if r.is_empty() => "empty".into(),
            WindowsOutcome::Rows(_) | WindowsOutcome::Streamed => "read".into(),
            WindowsOutcome::Failed(_) => "unreadable".into(),
        }
    }
}
