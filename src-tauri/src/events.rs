use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressPayload {
    pub job_id: u64,
    pub done: u64,
    pub total: u64,
}

/// An OpenPGP file's decryption in progress (`pgp://progress`): bytes of the
/// encrypted file read of its size. `token` is the caller's own, so its
/// listener needs no job id before the job has started.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpProgressPayload {
    pub token: String,
    pub done: u64,
    pub total: u64,
}

/// An OpenPGP file's decryption ended (`pgp://done`): what it came to, or why
/// it did not, or that it was cancelled.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpDonePayload {
    pub token: String,
    pub result: Option<crate::commands::pgp_commands::PgpFileDto>,
    pub error: Option<String>,
    pub cancelled: bool,
}

/// A cold `[orphans]` scan's progress (`warm_orphans_cache`): records
/// examined of the volume's total, for the listing it's holding up.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrphansProgressPayload {
    pub source_id: u64,
    pub done: u64,
    pub total: u64,
}

/// The whole-volume scan is done (`orphans://ready`): what it adds to the
/// directory listings (NTFS: deleted entries beside the live ones) can now be
/// asked for again.
/// Also the payload of `orphans://ended`, sent however a scan ends (done,
/// failed, from the disk cache), for the status bar.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrphansReadyPayload {
    pub source_id: u64,
}

/// What a treatment is doing before its first progress event
/// (`treatment://phase`): the startup can be long (waiting for a volume's scan,
/// listing the files of a large case, opening an encrypted volume), and the
/// window only said "starting". `phase` is a key the interface translates;
/// `files` the number of files the source has to do, once known.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreatmentPhasePayload {
    pub job_id: u64,
    pub phase: &'static str,
    pub source_index: u32,
    pub source_count: u32,
    pub files: Option<u64>,
}

/// How far the erasing of what sources left in the case is
/// (`purge://progress`): their artefacts, files and indexed texts, about.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeProgressPayload {
    pub done: u64,
    pub total: u64,
}

/// A treatment's progress ("Traitements", `treatment://progress`): files
/// and, for a treatment weighed by size (hashing), bytes -- across every
/// selected source; `source_index` of `source_count` is the one running.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreatmentProgressPayload {
    pub job_id: u64,
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub source_index: u32,
    pub source_count: u32,
    /// Results found so far, for a search (all terms together); `None` for a
    /// treatment that finds none.
    pub hits: Option<u64>,
    /// Large or slow files being processed right now (one per busy worker at
    /// most), largest first -- so a multi-GB file shows its own progress rather
    /// than the overall bar seeming stuck.
    pub current: Vec<CurrentFilePayload>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CurrentFilePayload {
    pub path: String,
    pub done: u64,
    /// `0` when the treatment doesn't measure this file's progress.
    pub total: u64,
    pub elapsed_ms: u64,
    /// Elements found so far in the file (an archive's entries); `0` when
    /// the treatment doesn't count any.
    pub items: u64,
    /// What the treatment says it is doing in this file (a key the interface
    /// translates; empty when it says nothing), and how far it is when that is a
    /// count (`phase_total` `0` otherwise).
    pub phase: String,
    pub phase_done: u64,
    pub phase_total: u64,
}

impl CurrentFilePayload {
    /// A payload whose phase fields are `cell`'s, the others empty (to be given).
    pub(crate) fn with_phase(
        cell: &std::sync::Mutex<crate::commands::treatment_commands::PhaseState>,
    ) -> Self {
        let p = cell.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Self {
            path: String::new(),
            done: 0,
            total: 0,
            elapsed_ms: 0,
            items: 0,
            phase: p.key,
            phase_done: p.done,
            phase_total: p.total,
        }
    }
}

/// A treatment's end (`treatment://done`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreatmentDonePayload {
    pub job_id: u64,
    pub processed: u64,
    pub cancelled: bool,
    /// `Some` when the run failed for a reason other than cancellation, or
    /// some selected sources couldn't be treated (the others were).
    pub error: Option<String>,
    /// What the run produced outside the case: an extraction's report.
    pub output: Option<String>,
    /// Files left alone because they were larger than the size limit asked
    /// for (those that would have been treated otherwise).
    pub skipped_by_size: u64,
    /// Rows the run added to the case's file table (an inclusion's new
    /// elements); `None` for a treatment that adds none.
    pub added: Option<u64>,
    /// Files read in part only (a damaged database, a limit reached): named in
    /// the case's journal, with what was left out.
    pub incomplete: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashResultEntry {
    pub algorithm: String,
    pub digest_hex: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashDonePayload {
    pub job_id: u64,
    pub results: Vec<HashResultEntry>,
    /// `Some` when the run failed for a reason other than cancellation --
    /// see `hash_commands.rs::compute_hash`'s own comment. `results` is
    /// always empty alongside this.
    pub error: Option<String>,
}

/// One recorded hash of an AFF4 container against the hash of the bytes it
/// is the hash of (`verify_aff4_hashes`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Aff4HashCheck {
    /// The map or image stream the container recorded it for.
    pub urn: String,
    pub algorithm: String,
    pub recorded: String,
    pub computed: String,
    pub matches: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Aff4VerifiedPayload {
    pub job_id: u64,
    pub checks: Vec<Aff4HashCheck>,
    /// `Some` when the run failed for a reason other than cancellation.
    pub error: Option<String>,
}

/// A raw search's progress: `done` of `total` bytes read (`phase`
/// `scan`), then the hits given their files (`files`). Carries the search's
/// id from the first event on.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSearchProgressPayload {
    pub job_id: u64,
    pub search_id: i64,
    pub done: u64,
    pub total: u64,
    pub phase: String,
    /// Hits found so far, all sources together.
    pub hits: u64,
}

/// A raw search's end: `state` as stored (`done`, `capped`, `cancelled`,
/// `failed`), `note` what the user should know.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSearchDonePayload {
    pub job_id: u64,
    pub search_id: i64,
    pub state: String,
    pub note: Option<String>,
}

/// `found` is a running count, not a `done`/`total` pair like
/// `ProgressPayload` -- the total number of entries in a folder is only
/// known once the walk finishes, so there's no meaningful percentage to
/// report mid-walk, only how many have been recorded so far.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderScanProgressPayload {
    pub job_id: u64,
    pub found: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderScanDonePayload {
    pub job_id: u64,
    pub root_row_id: i64,
    pub cancelled: bool,
    pub found: u64,
    /// The case could not be written: what is recorded stops there.
    pub error: Option<String>,
}

/// (algorithm, digest recomputed from the written image, whether it
/// matches the digest computed during the copy) -- `None` on
/// `AcquireDonePayload::verification` when verification wasn't requested.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationEntry {
    pub algorithm: String,
    pub digest_hex: String,
    pub matches: bool,
}

/// `acquire://progress` reuses `ProgressPayload` as-is (§19) -- copy and
/// hashing advance in lockstep (one read serves both), so a single
/// `done`/`total` pair already covers both.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcquireDonePayload {
    pub job_id: u64,
    pub cancelled: bool,
    pub bytes_copied: u64,
    pub hashes: Vec<HashResultEntry>,
    pub verification: Option<Vec<VerificationEntry>>,
    pub report_text: String,
    pub dest_path: String,
}

/// Running count of a volume inventory (`start_volume_inventory`) --
/// keyed by the volume's case row so the frontend can show it wherever
/// that volume is displayed, without tracking job ids.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryProgressPayload {
    pub job_id: u64,
    pub source_row_id: i64,
    /// `"scan"` (read of the filesystem's own structures), `"tree"`
    /// (directory walk) or `"orphans"` (filing deleted/orphaned entries) --
    /// each shown as its own step in the progress dialog, `step` of `steps`.
    pub phase: String,
    pub step: u8,
    pub steps: u8,
    pub found: u64,
    /// Records examined out of `total`, for a step of known size (the
    /// orphan scan); both `None` for the tree walk.
    pub processed: Option<u64>,
    pub total: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryDonePayload {
    pub job_id: u64,
    pub source_row_id: i64,
    pub found: u64,
    pub cancelled: bool,
    /// Set when the inventory stopped on an error (the case switched under
    /// it, an unreadable volume, ...) rather than completing.
    pub error: Option<String>,
}

/// `phone-backups://found`: the volume `source_row_id` holds iPhone/iPad
/// backups, now recorded as its children (all of them, the ones known
/// before included: the interface merges them idempotently).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneBackupsPayload {
    pub source_row_id: i64,
    pub sources: Vec<crate::commands::case_commands::CaseSourceDto>,
}

/// `hashdb://done`: an import into a hash database ended -- its report, or
/// why it failed (a cancelled one has a report, `cancelled: true`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashDbImportDonePayload {
    pub job_id: u64,
    pub report: Option<crate::commands::hashdb_commands::ImportReportDto>,
    pub error: Option<String>,
}
