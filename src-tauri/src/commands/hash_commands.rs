use forensics_core::case::source_hashes;
use forensics_core::error::ForensicsError;
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::events::{
    Aff4HashCheck, Aff4VerifiedPayload, HashDonePayload, HashResultEntry, ProgressPayload,
};
use crate::state::{AppState, JobId, SourceId};

/// Starts a background hash computation and returns immediately with a job
/// id; results/progress arrive via `hash://progress` and `hash://done`
/// events. Runs on a dedicated OS thread (not a tokio task) because it's a
/// blocking loop over `DataSource::read_at` — a real thread keeps it off
/// the async runtime's worker pool, which stays free for fast commands like
/// `read_window`.
#[tauri::command]
pub fn compute_hash(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    algorithms: Vec<String>,
) -> Result<JobId, String> {
    let owned_state = (*state).clone();
    let source = owned_state
        .get_source(source_id)
        .map_err(|e| e.to_string())?;
    let (job_id, cancel) = owned_state.start_job();

    std::thread::spawn(move || {
        let algo_refs: Vec<&str> = algorithms.iter().map(String::as_str).collect();
        let progress_app = app.clone();

        let result = owned_state.hash_service().compute(
            source.as_ref(),
            &algo_refs,
            // For a physical device this is one IPC round trip to the
            // privileged helper per chunk (see `PhysicalDeviceSource`) —
            // doubling the chunk size roughly halves that per-round-trip
            // overhead for a full-device hash, comfortably under the
            // protocol's MAX_MESSAGE_BYTES (16 MiB) cap.
            8 * 1024 * 1024,
            &|done, total| {
                let _ = progress_app.emit(
                    "hash://progress",
                    ProgressPayload {
                        job_id,
                        done,
                        total,
                    },
                );
            },
            &cancel,
        );

        // A cancellation (the modal closed mid-hash) is an ordinary,
        // silent outcome -- any other error (e.g. a source with no linear
        // byte range of its own, an APFS volume/snapshot: `ApfsVolumeSource
        // ::read_at`) used to be swallowed into "0 results" the same way,
        // which left the UI looking like hashing simply never finishes.
        // Caught live, 2026-09-27: "impossible de calculer les hashs du
        // volume Données" turned out to be exactly that -- no visible error
        // at all, just an empty result forever.
        let (results, error) = match result {
            Ok(r) => (r, None),
            Err(ForensicsError::Cancelled) => (Vec::new(), None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        for (algorithm, digest_hex) in &results {
            crate::journal::hash_computed(&owned_state, source_id, algorithm, digest_hex);
        }
        // Persisted in the case (superseding a previous value of the same
        // algorithm) -- only for a source the case tracks: a transient
        // preview (a file clicked in the browser) has no row to attach to.
        if !results.is_empty() {
            if let Ok(row_id) = owned_state.get_source_case_row_id(source_id) {
                let _ = owned_state.with_case_retrying(|case| {
                    source_hashes::store_hashes(case.connection(), row_id, &results)
                });
            }
        }
        let _ = app.emit(
            "hash://done",
            HashDonePayload {
                job_id,
                results: results
                    .into_iter()
                    .map(|(algorithm, digest_hex)| HashResultEntry {
                        algorithm,
                        digest_hex,
                    })
                    .collect(),
                error,
            },
        );

        owned_state.finish_job(job_id);
    });

    Ok(job_id)
}

/// Checks the hashes an AFF4 container recorded (`hash://progress`, then
/// `aff4://verified`). Each is the hash of a stream's own bytes -- of an image
/// stream in its own order, not of the image a map makes of it -- so each is
/// computed on that stream (`vdisk::aff4_open_stream`), not on the source.
#[tauri::command]
pub fn verify_aff4_hashes(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
) -> Result<JobId, String> {
    let owned_state = (*state).clone();
    let source = owned_state
        .get_source(source_id)
        .map_err(|e| e.to_string())?;
    let metadata = source.metadata();
    let path = match (&metadata.backend_kind, &metadata.origin_path) {
        (forensics_core::datasource::BackendKind::Aff4Image, Some(p)) => p.clone(),
        _ => return Err("cette source n'est pas une image AFF4".to_string()),
    };
    let (job_id, cancel) = owned_state.start_job();
    std::thread::spawn(move || {
        use forensics_core::datasource::vdisk::{aff4_open_stream, aff4_recorded_hashes};
        let run = || -> Result<Vec<Aff4HashCheck>, ForensicsError> {
            let recorded = aff4_recorded_hashes(&path)?;
            let total: u64 = recorded.iter().map(|r| r.size).sum();
            let mut base = 0u64;
            let mut checks = Vec::new();
            for r in &recorded {
                let stream = aff4_open_stream(&path, &r.urn)?;
                let algorithms: Vec<&str> = r.hashes.iter().map(|(a, _)| a.as_str()).collect();
                let computed = owned_state.hash_service().compute(
                    &stream,
                    &algorithms,
                    8 * 1024 * 1024,
                    &|done, _| {
                        let _ = app.emit(
                            "hash://progress",
                            ProgressPayload {
                                job_id,
                                done: base + done,
                                total,
                            },
                        );
                    },
                    &cancel,
                )?;
                base += r.size;
                for (algorithm, recorded_hex) in &r.hashes {
                    let computed_hex = computed
                        .iter()
                        .find(|(a, _)| a == algorithm)
                        .map(|(_, h)| h.to_lowercase())
                        .unwrap_or_default();
                    let matches = &computed_hex == recorded_hex;
                    crate::journal::aff4_hash_checked(
                        &owned_state,
                        source_id,
                        &r.urn,
                        algorithm,
                        recorded_hex,
                        matches,
                    );
                    checks.push(Aff4HashCheck {
                        urn: r.urn.clone(),
                        algorithm: algorithm.clone(),
                        recorded: recorded_hex.clone(),
                        computed: computed_hex,
                        matches,
                    });
                }
            }
            Ok(checks)
        };
        let (checks, error) = match run() {
            Ok(c) => (c, None),
            Err(ForensicsError::Cancelled) => (Vec::new(), None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        let _ = app.emit(
            "aff4://verified",
            Aff4VerifiedPayload {
                job_id,
                checks,
                error,
            },
        );
        owned_state.finish_job(job_id);
    });
    Ok(job_id)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredHashDto {
    pub algorithm: String,
    pub digest_hex: String,
    pub computed_on: String,
}

/// The hashes already computed (and persisted) for the case source
/// `source_row_id` -- what "Propriétés" shows before any recompute.
#[tauri::command(async)]
pub fn list_source_hashes(
    state: State<'_, AppState>,
    source_row_id: i64,
) -> Result<Vec<StoredHashDto>, String> {
    state
        .with_case(|case| source_hashes::list_hashes(case.connection(), source_row_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|rows| {
            rows.into_iter()
                .map(|r| StoredHashDto {
                    algorithm: r.algorithm,
                    digest_hex: r.digest_hex,
                    computed_on: r.computed_on,
                })
                .collect()
        })
}
