use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;

use forensics_core::acquisition::ewf1_writer::{Ewf1Compression, Ewf1WriteOptions, Ewf1Writer};
use forensics_core::acquisition::{self, ReportContext};
use forensics_core::datasource::partition_view::PartitionViewSource;
use forensics_core::datasource::provider::OpenHint;
use forensics_core::datasource::{device_enum, DataSource};
use serde::Deserialize;
use tauri::{AppHandle, Emitter, State};

use crate::events::{AcquireDonePayload, HashResultEntry, ProgressPayload, VerificationEntry};
use crate::state::{AppState, JobId, SourceId};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcquisitionSourceDto {
    /// A source already open in the app (a disk image, a partition, a
    /// device opened from the tree, a shadow copy...) -- exported as it
    /// reads, left open afterward. `device_id` is then ignored.
    #[serde(default)]
    pub open_source_id: Option<SourceId>,
    #[serde(default)]
    pub device_id: String,
    /// Both set for a partition target, both absent for a whole physical
    /// device -- there is no third combination.
    pub partition_offset: Option<u64>,
    pub partition_size: Option<u64>,
    /// Make/model/serial as the frontend already enumerated them (from the
    /// same `DeviceInfo` it probed to build the picker) -- passed through
    /// rather than re-enumerated here, since a fresh device scan mid-modal
    /// would trigger another elevation prompt and briefly unmount volumes.
    /// Recorded in the report (both formats) and the E01 header.
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
}

/// `"SanDisk"` + `"Ultra"` -> `"SanDisk Ultra"`; either half may be absent
/// (some OS backends fold the vendor into the model already, or expose
/// neither). Empty string when nothing is known.
fn device_model_label(vendor: Option<&str>, model: Option<&str>) -> String {
    let vendor = vendor.map(str::trim).filter(|s| !s.is_empty());
    let model = model.map(str::trim).filter(|s| !s.is_empty());
    match (vendor, model) {
        // A model that already starts with its maker ("Crucial_ CT960M50"): once.
        (Some(v), Some(m)) if m.starts_with(v) => m.to_string(),
        (Some(v), Some(m)) => format!("{v} {m}"),
        (v, m) => v.or(m).unwrap_or_default().to_string(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcquisitionRequest {
    pub source: AcquisitionSourceDto,
    pub dest_path: String,
    pub algorithms: Vec<String>,
    pub verify: bool,
    pub operator: String,
    pub case_number: String,
    pub evidence_id: String,
    pub description: String,
    pub notes: String,
    /// `"dd_raw"` or `"e01"`.
    pub format: String,
    /// `"none"` | `"fast"` | `"best"` -- the 3 real EWF compression levels
    /// (§19), only meaningful when `format == "e01"`.
    pub compression: String,
}

/// Reads a stored hex digest (as produced by `RunningHash::finalize_hex`)
/// back into the fixed-width byte array [`Ewf1Writer::finish`] wants.
fn hex_to_bytes<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    if hex.len() != N * 2 {
        return Err(format!(
            "empreinte hexadécimale de longueur inattendue ({}, attendu {})",
            hex.len(),
            N * 2
        ));
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// Builds the E01 writer for `run_acquisition`'s E01 branch -- pulled out on
/// its own since setting it up (compression/metadata) is the one genuinely
/// EWF-specific piece; everything else in that branch is generic over `dyn
/// Write`, same as the DD/RAW branch.
fn build_e01_writer(
    file: File,
    request: &AcquisitionRequest,
) -> Result<Ewf1Writer<BufWriter<File>>, String> {
    let compression = match request.compression.as_str() {
        "none" => Ewf1Compression::None,
        "best" => Ewf1Compression::Best,
        // "fast" and anything unrecognized: the sensible default rather
        // than an error over a cosmetic mismatch the UI already constrains
        // to these 3 values.
        _ => Ewf1Compression::Fast,
    };
    let options = Ewf1WriteOptions {
        compression,
        case_number: request.case_number.clone(),
        evidence_number: request.evidence_id.clone(),
        examiner: request.operator.clone(),
        description: request.description.clone(),
        notes: request.notes.clone(),
        model: device_model_label(
            request.source.vendor.as_deref(),
            request.source.model.as_deref(),
        ),
        serial_number: request.source.serial.clone().unwrap_or_default(),
    };
    // One system call per 8 MiB, not per 32 KiB chunk.
    Ewf1Writer::create(BufWriter::with_capacity(WRITE_BUFFER, file), &options)
        .map_err(|e| e.to_string())
}

/// What an image is written through: a USB disk takes few large writes far better
/// than many small ones.
const WRITE_BUFFER: usize = 8 << 20;

/// The image is written to its disk as it goes, not first into macOS's cache:
/// cached, its writes piled up while the source was read, then the disk wrote
/// them all while the copy stood still (the source idle, the progress frozen for
/// minutes on a slow disk) -- reading and writing took turns instead of running
/// together. Best effort: a refusal leaves the ordinary cached writes.
fn write_through(file: &File) {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: an open descriptor this function borrows; F_NOCACHE takes an int.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) } == -1 {
            tracing::warn!(
                "image written through the cache: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = file;
}

/// `path` created here, never opened over a file already there: an image
/// never replaces anything -- the evidence itself chosen by mistake, through
/// a link or an alias, or another acquisition's image (audit 2026-10-30, A03).
fn create_new(path: &std::path::Path) -> Result<File, String> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => format!(
                "{} existe déjà : une image ne remplace jamais un fichier, choisissez un autre nom",
                path.display()
            ),
            _ => format!("{} : {e}", path.display()),
        })
}

/// The image's report, beside it: `<image>.txt`, else `<image> (2).txt`… --
/// created now, before the copy, so it is this acquisition's own and never
/// a file already there; written at the end through this same handle, never
/// its path again (a file put in its place meanwhile is never touched).
fn reserve_report(dest_path: &std::path::Path) -> Result<(PathBuf, File), String> {
    let stem = dest_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    for n in 1..1000 {
        let name = if n == 1 {
            format!("{stem}.txt")
        } else {
            format!("{stem} ({n}).txt")
        };
        let path = dest_path.with_file_name(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{} : {e}", path.display())),
        }
    }
    Err(format!(
        "aucun nom libre pour le rapport de {}",
        dest_path.display()
    ))
}

/// An image is never written onto the disk it reads: that would change the
/// evidence (and read back what is being written). Refused when the
/// destination folder lies on one of the source device's physical disks,
/// or when either disk cannot be told while the source is a device.
fn refuse_destination_on_the_source(
    source: &Arc<dyn DataSource>,
    dest: &std::path::Path,
) -> Result<(), String> {
    let Some(device) = forensics_core::datasource::device_path(source) else {
        return Ok(());
    };
    let folder = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let source_disks = device_enum::physical_disks_of_device(&device);
    let dest_disks = device_enum::physical_disks_of_folder(folder);
    match (source_disks, dest_disks) {
        (Some(source_disks), Some(dest_disks)) => {
            match source_disks.iter().find(|d| dest_disks.contains(d)) {
                Some(disk) => Err(format!(
                    "la destination {} est sur le disque {disk}, celui qu'on image : \
                     une image n'est jamais écrite sur la preuve, choisissez un autre disque",
                    folder.display()
                )),
                None => Ok(()),
            }
        }
        _ => Err(format!(
            "impossible de savoir si {} est sur le disque {device} qu'on image : \
             choisissez une destination sur un autre disque",
            folder.display()
        )),
    }
}

/// "Créer une image disque…" (§19) — unlike every other source-opening
/// command in this project, deliberately has **no** `state.with_case(...)`
/// gate: acquisition is usable with or without a case open. The source
/// device (and, for a partition target, its already-open parent) is
/// tracked via `insert_source` only, never `record_source_in_case` — the
/// one step that actually needs a case — so it lives in `AppState` just
/// long enough to read from and is closed again once the copy finishes,
/// never written to the case database.
#[tauri::command]
pub fn start_acquisition(
    app: AppHandle,
    state: State<'_, AppState>,
    request: AcquisitionRequest,
) -> Result<JobId, String> {
    let dest = PathBuf::from(&request.dest_path);
    if dest.symlink_metadata().is_ok() {
        return Err(format!(
            "{} existe déjà : une image ne remplace jamais un fichier, choisissez un autre nom",
            dest.display()
        ));
    }
    let owned_state = (*state).clone();
    let (job_id, cancel) = owned_state.start_caseless_job();

    std::thread::spawn(move || {
        let payload = run_acquisition(&app, &owned_state, job_id, &cancel, &request)
            .unwrap_or_else(|e| AcquireDonePayload {
                job_id,
                cancelled: false,
                bytes_copied: 0,
                hashes: Vec::new(),
                verification: None,
                report_text: format!("Erreur : {e}"),
                dest_path: request.dest_path.clone(),
            });
        let _ = app.emit("acquire://done", payload);
        owned_state.finish_job(job_id);
    });

    Ok(job_id)
}

fn run_acquisition(
    app: &AppHandle,
    state: &AppState,
    job_id: JobId,
    cancel: &forensics_core::job::CancellationToken,
    request: &AcquisitionRequest,
) -> Result<AcquireDonePayload, String> {
    // Closed on every exit path, errors included: an open device handle
    // keeps the privileged helper from ever idling out.
    struct CloseOnDrop<'a>(&'a AppState, Option<SourceId>);
    impl Drop for CloseOnDrop<'_> {
        fn drop(&mut self) {
            if let Some(id) = self.1 {
                self.0.close_source(id);
            }
        }
    }
    // The parent device is always opened first, even for a partition
    // target -- a partition has no OS handle of its own (see
    // `PartitionViewSource`'s doc comment), only a byte range within its
    // already-open parent. A source the app already has open is the
    // examiner's: read as is, never closed here.
    let (device_source_id, close_device) = match request.source.open_source_id {
        Some(id) => (id, CloseOnDrop(state, None)),
        None => {
            let device_source = state
                .provider_registry()
                .open(OpenHint::Device(request.source.device_id.clone()))
                .map_err(|e| e.to_string())?;
            let id = state.insert_source(device_source);
            (id, CloseOnDrop(state, Some(id)))
        }
    };
    let device_arc = state
        .get_source(device_source_id)
        .map_err(|e| e.to_string())?;
    let device_display_name = device_arc.metadata().display_name.clone();

    let source: Arc<dyn DataSource> = match (
        request.source.partition_offset,
        request.source.partition_size,
    ) {
        (Some(offset), Some(size)) => Arc::new(PartitionViewSource::new(
            device_arc.clone(),
            offset,
            size,
            device_display_name.clone(),
        )),
        _ => device_arc.clone(),
    };
    let source_size = source.len();

    // The case open when it started, if any: the one its end is recorded in.
    let case_at_start = state.with_case(|case| case.path().to_path_buf()).ok();
    let dest_path = PathBuf::from(&request.dest_path);
    refuse_destination_on_the_source(&source, &dest_path)?;
    if let Some(dir) = dest_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        crate::commands::refuse_evidence_folder(state, dir)?;
    }
    // An E01 holds whole 512-byte sectors: the last one of a source of
    // another length would be padded, and the hashes stored with it would
    // not be those of what it holds. Refused before anything is written.
    if request.format == "e01" && !source_size.is_multiple_of(512) {
        return Err(format!(
            "{source_size} octets : pas un nombre entier de secteurs de 512 octets, \
             une image E01 ne peut pas les contenir telle quelle -- choisissez le format brut (dd)"
        ));
    }
    // Both outputs claimed before a byte is read.
    let image = create_new(&dest_path)?;
    write_through(&image);
    let (_report_path, mut report_file) = reserve_report(&dest_path)?;
    let algo_refs: Vec<&str> = request.algorithms.iter().map(String::as_str).collect();
    let progress_app = app.clone();
    let progress_cb = |done: u64, total: u64| {
        let _ = progress_app.emit(
            "acquire://progress",
            ProgressPayload {
                job_id,
                done,
                total,
            },
        );
    };

    let (outcome, format_label) = if request.format == "e01" {
        let mut writer = build_e01_writer(image, request)?;
        let outcome = acquisition::run_copy(
            source.as_ref(),
            &mut writer,
            &algo_refs,
            &progress_cb,
            cancel,
        )
        .map_err(|e| e.to_string())?;
        // Only known once `run_copy` has actually streamed every byte
        // through the hashers -- `finish` takes them directly rather than
        // through a setter, since there's nowhere else a caller would get
        // them from anyway.
        let mut md5 = None;
        let mut sha1 = None;
        for (algorithm, digest_hex) in &outcome.hashes {
            match algorithm.as_str() {
                "MD5" => md5 = Some(hex_to_bytes(digest_hex)?),
                "SHA-1" => sha1 = Some(hex_to_bytes(digest_hex)?),
                _ => {}
            }
        }
        writer.finish(md5, sha1).map_err(|e| e.to_string())?;
        (outcome, "E01")
    } else {
        let mut file = BufWriter::with_capacity(WRITE_BUFFER, image);
        let outcome =
            acquisition::run_copy(source.as_ref(), &mut file, &algo_refs, &progress_cb, cancel)
                .map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
        drop(file);
        (outcome, "DD/RAW")
    };

    drop(close_device);

    let verification: Option<Vec<(String, String, bool)>> = if request.verify && !outcome.cancelled
    {
        // E01 must reopen as `OpenHint::Image` -- that's what `EwfProvider`
        // matches on (extension-gated, see its own doc comment); DD/RAW
        // keeps the plain-file `OpenHint::Path` this always used.
        let verify_hint = if request.format == "e01" {
            OpenHint::Image(dest_path.clone())
        } else {
            OpenHint::Path(dest_path.clone())
        };
        let verify_source = state
            .provider_registry()
            .open(verify_hint)
            .map_err(|e| e.to_string())?;
        let verify_progress_app = app.clone();
        let results = state
            .hash_service()
            .compute(
                verify_source.as_ref(),
                &algo_refs,
                acquisition::CHUNK_SIZE,
                &|done, total| {
                    let _ = verify_progress_app.emit(
                        "acquire://verify-progress",
                        ProgressPayload {
                            job_id,
                            done,
                            total,
                        },
                    );
                },
                cancel,
            )
            .map_err(|e| e.to_string())?;
        Some(
            results
                .into_iter()
                .map(|(algo, digest)| {
                    let matches = outcome
                        .hashes
                        .iter()
                        .any(|(a, d)| *a == algo && *d == digest);
                    (algo, digest, matches)
                })
                .collect(),
        )
    } else {
        None
    };

    let source_model = device_model_label(
        request.source.vendor.as_deref(),
        request.source.model.as_deref(),
    );
    let source_serial = request.source.serial.clone().unwrap_or_default();
    let report_text = acquisition::render_report(&ReportContext {
        source_display_name: &device_display_name,
        source_model: &source_model,
        source_serial: &source_serial,
        source_size,
        format: format_label,
        dest_path: &request.dest_path,
        operator: &request.operator,
        case_number: &request.case_number,
        evidence_id: &request.evidence_id,
        description: &request.description,
        notes: &request.notes,
        outcome: &outcome,
        verification: verification.as_deref(),
    });
    report_file
        .write_all(report_text.as_bytes())
        .map_err(|e| e.to_string())?;

    // An acquisition doesn't hold the case (`start_caseless_job`): another
    // one opened meanwhile doesn't get its end in its journal.
    if case_at_start.is_some_and(|path| state.is_current_case(&path)) {
        crate::journal::acquisition_completed(
            state,
            device_source_id,
            &request.dest_path,
            format_label,
            outcome.bytes_copied,
            outcome.cancelled,
        );
    } else {
        forensics_core::log::journal::acquisition_completed(
            device_source_id,
            &request.dest_path,
            format_label,
            outcome.bytes_copied,
            outcome.cancelled,
        );
    }

    Ok(AcquireDonePayload {
        job_id,
        cancelled: outcome.cancelled,
        bytes_copied: outcome.bytes_copied,
        hashes: outcome
            .hashes
            .iter()
            .map(|(algorithm, digest_hex)| HashResultEntry {
                algorithm: algorithm.clone(),
                digest_hex: digest_hex.clone(),
            })
            .collect(),
        verification: verification.map(|v| {
            v.into_iter()
                .map(|(algorithm, digest_hex, matches)| VerificationEntry {
                    algorithm,
                    digest_hex,
                    matches,
                })
                .collect()
        }),
        report_text,
        dest_path: request.dest_path.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Neither the image nor its report is ever opened over a file already
    /// there -- the evidence itself, a link to it, or an earlier report
    /// (audit 2026-10-30, A03).
    #[test]
    fn outputs_never_replace_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let evidence = dir.path().join("evidence.dd");
        std::fs::write(&evidence, b"evidence").unwrap();
        assert!(create_new(&evidence).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link.dd");
            std::os::unix::fs::symlink(&evidence, &link).unwrap();
            assert!(create_new(&link).is_err());
            let hard = dir.path().join("hard.dd");
            std::fs::hard_link(&evidence, &hard).unwrap();
            assert!(create_new(&hard).is_err());
        }
        assert_eq!(std::fs::read(&evidence).unwrap(), b"evidence");

        let image = dir.path().join("image.dd");
        std::fs::write(dir.path().join("image.txt"), b"notes").unwrap();
        let (first, _) = reserve_report(&image).unwrap();
        let (second, _) = reserve_report(&image).unwrap();
        assert_eq!(first.file_name().unwrap(), "image (2).txt");
        assert_eq!(second.file_name().unwrap(), "image (3).txt");
        assert_eq!(
            std::fs::read(dir.path().join("image.txt")).unwrap(),
            b"notes"
        );
        // Two acquisitions to one path: the second is refused.
        create_new(&image).unwrap();
        assert!(create_new(&image).is_err());
    }
}
