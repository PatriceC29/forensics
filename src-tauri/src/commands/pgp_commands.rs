//! "Déchiffrer" in the file preview: an OpenPGP file of a volume (`.gpg`,
//! `.pgp`, an armored `.asc`) opened with the keys of the GnuPG home of the
//! user whose folder it is in, the case's secrets and, if given, a
//! passphrase typed for it.
//!
//! The file is read as a stream and its plain text written to a temporary
//! file of the application as it comes (a file of any size: the memory taken
//! stays a few MB), up to [`MAX_OUTPUT`]. A message with the old integrity
//! check (SEIPD v1) is only checked at its end: its text is shown **only once
//! that check has passed** -- a file altered after being written, or cut
//! short, gives an error and the temporary file is dropped. What comes out is
//! a transient source: nothing is written to the evidence or the case.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use forensics_core::datasource::counting::CountingSource;
use forensics_core::datasource::reader::SourceReader;
use forensics_core::datasource::DataSource;
use forensics_core::filesystem::archive::TempSink;
use forensics_core::job::CancellationToken;
use forensics_core::mail::pgp::Failure;

use crate::commands::filesystem_commands::mount_volume;
use crate::commands::mail_pgp::{
    gnupg_home, keep_passphrase, plain_name, profile_on_volume, signature_dto_of,
    thunderbird_profiles, PgpKeyDto, PgpSignatureDto, Profile,
};
use crate::commands::source_commands::{to_source_info, SourceInfo};
use crate::events::{PgpDonePayload, PgpProgressPayload};
use crate::state::{AppState, JobId, SourceId};

/// The plain text kept at most (a compressed message can be a bomb): 32 GiB
/// of the application's temporary folder.
const MAX_OUTPUT: u64 = 32 << 30;
/// Progress is told this often.
const REPORT_EVERY: Duration = Duration::from_millis(250);

/// What decrypting a file came to.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpFileDto {
    /// `decrypted`, `noKey` (no key held for its recipients), `passphrase`
    /// (a key is there, no passphrase known opens it), `verified` (a signature
    /// was checked: see `signature`), `noFile` (the file a signature is for is
    /// not beside it) or `failed`.
    pub state: &'static str,
    /// The content, opened as a transient source (`decrypted` only).
    pub source: Option<SourceInfo>,
    /// The name of what it holds.
    pub name: String,
    pub key: Option<PgpKeyDto>,
    pub detail: Option<String>,
    /// What checking a signature came to (`verified` only).
    pub signature: Option<PgpSignatureDto>,
}

/// The temporary file the plain text goes to, with the file's progress and
/// the stop asked for.
struct Output<'a> {
    file: TempSink,
    cancel: &'a CancellationToken,
    read: &'a AtomicU64,
    report: &'a dyn Fn(u64),
    last: Instant,
}

impl Write for Output<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() {
            // Not `Interrupted`: `write_all` and `read_to_end` retry on that one,
            // for ever.
            return Err(std::io::Error::other("cancelled"));
        }
        if self.file.written() + buf.len() as u64 > MAX_OUTPUT {
            return Err(std::io::Error::other(
                "the plain text is larger than the limit (32 GiB)",
            ));
        }
        if self.last.elapsed() >= REPORT_EVERY {
            self.last = Instant::now();
            (self.report)(self.read.load(Ordering::Relaxed));
        }
        self.file.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Starts decrypting the file `path` (`address`) of volume `source_id`, and
/// returns its job (`cancel_job` stops it). Progress and the end come as
/// `pgp://progress` and `pgp://done`, tagged with `token`. `passphrase`: one
/// typed for it, tried too and, when it works, kept (`remember`: in the
/// case's secrets, else for the session).
#[tauri::command]
#[allow(clippy::too_many_arguments)] // a Tauri command: its arguments are the interface's
pub fn start_pgp_decryption(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    address: Option<String>,
    passphrase: Option<String>,
    remember: bool,
    token: String,
) -> Result<JobId, String> {
    let owned = (*state).clone();
    // The job exists before anything is read: mounting the volume and
    // opening the file (an archive's entry) can take long, on the job's
    // thread -- never the window's (audit 2026-10-30, A11).
    let (job_id, cancel) = owned.start_job();
    std::thread::spawn(move || {
        let outcome = mount_volume(&owned, source_id).and_then(|fs| {
            let file: Arc<dyn DataSource> = Arc::from(
                fs.open_entry(&path, address.as_deref())
                    .map_err(|e| e.to_string())?,
            );
            decrypt(
                &app,
                &owned,
                &*fs,
                source_id,
                &path,
                file,
                passphrase.filter(|p| !p.is_empty()),
                remember,
                &token,
                &cancel,
            )
        });
        owned.finish_job(job_id);
        let payload = match outcome {
            _ if cancel.is_cancelled() => PgpDonePayload {
                token,
                result: None,
                error: None,
                cancelled: true,
            },
            Ok(result) => PgpDonePayload {
                token,
                result: Some(result),
                error: None,
                cancelled: false,
            },
            Err(e) => PgpDonePayload {
                token,
                result: None,
                error: Some(e),
                cancelled: false,
            },
        };
        let _ = app.emit("pgp://done", payload);
    });
    Ok(job_id)
}

/// The keys held for the files of the user whose folder `path` is in: their
/// GnuPG home and Thunderbird profiles (a file of theirs may be written to a
/// key their mail uses), with the passphrases known (the case's, the
/// session's, `typed`). `unlock`: the secret keys opened (needed to decrypt,
/// not to check a signature), once, kept for the next file.
fn file_profile(
    state: &AppState,
    fs: &dyn forensics_core::filesystem::FileSystem,
    source_id: SourceId,
    path: &str,
    typed: Option<&str>,
    unlock: bool,
) -> Arc<Profile> {
    let mut passwords = state
        .with_case(|case| forensics_core::case::secrets::password_candidates(case.connection()))
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    passwords.extend(forensics_core::crypto::document_passwords::session());
    passwords.extend(typed.map(str::to_string));
    let key = [
        if unlock { "file" } else { "keys" }.to_string(),
        source_id.to_string(),
        path.to_string(),
    ]
    .into_iter()
    .chain(passwords.iter().cloned())
    .collect::<Vec<_>>()
    .join("\u{1}");
    state.pgp_profile(key, || {
        let gnupg = gnupg_home(fs, path);
        let mut profile = Profile::load(&|_| None, path, &passwords).with_gnupg(gnupg);
        for root in thunderbird_profiles(fs, path) {
            profile.merge(profile_on_volume(fs, &root, &passwords));
        }
        if unlock {
            profile.unlocked()
        } else {
            profile
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn decrypt(
    app: &AppHandle,
    state: &AppState,
    fs: &dyn forensics_core::filesystem::FileSystem,
    source_id: SourceId,
    path: &str,
    file: Arc<dyn DataSource>,
    typed: Option<String>,
    remember: bool,
    token: &str,
    cancel: &CancellationToken,
) -> Result<PgpFileDto, String> {
    let name = path.rsplit('/').next().unwrap_or(path).to_string();
    let total = file.len();
    let profile = file_profile(state, fs, source_id, path, typed.as_deref(), true);
    let result = |state: &'static str, detail: Option<String>| PgpFileDto {
        state,
        source: None,
        name: plain_name(&name),
        key: None,
        detail,
        signature: None,
    };
    let read = Arc::new(AtomicU64::new(0));
    let counted: Arc<dyn DataSource> = Arc::new(CountingSource::new(file, read.clone()));
    let report = |done: u64| {
        let _ = app.emit(
            "pgp://progress",
            PgpProgressPayload {
                token: token.to_string(),
                done,
                total,
            },
        );
    };
    report(0);
    let mut out = Output {
        file: TempSink::new().map_err(|e| e.to_string())?,
        cancel,
        read: &read,
        report: &report,
        last: Instant::now(),
    };
    let outcome = profile.decrypt_file_stream(counted, &mut out);
    let Output { file: sink, .. } = out;
    Ok(match outcome {
        Ok(meta) => {
            let fingerprint = meta.key.as_ref().map(|k| k.fingerprint.clone());
            crate::journal::pgp_file_decrypted(state, path, fingerprint.as_deref());
            if let Some(p) = typed {
                keep_passphrase(state, p, remember)?;
            }
            let source = sink.finish(&plain_name(&name)).map_err(|e| e.to_string())?;
            let id = state.insert_source_arc(source);
            let src = state.get_source(id).map_err(|e| e.to_string())?;
            PgpFileDto {
                source: Some(to_source_info(id, src.as_ref(), -1, -1, None)),
                key: meta.key.map(|k| PgpKeyDto {
                    fingerprint: k.fingerprint,
                    user_ids: k.user_ids,
                    origin: k.origin,
                }),
                ..result("decrypted", None)
            }
        }
        // A locked key of the home may be the one: a passphrase may open it.
        Err(Failure::NoKey) if profile.gnupg_locked > 0 => result("passphrase", None),
        Err(Failure::NoKey) => result("noKey", None),
        Err(Failure::Passphrase) => result("passphrase", None),
        Err(Failure::NotReadable(why) | Failure::Other(why)) => result("failed", Some(why)),
    })
}

/// A reader that stops when the job is cancelled.
struct Watched<R> {
    inner: R,
    cancel: CancellationToken,
}

impl<R: std::io::Read> std::io::Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() {
            // Not `Interrupted`: `write_all` and `read_to_end` retry on that one,
            // for ever.
            return Err(std::io::Error::other("cancelled"));
        }
        self.inner.read(buf)
    }
}

/// The file a signature file is for, beside it: `report.pdf.asc` is for
/// `report.pdf` (the signature's own extension off).
fn signed_file(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?;
    let lower = name.to_ascii_lowercase();
    let ext = [".sig", ".asc", ".gpg", ".pgp", ".sign"]
        .into_iter()
        .find(|e| lower.ends_with(e) && name.len() > e.len())?;
    Some(format!(
        "{}{}",
        &path[..path.len() - name.len()],
        &name[..name.len() - ext.len()]
    ))
}

/// Starts checking the detached signature file `path` (`address`) of volume
/// `source_id` against the file beside it, with the public keys held (the
/// user's GnuPG home and Thunderbird profiles). Like [`start_pgp_decryption`]:
/// a job, `pgp://progress` and `pgp://done` tagged with `token`.
#[tauri::command]
pub fn start_pgp_verification(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    address: Option<String>,
    token: String,
) -> Result<JobId, String> {
    let owned = (*state).clone();
    // As in `start_pgp_decryption`: the volume and the file on the job's
    // thread.
    let (job_id, cancel) = owned.start_job();
    std::thread::spawn(move || {
        let outcome = mount_volume(&owned, source_id).and_then(|fs| {
            let file = fs
                .open_entry(&path, address.as_deref())
                .map_err(|e| e.to_string())?;
            verify(
                &app, &owned, &*fs, source_id, &path, &*file, &token, &cancel,
            )
        });
        owned.finish_job(job_id);
        let payload = match outcome {
            _ if cancel.is_cancelled() => PgpDonePayload {
                token,
                result: None,
                error: None,
                cancelled: true,
            },
            Ok(result) => PgpDonePayload {
                token,
                result: Some(result),
                error: None,
                cancelled: false,
            },
            Err(e) => PgpDonePayload {
                token,
                result: None,
                error: Some(e),
                cancelled: false,
            },
        };
        let _ = app.emit("pgp://done", payload);
    });
    Ok(job_id)
}

#[allow(clippy::too_many_arguments)]
fn verify(
    app: &AppHandle,
    state: &AppState,
    fs: &dyn forensics_core::filesystem::FileSystem,
    source_id: SourceId,
    path: &str,
    signature_file: &dyn DataSource,
    token: &str,
    cancel: &CancellationToken,
) -> Result<PgpFileDto, String> {
    let name = path.rsplit('/').next().unwrap_or(path).to_string();
    let result = |state: &'static str, detail: Option<String>| PgpFileDto {
        state,
        source: None,
        name: name.clone(),
        key: None,
        detail,
        signature: None,
    };
    if signature_file.len() > 1 << 20 {
        return Ok(result("failed", Some("not a signature: too big".into())));
    }
    let signature = signature_file
        .read_range(0..signature_file.len())
        .map_err(|e| e.to_string())?;
    let Some(signed) = signed_file(path) else {
        return Ok(result("noFile", Some(name.clone())));
    };
    let Ok(file) = fs.open_file(&signed) else {
        return Ok(result(
            "noFile",
            Some(signed.rsplit('/').next().unwrap_or(&signed).to_string()),
        ));
    };
    let file: Arc<dyn DataSource> = Arc::from(file);
    let total = file.len();
    let profile = file_profile(state, fs, source_id, path, None, false);
    let read = Arc::new(AtomicU64::new(0));
    let counted: Arc<dyn DataSource> = Arc::new(CountingSource::new(file, read.clone()));
    let report = |done: u64| {
        let _ = app.emit(
            "pgp://progress",
            PgpProgressPayload {
                token: token.to_string(),
                done,
                total,
            },
        );
    };
    report(0);
    let finished = std::sync::atomic::AtomicBool::new(false);
    let verdict = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !finished.load(Ordering::Relaxed) {
                std::thread::sleep(REPORT_EVERY);
                report(read.load(Ordering::Relaxed));
            }
        });
        let verdict = profile.public.verify_detached_with(&signature, &|| {
            Box::new(Watched {
                inner: SourceReader::new(counted.clone()),
                cancel: cancel.clone(),
            })
        });
        finished.store(true, Ordering::Relaxed);
        verdict
    });
    Ok(PgpFileDto {
        signature: Some(signature_dto_of(verdict)),
        name: signed.rsplit('/').next().unwrap_or(&signed).to_string(),
        ..result("verified", None)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_output_stops_when_asked_and_keeps_what_is_written() {
        let cancel = CancellationToken::new();
        let read = AtomicU64::new(0);
        let report = |_: u64| {};
        let mut out = Output {
            file: TempSink::new().unwrap(),
            cancel: &cancel,
            read: &read,
            report: &report,
            last: Instant::now(),
        };
        out.write_all(b"abc").unwrap();
        assert_eq!(out.file.written(), 3);
        cancel.cancel();
        // `write_all` (what `io::copy` uses) must give up, not retry for ever.
        let e = out.write_all(b"def").unwrap_err();
        assert_eq!(e.to_string(), "cancelled");
        assert_eq!(out.file.written(), 3);
    }

    #[test]
    fn a_signature_is_checked_over_a_stream_that_can_be_cancelled() {
        use forensics_core::datasource::memory::BytesSource;
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/forensics-core/testdata/pgp"
        );
        let sig = std::fs::read(format!("{dir}/signed-part.asc")).unwrap();
        let part = std::fs::read(format!("{dir}/signed-part.txt")).unwrap();
        let mut keys = forensics_core::mail::pgp::PublicRing::default();
        keys.add(&std::fs::read(format!("{dir}/test.pub.asc")).unwrap());
        let source =
            |bytes: &[u8]| -> Arc<dyn DataSource> { Arc::new(BytesSource::new(bytes.to_vec())) };
        let check = |bytes: &[u8], cancel: &CancellationToken| {
            let src = source(bytes);
            keys.verify_detached_with(&sig, &|| {
                Box::new(Watched {
                    inner: SourceReader::new(src.clone()),
                    cancel: cancel.clone(),
                })
            })
        };
        let none = CancellationToken::new();
        let v = check(&part, &none);
        assert_eq!(
            v.verdict,
            forensics_core::mail::pgp::Verdict::Valid,
            "{v:?}"
        );
        let mut forged = part.clone();
        forged[3] ^= 0x20;
        assert_eq!(
            check(&forged, &none).verdict,
            forensics_core::mail::pgp::Verdict::Invalid
        );
        // Stopped: never reported as valid.
        let stopped = CancellationToken::new();
        stopped.cancel();
        assert_ne!(
            check(&part, &stopped).verdict,
            forensics_core::mail::pgp::Verdict::Valid
        );
    }

    #[test]
    fn a_signature_file_is_for_the_file_beside_it() {
        assert_eq!(
            signed_file("/home/a/report.pdf.asc").as_deref(),
            Some("/home/a/report.pdf")
        );
        assert_eq!(
            signed_file("/x/f.tar.gz.SIG").as_deref(),
            Some("/x/f.tar.gz")
        );
        assert_eq!(signed_file("/x/.sig"), None);
        assert_eq!(signed_file("/x/plain"), None);
    }

    #[test]
    fn a_decrypted_file_loses_its_openpgp_extension() {
        assert_eq!(plain_name("report.pdf.GPG"), "report.pdf");
        assert_eq!(plain_name("note.txt.asc"), "note.txt");
        assert_eq!(plain_name("secret"), "secret.decrypted");
        assert_eq!(plain_name(".gpg"), ".gpg.decrypted");
    }
}
