//! Forensic disk-image acquisition (cahier des charges §19): copies a
//! source (a physical device or a partition view, via the same
//! [`DataSource`] every other consumer already reads through) to a
//! destination the caller writes to, computing hashes over the same bytes
//! as they're copied — one read pass serves both the image and the
//! digests, the same reasoning `hash::HashService` already applies to
//! computing several algorithms from a single scan.
//!
//! Format-agnostic on purpose: `dest` is just a [`std::io::Write`], so
//! DD/RAW (a plain file) and E01 ([`ewf1_writer::Ewf1Writer`], which
//! implements `Write` directly) share this same copy loop — the
//! EWF-specific setup (format/compression/metadata/finish) lives in the
//! Tauri command layer instead of here (see `HISTORY.md`).

pub mod ewf1_writer;

use std::fmt::Write as _;
use std::io::Write;
use std::time::SystemTime;

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::hash::{HashAlgorithm, Md5Algo, RunningHash, Sha1Algo};
use crate::job::CancellationToken;

/// Read/write chunk size — the same ceiling `hash_commands.rs::compute_hash`
/// already established for a physical device read (one IPC round trip to
/// the privileged helper per chunk), comfortably under
/// `forensics-device-protocol::MAX_MESSAGE_BYTES` (16 MiB).
pub const CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// One sector that couldn't be read from the source even on retry —
/// written to the destination as zeros instead of aborting the whole
/// acquisition, the same tolerance real imaging tools extend to a bad
/// sector.
pub struct ReadFailure {
    pub offset: u64,
    /// Bytes from `offset` that failed alike (a run of bad sectors is one).
    pub length: u64,
    pub message: String,
}

/// Failure ranges kept at most: a disk failing at every other sector would
/// otherwise hold millions of them in memory and in the report.
const MAX_FAILURE_RANGES: usize = 100_000;

/// Records `length` unread bytes at `offset`: joined to the range before when
/// they follow it with the same message; past [`MAX_FAILURE_RANGES`], merged
/// into the last range (said in its message).
pub(crate) fn record_failure(
    failures: &mut Vec<ReadFailure>,
    offset: u64,
    length: u64,
    message: String,
) {
    if let Some(last) = failures.last_mut() {
        let follows = last.offset + last.length == offset;
        if follows && last.message == message {
            last.length += length;
            return;
        }
        if failures.len() >= MAX_FAILURE_RANGES {
            let last = failures.last_mut().expect("not empty");
            last.length = (offset + length).saturating_sub(last.offset);
            last.message = "erreurs de lecture diverses (plage regroupée : trop de plages)".into();
            return;
        }
    }
    failures.push(ReadFailure {
        offset,
        length,
        message,
    });
}

pub struct AcquisitionOutcome {
    pub bytes_copied: u64,
    pub hashes: Vec<(String, String)>,
    pub read_failures: Vec<ReadFailure>,
    pub cancelled: bool,
    pub started_at: SystemTime,
    pub finished_at: SystemTime,
}

/// Only the two algorithms this feature's UI actually offers (§19) — unlike
/// `HashService::default()`'s three, there's no SHA-256 checkbox to wire up
/// here, so no reason to instantiate a hasher for it.
fn hashers_for(algo_names: &[&str]) -> Vec<(&'static str, Box<dyn RunningHash>)> {
    let mut hashers: Vec<(&'static str, Box<dyn RunningHash>)> = Vec::new();
    if algo_names.contains(&"MD5") {
        hashers.push((Md5Algo.name(), Md5Algo.new_hasher()));
    }
    if algo_names.contains(&"SHA-1") {
        hashers.push((Sha1Algo.name(), Sha1Algo.new_hasher()));
    }
    hashers
}

/// One chunk's worth of work handed from the reader thread to the
/// write+hash consumer in [`run_copy`].
struct ChunkMsg {
    end: u64,
    data: Vec<u8>,
    read_failures: Vec<ReadFailure>,
}

/// Copies all of `source` to `dest`, computing every algorithm named in
/// `algorithms` (`"MD5"`/`"SHA-1"`) as it goes. `progress`/`cancel` follow
/// the same convention as `HashService::compute` — cooperative
/// cancellation is checked once per chunk, not mid-chunk.
///
/// Reading the next chunk is pipelined with writing/hashing the current one
/// (a dedicated reader thread, one chunk of slack in a bounded channel) --
/// on media whose read throughput is well below the write+hash throughput
/// (the common case), this lets the copy approach the source's raw read
/// speed instead of paying read and write+hash sequentially every chunk.
pub fn run_copy(
    source: &dyn DataSource,
    dest: &mut dyn Write,
    algorithms: &[&str],
    progress: &dyn Fn(u64, u64),
    cancel: &CancellationToken,
) -> Result<AcquisitionOutcome, ForensicsError> {
    let started_at = SystemTime::now();
    let mut hashers = hashers_for(algorithms);
    let total = source.len();
    let mut offset = 0u64;
    let mut read_failures = Vec::new();

    let cancelled = std::thread::scope(|scope| -> Result<bool, ForensicsError> {
        // A few chunks of slack: a destination that pauses (a USB disk writing
        // its cache back) does not stop the reading at once.
        let (tx, rx) = std::sync::mpsc::sync_channel::<ChunkMsg>(4);

        let reader = scope.spawn(move || -> bool {
            let mut offset = 0u64;
            while offset < total {
                if cancel.is_cancelled() {
                    return true;
                }
                let len = CHUNK_SIZE.min((total - offset) as usize);
                let end = offset + len as u64;
                let mut read_failures = Vec::new();
                let data = match source.read_range(offset..end) {
                    // Fewer bytes than the source claims to have (a partition
                    // declared past the end of its image): the image keeps its
                    // stated size, the missing part zeros and recorded --
                    // never a copy shorter than its report says.
                    Ok(mut bytes) if bytes.len() < len => {
                        record_failure(
                            &mut read_failures,
                            offset + bytes.len() as u64,
                            (len - bytes.len()) as u64,
                            "short read".into(),
                        );
                        bytes.resize(len, 0);
                        bytes
                    }
                    Ok(bytes) => bytes,
                    // The whole chunk failed as one read, which tells us nothing
                    // about how much of it is actually bad -- one dead sector in an
                    // 8 MiB chunk shouldn't zero the other ~2047 good sectors next
                    // to it. Always drop to the source's real sector size and
                    // retry every sector individually: a forensic copy's job is to
                    // recover as much real data as physically possible, so minimize
                    // the unread area rather than give up early on a large bad
                    // region for speed -- only sectors still unreadable at that
                    // grain get zeroed and logged. `cancel` is still checked every
                    // sector, so a genuinely stuck copy stays interruptible no
                    // matter how large the bad region turns out to be.
                    Err(_) => {
                        retry_sector_by_sector(source, offset, len, &mut read_failures, cancel)
                    }
                };
                // Cancelled during the retry: what was tried is written, the
                // rest is not -- not zeros passed off as read.
                let cancelled = data.len() < len;
                let end = offset + data.len() as u64;
                if tx
                    .send(ChunkMsg {
                        end,
                        data,
                        read_failures,
                    })
                    .is_err()
                {
                    // Consumer's gone -- nothing left to read for.
                    return false;
                }
                if cancelled {
                    return true;
                }
                offset = end;
            }
            false
        });

        for msg in rx {
            // Same parallel-hashers-per-chunk trick as `HashService::compute`:
            // each algorithm's `update` is independent, so running them
            // concurrently costs the slowest one, not their sum -- and they run
            // while this thread writes the chunk (an E01 compresses it), not after.
            std::thread::scope(|scope| {
                for (_, hasher) in hashers.iter_mut() {
                    let chunk = &msg.data;
                    scope.spawn(move || hasher.update(chunk));
                }
                dest.write_all(&msg.data)
            })?;

            for f in msg.read_failures {
                record_failure(&mut read_failures, f.offset, f.length, f.message);
            }
            offset = msg.end;
            progress(offset, total);
        }

        Ok(reader.join().expect("reader thread panicked"))
    })?;

    let hashes = hashers
        .into_iter()
        .map(|(name, hasher)| (name.to_string(), hasher.finalize_hex()))
        .collect();

    Ok(AcquisitionOutcome {
        bytes_copied: offset,
        hashes,
        read_failures,
        cancelled,
        started_at,
        finished_at: SystemTime::now(),
    })
}

/// Second attempt after a whole-chunk read failure, one sector
/// (`source.block_size_hint()`) at a time, so a single bad sector zeros
/// only itself rather than the whole `CHUNK_SIZE` window around it. Only
/// the sectors that still fail on this retry are recorded and left as
/// zeros; a chunk failure that turns out to be transient (retried at a
/// finer grain, nothing actually bad) costs nothing beyond the extra
/// reads. A sector that reads short (a source shorter than it claims) is
/// recorded too.
///
/// Cancelled, it returns only the sectors tried so far: a result shorter than
/// `len` means "cancelled", and the caller must not count the rest as read.
///
/// Checks `cancel` every sector, not just once per `CHUNK_SIZE` block like
/// the outer loop: a real bad *region* (many consecutive unreadable
/// chunks, e.g. failing media) means this can run thousands of individual
/// sector reads back to back, entirely inside one outer iteration -- the
/// outer loop's own top-of-iteration check would otherwise not run again
/// until this whole region has been chewed through sector by sector, which
/// is exactly what made Annuler look unresponsive.
pub(crate) fn retry_sector_by_sector(
    source: &dyn DataSource,
    offset: u64,
    len: usize,
    read_failures: &mut Vec<ReadFailure>,
    cancel: &CancellationToken,
) -> Vec<u8> {
    let sector = (source.block_size_hint() as usize).max(1);
    let mut buf = vec![0u8; len];
    let mut pos = 0usize;
    while pos < len {
        if cancel.is_cancelled() {
            buf.truncate(pos);
            return buf;
        }
        let sector_len = sector.min(len - pos);
        let sector_offset = offset + pos as u64;
        match source.read_range(sector_offset..sector_offset + sector_len as u64) {
            Ok(bytes) => {
                buf[pos..pos + bytes.len()].copy_from_slice(&bytes);
                // Fewer bytes than the source claims to have: as unread.
                if bytes.len() < sector_len {
                    record_failure(
                        read_failures,
                        sector_offset + bytes.len() as u64,
                        (sector_len - bytes.len()) as u64,
                        "short read".into(),
                    );
                }
            }
            Err(e) => record_failure(
                read_failures,
                sector_offset,
                sector_len as u64,
                e.to_string(),
            ),
        }
        pos += sector_len;
    }
    buf
}

/// Everything `render_report` needs — gathered by the Tauri command layer
/// (which knows about the device/case-metadata DTOs this pure-Rust module
/// doesn't) and handed over as plain borrowed strings.
pub struct ReportContext<'a> {
    pub source_display_name: &'a str,
    /// Copied device's make/model, already combined (e.g. `"SanDisk
    /// Ultra"`), and its serial number -- empty when the OS exposed
    /// neither. Recorded in the report for both formats; also written into
    /// the E01's own header (`ewf1_writer`).
    pub source_model: &'a str,
    pub source_serial: &'a str,
    pub source_size: u64,
    pub format: &'a str,
    pub dest_path: &'a str,
    pub operator: &'a str,
    pub case_number: &'a str,
    pub evidence_id: &'a str,
    pub description: &'a str,
    pub notes: &'a str,
    pub outcome: &'a AcquisitionOutcome,
    /// (algorithm, empreinte relue depuis l'image, correspond à celle
    /// calculée pendant la copie) — `None` si la vérification n'a pas été
    /// demandée.
    pub verification: Option<&'a [(String, String, bool)]>,
}

/// Plain-text acquisition report (§19) — written to disk by the caller
/// alongside the image (same base name, `.txt`) and shown in a modal once
/// the job finishes.
pub fn render_report(ctx: &ReportContext) -> String {
    let mut out = String::new();
    let o = ctx.outcome;
    // The clock may have been set back meanwhile.
    let took = o.finished_at.duration_since(o.started_at);
    let took = took.unwrap_or_default().as_secs();

    let _ = writeln!(out, "=== Rapport d'acquisition ===");
    let _ = writeln!(out);
    let dash_if_empty = |s: &str| {
        if s.is_empty() {
            "—".to_string()
        } else {
            s.to_string()
        }
    };
    let _ = writeln!(out, "Source");
    let _ = writeln!(out, "  Nom            : {}", ctx.source_display_name);
    let _ = writeln!(
        out,
        "  Modèle         : {}",
        dash_if_empty(ctx.source_model)
    );
    let _ = writeln!(
        out,
        "  N° de série    : {}",
        dash_if_empty(ctx.source_serial)
    );
    let _ = writeln!(out, "  Taille         : {} octets", ctx.source_size);
    let _ = writeln!(out);
    let _ = writeln!(out, "Image");
    let _ = writeln!(out, "  Format         : {}", ctx.format);
    let _ = writeln!(out, "  Destination    : {}", ctx.dest_path);
    let _ = writeln!(out);
    let _ = writeln!(out, "Acquisition");
    let _ = writeln!(out, "  Opérateur      : {}", ctx.operator);
    let _ = writeln!(out, "  N° d'affaire   : {}", ctx.case_number);
    let _ = writeln!(out, "  Identifiant    : {}", ctx.evidence_id);
    let _ = writeln!(out, "  Description    : {}", ctx.description);
    let _ = writeln!(out, "  Notes          : {}", ctx.notes);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  Début          : {}",
        crate::dates::rfc3339(o.started_at)
    );
    let _ = writeln!(
        out,
        "  Fin            : {}",
        crate::dates::rfc3339(o.finished_at)
    );
    let _ = writeln!(
        out,
        "  Durée          : {:02}:{:02}:{:02}",
        took / 3600,
        took / 60 % 60,
        took % 60
    );
    let _ = writeln!(
        out,
        "  Annulée        : {}",
        if o.cancelled { "oui" } else { "non" }
    );
    let _ = writeln!(out, "  Octets copiés  : {}", o.bytes_copied);
    let _ = writeln!(out);
    let _ = writeln!(out, "Empreintes (calculées pendant la copie)");
    for (algo, digest) in &o.hashes {
        let _ = writeln!(out, "  {algo:<6} : {digest}");
    }

    if let Some(verification) = ctx.verification {
        let _ = writeln!(out);
        let _ = writeln!(out, "Vérification (relecture de l'image)");
        for (algo, digest, matches) in verification {
            let status = if *matches { "OK" } else { "NE CORRESPOND PAS" };
            let _ = writeln!(out, "  {algo:<6} : {digest}  [{status}]");
        }
    }

    if !o.read_failures.is_empty() {
        let _ = writeln!(out);
        let unread: u64 = o.read_failures.iter().map(|f| f.length).sum();
        let _ = writeln!(
            out,
            "Erreurs de lecture ({} plages, {unread} octets mis à zéro)",
            o.read_failures.len()
        );
        for failure in &o.read_failures {
            let _ = writeln!(
                out,
                "  offset {:#x}, {} octets : {}",
                failure.offset, failure.length, failure.message
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::file_source::FileDataSource;
    use std::sync::Arc;

    fn open_test_file(bytes: &[u8]) -> (tempfile::TempDir, Arc<dyn DataSource>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.bin");
        std::fs::write(&path, bytes).unwrap();
        let source = FileDataSource::open(&path).unwrap();
        (dir, Arc::new(source))
    }

    #[test]
    fn copies_bytes_and_computes_known_hashes() {
        let (_dir, source) = open_test_file(b"hello world");
        let mut dest = Vec::new();
        let cancel = CancellationToken::new();
        let outcome = run_copy(
            source.as_ref(),
            &mut dest,
            &["MD5", "SHA-1"],
            &|_, _| {},
            &cancel,
        )
        .unwrap();

        assert_eq!(dest, b"hello world");
        assert_eq!(outcome.bytes_copied, 11);
        assert!(!outcome.cancelled);
        assert!(outcome.read_failures.is_empty());

        let md5 = outcome.hashes.iter().find(|(a, _)| a == "MD5").unwrap();
        assert_eq!(md5.1, "5eb63bbbe01eeed093cb22bb8f5acdc3");
        let sha1 = outcome.hashes.iter().find(|(a, _)| a == "SHA-1").unwrap();
        assert_eq!(sha1.1, "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed");
    }

    #[test]
    fn stops_early_when_cancelled() {
        let big = vec![0u8; CHUNK_SIZE * 3];
        let (_dir, source) = open_test_file(&big);
        let mut dest = Vec::new();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let outcome = run_copy(source.as_ref(), &mut dest, &["MD5"], &|_, _| {}, &cancel).unwrap();

        assert!(outcome.cancelled);
        assert_eq!(outcome.bytes_copied, 0);
    }

    #[test]
    fn reports_progress_per_chunk() {
        let bytes = vec![7u8; CHUNK_SIZE + 10];
        let (_dir, source) = open_test_file(&bytes);
        let mut dest = Vec::new();
        let cancel = CancellationToken::new();
        let calls = std::cell::RefCell::new(Vec::new());
        run_copy(
            source.as_ref(),
            &mut dest,
            &[],
            &|done, total| calls.borrow_mut().push((done, total)),
            &cancel,
        )
        .unwrap();

        assert_eq!(
            *calls.borrow(),
            vec![
                (CHUNK_SIZE as u64, bytes.len() as u64),
                (bytes.len() as u64, bytes.len() as u64)
            ]
        );
    }

    /// Wraps a real source but fails any read touching `bad_range` --
    /// stands in for a bad sector on a physical device.
    struct FlakySource {
        inner: Arc<dyn DataSource>,
        bad_range: std::ops::Range<u64>,
    }

    impl DataSource for FlakySource {
        fn len(&self) -> u64 {
            self.inner.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.bad_range.contains(&offset) {
                return Err(std::io::Error::other("simulated bad sector"));
            }
            self.inner.read_at(offset, buf)
        }
        fn metadata(&self) -> &crate::datasource::SourceMetadata {
            self.inner.metadata()
        }
        fn block_size_hint(&self) -> u32 {
            512
        }
    }

    #[test]
    fn a_bad_sector_only_zeros_itself_not_the_whole_chunk() {
        let bytes: Vec<u8> = (0..CHUNK_SIZE + 10).map(|i| (i % 256) as u8).collect();
        let (_dir, inner) = open_test_file(&bytes);
        let source: Arc<dyn DataSource> = Arc::new(FlakySource {
            inner,
            bad_range: 0..512,
        });
        let mut dest = Vec::new();
        let cancel = CancellationToken::new();
        let outcome = run_copy(source.as_ref(), &mut dest, &[], &|_, _| {}, &cancel).unwrap();

        assert_eq!(outcome.bytes_copied, bytes.len() as u64);
        assert_eq!(dest[..512], vec![0u8; 512][..]);
        // Everything outside the one bad sector made it through untouched,
        // even though it shared an 8 MiB chunk with the bad sector.
        assert_eq!(dest[512..], bytes[512..]);
        assert_eq!(outcome.read_failures.len(), 1);
        assert_eq!(outcome.read_failures[0].offset, 0);
    }

    /// Everything in `bad_range` fails, and every `read_at` call (whole-chunk
    /// or single-sector) is counted -- used to prove a long dead run doesn't
    /// balloon into one read per sector for its entire length. Optionally
    /// cancels `cancel_after_calls` in, to prove a stuck-mid-retry cancel
    /// actually takes effect promptly instead of finishing the chunk first.
    struct DeadZoneSource {
        inner: Arc<dyn DataSource>,
        bad_range: std::ops::Range<u64>,
        calls: std::sync::atomic::AtomicUsize,
        cancel_after_calls: Option<usize>,
        cancel: CancellationToken,
    }

    impl DataSource for DeadZoneSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if self.cancel_after_calls == Some(n) {
                self.cancel.cancel();
            }
            if self.bad_range.contains(&offset) {
                return Err(std::io::Error::other("simulated dead region"));
            }
            self.inner.read_at(offset, buf)
        }
        fn metadata(&self) -> &crate::datasource::SourceMetadata {
            self.inner.metadata()
        }
        fn block_size_hint(&self) -> u32 {
            512
        }
    }

    #[test]
    fn a_long_dead_run_still_retries_every_sector_to_minimize_unread_area() {
        // A forensic copy's job is to recover as much real data as
        // possible: even across several consecutive fully-dead chunks,
        // every single sector still gets its own attempt (no giving up
        // early on a long bad region for speed) -- one call per chunk for
        // the whole-chunk attempt, then one call per sector on top when
        // that fails, for every chunk in the run.
        let dead_chunks = 3;
        let total_len = CHUNK_SIZE * dead_chunks;
        let bytes = vec![0u8; total_len];
        let (_dir, inner) = open_test_file(&bytes);
        let cancel = CancellationToken::new();
        let source = Arc::new(DeadZoneSource {
            inner,
            bad_range: 0..total_len as u64,
            calls: std::sync::atomic::AtomicUsize::new(0),
            cancel_after_calls: None,
            cancel: cancel.clone(),
        });
        let mut dest = Vec::new();
        let outcome = run_copy(&*source, &mut dest, &[], &|_, _| {}, &cancel).unwrap();

        assert_eq!(outcome.bytes_copied, total_len as u64);
        assert!(
            dest.iter().all(|&b| b == 0),
            "sectors still unreadable after retry are filled with 0x00"
        );

        let sectors_per_chunk = CHUNK_SIZE / 512;
        let expected_calls = dead_chunks * (1 + sectors_per_chunk);
        let calls = source.calls.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(calls, expected_calls);
        // One range for the whole dead run, not a record per sector.
        assert_eq!(outcome.read_failures.len(), 1);
        assert_eq!(outcome.read_failures[0].length, total_len as u64);
    }

    #[test]
    fn cancelling_mid_sector_retry_stops_promptly_instead_of_finishing_the_chunk() {
        // Two dead chunks. Cancellation fires from inside the 11th read (the
        // first chunk's whole-chunk attempt, then 10 sector reads) -- the
        // retry loop must notice on its very next iteration rather than
        // grinding through the rest of that chunk's ~16K sectors, and the
        // outer loop must then never touch the second chunk at all. This is
        // exactly what made "Annuler" look unresponsive before this fix.
        let bytes = vec![0u8; CHUNK_SIZE * 2];
        let (_dir, inner) = open_test_file(&bytes);
        let cancel = CancellationToken::new();
        let source = Arc::new(DeadZoneSource {
            inner,
            bad_range: 0..(CHUNK_SIZE * 2) as u64,
            calls: std::sync::atomic::AtomicUsize::new(0),
            cancel_after_calls: Some(11),
            cancel: cancel.clone(),
        });
        let mut dest = Vec::new();
        let outcome = run_copy(&*source, &mut dest, &[], &|_, _| {}, &cancel).unwrap();

        assert!(outcome.cancelled);
        // Only the sectors tried before the cancellation count as copied
        // (ten), and only they are written.
        assert_eq!(outcome.bytes_copied, 10 * 512);
        assert_eq!(dest.len(), 10 * 512);
        let calls = source.calls.load(std::sync::atomic::Ordering::SeqCst);
        let sectors_per_chunk = CHUNK_SIZE / 512;
        assert!(
            calls < sectors_per_chunk / 2,
            "expected cancellation to cut the retry loop short, got {calls} calls out of up to {sectors_per_chunk} possible"
        );
    }

    #[test]
    fn render_report_includes_every_field() {
        let outcome = AcquisitionOutcome {
            bytes_copied: 11,
            hashes: vec![("MD5".to_string(), "abc123".to_string())],
            read_failures: vec![ReadFailure {
                offset: 42,
                length: 512,
                message: "boom".to_string(),
            }],
            cancelled: false,
            started_at: SystemTime::now(),
            finished_at: SystemTime::now(),
        };
        let verification = vec![("MD5".to_string(), "abc123".to_string(), true)];
        let ctx = ReportContext {
            source_display_name: "disk2",
            source_model: "SanDisk Ultra",
            source_serial: "SN0123456789",
            source_size: 11,
            format: "DD/RAW",
            dest_path: "/tmp/preuve1.dd",
            operator: "J. Dupont",
            case_number: "2026-001",
            evidence_id: "PREUVE-1",
            description: "desc",
            notes: "notes",
            outcome: &outcome,
            verification: Some(&verification),
        };
        let report = render_report(&ctx);

        assert!(report.contains("disk2"));
        assert!(report.contains("SanDisk Ultra"));
        assert!(report.contains("SN0123456789"));
        assert!(report.contains("DD/RAW"));
        assert!(report.contains("/tmp/preuve1.dd"));
        assert!(report.contains("J. Dupont"));
        assert!(report.contains("2026-001"));
        assert!(report.contains("PREUVE-1"));
        assert!(report.contains("abc123"));
        assert!(report.contains("OK"));
        assert!(report.contains("offset 0x2a"));
        assert!(report.contains("boom"));
    }
    /// A partition view declared past its image's end (16 bytes over 8):
    /// the copy keeps its stated size, the missing part is a recorded read
    /// failure, never a silent success (audit 2026-10-30, A04).
    #[test]
    fn a_source_shorter_than_it_claims_is_a_recorded_failure() {
        let (_dir, inner) = open_test_file(&[1u8; 8]);
        let source =
            crate::datasource::partition_view::PartitionViewSource::new(inner, 0, 16, "p".into());
        let mut dest = Vec::new();
        let cancel = CancellationToken::new();
        let outcome = run_copy(&source, &mut dest, &["MD5"], &|_, _| {}, &cancel).unwrap();
        assert_eq!(outcome.bytes_copied, 16);
        assert_eq!(dest.len(), 16);
        assert_eq!(dest[..8], [1u8; 8]);
        assert_eq!(dest[8..], [0u8; 8]);
        assert_eq!(outcome.read_failures.len(), 1);
        assert_eq!(outcome.read_failures[0].offset, 8);
        // Hashing it directly says so instead of a digest of 8 bytes.
        assert!(crate::hash::HashService::default()
            .compute(&source, &["MD5"], 1 << 20, &|_, _| {}, &cancel)
            .is_err());
    }

    /// Cancelled while retrying the last (here the only) chunk sector by
    /// sector: the outcome says cancelled and counts only the sectors tried
    /// (audit 2026-10-30, A06).
    #[test]
    fn cancelling_during_the_last_chunk_retry_is_a_cancellation() {
        let bytes = vec![5u8; 1024];
        let (_dir, inner) = open_test_file(&bytes);
        let cancel = CancellationToken::new();
        // Read 1: the whole chunk (fails); read 2: sector 0 (fails, and
        // cancels); sector 1 is never tried.
        let source = Arc::new(DeadZoneSource {
            inner,
            bad_range: 0..1,
            calls: std::sync::atomic::AtomicUsize::new(0),
            cancel_after_calls: Some(2),
            cancel: cancel.clone(),
        });
        let mut dest = Vec::new();
        let outcome = run_copy(&*source, &mut dest, &["MD5"], &|_, _| {}, &cancel).unwrap();
        assert!(outcome.cancelled);
        assert_eq!(outcome.bytes_copied, 512);
        assert_eq!(dest.len(), 512);
    }
}
