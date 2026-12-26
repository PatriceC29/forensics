use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Mutex;
use std::time::Duration;

use forensics_core::case::fulltext::{self, Kind, NewDoc};
use forensics_core::datasource::counting::CountingSource;
use forensics_core::mail::message;
use forensics_core::ocr::{OcrError, OcrSession, OcrSetup, PictureReader};
use forensics_core::viewer::ViewerRegistry;

use super::case_rows::{row_phase, walk, RowSet};
use super::*;

// --- Indexer le contenu -------------------------------------------------------

/// "Indexer le contenu": the words of the case's files, mail messages and
/// artefacts, written to the case's full-text index (`case::fulltext`) the
/// search reads. **Files** are read through the viewers (documents, sheets,
/// text; not pictures, media, archives or binaries), **mail messages** from
/// their mailboxes at the offsets the Mail treatment recorded (so it must
/// have run), **artefacts** from the case's own rows. A run replaces what it
/// indexes again: a file's document, a mailbox's messages, a source's
/// artefacts.
pub(super) struct ContentIndexing {
    /// OCR of pictures (image files, scanned PDF pages), when asked for.
    ocr: Option<OcrPool>,
    pub(super) files: bool,
    pub(super) mail: bool,
    pub(super) artifacts: bool,
    /// The file systems' journals among them (`artifacts::JOURNAL_KINDS`).
    journals: bool,
    /// The instant messages.
    messages: bool,
    registry: ViewerRegistry,
    /// The messages of each mailbox of the source being listed, read from the
    /// case by `prepare`.
    mailboxes: Mutex<HashMap<i64, Vec<(u64, u64)>>>,
    /// Windows 10 Mail's messages, by (file, offset): the app keeps no message
    /// file, each is built from its summary and its body file.
    unistore: Mutex<HashMap<(i64, u64), fulltext::UnistoreRow>>,
    /// Files whose previous documents this run already removed, by source.
    cleared: Mutex<HashSet<(i64, i64)>>,
    /// A run on a selection: it covers no kind of its source, so records
    /// nothing (`fulltext::record_run`).
    partial: bool,
    /// What each source had to index when `prepare` listed it
    /// (`fulltext::heads`): what the run records it covered.
    heads: Mutex<HashMap<i64, [Option<i64>; 4]>>,
    /// Encrypted OpenPGP messages are decrypted (in memory) to index their
    /// text, with the keys of their profile (`commands/mail_pgp.rs`).
    decrypt: bool,
    /// The offsets of the messages found encrypted, by mailbox file.
    encrypted: Mutex<HashMap<i64, HashSet<u64>>>,
    /// The case's password secrets, read by `prepare` (a passphrase to try).
    case_passwords: Mutex<Vec<String>>,
    /// The keys and passphrases of each profile, loaded when its first
    /// encrypted message comes, unlocked once.
    pgp_profiles: Mutex<HashMap<String, Arc<crate::commands::mail_pgp::Profile>>>,
    /// A file identical to one already indexed is indexed as it is, never
    /// read again (`fulltext::add_same`); `None`: each file read (the advanced
    /// search, which needs each file's text).
    same: Option<SameContent>,
}

/// What a copy of an indexed file must share with it for its documents to
/// be the same ones (`fulltext::add_same`): its size, name and path (a
/// document's title and `files`), hashed.
type SameKey = [u8; 16];

fn same_key(size: u64, name: &str, path: &str) -> SameKey {
    use forensics_core::hash::HashAlgorithm;
    let mut h = forensics_core::hash::Blake3Algo.new_hasher();
    h.update(&size.to_le_bytes());
    h.update(name.as_bytes());
    h.update(&[0]);
    h.update(path.as_bytes());
    let hex = h.finalize_hex();
    let mut key = [0u8; 16];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0);
    }
    key
}

/// A file's content digest, kept with the file (`file_hash`) so its copies
/// are found: an algorithm of `fulltext::SAME_CONTENT_ALGORITHMS`.
#[derive(Debug, Clone)]
pub(super) struct ContentDigest {
    key: SameKey,
    algorithm: &'static str,
    hex: String,
}

/// An indexed file a copy may be the same as.
#[derive(Debug, Clone)]
struct Known {
    file_id: i64,
    algorithm: &'static str,
    digest: String,
}

/// The files of the case indexed with a digest, by [`SameKey`]: those of the
/// earlier runs (`fulltext::indexed_with_digest`, loaded by the first
/// `prepare`) and those this run writes (by `store`, so a copy is only ever
/// said to be the same as a file whose documents are written).
#[derive(Default)]
struct SameContent {
    known: Mutex<HashMap<SameKey, Vec<Known>>>,
    loaded: std::sync::atomic::AtomicBool,
    /// The case has several volumes: a file found with text gets a digest,
    /// for its copies elsewhere (one volume alone: nothing to compare).
    several_volumes: std::sync::atomic::AtomicBool,
}

/// Read at a time to compute a digest.
const DIGEST_READ: u64 = 1024 * 1024;

/// `source`'s whole content digested with `algorithm`; `None` if it was not
/// all read (a read failed or came short, the run was cancelled).
fn digest_of(
    source: &dyn DataSource,
    algorithm: &str,
    cancel: &CancellationToken,
    on_bytes: &mut dyn FnMut(u64),
) -> Option<String> {
    let mut h = forensics_core::hash::algorithm(algorithm)?.new_hasher();
    let len = source.len();
    let mut at = 0u64;
    while at < len {
        if cancel.is_cancelled() {
            return None;
        }
        let n = (len - at).min(DIGEST_READ);
        let bytes = source.read_range(at..at + n).ok()?;
        if bytes.len() as u64 != n {
            return None;
        }
        h.update(&bytes);
        on_bytes(n);
        at += n;
    }
    Some(h.finalize_hex())
}

/// The algorithm of `fulltext::SAME_CONTENT_ALGORITHMS` named `name`.
fn strong_algorithm(name: &str) -> Option<&'static str> {
    fulltext::SAME_CONTENT_ALGORITHMS
        .iter()
        .copied()
        .find(|a| *a == name)
}

/// The OCR helpers a run uses: a few sessions, started when first needed and
/// shared by the workers; one that fails is dropped and replaced.
/// How a reader is started.
type StartReader = Box<dyn Fn() -> Result<Box<dyn PictureReader>, OcrError> + Send + Sync>;

struct OcrPool {
    start: StartReader,
    state: Mutex<PoolState>,
    free: std::sync::Condvar,
}

#[derive(Default)]
struct PoolState {
    idle: Vec<Box<dyn PictureReader>>,
    live: usize,
}

/// Helpers at once: each holds the engine and its language data in memory.
const MAX_OCR_HELPERS: usize = 3;
/// Text read from a picture at less than this mean confidence is noise.
const MIN_OCR_CONFIDENCE: i32 = 30;

struct Lease<'a> {
    pool: &'a OcrPool,
    reader: Option<Box<dyn PictureReader>>,
    broken: bool,
}

impl OcrPool {
    fn take(&self) -> Result<Lease<'_>, OcrError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(reader) = state.idle.pop() {
                return Ok(Lease {
                    pool: self,
                    reader: Some(reader),
                    broken: false,
                });
            }
            if state.live < MAX_OCR_HELPERS {
                state.live += 1;
                drop(state);
                return match (self.start)() {
                    Ok(reader) => Ok(Lease {
                        pool: self,
                        reader: Some(reader),
                        broken: false,
                    }),
                    Err(e) => {
                        self.state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .live -= 1;
                        self.free.notify_one();
                        Err(e)
                    }
                };
            }
            state = self
                .free
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut state = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.reader.take() {
            Some(reader) if !self.broken => state.idle.push(reader),
            _ => state.live -= 1,
        }
        drop(state);
        self.pool.free.notify_one();
    }
}

impl ContentIndexing {
    /// `ocr`: the engine to read pictures with (none: pictures are left alone).
    pub(super) fn new(files: bool, mail: bool, artifacts: bool, ocr: Option<OcrSetup>) -> Self {
        let factory = ocr.map(|setup| {
            Box::new(move || {
                OcrSession::start(&setup).map(|s| Box::new(s) as Box<dyn PictureReader>)
            })
                as Box<dyn Fn() -> Result<Box<dyn PictureReader>, OcrError> + Send + Sync>
        });
        Self::with_ocr(files, mail, artifacts, factory)
    }

    /// [`Self::new`] with the way to start a reader given (tests).
    pub(super) fn with_ocr(
        files: bool,
        mail: bool,
        artifacts: bool,
        start: Option<StartReader>,
    ) -> Self {
        ContentIndexing {
            ocr: start.map(|start| OcrPool {
                start,
                state: Mutex::default(),
                free: std::sync::Condvar::new(),
            }),
            files,
            mail,
            artifacts,
            journals: false,
            messages: false,
            registry: ViewerRegistry::with_defaults(),
            mailboxes: Mutex::default(),
            unistore: Mutex::default(),
            cleared: Mutex::default(),
            partial: false,
            heads: Mutex::default(),
            decrypt: false,
            encrypted: Mutex::default(),
            case_passwords: Mutex::default(),
            pgp_profiles: Mutex::default(),
            same: None,
        }
    }

    /// The instant messages too, and the journals with the artefacts.
    pub(super) fn with_rows(mut self, messages: bool, journals: bool) -> Self {
        self.messages = messages;
        self.journals = journals;
        self
    }

    /// A file identical to one already indexed (same content digest, name,
    /// path and size) is indexed as that one, not read again ("Indexer le
    /// contenu"; never the advanced search, which reads each file's text).
    pub(super) fn indexing_copies_once(mut self) -> Self {
        self.same = Some(SameContent::default());
        self
    }

    /// Keeps `file_id`'s digest with it and, its documents written, offers it
    /// to the copies that come after.
    fn remember(&self, case: &Case, file_id: i64, digest: &ContentDigest) -> Result<(), CaseError> {
        forensics_core::case::file_hashes::store_hash(
            case.connection(),
            file_id,
            digest.algorithm,
            &digest.hex,
        )?;
        if let Some(same) = &self.same {
            same.known
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(digest.key)
                .or_default()
                .push(Known {
                    file_id,
                    algorithm: digest.algorithm,
                    digest: digest.hex.clone(),
                });
        }
        Ok(())
    }

    /// Encrypted messages are decrypted to be indexed ("Indexer le contenu"'s
    /// option): their words go into the case's index, not the plaintext itself.
    pub(super) fn decrypting(mut self, on: bool) -> Self {
        self.decrypt = on;
        self
    }

    /// `raw` (a message of the mailbox `path`) decrypted with its profile's
    /// keys, `None` when they do not open it.
    fn decrypted(&self, fs: &dyn FileSystem, path: &str, raw: &[u8]) -> Option<Vec<u8>> {
        if let Some(plain) = crate::commands::mail_pgp::smime_decrypted(raw) {
            return Some(plain);
        }
        let root = forensics_core::mail::locate(path)?.profile_root;
        let profile = {
            let mut profiles = self
                .pgp_profiles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !profiles.contains_key(&root) {
                let passwords = self
                    .case_passwords
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let read = |name: &str| {
                    let file = fs.open_file(&format!("{root}/{name}")).ok()?;
                    file.read_range(0..file.len().min(64 * 1024 * 1024)).ok()
                };
                let loaded = crate::commands::mail_pgp::Profile::load(&read, &root, &passwords)
                    .with_gnupg(crate::commands::mail_pgp::gnupg_home(fs, &root));
                profiles.insert(root.clone(), Arc::new(loaded.unlocked()));
            }
            Arc::clone(&profiles[&root])
        };
        if profile.ring.is_empty() {
            return None;
        }
        profile.decrypted(raw)
    }

    /// The run is on a selection of files, not whole sources.
    pub(super) fn partial(mut self) -> Self {
        self.partial = true;
        self
    }
}

impl ContentIndexing {
    /// Keeps only the mailbox messages `keep` accepts (`file id`, offset)
    /// among those `prepare` listed: what an advanced search narrows the
    /// reading to.
    pub(super) fn retain_messages(&self, keep: impl Fn(i64, u64) -> bool) {
        let mut boxes = self
            .mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (file, messages) in boxes.iter_mut() {
            messages.retain(|&(offset, _)| keep(*file, offset));
        }
    }

    /// The documents of `kind` (built from the case's rows, a chunk at a time)
    /// of `source_row` indexed again.
    fn index_rows(
        &self,
        state: &AppState,
        source_row: i64,
        kind: Kind,
        sets: Vec<RowSet>,
        cancel: &CancellationToken,
        between: &mut dyn FnMut(),
    ) -> Result<(), String> {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let phase = row_phase(kind);
        say_phase(phase, 0, 0);
        parts::steps(&state.in_parts(), |conn| {
            fulltext::clear_some(conn, source_row, kind)
        })
        .map_err(|e| format!("{}: not replaced: {e}", kind.as_str()))?;
        walk(
            state,
            source_row,
            sets,
            phase,
            cancel,
            between,
            |case, docs| fulltext::add(case.connection(), docs).map(|_| ()),
        )
        .map_err(|e| format!("not indexed: {e}"))
    }

    /// Whether `file_id` is a mailbox of a source `prepare` listed.
    pub(super) fn is_mailbox(&self, file_id: i64) -> bool {
        self.mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&file_id)
    }
}

/// Characters of text kept for a document (a long text file is cut in pieces).
pub(super) const MAX_FILE_CHARS: usize = 4 * 1024 * 1024;
/// A message is read at most this far.
pub(super) const MAX_MESSAGE_READ: u64 = 32 * 1024 * 1024;
/// Messages handed on to the writer at a time.
const INDEX_BATCH: usize = 1_000;
/// Threads reading one mailbox's messages at most.
const MAILBOX_THREADS: usize = 4;
/// Messages a mailbox thread reads at a time (neighbours: one region of the
/// file, which the image's cache then serves).
const MAILBOX_RUN: usize = 64;

/// Extensions of files that hold no text worth reading (pictures, sound,
/// video, programs, archives, disk images, fonts): not even opened.
const NO_TEXT: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "ico", "tif", "tiff", "webp", "heic", "heif", "avif",
    "psd", "raw", "cr2", "nef", "arw", "dng", "mp3", "wav", "flac", "ogg", "m4a", "aac", "wma",
    "mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "mpg", "mpeg", "m4v", "exe", "dll", "sys",
    "so", "dylib", "o", "obj", "lib", "a", "class", "pyc", "zip", "rar", "7z", "gz", "tgz", "bz2",
    "xz", "zst", "cab", "iso", "img", "dmg", "vmdk", "vhd", "vhdx", "e01", "aff4", "raw", "bin",
    "dat", "ttf", "otf", "woff", "woff2", "pf", "lnk", "evtx", "edb", "mui", "cat", "etl", "msi",
    "jar",
];

/// Picture files OCR can read (those the viewers decode).
const OCR_PICTURES: &[&str] = &[
    "jpg", "jpeg", "jpe", "png", "tif", "tiff", "bmp", "gif", "webp",
];

/// What indexing one file gave.
pub(super) enum IndexOutcome {
    /// Documents to write (a mailbox's messages arrive in several parts);
    /// with a file's last part, its content's digest when one was computed.
    Docs(Vec<NewDoc>, Kind, Option<ContentDigest>),
    /// The file is the same as `as_file`, already indexed: indexed as it is
    /// (`fulltext::add_same`), not read.
    Same {
        as_file: i64,
        digest: ContentDigest,
    },
    /// The file has no text to index.
    NoText,
    Failed(String),
}

impl Treatment for ContentIndexing {
    type Out = IndexOutcome;
    fn name(&self) -> &'static str {
        "content_indexing"
    }
    fn buffer_len(&self) -> usize {
        1
    }
    fn weight(&self, file: &FileForTreatment) -> u64 {
        file.size.max(1)
    }
    fn reads_whole_content(&self) -> bool {
        true
    }
    /// The OCR engine is started once here (kept for the first picture): one
    /// that cannot start was started again for each of 112 048 pictures, and
    /// only the log said so.
    fn ready(&self) -> Result<(), String> {
        let Some(pool) = &self.ocr else { return Ok(()) };
        pool.take().map(drop).map_err(|e| {
            format!("la reconnaissance de texte (OCR) ne démarre pas, rien n'a été indexé : {e}")
        })
    }
    fn needs_volume(&self) -> bool {
        self.files || self.mail
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "files": self.files,
            "mail": self.mail,
            "artifacts": self.artifacts,
            "journals": self.artifacts && self.journals,
            "messages": self.messages,
            "ocr": self.ocr.is_some(),
        })
    }
    // Added to, never cleared: the engine prepares every source of a run
    // before it reads the first one, and file ids are the case's (a run is a
    // new treatment, so this starts empty).
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        if let Some(same) = &self.same {
            if !same.loaded.swap(true, Ordering::Relaxed) {
                let volumes: i64 = once(case, |conn| {
                    let count = "SELECT COUNT(*) FROM volume_inventory";
                    Ok(conn.query_row(count, [], |r| r.get(0))?)
                })?;
                same.several_volumes.store(volumes > 1, Ordering::Relaxed);
                let mut known = same
                    .known
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for f in fulltext::indexed_with_digest(case)? {
                    let Some(algorithm) = strong_algorithm(&f.algorithm) else {
                        continue;
                    };
                    known
                        .entry(same_key(f.size, &f.name, &f.path))
                        .or_default()
                        .push(Known {
                            file_id: f.file_id,
                            algorithm,
                            digest: f.digest,
                        });
                }
            }
        }
        let heads = once(case, |conn| fulltext::heads(conn, source_row))?;
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(source_row, heads);
        // This source's files start over (another source's stay as they are).
        self.cleared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|&(source, _)| source != source_row);
        let mut boxes = self
            .mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.mail {
            let mut encrypted = self
                .encrypted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let files = once(case, |conn| fulltext::mailbox_files(conn, source_row))?;
            each(case, files, |conn, file_id| {
                boxes.insert(file_id, fulltext::mailbox_messages(conn, file_id)?);
                if self.decrypt {
                    encrypted.insert(file_id, fulltext::mailbox_encrypted(conn, file_id)?);
                }
                Ok(())
            })?;
            if self.decrypt {
                *self
                    .case_passwords
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    once(case, forensics_core::case::secrets::password_candidates)?;
            }
            let mut unistore = self
                .unistore
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for m in once(case, |conn| fulltext::unistore_messages(conn, source_row))? {
                unistore.insert((m.file_id, m.offset), m);
            }
        }
        Ok(())
    }
    fn wanted(&self, file: &FileForTreatment) -> bool {
        let is_mailbox = self
            .mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&file.id);
        if is_mailbox {
            return self.mail;
        }
        if !self.files {
            return false;
        }
        let ext = file
            .name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        let picture = self.ocr.is_some() && OCR_PICTURES.contains(&ext.as_str());
        file.size > 0 && (picture || !NO_TEXT.contains(&ext.as_str()))
    }
    fn done(&self, case: Parts, source_row: i64) -> Result<HashSet<i64>, CaseError> {
        let mut done = fulltext::indexed_files(case, source_row, Kind::File)?;
        done.extend(fulltext::indexed_files(case, source_row, Kind::Mail)?);
        // Found with no text by a run without OCR: OCR may find some.
        if self.ocr.is_some() {
            for id in fulltext::no_text_without_ocr(case, source_row)? {
                done.remove(&id);
            }
        }
        Ok(done)
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> IndexOutcome {
        let mut parts = Vec::new();
        let last = self.process_parts(fs, file, buf, cancel, on_bytes, &mut |p| parts.push(p));
        // Called outside the engine (tests): the parts and the last, as one.
        let mut all = Vec::new();
        let mut kind = Kind::File;
        let mut digest = None;
        for p in parts.into_iter().chain([last]) {
            match p {
                IndexOutcome::Docs(d, k, g) => {
                    kind = k;
                    all.extend(d);
                    digest = digest.or(g);
                }
                other => return other,
            }
        }
        IndexOutcome::Docs(all, kind, digest)
    }
    fn process_parts(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        _buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
        part: &mut dyn FnMut(IndexOutcome),
    ) -> IndexOutcome {
        let source = match fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) {
            Ok(s) => s,
            Err(e) => return IndexOutcome::Failed(e.to_string()),
        };
        let messages = self
            .mailboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&file.id)
            .cloned();
        let source_id = 0; // set by `store`, which knows the source
        let Some(messages) = messages else {
            // A copy of a file already indexed: its digest, against that
            // file's, says whether it is the same (then it is not read).
            let key = self
                .same
                .as_ref()
                .map(|_| same_key(file.size, &file.name, &file.path));
            let mut digest: Option<ContentDigest> = None;
            if let (Some(same), Some(key)) = (&self.same, key) {
                let candidates: Vec<Known> = same
                    .known
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&key)
                    .map(|v| v.iter().filter(|k| k.file_id != file.id).cloned().collect())
                    .unwrap_or_default();
                let first = candidates
                    .iter()
                    .find(|k| k.algorithm == "SHA-256")
                    .or(candidates.first());
                if let Some(first) = first {
                    let algorithm = first.algorithm;
                    if let Some(hex) = digest_of(&*source, algorithm, cancel, on_bytes) {
                        if let Some(same_as) = candidates.iter().find(|k| {
                            k.algorithm == algorithm && k.digest.eq_ignore_ascii_case(&hex)
                        }) {
                            return IndexOutcome::Same {
                                as_file: same_as.file_id,
                                digest: ContentDigest {
                                    key,
                                    algorithm,
                                    hex,
                                },
                            };
                        }
                        digest = Some(ContentDigest {
                            key,
                            algorithm,
                            hex,
                        });
                    }
                }
            }
            // A file: one document, or one per piece of a long text file --
            // handed on as they come, the last one returned. The viewers give
            // no progress of their own: the bytes they read are counted
            // (`CountingSource`) and reported while they work.
            let read = Arc::new(AtomicU64::new(0));
            let counted = Arc::new(CountingSource::new(Arc::from(source), read.clone()));
            let source: Arc<dyn DataSource> = counted.clone();
            // A file not read to its end is not known to have no text.
            let mut unread = None;
            let doc = |offset: u64, body: String, seam: usize| NewDoc {
                source_id,
                kind: Kind::File,
                file_id: file.id,
                reference: if offset == 0 {
                    String::new()
                } else {
                    offset.to_string()
                },
                title: file.name.clone(),
                people: String::new(),
                body,
                files: file.path.clone(),
                stored_text: None,
                seam,
            };
            let mut pending: Option<NewDoc> = None;
            let mut emit = |d: NewDoc, part: &mut dyn FnMut(IndexOutcome)| {
                if let Some(prev) = pending.replace(d) {
                    part(IndexOutcome::Docs(vec![prev], Kind::File, None));
                }
            };
            // The reading is on a thread of its own, its pieces coming back
            // here, where `part` and `on_bytes` live: this thread reports the
            // bytes read every 250 ms while it waits.
            std::thread::scope(|scope| {
                let (tx, rx) = std::sync::mpsc::sync_channel::<(u64, String, usize)>(1);
                let (registry, source, name) = (&self.registry, &source, &file.name);
                let token = forensics_core::job::current();
                let reader = std::thread::Builder::new()
                    .stack_size(self.stack_size())
                    .spawn_scoped(scope, move || {
                        forensics_core::job::with_current(token.as_ref(), || {
                            registry.index_pieces(
                                source,
                                name,
                                MAX_FILE_CHARS,
                                &mut |at, body, seam| {
                                    tx.send((at, body, seam)).is_ok() && !cancel.is_cancelled()
                                },
                            )
                        });
                    });
                if let Err(e) = &reader {
                    log::warn!("indexing: reader thread not started: {e}");
                    unread = Some(format!("reader thread not started: {e}"));
                }
                let mut reported = 0u64;
                while reader.is_ok() {
                    let piece = rx.recv_timeout(Duration::from_millis(250));
                    let now = read.load(Ordering::Relaxed);
                    if now > reported {
                        on_bytes(now - reported);
                        reported = now;
                    }
                    match piece {
                        Ok((at, body, seam)) => emit(doc(at, body, seam), part),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            });
            // Pictures: image files, and the pages of a PDF that are one.
            let mut failure = None;
            if let Some(pool) = &self.ocr {
                let mut lease: Option<Lease> = None;
                self.registry
                    .ocr_pictures(&source, &file.name, &mut |page, picture| {
                        if cancel.is_cancelled() {
                            return false;
                        }
                        if lease.is_none() {
                            match pool.take() {
                                Ok(l) => lease = Some(l),
                                Err(e) => {
                                    failure = Some(e.to_string());
                                    return false;
                                }
                            }
                        }
                        let Some(l) = lease.as_mut() else {
                            return false;
                        };
                        let Some(reader) = l.reader.as_mut() else {
                            return false;
                        };
                        match reader.recognize(&picture) {
                            Ok(r)
                                if r.confidence >= MIN_OCR_CONFIDENCE
                                    && r.text.chars().filter(|c| c.is_alphanumeric()).count()
                                        >= 3 =>
                            {
                                let mut d = doc(0, r.text.clone(), 0);
                                d.reference = format!("ocr:{page}");
                                d.stored_text = Some(r.text);
                                emit(d, part);
                            }
                            Ok(_) => {}
                            // A helper that failed is replaced for the next file.
                            Err(e) => {
                                l.broken = true;
                                failure = Some(e.to_string());
                                return false;
                            }
                        }
                        true
                    });
            }
            return match pending {
                Some(d) => {
                    // Found with text: its digest, for its copies elsewhere.
                    let digest = match (&self.same, key) {
                        _ if digest.is_some() => digest,
                        (Some(same), Some(key))
                            if same.several_volumes.load(Ordering::Relaxed)
                                && !cancel.is_cancelled() =>
                        {
                            digest_of(&*source, "SHA-256", cancel, on_bytes).map(|hex| {
                                ContentDigest {
                                    key,
                                    algorithm: "SHA-256",
                                    hex,
                                }
                            })
                        }
                        _ => None,
                    };
                    IndexOutcome::Docs(vec![d], Kind::File, digest)
                }
                None => match failure.or(unread) {
                    Some(why) => IndexOutcome::Failed(why),
                    // Stopped before its end, or a read failed: not known to have no text.
                    None if cancel.is_cancelled() => IndexOutcome::Failed("cancelled".into()),
                    None if counted.failed() => IndexOutcome::Failed("a read failed".into()),
                    None => IndexOutcome::NoText,
                },
            };
        };
        // A mailbox: its messages, in batches.
        let encrypted: HashSet<u64> = if self.decrypt {
            self.encrypted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&file.id)
                .cloned()
                .unwrap_or_default()
        } else {
            HashSet::new()
        };
        // One message's document (none: it could not be read), and the bytes
        // it spans.
        let source: &dyn DataSource = &*source;
        let read_message = |offset: u64, length: u64| -> (Option<NewDoc>, u64) {
            let end = offset.saturating_add(length).min(source.len());
            let want = end.saturating_sub(offset).min(MAX_MESSAGE_READ);
            let Ok(raw) = source.read_range(offset..offset + want) else {
                return (None, end.saturating_sub(offset));
            };
            let built = self
                .unistore
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&(file.id, offset))
                .map(|m| {
                    forensics_core::mail::windows_mail::synthesize_indexed(
                        &forensics_core::mail::windows_mail::Headers {
                            subject: &m.subject,
                            from_name: &m.from_name,
                            from_addr: &m.from_addr,
                            to: &m.to,
                            cc: &m.cc,
                            date: m.date.as_deref(),
                            message_id: &m.message_id,
                            extra: &[],
                        },
                        &raw,
                    )
                });
            // An OpenPGP message the profile's keys open is indexed by what it
            // says; one they don't is indexed as stored.
            let decrypted = encrypted
                .contains(&offset)
                .then(|| self.decrypted(fs, &file.path, &raw))
                .flatten();
            let t = message::search_text(decrypted.as_deref().or(built.as_deref()).unwrap_or(&raw));
            let doc = NewDoc {
                source_id,
                kind: Kind::Mail,
                file_id: file.id,
                reference: offset.to_string(),
                title: t.subject,
                people: t.people,
                body: t.body,
                files: t.files,
                stored_text: None,
                seam: 0,
            };
            (Some(doc), end.saturating_sub(offset))
        };
        // The messages are read by a few threads, a run of them at a time: a
        // mailbox of gigabytes was one thread's work (reading the image,
        // decoding the messages) while the run's other workers had finished.
        // This thread gathers their documents into the batches it hands on and
        // reports the bytes they span.
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .clamp(1, MAILBOX_THREADS);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let mut batch = Vec::new();
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<(Vec<NewDoc>, u64)>(threads * 2);
            for _ in 0..threads {
                let (tx, next, messages, read_message) =
                    (tx.clone(), &next, &messages, &read_message);
                let token = forensics_core::job::current();
                let started = std::thread::Builder::new()
                    .stack_size(self.stack_size())
                    .spawn_scoped(scope, move || {
                        forensics_core::job::with_current(token.as_ref(), || loop {
                            let start = next.fetch_add(MAILBOX_RUN, Ordering::Relaxed);
                            if start >= messages.len() || cancel.is_cancelled() {
                                break;
                            }
                            let mut docs = Vec::new();
                            let mut bytes = 0;
                            for &(offset, length) in
                                &messages[start..(start + MAILBOX_RUN).min(messages.len())]
                            {
                                if cancel.is_cancelled() {
                                    break;
                                }
                                let (doc, n) = read_message(offset, length);
                                docs.extend(doc);
                                bytes += n;
                            }
                            if tx.send((docs, bytes)).is_err() {
                                break;
                            }
                        })
                    });
                if let Err(e) = started {
                    log::warn!("indexing: mailbox reader thread not started: {e}");
                }
            }
            drop(tx);
            for (docs, bytes) in rx {
                on_bytes(bytes);
                batch.extend(docs);
                if batch.len() >= INDEX_BATCH {
                    part(IndexOutcome::Docs(
                        std::mem::take(&mut batch),
                        Kind::Mail,
                        None,
                    ));
                }
            }
        });
        IndexOutcome::Docs(batch, Kind::Mail, None)
    }
    fn store(&self, case: &Case, file_id: i64, out: &IndexOutcome) -> Result<(), CaseError> {
        let conn = case.connection();
        let source = file_refs::source_of(conn, file_id)?;
        match out {
            IndexOutcome::Same { as_file, digest } => {
                let first = self
                    .cleared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert((source, file_id));
                if first {
                    fulltext::remove_file_docs(conn, source, Kind::File, file_id)?;
                }
                if fulltext::add_same(conn, source, file_id, *as_file)? > 0 {
                    self.remember(case, file_id, digest)?;
                } else {
                    // Its documents gone meanwhile: not indexed, so the next
                    // run reads it.
                    tracing::warn!(
                        file_id,
                        as_file,
                        "indexing: a copy found nothing to share with its file"
                    );
                }
            }
            IndexOutcome::Docs(docs, kind, digest) => {
                // A mailbox's earlier messages go once, with its first part.
                let first = self
                    .cleared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert((source, file_id));
                if first {
                    fulltext::remove_file_docs(conn, source, *kind, file_id)?;
                }
                let docs: Vec<NewDoc> = docs
                    .iter()
                    .cloned()
                    .map(|mut d| {
                        d.source_id = source;
                        d
                    })
                    .collect();
                fulltext::add(conn, &docs)?;
                // The subjects read in decrypted messages are the list's.
                if self.decrypt && *kind == Kind::Mail {
                    for d in &docs {
                        if let Ok(offset) = d.reference.parse::<i64>() {
                            forensics_core::case::mail::set_clear_subject(
                                conn, d.file_id, offset, &d.title,
                            )?;
                        }
                    }
                }
                if let Some(digest) = digest {
                    self.remember(case, file_id, digest)?;
                }
            }
            // A file that no longer gives text loses its old document.
            IndexOutcome::NoText => {
                fulltext::mark_no_text(conn, source, file_id, self.ocr.is_some())?
            }
            IndexOutcome::Failed(why) => tracing::warn!(file_id, "indexing: file not read: {why}"),
        }
        Ok(())
    }
    /// A file cut short: its documents go, and the next run reads it again.
    fn incomplete(&self, case: &Case, file_id: i64) -> Result<(), CaseError> {
        let conn = case.connection();
        let source = file_refs::source_of(conn, file_id)?;
        fulltext::remove_file_docs(conn, source, Kind::File, file_id)?;
        fulltext::remove_file_docs(conn, source, Kind::Mail, file_id)
    }
    fn rows(&self, out: &IndexOutcome) -> usize {
        match out {
            IndexOutcome::Docs(d, ..) => d.len().max(1),
            _ => 1,
        }
    }
    fn tally(&self, out: &IndexOutcome) -> String {
        match out {
            IndexOutcome::Docs(_, Kind::Mail, _) => "mailbox",
            IndexOutcome::Docs(..) => "indexed",
            IndexOutcome::Same { .. } => "same_as_indexed",
            IndexOutcome::NoText => "no_text",
            IndexOutcome::Failed(_) => "unreadable",
        }
        .into()
    }
    fn case_rows(
        &self,
        state: &AppState,
        source_row: i64,
        cancel: &CancellationToken,
        between: &mut dyn FnMut(),
    ) -> Result<(), String> {
        if self.artifacts {
            let kinds = state
                .with_case_retrying(|c| fulltext::artifact_kinds(c.connection(), source_row))
                .map_err(|e| e.to_string())?;
            let sets = kinds
                .into_iter()
                .filter(|(kind, _)| self.journals || !fulltext::is_journal(kind))
                .map(|(kind, total)| RowSet {
                    kind: Some(kind),
                    files: None,
                    total,
                })
                .collect();
            self.index_rows(state, source_row, Kind::Artifact, sets, cancel, between)?;
        }
        if self.messages {
            let total = state
                .with_case_retrying(|c| fulltext::messenger_count(c.connection(), source_row))
                .map_err(|e| e.to_string())?;
            let sets = vec![RowSet {
                kind: None,
                files: None,
                total,
            }];
            self.index_rows(state, source_row, Kind::Messenger, sets, cancel, between)?;
        }
        Ok(())
    }
    fn finished(
        &self,
        state: &AppState,
        source_row: i64,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        // Cancelled: the artefacts already indexed stay as they were, and no
        // kind is recorded as covered.
        if cancel.is_cancelled() {
            return Ok(());
        }
        if self.partial {
            return Ok(());
        }
        let heads = self
            .heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&source_row)
            .copied();
        let Some(heads) = heads else { return Ok(()) };
        let covered = [
            (Kind::File, self.files),
            (Kind::Mail, self.mail),
            (Kind::Artifact, self.artifacts),
            (Kind::Messenger, self.messages),
        ];
        let result = state.with_case_retrying(|case| {
            for ((kind, on), head) in covered.into_iter().zip(heads) {
                if let (true, Some(head)) = (on, head) {
                    fulltext::record_run(case.connection(), source_row, kind, head)?;
                }
            }
            Ok(())
        });
        if let Err(e) = result {
            return Err(format!("run not recorded: {e}"));
        }
        Ok(())
    }
}
