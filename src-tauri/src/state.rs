use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use forensics_core::case::mail_query::Listing;
use forensics_core::case::parts::{self, Connection, Part, Parts};
use forensics_core::case::{Case, CaseError};
use forensics_core::datasource::provider::SourceProviderRegistry;
use forensics_core::datasource::DataSource;
use forensics_core::error::ForensicsError;
use forensics_core::filesystem::{FileSystem, FileSystemRegistry, MetadataField, UnreachableScan};
use forensics_core::hash::HashService;
use forensics_core::job::CancellationToken;
use forensics_core::partition::PartitionSchemeRegistry;

use crate::device_helper;

pub type SourceId = u64;
pub type JobId = u64;
/// A mount attempt's outcome, success or (stringified) failure alike -- see
/// `AppState::mounted_filesystem`'s own doc comment for why both are cached.
pub type MountResult = Result<Arc<dyn FileSystem>, String>;

/// `with_case_retrying`'s own retry count/backoff — matches `Case::open`'s.
/// Covers genuine cross-process lock contention (`is_locked`, e.g. another
/// process briefly holding the file). A *different* class of failure that
/// looked identical from the outside — `is_busy_snapshot` — was traced live
/// (2026-08-25) to something this backoff alone can never fix: `conn`'s
/// long-lived deferred transaction (§6.3) pins a read snapshot at its first
/// statement, and `journal_conn`'s autocommit writes (§21, separate
/// connection to the same file) can advance the WAL past that snapshot
/// before `conn` ever performs its own first write — reproduced exactly by
/// viewing a source (a journal write) right before adding a device (conn's
/// first write). Retrying the same write against a stale snapshot fails in
/// microseconds every time, no matter how long the wait, which is why
/// neither `lsof` nor an external `BEGIN IMMEDIATE` probe ever caught
/// contention — there wasn't any to catch. Handled below via
/// `Case::refresh_snapshot` instead of backoff; this constant remains for
/// the ordinary contention case that backoff *does* help.
const CASE_WRITE_RETRY_ATTEMPTS: u32 = 7;
/// On the window's own thread (a synchronous command: the short case writes,
/// kept synchronous to stay in call order) a busy case is waited for this
/// long a statement, over `MAIN_THREAD_ATTEMPTS` tries -- under two seconds,
/// then the write fails with an error the window shows. The full patience
/// (7 tries of SQLite's 5 s plus 6.3 s of pauses) froze the window up to
/// some 40 s.
const MAIN_THREAD_BUSY_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
const MAIN_THREAD_ATTEMPTS: u32 = 3;
const CASE_WRITE_RETRY_INITIAL_DELAY: std::time::Duration = std::time::Duration::from_millis(100);
/// How many times a question is asked a part at a time, the rows changing under it
/// (a treatment writes them), before it is asked with the case in hand.
const TRIES: usize = 2;

/// The last answer to a question about the case, with what it was asked of
/// ([`AppState::answered`]).
pub struct Kept<A> {
    last: Mutex<Option<(String, Arc<A>)>>,
    /// Held while an answer is looked for.
    asked: Mutex<()>,
}

impl<A> Default for Kept<A> {
    fn default() -> Self {
        Self {
            last: Mutex::new(None),
            asked: Mutex::new(()),
        }
    }
}

impl<A> Kept<A> {
    fn last(&self) -> std::sync::MutexGuard<'_, Option<(String, Arc<A>)>> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn get(&self, key: &str) -> Option<Arc<A>> {
        let last = self.last();
        let (_, answer) = last.as_ref().filter(|(k, _)| k == key)?;
        Some(answer.clone())
    }

    pub fn keep(&self, key: String, answer: A) -> Arc<A> {
        let answer = Arc::new(answer);
        *self.last() = Some((key, answer.clone()));
        answer
    }
}

/// A case access that waited for the case, or held it, this long is written
/// to the application's log with the line that asked (one lock serves
/// every command: a slow one delays all the others). For information: a
/// treatment writing its results holds the case so, batch after batch.
const SLOW_CASE_ACCESS: std::time::Duration = std::time::Duration::from_millis(200);
/// The same line slow again is counted, and written at most this often: an
/// hour of a treatment's batches made 6 334 lines.
const SLOW_CASE_ACCESS_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// An access that holds the case this long is written to the log while it
/// lasts: one that never ends would otherwise leave nothing there.
const LONG_CASE_ACCESS: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a treatment lets others have the case before its next batch, at
/// most: commands without end would stop it otherwise.
const LET_OTHERS_PASS: std::time::Duration = std::time::Duration::from_millis(250);

/// The slow accesses of one line of code since they were last written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlowAccesses {
    times: u32,
    waited: std::time::Duration,
    held: std::time::Duration,
    longest: std::time::Duration,
}

/// Counts one more slow access of the line `at`: what to write now -- the
/// first at once, the next ones together once a minute --, if anything.
fn count_slow_access(
    seen: &mut HashMap<(&'static str, u32), (std::time::Instant, SlowAccesses)>,
    at: (&'static str, u32),
    now: std::time::Instant,
    waited: std::time::Duration,
    held: std::time::Duration,
) -> Option<SlowAccesses> {
    const NONE: SlowAccesses = SlowAccesses {
        times: 0,
        waited: std::time::Duration::ZERO,
        held: std::time::Duration::ZERO,
        longest: std::time::Duration::ZERO,
    };
    let first = !seen.contains_key(&at);
    let (said, sum) = seen.entry(at).or_insert((now, NONE));
    sum.times += 1;
    sum.waited += waited;
    sum.held += held;
    sum.longest = sum.longest.max(waited).max(held);
    if !first && now.duration_since(*said) < SLOW_CASE_ACCESS_EVERY {
        return None;
    }
    *said = now;
    Some(std::mem::replace(sum, NONE))
}

/// How long the status bar's figures stand while a job writes to the case.
const CASE_STATUS_WHILE_BUSY: std::time::Duration = std::time::Duration::from_secs(120);

fn note_case_access(
    at: &'static std::panic::Location<'static>,
    asked: std::time::Instant,
    got: std::time::Instant,
) {
    type Seen = HashMap<(&'static str, u32), (std::time::Instant, SlowAccesses)>;
    static SEEN: OnceLock<Mutex<Seen>> = OnceLock::new();
    let (waited, held) = (got - asked, got.elapsed());
    if waited.max(held) < SLOW_CASE_ACCESS {
        return;
    }
    let due = count_slow_access(
        &mut SEEN
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        (at.file(), at.line()),
        std::time::Instant::now(),
        waited,
        held,
    );
    if let Some(slow) = due {
        tracing::info!(
            target: "case_access",
            at = %at,
            times = slow.times,
            waited_ms = slow.waited.as_millis() as u64,
            held_ms = slow.held.as_millis() as u64,
            longest_ms = slow.longest.as_millis() as u64,
            "case busy (for information)"
        );
    }
}

/// An access to the case, from the moment it has it to its end, a panic's too.
struct Held<'a> {
    state: &'a AppStateInner,
    at: &'static std::panic::Location<'static>,
    asked: std::time::Instant,
    got: std::time::Instant,
}

impl<'a> Held<'a> {
    fn new(
        state: &'a AppStateInner,
        at: &'static std::panic::Location<'static>,
        asked: std::time::Instant,
    ) -> Self {
        let got = std::time::Instant::now();
        *state.held.lock().unwrap_or_else(PoisonError::into_inner) = Some((at, got));
        Held {
            state,
            at,
            asked,
            got,
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        *self
            .state
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        note_case_access(self.at, self.asked, self.got);
    }
}

/// Case-DB metadata for a currently-open runtime source: which host it
/// belongs to, its own row id in the case's `source` table, and its
/// display timezone override (§6.6, `None` = inherit the case's own).
/// Populated once, right after `record_source_in_case`/
/// `record_device_subtree` resolves it -- tracked here (not re-derived from
/// the case DB on demand) so it stays available for the lifetime of the
/// open source handle even if the case that recorded it has since closed.
/// `display_timezone` is additionally refreshed in place by
/// `set_source_timezone` when the user overrides it later from the
/// InfoPanel/Détails tab.
struct SourceCaseMeta {
    host_id: i64,
    case_row_id: i64,
    display_timezone: Option<String>,
}

/// One entry's own metadata, set aside from its listing row
/// (`AppStateInner::listing_meta`).
#[derive(Clone, Default)]
pub struct EntryMeta {
    pub filesystem: Vec<MetadataField>,
    pub xattrs: Vec<MetadataField>,
}

/// See [`AppState::volume_key`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VolumeKey {
    Case(i64),
    Runtime(SourceId),
}

/// Held by a test counting on the session's passwords: closing the sources
/// (which forgets them, any test opening a case) waits for it.
#[cfg(test)]
pub(crate) static SESSION_PASSWORDS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// An open source that is a BitLocker volume. A partition is registered as
/// its decrypted view directly (`open_partition`); an image or a device
/// whose whole content is the volume stays registered as its raw bytes --
/// the evidence, what its hash and hex view show -- with the decrypted view
/// kept here for mounting (`volume_source`).
#[derive(Clone)]
pub struct BitLockerState {
    pub decrypted: Option<Arc<dyn DataSource>>,
    pub info: Option<crate::commands::source_commands::BitLockerInfoDto>,
    pub locked: bool,
    /// The newest case secret already tried: a locked volume is tried
    /// again only once a newer one exists.
    pub secrets_tried: i64,
    /// A partition of a PlayStation 4's disk (`crypto::ps4`): the sector it starts
    /// at on its disk, which the decryption counts from on some models.
    pub ps4_first_lba: Option<u64>,
}

/// One listing's set-aside metadata, by entry address.
type ListingMeta = Arc<HashMap<String, EntryMeta>>;

/// Recent listings whose metadata `listing_meta` keeps -- cleared wholesale
/// past it (a browsing session's working set is the few folders around the
/// current one).
const MAX_LISTING_META: usize = 8;

/// ...and past this many entries across them: one real `[orphans]`
/// listing alone carries ~23 MB worth of metadata, so a count of listings
/// alone let a few such folders pin hundreds of MB. The listing just made
/// is always kept, however large (its rows are the ones being selected).
const MAX_LISTING_META_ENTRIES: usize = 50_000;

struct AppStateInner {
    sources: Mutex<HashMap<SourceId, Arc<dyn DataSource>>>,
    source_case_meta: Mutex<HashMap<SourceId, SourceCaseMeta>>,
    /// Open sources that are BitLocker volumes (see [`BitLockerState`]).
    bitlocker: Mutex<HashMap<SourceId, BitLockerState>>,
    /// One per open volume, handed to every fresh `FileSystem` mounted for
    /// it (`install_unreachable_cache`) so a filesystem module's own
    /// deliberately-expensive `scan_unreachable` pass (NTFS's `[orphans]`)
    /// runs at most once per open volume rather than once per listing/
    /// navigation. Cleared on `close_source` (a reopen starts fresh) and on
    /// a forced inventory rescan ("Recharger" -- a stale cache would
    /// otherwise keep showing pre-rescan deleted/orphan entries even after
    /// a newer scan just found more).
    unreachable_caches: Mutex<HashMap<SourceId, Arc<std::sync::OnceLock<UnreachableScan>>>>,
    /// The already-mounted `FileSystem` for a source, if any command has
    /// mounted it this session -- see `mounted_filesystem`'s own doc
    /// comment for why this exists. Invalidated everywhere
    /// `unreachable_caches` is (same lifecycle: a stale mounted instance
    /// would otherwise keep pointing at a stale `OnceLock`).
    mounted_filesystems: Mutex<HashMap<SourceId, MountResult>>,
    /// The encrypted APFS volumes no secret of the case opened, by source: the
    /// newest secret's id when it was tried, and the refusal. A locked volume
    /// is not in `mounted_filesystems` (a secret added later must get its
    /// chance) and is not tried again until a newer secret exists -- every
    /// try derives a key from each secret, deliberately slowly.
    locked_volumes: Mutex<HashMap<SourceId, (i64, String)>>,
    /// The phone backups opened as volumes, by source: the volume that holds
    /// the backup and its folder there. What a backup that was locked is
    /// mounted again from, once a password opens it (`mount_volume`).
    backup_openers: Mutex<HashMap<SourceId, (SourceId, String)>>,
    /// The files this session's "Exporter la liste…" wrote: the only ones (and their
    /// folders) the application hands to the system to open.
    exported_lists: Mutex<HashSet<std::path::PathBuf>>,
    /// The system clipboard, kept open: on Linux what is copied lives only as long as
    /// the handle that put it there.
    clipboard: Mutex<Option<arboard::Clipboard>>,
    /// The list files being written (a chunk at a time) by "Exporter la liste…".
    export_files: Mutex<HashMap<u64, (std::path::PathBuf, std::io::BufWriter<std::fs::File>)>>,
    next_export_id: AtomicU64,
    /// The recordings open in the viewer's player, by id: a few at a time (the
    /// oldest ends when there are more). Two opens may overlap -- a panel mounted
    /// twice -- and finish in either order: each keeps its own id.
    players: Mutex<HashMap<u64, Arc<Mutex<ActivePlayer>>>>,
    next_player_id: AtomicU64,
    /// Each recent listing's per-entry metadata (`DirEntry::
    /// filesystem_metadata`/`extended_attributes`), by source and folder
    /// path -- kept here instead of sent with every row of every listing
    /// (measured on a real `[orphans]`: 23 MB of a 35 MB listing), and
    /// handed out for the one selected entry by `get_filesystem_entry_
    /// metadata`. Bounded (`MAX_LISTING_META`); a miss just relists.
    listing_meta: Mutex<HashMap<(SourceId, String), ListingMeta>>,
    /// The ordered row ids of the last "Windows" artefact query (its key: kind,
    /// query, and what the kind's rows were then, `artifact_query::kind_state`):
    /// turning a page doesn't filter and sort again.
    artifact_ids: Kept<Vec<i64>>,
    /// The same for the Mail view's message list.
    mail_ids: Kept<Vec<i64>>,
    /// The status bar's last figures and the case's change count they were
    /// read at (`Connection::total_changes`: every write goes through the
    /// case's one connection), `None` when they are those of the last save and
    /// more was written since, and when -- read again only after a write, and
    /// while a job writes, at most every [`CASE_STATUS_WHILE_BUSY`].
    case_status: Mutex<
        Option<(
            Option<u64>,
            std::time::Instant,
            crate::commands::status_commands::CaseStatusDto,
        )>,
    >,
    /// The ordered ids of the last question about a search's results (a raw search's
    /// hits, a term's items).
    search_ids: Kept<Vec<i64>>,
    /// The volumes a raw search mapped (which file each byte belongs to), by
    /// volume row, with the state of the table each was made from.
    volume_maps: Mutex<HashMap<i64, (String, Arc<forensics_core::search::owners::VolumeMap>)>>,
    /// The last mail listing before any discussion is opened, by its query without
    /// the opened discussions.
    mail_listing: Kept<Listing>,
    /// The last mail profile whose OpenPGP keys a message needed, unlocked, by
    /// its volume, folder and the passphrases tried (`mail_pgp::open_typed`):
    /// unlocking costs the keys' passphrase hashing, once and not per message.
    pgp_profile: Mutex<Option<(String, Arc<crate::commands::mail_pgp::Profile>)>>,
    /// The open case's Timeline: its index, the build running.
    timeline: Mutex<crate::commands::timeline_commands::Session>,
    next_source_id: AtomicU64,
    /// Every job in flight, and whether it uses the case (`start_job`) or
    /// not (`start_caseless_job`): the case is never replaced or closed under
    /// one that uses it (`replace_current_case_if_idle`).
    jobs: Mutex<HashMap<JobId, (CancellationToken, bool)>>,
    next_job_id: AtomicU64,
    /// Volume inventories in flight, by the volume's case row id -- at most
    /// one per volume (`begin_inventory`).
    inventories: Mutex<HashMap<i64, JobId>>,
    /// Raw searches in flight, by the case rows of the volumes they read and
    /// give hits the files of (how many on each): a reset waits for them.
    searches: Mutex<HashMap<i64, usize>>,
    /// Treatments ("Traitements") in flight, by volume (`VolumeKey`: its
    /// case row when known) -- at most one treatment per volume at a time,
    /// whichever it is (two worker pools on one volume only fight over its
    /// reads -- NTFS serializes them on one lock).
    treatment_jobs: Mutex<HashMap<VolumeKey, JobId>>,
    /// Sources whose `[orphans]` listing is *currently* paying for an
    /// uncached `FileSystem::scan_unreachable` (an ordinary `list_
    /// filesystem_dir` call, not a tracked job) -- see `mark_orphans_busy`'s
    /// own doc comment.
    busy_orphans: Mutex<HashSet<SourceId>>,
    provider_registry: SourceProviderRegistry,
    hash_service: HashService,
    partition_registry: PartitionSchemeRegistry,
    filesystem_registry: FileSystemRegistry,
    current_case: Mutex<Option<Case>>,
    /// Goes up, `current_case` held, each time a case takes its place or leaves
    /// it: what is done in parts ([`AppState::in_parts`]) stays in its case.
    case_no: AtomicU64,
    /// Who waits for `current_case` right now (`let_others_pass`).
    waiting: AtomicUsize,
    /// The line of code that has `current_case` right now, and since when
    /// (`watch_case_accesses`).
    held: Mutex<Option<(&'static std::panic::Location<'static>, std::time::Instant)>>,
    /// Held for the length of a save, part of which is done without the case
    /// (`save_case`): one at a time, and the case is not closed under it.
    saving: Mutex<()>,
}

/// Recordings open in the player at most.
const MAX_PLAYERS: usize = 4;

/// A recording open for playback: the helper that decodes it and the evidence
/// file it asks byte ranges of.
pub struct ActivePlayer {
    pub session: forensics_core::media::HelperSession,
    pub source: Arc<dyn forensics_core::datasource::DataSource>,
}

/// Cheap to clone: an `Arc` around the actual state, so a command handler
/// can hand an owned copy to a `spawn_blocking` closure or a dedicated
/// background thread without fighting `State<'_, T>`'s borrow lifetime.
#[derive(Clone)]
pub struct AppState(Arc<AppStateInner>);

impl AppState {
    pub fn new() -> Self {
        Self(Arc::new(AppStateInner {
            sources: Mutex::new(HashMap::new()),
            source_case_meta: Mutex::new(HashMap::new()),
            bitlocker: Mutex::new(HashMap::new()),
            unreachable_caches: Mutex::new(HashMap::new()),
            mounted_filesystems: Mutex::new(HashMap::new()),
            locked_volumes: Mutex::new(HashMap::new()),
            backup_openers: Mutex::new(HashMap::new()),
            exported_lists: Mutex::new(HashSet::new()),
            clipboard: Mutex::new(None),
            export_files: Mutex::new(HashMap::new()),
            next_export_id: AtomicU64::new(1),
            players: Mutex::new(HashMap::new()),
            next_player_id: AtomicU64::new(1),
            listing_meta: Mutex::new(HashMap::new()),
            artifact_ids: Kept::default(),
            mail_ids: Kept::default(),
            case_status: Mutex::new(None),
            search_ids: Kept::default(),
            volume_maps: Mutex::new(HashMap::new()),
            mail_listing: Kept::default(),
            pgp_profile: Mutex::new(None),
            timeline: Mutex::default(),
            next_source_id: AtomicU64::new(1),
            jobs: Mutex::new(HashMap::new()),
            next_job_id: AtomicU64::new(1),
            inventories: Mutex::new(HashMap::new()),
            searches: Mutex::new(HashMap::new()),
            treatment_jobs: Mutex::new(HashMap::new()),
            busy_orphans: Mutex::new(HashSet::new()),
            provider_registry: SourceProviderRegistry::with_defaults(device_helper::connector()),
            hash_service: HashService::default(),
            partition_registry: PartitionSchemeRegistry::with_defaults(),
            filesystem_registry: FileSystemRegistry::with_defaults(),
            current_case: Mutex::new(None),
            case_no: AtomicU64::new(0),
            waiting: AtomicUsize::new(0),
            held: Mutex::new(None),
            saving: Mutex::new(()),
        }))
    }

    pub fn timeline(&self) -> &Mutex<crate::commands::timeline_commands::Session> {
        &self.0.timeline
    }

    pub fn provider_registry(&self) -> &SourceProviderRegistry {
        &self.0.provider_registry
    }

    pub fn hash_service(&self) -> &HashService {
        &self.0.hash_service
    }

    pub fn partition_registry(&self) -> &PartitionSchemeRegistry {
        &self.0.partition_registry
    }

    pub fn filesystem_registry(&self) -> &FileSystemRegistry {
        &self.0.filesystem_registry
    }

    /// Makes `case` current and hands back whichever case was open before,
    /// for the caller to close properly -- never just dropped here: `Case`
    /// holds a session-long SQLite transaction (§6.3), and dropping its
    /// connection rolls that back, silently discarding every edit since the
    /// last save. "Nouveau cas"/"Ouvrir un cas" stay available with a case
    /// already open, so this path is ordinary use, not an edge case.
    fn replace_held(&self, current: &mut Option<Case>, case: Case) -> Option<Case> {
        self.close_all_sources();
        forensics_core::case::secrets::publish_passwords(case.connection());
        forensics_core::case::certificates::publish(case.connection());
        forensics_core::case::messenger::publish_attachment_keys(case.connection());
        self.0.case_no.fetch_add(1, Ordering::Relaxed);
        current.replace(case)
    }

    #[cfg(test)]
    pub fn replace_current_case(&self, case: Case) -> Option<Case> {
        self.replace_held(&mut self.lock_case(), case)
    }

    /// Whether the currently open case (if any) lives at `path` -- compared
    /// canonicalized, so `/tmp/x` and `/private/tmp/x` (macOS) still match.
    pub fn is_current_case(&self, path: &Path) -> bool {
        let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let target = canon(path);
        self.0
            .current_case
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|case| canon(case.path()) == target)
    }

    /// [`Self::replace_held`], refused (`Err` with `case` back) while
    /// a job that uses the current case runs: its results would otherwise be
    /// written into `case` (audit 2026-10-30, A01). Checked under the jobs'
    /// lock, which `start_job` takes too: none can start in between.
    ///
    /// **The case first, then the jobs**: whoever has the case may ask about the jobs
    /// (the status bar does). The other way round, the two waited for each other for
    /// ever, and everything on screen behind them (2026-12-27).
    pub fn replace_current_case_if_idle(&self, case: Case) -> Result<Option<Case>, Box<Case>> {
        let _saving = self.0.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let mut current = self.lock_case();
        let jobs = self.0.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        if jobs.values().any(|(_, uses_case)| *uses_case) {
            return Err(Box::new(case));
        }
        Ok(self.replace_held(&mut current, case))
    }

    /// Whether a job uses the current case right now: asked before creating
    /// or opening (migrating) another one, so a refusal leaves nothing behind
    /// -- `replace_current_case_if_idle` still decides.
    pub fn case_in_use(&self) -> bool {
        self.0
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .any(|(_, uses_case)| *uses_case)
    }

    /// The current case taken away, refused (`Err`) like
    /// [`Self::replace_current_case_if_idle`].
    pub fn take_current_case_if_idle(&self) -> Result<Option<Case>, ()> {
        let _saving = self.0.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let mut current = self.lock_case();
        let jobs = self.0.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        if jobs.values().any(|(_, uses_case)| *uses_case) {
            return Err(());
        }
        Ok(self.take_held(&mut current))
    }

    fn take_held(&self, current: &mut Option<Case>) -> Option<Case> {
        self.close_all_sources();
        forensics_core::crypto::document_passwords::set(Vec::new());
        forensics_core::crypto::case_keys::set(Vec::new());
        forensics_core::crypto::attachment_keys::clear();
        self.0.case_no.fetch_add(1, Ordering::Relaxed);
        current.take()
    }

    #[cfg(test)]
    pub fn take_current_case(&self) -> Option<Case> {
        self.take_held(&mut self.lock_case())
    }

    /// Releases every open `DataSource` handle, unconditionally -- called on
    /// every case-lifecycle transition (`create_case`/`open_case` via
    /// `replace_held`, `close_case` via `take_held`), not just
    /// when the frontend happens to ask nicely. Previously a source stayed
    /// reachable (readable through `read_at`/the hex viewer) for as long as
    /// the process ran, regardless of how many cases opened and closed
    /// afterward, unless the frontend's own `clearCaseState()` remembered to
    /// close every one of them first -- it didn't always run before a new
    /// case's sources loaded, so a stale `SourceId` from a previous case
    /// could still resolve and serve real reads against it. This is the
    /// server-side half of that fix; the frontend also resets its own
    /// per-case state on every transition now (`AppShell.tsx`'s
    /// `CreateCaseModal`/`OpenCaseModal` handlers), but this holds
    /// regardless of whether that side ever forgets to.
    fn close_all_sources(&self) {
        #[cfg(test)]
        let _held = SESSION_PASSWORDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // What this session unlocked or was told stays with its case: another
        // case must open its volumes and documents with its own secrets.
        forensics_core::crypto::document_passwords::clear_session();
        forensics_core::apfs::forget_unlocked_keys();
        // Another case's ids mean nothing here.
        self.0
            .pgp_profile
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.0.artifact_ids.last().take();
        self.0.mail_listing.last().take();
        self.0.mail_ids.last().take();
        self.0.search_ids.last().take();
        self.0
            .case_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.0
            .volume_maps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.0
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.0
            .source_case_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.0
            .unreachable_caches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.0
            .mounted_filesystems
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.0
            .locked_volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.0
            .backup_openers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.0
            .listing_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// The case's one lock, those who wait for it counted.
    fn lock_case(&self) -> std::sync::MutexGuard<'_, Option<Case>> {
        self.0.waiting.fetch_add(1, Ordering::Relaxed);
        let guard = self
            .0
            .current_case
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.0.waiting.fetch_sub(1, Ordering::Relaxed);
        guard
    }

    /// Says in the log, for as long as the application runs, which line of
    /// code still holds the case after [`LONG_CASE_ACCESS`].
    pub fn watch_case_accesses(&self) {
        let state = self.clone();
        std::thread::spawn(move || {
            let mut said = None;
            loop {
                std::thread::sleep(LONG_CASE_ACCESS / 3);
                let held = *state.0.held.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some((at, since)) = held {
                    if since.elapsed() >= LONG_CASE_ACCESS && said != Some(since) {
                        said = Some(since);
                        tracing::warn!(
                            target: "case_access",
                            at = %at,
                            held_s = since.elapsed().as_secs(),
                            "case still held: everything that needs it is waiting"
                        );
                    }
                }
            }
        });
    }

    /// Called by a treatment before it takes the case for its next batch:
    /// whoever waits for it goes first. A lock is not fair -- a thread that
    /// takes it again at once can keep the others out for a whole run.
    pub fn let_others_pass(&self) {
        let start = std::time::Instant::now();
        while self.0.waiting.load(Ordering::Relaxed) > 0 && start.elapsed() < LET_OTHERS_PASS {
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    }

    /// Saves the case, holding it for the two short steps only
    /// (`Case::commit`, `Case::cut_wal`): what was written since the last save
    /// is copied into the case's file without it. Held through it all, every
    /// command waited 13 s for the 4 GiB a treatment had written.
    pub fn save_case(&self) -> Result<Result<(), CaseError>, ForensicsError> {
        let _saving = self.0.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let words = self.with_case(Case::words)?;
        if let Err(e) = words.refresh() {
            return Ok(Err(e));
        }
        let path =
            match self.with_case_mut(|case| case.commit().map(|()| case.path().to_path_buf()))? {
                Ok(path) => path,
                Err(e) => return Ok(Err(e)),
            };
        if let Err(e) = forensics_core::case::apply_wal(&path) {
            tracing::debug!("WAL not applied after a save: {e}");
        }
        self.with_case_mut(Case::cut_wal)
    }

    /// The single gating point for "a case must be open" (cahier des
    /// charges §6.4): every command that needs an open case goes through
    /// this rather than reaching into the case field directly.
    #[track_caller]
    pub fn with_case<T>(&self, f: impl FnOnce(&Case) -> T) -> Result<T, ForensicsError> {
        self.lend_case(std::panic::Location::caller(), f)
    }

    /// The case lent for one part at a time of a long work (`case::parts`), after
    /// whoever waits for it: the windows go on answering through a question over
    /// millions of rows. Never goes on in another case.
    #[track_caller]
    pub fn in_parts(&self) -> impl Fn(Part) -> Result<(), CaseError> + '_ {
        let (at, case_no) = (std::panic::Location::caller(), self.case_no());
        let other = |e: String| CaseError::Io(std::io::Error::other(e));
        move |part| {
            self.let_others_pass();
            self.lend_case(at, |case| {
                if self.case_no() != case_no {
                    return Err(other("le cas a été fermé entre-temps".into()));
                }
                part(case.connection())
            })
            .map_err(|e| other(e.to_string()))?
        }
    }

    /// Which case is open: another number once it was closed or replaced.
    pub fn case_no(&self) -> u64 {
        self.0.case_no.load(Ordering::Relaxed)
    }

    fn lend_case<T>(
        &self,
        at: &'static std::panic::Location<'static>,
        f: impl FnOnce(&Case) -> T,
    ) -> Result<T, ForensicsError> {
        let asked = std::time::Instant::now();
        let guard = self.lock_case();
        let _held = Held::new(&self.0, at, asked);
        let case = guard.as_ref().ok_or(ForensicsError::NoCaseOpen)?;
        Ok(f(case))
    }

    /// Same as [`with_case`](Self::with_case), but for a case-mutating `f`
    /// that reports its own `CaseError` -- retries the whole call a few
    /// times, silently, if `f` fails with the file busy/locked (see
    /// `forensics_core::case::is_locked`) before giving up. Observed in
    /// practice (2026-08-25) across several different case-write commands
    /// (adding a device subtree, ...) — not just `Case::open` (which
    /// already retries this way on its own, for the same observed
    /// symptom). `f` must be safely re-callable (`Fn`, not `FnOnce`): a
    /// locked failure means nothing was actually written (SQLite
    /// statements are atomic), so retrying from scratch is safe as long as
    /// `f` doesn't consume anything by value -- true for every case-write
    /// command today, which only close over `&`-borrowed request data.
    #[track_caller]
    pub fn with_case_retrying<T>(
        &self,
        f: impl Fn(&Case) -> Result<T, forensics_core::case::CaseError>,
    ) -> Result<T, ForensicsError> {
        let mut last_err = None;
        let mut delay = CASE_WRITE_RETRY_INITIAL_DELAY;
        let on_window_thread = std::thread::current().name() == Some("main");
        let attempts = if on_window_thread {
            MAIN_THREAD_ATTEMPTS
        } else {
            CASE_WRITE_RETRY_ATTEMPTS
        };
        for attempt in 0..attempts {
            if attempt > 0 {
                std::thread::sleep(delay);
                delay *= 2;
            }
            match self.with_case(|case| {
                if !on_window_thread {
                    return f(case);
                }
                let conn = case.connection();
                let _ = conn.busy_timeout(MAIN_THREAD_BUSY_WAIT);
                let result = f(case);
                let _ = conn.busy_timeout(forensics_core::case::BUSY_TIMEOUT);
                result
            })? {
                Ok(value) => return Ok(value),
                Err(e) if forensics_core::case::is_busy_snapshot(&e) => {
                    // conn's deferred-transaction snapshot went stale
                    // relative to journal_conn's autocommit writes (see
                    // `is_busy_snapshot`'s doc comment) -- retrying the same
                    // write is futile until conn's snapshot is refreshed.
                    // Only reachable before conn's first write this
                    // session, so there's nothing uncommitted to lose.
                    let _ = self.with_case(|case| case.refresh_snapshot());
                    last_err = Some(e);
                }
                Err(e) if forensics_core::case::is_locked(&e) => last_err = Some(e),
                Err(e) => return Err(ForensicsError::Case(e)),
            }
        }
        Err(ForensicsError::Case(last_err.expect(
            "loop runs at least once: both attempt counts are > 0",
        )))
    }

    /// Same as [`with_case`](Self::with_case), but for operations needing
    /// `&mut Case` (currently only `Case::save`).
    #[track_caller]
    pub fn with_case_mut<T>(&self, f: impl FnOnce(&mut Case) -> T) -> Result<T, ForensicsError> {
        let (at, asked) = (std::panic::Location::caller(), std::time::Instant::now());
        let mut guard = self.lock_case();
        let _held = Held::new(&self.0, at, asked);
        let case = guard.as_mut().ok_or(ForensicsError::NoCaseOpen)?;
        Ok(f(case))
    }

    /// Best-effort variant of `with_case` for contexts where blocking on
    /// the lock (or panicking on a poisoned one, like `.lock().unwrap_or_else(PoisonError::into_inner)`
    /// would) isn't safe -- currently only the global panic hook
    /// (`journal::install_panic_hook`), which can run while some other
    /// thread holds this same lock (e.g. it's the one that panicked).
    /// `None` either way: lock unavailable, or no case open.
    pub fn try_with_case<T>(&self, f: impl FnOnce(&Case) -> T) -> Option<T> {
        let guard = self.0.current_case.try_lock().ok()?;
        let case = guard.as_ref()?;
        Some(f(case))
    }

    /// The ordered ids of an artefact's rows ([`answered`](Self::answered)).
    pub fn artifact_ids(&self) -> &Kept<Vec<i64>> {
        &self.0.artifact_ids
    }

    /// The Mail view's list before any discussion is opened.
    pub fn mail_listing(&self) -> &Kept<Listing> {
        &self.0.mail_listing
    }

    /// The ids of that list once the discussions asked for are opened.
    pub fn mail_ids(&self) -> &Kept<Vec<i64>> {
        &self.0.mail_ids
    }

    /// `then`, with the case in hand, given the answer to a question that looks at
    /// every row of a list. It is looked for a part at a time
    /// ([`in_parts`](Self::in_parts)), again when `key` -- what the question is asked
    /// of -- says the rows changed meanwhile, after [`TRIES`] times with the case in
    /// hand. The last one is `kept`: turning a page does not look for it again.
    pub fn answered<A, T>(
        &self,
        kept: &Kept<A>,
        key: impl Fn(&Connection) -> Result<String, CaseError>,
        look: impl Fn(Parts) -> Result<A, CaseError>,
        then: impl Fn(&Connection, &A) -> Result<T, CaseError>,
    ) -> Result<T, String> {
        // One at a time: a list's pages are asked for together, and share the answer.
        let _one = kept.asked.lock().unwrap_or_else(PoisonError::into_inner);
        let mut tries = 0;
        loop {
            let asked = self
                .with_case(|case| -> Result<_, CaseError> {
                    let conn = case.connection();
                    let key = format!("{}\u{1}{}", self.case_no(), key(conn)?);
                    let answer = match kept.get(&key) {
                        Some(answer) => answer,
                        None if tries < TRIES => return Ok(Err(key)),
                        None => kept.keep(key, look(&parts::in_hand(conn))?),
                    };
                    Ok(Ok(then(conn, &answer)?))
                })
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            match asked {
                Ok(found) => return Ok(found),
                Err(key) => kept.keep(key, look(&self.in_parts()).map_err(|e| e.to_string())?),
            };
            tries += 1;
        }
    }

    /// The mail profile `key` names, unlocked: the one kept if it is that one,
    /// else `load`ed and kept (the lock is not held while loading).
    pub fn pgp_profile(
        &self,
        key: String,
        load: impl FnOnce() -> crate::commands::mail_pgp::Profile,
    ) -> Arc<crate::commands::mail_pgp::Profile> {
        let cached = self
            .0
            .pgp_profile
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(k, _)| *k == key)
            .map(|(_, p)| p.clone());
        if let Some(p) = cached {
            return p;
        }
        let profile = Arc::new(load());
        *self
            .0
            .pgp_profile
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((key, profile.clone()));
        profile
    }

    /// The ordered ids of a search's results ([`answered`](Self::answered)).
    pub fn search_ids(&self) -> &Kept<Vec<i64>> {
        &self.0.search_ids
    }

    /// Volume `row`'s map if it was made from the table `key` names, else
    /// `build`t and kept (not when it gives none: cancelled, no table). The
    /// lock isn't held while building (minutes on a large volume).
    // ponytail: the last 2 volumes kept (a map holds every file's address:
    // tens of MB for 500 000 files); an LRU if searches alternate between more.
    pub fn volume_map(
        &self,
        row: i64,
        key: &str,
        build: impl FnOnce() -> Option<forensics_core::search::owners::VolumeMap>,
    ) -> Option<Arc<forensics_core::search::owners::VolumeMap>> {
        let kept = self
            .0
            .volume_maps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&row)
            .filter(|(k, _)| k == key)
            .map(|(_, map)| map.clone());
        if kept.is_some() {
            return kept;
        }
        let map = Arc::new(build()?);
        let mut maps = self
            .0
            .volume_maps
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if maps.len() >= 2 && !maps.contains_key(&row) {
            let other = maps.keys().copied().find(|&r| r != row);
            if let Some(other) = other {
                maps.remove(&other);
            }
        }
        maps.insert(row, (key.to_string(), map.clone()));
        Some(map)
    }

    /// The status bar's figures if read at `changes` -- or, while a job uses
    /// the case, read less than [`CASE_STATUS_WHILE_BUSY`] ago: counting a
    /// large case's tables holds its lock for seconds (minutes on a slow
    /// disk), and a treatment's every write changes the count (2026-12-14:
    /// 3 to 50 s every 20 s, the indexing waiting behind it).
    pub fn case_status(
        &self,
        changes: u64,
    ) -> Option<crate::commands::status_commands::CaseStatusDto> {
        let busy = self.case_job_running();
        let cached = self
            .0
            .case_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cached
            .as_ref()
            .filter(|(at, when, _)| {
                *at == Some(changes) || (busy && when.elapsed() < CASE_STATUS_WHILE_BUSY)
            })
            .map(|(_, _, s)| s.clone())
    }

    /// Whether a job that uses the case is running.
    pub fn case_job_running(&self) -> bool {
        self.0
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .any(|(_, uses_case)| *uses_case)
    }

    pub fn set_case_status(
        &self,
        changes: Option<u64>,
        status: crate::commands::status_commands::CaseStatusDto,
    ) {
        *self
            .0
            .case_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            Some((changes, std::time::Instant::now(), status));
    }

    pub fn insert_source(&self, source: Box<dyn DataSource>) -> SourceId {
        let id = self.0.next_source_id.fetch_add(1, Ordering::SeqCst);
        self.0
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, Arc::from(source));
        id
    }

    /// Same as `insert_source`, for a source that's already an `Arc` --
    /// `crypto::DecryptionProvider::unlock` (BitLocker) hands one back
    /// directly, wrapping an already-open parent source rather than
    /// creating a fresh owned one, so there's no `Box` to convert from.
    pub fn insert_source_arc(&self, source: Arc<dyn DataSource>) -> SourceId {
        let id = self.0.next_source_id.fetch_add(1, Ordering::SeqCst);
        self.0
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, source);
        id
    }

    pub fn set_bitlocker(&self, source_id: SourceId, state: BitLockerState) {
        self.0
            .bitlocker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(source_id, state);
    }

    pub fn bitlocker(&self, source_id: SourceId) -> Option<BitLockerState> {
        self.0
            .bitlocker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source_id)
            .cloned()
    }

    /// What a filesystem is mounted on: the decrypted volume of a BitLocker
    /// source registered as its raw bytes (an image, a device), else the
    /// source itself.
    pub fn volume_source(
        &self,
        source_id: SourceId,
    ) -> Result<Arc<dyn DataSource>, ForensicsError> {
        match self.bitlocker(source_id).and_then(|b| b.decrypted) {
            Some(view) => Ok(view),
            None => self.get_source(source_id),
        }
    }

    pub fn get_source(&self, source_id: SourceId) -> Result<Arc<dyn DataSource>, ForensicsError> {
        self.0
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source_id)
            .cloned()
            .ok_or(ForensicsError::SourceNotFound(source_id))
    }

    pub fn close_source(&self, source_id: SourceId) {
        self.0
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        self.0
            .bitlocker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        self.0
            .source_case_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        self.0
            .unreachable_caches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        self.0
            .mounted_filesystems
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        self.0
            .locked_volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        self.0
            .backup_openers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        self.0
            .listing_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(id, _), _| *id != source_id);
    }

    /// Sets aside the metadata of the listing of `path` (see
    /// `AppStateInner::listing_meta`).
    pub fn cache_listing_meta(
        &self,
        source_id: SourceId,
        path: &str,
        meta: HashMap<String, EntryMeta>,
    ) {
        let mut cache = self
            .0
            .listing_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (source_id, path.to_string());
        cache.remove(&key);
        let held: usize = cache.values().map(|m| m.len()).sum();
        if cache.len() >= MAX_LISTING_META || held + meta.len() > MAX_LISTING_META_ENTRIES {
            cache.clear();
        }
        cache.insert(key, Arc::new(meta));
    }

    /// The set-aside metadata of the entry at `address`, from whichever
    /// recent listing of `source_id` showed it -- an address identifies an
    /// entry across the whole volume, so the listing it came from doesn't
    /// matter (a `.`/`..` row carries the address of the folder it names,
    /// whose own row was in its parent's listing).
    pub fn find_entry_meta(&self, source_id: SourceId, address: &str) -> Option<EntryMeta> {
        self.0
            .listing_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|((id, _), _)| *id == source_id)
            .find_map(|(_, meta)| meta.get(address).cloned())
    }

    /// The already-mounted `FileSystem` for `source_id` -- `Ok`, or the
    /// error message a previous attempt already failed with -- if some
    /// earlier command already paid for mounting it this session. A real
    /// mount isn't just "read the boot sector" (`mount_volume`'s own
    /// comment once assumed): the registry tries every parser's `detect`
    /// in turn, and the one that matches can do real work of its own
    /// before it's even usable (NTFS reads its whole `$UpCase` table; a
    /// live-unreadable APFS volume retries every known container
    /// checkpoint). Every browsing command re-mounting from scratch was
    /// fine for one command at a time, but `FsTree` fetches one level
    /// ahead for *every visible node* and the bottom panel's own tabs each
    /// mount again too -- caught live, 2026-09-27: on a real device/E01-
    /// backed volume this made ordinary folder navigation and the
    /// "Détails"/"Aperçu" tabs visibly laggy, and an accidental click on a
    /// volume that can only ever fail to mount (e.g. a torn APFS
    /// acquisition) repeated that same expensive, doomed cascade on
    /// every command instead of remembering it had already failed.
    /// `FileSystem: Send + Sync` already, so sharing one mounted instance
    /// across concurrent commands needs no extra synchronization here
    /// beyond the map lookup itself.
    pub fn mounted_filesystem(&self, source_id: SourceId) -> Option<MountResult> {
        self.0
            .mounted_filesystems
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source_id)
            .cloned()
    }

    /// The refusal of the encrypted APFS volume `source_id` and the newest
    /// secret's id when it was tried, if no secret opened it.
    /// The volume and folder a phone backup is read from, once registered.
    pub fn backup_opener(&self, source_id: SourceId) -> Option<(SourceId, String)> {
        self.0
            .backup_openers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source_id)
            .cloned()
    }

    /// Registers `session` (a helper with `source` open for playback): its id.
    /// Past [`MAX_PLAYERS`] the oldest ends (its helper too, outside the lock).
    pub fn begin_player(
        &self,
        session: forensics_core::media::HelperSession,
        source: Arc<dyn forensics_core::datasource::DataSource>,
    ) -> u64 {
        let id = self.0.next_player_id.fetch_add(1, Ordering::Relaxed);
        let mut evicted = Vec::new();
        {
            let mut players = self
                .0
                .players
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            players.insert(id, Arc::new(Mutex::new(ActivePlayer { session, source })));
            while players.len() > MAX_PLAYERS {
                if let Some(oldest) = players.keys().min().copied() {
                    evicted.extend(players.remove(&oldest));
                }
            }
        }
        drop(evicted);
        id
    }

    /// Runs `f` on the player `id`: `None` when it is not (any more) one. Only
    /// that player is locked for the call, which serialises the requests to its
    /// helper.
    pub fn with_player<T>(&self, id: u64, f: impl FnOnce(&mut ActivePlayer) -> T) -> Option<T> {
        let player = self
            .0
            .players
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .cloned()?;
        let mut guard = player.lock().unwrap_or_else(PoisonError::into_inner);
        Some(f(&mut guard))
    }

    /// Ends the player `id` (its helper too, outside the lock).
    pub fn end_player(&self, id: u64) {
        let ended = self
            .0
            .players
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        drop(ended);
    }

    /// Registers a list file being written; its handle id.
    pub fn begin_export_file(&self, path: std::path::PathBuf, file: std::fs::File) -> u64 {
        let id = self.0.next_export_id.fetch_add(1, Ordering::Relaxed);
        self.0
            .export_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, (path, std::io::BufWriter::new(file)));
        id
    }

    /// Writes `text` to the list file `id`.
    pub fn append_export_file(&self, id: u64, text: &str) -> Result<(), String> {
        use std::io::Write;
        let mut files = self
            .0
            .export_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (_, out) = files.get_mut(&id).ok_or("no such list file")?;
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())
    }

    /// Closes the list file `id` (flushed): its path. `None`: unknown.
    pub fn end_export_file(&self, id: u64) -> Option<(std::path::PathBuf, std::io::Result<()>)> {
        use std::io::Write;
        let (path, mut out) = self
            .0
            .export_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)?;
        Some((path, out.flush()))
    }

    /// Puts `text` in the system clipboard, with `html` as its rendered form when given.
    pub fn write_clipboard(&self, text: &str, html: Option<&str>) -> Result<(), String> {
        let mut slot = self
            .0
            .clipboard
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        let clipboard = slot.as_mut().ok_or("no clipboard")?;
        match html {
            Some(html) => clipboard.set_html(html, Some(text)),
            None => clipboard.set_text(text),
        }
        .map_err(|e| e.to_string())
    }

    pub fn remember_exported_lists(&self, files: &[std::path::PathBuf]) {
        self.0
            .exported_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(files.iter().cloned());
    }

    /// Whether `path` is a list this session exported, or the folder of one.
    pub fn is_exported_list(&self, path: &Path) -> bool {
        self.0
            .exported_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|f| f == path || f.parent() == Some(path))
    }

    pub fn register_backup_opener(&self, source_id: SourceId, parent: SourceId, folder: String) {
        self.0
            .backup_openers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(source_id, (parent, folder));
    }

    pub fn locked_volume(&self, source_id: SourceId) -> Option<(i64, String)> {
        self.0
            .locked_volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source_id)
            .cloned()
    }

    pub fn note_locked_volume(&self, source_id: SourceId, tried: i64, refusal: String) {
        self.0
            .locked_volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(source_id, (tried, refusal));
    }

    /// Forgets that `source_id` was locked, and any mount outcome, so the
    /// next command tries again (a secret was just given).
    pub fn forget_locked_volume(&self, source_id: SourceId) {
        self.0
            .locked_volumes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        self.0
            .mounted_filesystems
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
    }

    /// Remembers `result` as `source_id`'s mount outcome for later
    /// `mounted_filesystem` calls to reuse -- success or failure alike, see
    /// that method's own doc comment for why caching a failure is sound
    /// here. A concurrent racing mount is harmless (the loser's own result
    /// is simply not cached) rather than something worth an extra lock
    /// scope to prevent.
    pub fn cache_mounted_filesystem(&self, source_id: SourceId, result: MountResult) {
        self.0
            .mounted_filesystems
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(source_id, result);
    }

    /// The cache to hand a freshly-mounted `FileSystem` for `source_id`
    /// (`install_unreachable_cache`) -- created empty on first request, then
    /// the same `Arc` every time after, so every mount of the same open
    /// volume shares one `OnceLock` regardless of how many separate
    /// commands mount it in between.
    pub fn unreachable_cache(
        &self,
        source_id: SourceId,
    ) -> Arc<std::sync::OnceLock<UnreachableScan>> {
        self.0
            .unreachable_caches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(source_id)
            .or_default()
            .clone()
    }

    /// Drops `source_id`'s cache without closing the source -- "Recharger"
    /// (a forced inventory rescan) uses this so a stale pre-rescan
    /// `[orphans]` listing doesn't linger for the rest of the volume's
    /// open session.
    pub fn clear_unreachable_cache(&self, source_id: SourceId) {
        self.0
            .unreachable_caches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        // The cached mounted instance (if any) was handed the now-stale
        // `OnceLock` at mount time (`install_unreachable_cache`, called
        // once at mount, never again for a cached instance) -- it must go
        // too, or a "Recharger" rescan would never be reflected through it.
        self.0
            .mounted_filesystems
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
        // A rescan can change what `[orphans]` lists.
        self.0
            .listing_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(id, _), _| *id != source_id);
    }

    pub fn set_source_case_meta(
        &self,
        source_id: SourceId,
        host_id: i64,
        case_row_id: i64,
        display_timezone: Option<String>,
    ) {
        self.0
            .source_case_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                source_id,
                SourceCaseMeta {
                    host_id,
                    case_row_id,
                    display_timezone,
                },
            );
    }

    /// `Err(SourceNotFound)` rather than `None` for an untracked source:
    /// every caller treats that as a hard error anyway, so mapping it once
    /// here keeps the same `ok_or_else(...)` out of each of them.
    pub fn get_source_host(&self, source_id: SourceId) -> Result<i64, ForensicsError> {
        self.source_meta(source_id, |m| m.host_id)
    }

    /// The runtime sources currently open for case row `row_id`.
    pub fn sources_of_row(&self, row_id: i64) -> Vec<SourceId> {
        self.0
            .source_case_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, m)| m.case_row_id == row_id)
            .map(|(&id, _)| id)
            .collect()
    }

    pub fn get_source_case_row_id(&self, source_id: SourceId) -> Result<i64, ForensicsError> {
        self.source_meta(source_id, |m| m.case_row_id)
    }

    fn source_meta<T>(
        &self,
        source_id: SourceId,
        f: impl FnOnce(&SourceCaseMeta) -> T,
    ) -> Result<T, ForensicsError> {
        self.0
            .source_case_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source_id)
            .map(f)
            .ok_or(ForensicsError::SourceNotFound(source_id))
    }

    /// `Some(None)` = the source is tracked and has no override (inherits
    /// the case's own timezone); `None` = the source isn't tracked at all.
    pub fn get_source_timezone(&self, source_id: SourceId) -> Option<Option<String>> {
        self.0
            .source_case_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source_id)
            .map(|m| m.display_timezone.clone())
    }

    /// Updates just the cached timezone for an already-tracked source, once
    /// `set_source_timezone` persists the new value to the case DB -- a
    /// no-op if the source isn't tracked (shouldn't happen: this is only
    /// called right after resolving its case-row id from this same map).
    pub fn set_source_timezone_meta(&self, source_id: SourceId, display_timezone: Option<String>) {
        if let Some(meta) = self
            .0
            .source_case_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&source_id)
        {
            meta.display_timezone = display_timezone;
        }
    }

    /// A job that reads or writes the current case: the case can't be
    /// replaced or closed while it runs.
    pub fn start_job(&self) -> (JobId, CancellationToken) {
        self.register_job(true)
    }

    /// A job that never touches the case (an acquisition, a hash base's
    /// import): the case may change under it.
    pub fn start_caseless_job(&self) -> (JobId, CancellationToken) {
        self.register_job(false)
    }

    fn register_job(&self, uses_case: bool) -> (JobId, CancellationToken) {
        let id = self.0.next_job_id.fetch_add(1, Ordering::SeqCst);
        let token = CancellationToken::new();
        self.0
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, (token.clone(), uses_case));
        (id, token)
    }

    pub fn cancel_job(&self, job_id: JobId) -> Result<(), ForensicsError> {
        let jobs = self.0.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        let (token, _) = jobs
            .get(&job_id)
            .ok_or(ForensicsError::JobNotFound(job_id))?;
        token.cancel();
        Ok(())
    }

    pub fn finish_job(&self, job_id: JobId) {
        self.0
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&job_id);
    }

    /// Starts the job for `row_id`'s inventory -- or hands back the one
    /// already running for it (`Err`), atomically, so two views asking at
    /// once never start it twice.
    pub fn begin_inventory(&self, row_id: i64) -> Result<(JobId, CancellationToken), JobId> {
        let mut running = self
            .0
            .inventories
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(&job_id) = running.get(&row_id) {
            return Err(job_id);
        }
        let (job_id, token) = self.start_job();
        running.insert(row_id, job_id);
        Ok((job_id, token))
    }

    /// The volume is free for other work; its job goes on until `finish_job` (the
    /// case being saved). **Called before the interface is told of the end**: the
    /// treatment it starts at once was refused for as long as the save took.
    pub fn end_inventory(&self, row_id: i64) {
        self.0
            .inventories
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&row_id);
    }

    /// Whether `row_id`'s volume inventory (tree walk, or its second-pass
    /// deleted/orphan scan -- one `begin_inventory` job covers both) is
    /// currently running. A treatment (`start_type_identification`) checks
    /// this before opening the volume at all: the inventory's own orphan
    /// scan already spends this volume's own worker budget (up to
    /// `MAX_SCAN_WORKERS` threads, `filesystem/ntfs/mod.rs`) with no
    /// coordination with anything else that might also want to read it --
    /// piling a *second* heavy multithreaded job on top doesn't just slow
    /// the treatment down, it can saturate every core the whole machine
    /// has, degrading the UI itself (webview rendering competes for the
    /// same CPU). Caught live (2026-09-30): launching the treatment right
    /// after navigating into `[orphans]` (which can itself trigger this
    /// same scan, on a volume whose on-disk scan cache wasn't primed yet)
    /// froze the app hard enough that even the progress modal never
    /// painted.
    /// Rows a raw search reads, until `end_search` (a reset waits for it:
    /// the search holds the volumes' file ids).
    pub fn begin_search(&self, rows: &[i64]) {
        let mut searches = self
            .0
            .searches
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for &row in rows {
            *searches.entry(row).or_default() += 1;
        }
    }

    pub fn end_search(&self, rows: &[i64]) {
        let mut searches = self
            .0
            .searches
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for row in rows {
            if let Some(n) = searches.get_mut(row) {
                *n -= 1;
                if *n == 0 {
                    searches.remove(row);
                }
            }
        }
    }

    pub fn search_running(&self, row_id: i64) -> bool {
        self.0
            .searches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&row_id)
    }

    pub fn inventory_running(&self, row_id: i64) -> bool {
        self.0
            .inventories
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&row_id)
    }

    /// Starts the file-type-identification job for `source_id` -- or hands
    /// back the one already running for it (`Err`), atomically, so clicking
    /// "Identification des types de fichiers" again while it's still
    /// running (or just impatiently re-clicking a slow-to-respond menu, §9)
    /// reconnects to the same run instead of spawning a second, fully
    /// independent worker pool alongside the first -- caught live
    /// (2026-09-30): on a large real NTFS case, two such pools compound
    /// [`crate::commands::filesystem_commands`]'s already-documented NTFS
    /// reader-lock contention (`FileSystem::preferred_read_concurrency`)
    /// instead of just running twice as long. Keyed on the *runtime* source
    /// id, unlike [`Self::begin_inventory`]'s case row id: the whole point
    /// of `start_type_identification` is to register and return before
    /// touching the case at all (its own doc comment, the exact bug this
    /// mirrors `begin_inventory` guards a *different* one for), so the row
    /// id isn't known yet at this point either.
    /// Which volume a treatment runs on: its case row when known (the same
    /// volume opened under two runtime ids must still get one run, not two
    /// writing the same rows concurrently), its runtime id otherwise. An
    /// in-memory lookup, safe before a job's spawn.
    pub fn volume_key(&self, source_id: SourceId) -> VolumeKey {
        self.get_source_case_row_id(source_id)
            .map(VolumeKey::Case)
            .unwrap_or(VolumeKey::Runtime(source_id))
    }

    /// Registers one treatment job over `keys` (every volume it will visit)
    /// -- all at once or not at all: `Err` with the job already running on
    /// one of them.
    pub fn begin_treatment(&self, keys: &[VolumeKey]) -> Result<(JobId, CancellationToken), JobId> {
        let mut running = self
            .0
            .treatment_jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(&job_id) = keys.iter().find_map(|k| running.get(k)) {
            return Err(job_id);
        }
        let (job_id, token) = self.start_job();
        for &key in keys {
            running.insert(key, job_id);
        }
        Ok((job_id, token))
    }

    /// [`Self::end_inventory`], for a treatment's volumes.
    pub fn free_volumes(&self, keys: &[VolumeKey], job_id: JobId) {
        let mut running = self
            .0
            .treatment_jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // One look-up each: a folder being removed has a source for each of its files.
        for key in keys {
            if running.get(key) == Some(&job_id) {
                running.remove(key);
            }
        }
    }

    pub fn end_treatment(&self, keys: &[VolumeKey], job_id: JobId) {
        self.free_volumes(keys, job_id);
        self.finish_job(job_id);
    }

    /// Marks `source_id` as paying for an uncached `[orphans]` scan right
    /// now -- called by `list_filesystem_dir` (`filesystem_commands.rs`)
    /// only when the volume's `unreachable_cache` isn't populated yet, so an
    /// ordinary (already-cached, fast) listing never touches this at all.
    /// This scan runs multithreaded (`NtfsFs::scan_mft_records_with`, up to
    /// `MAX_SCAN_WORKERS`) with no coordination of its own; a treatment
    /// waits for it to end rather than piling a *second* heavy multithreaded
    /// job on the same volume on top of it (it once refused the volume
    /// instead) -- caught live (2026-09-30): doing exactly
    /// that saturated every core the machine had badly enough that the
    /// treatment's own progress modal never even painted, not just ran slow.
    /// `false` when another call already holds the mark (it's warming the
    /// same cache right now -- the caller waits for it rather than scanning
    /// a second time).
    pub fn mark_orphans_busy(&self, source_id: SourceId) -> bool {
        self.0
            .busy_orphans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(source_id)
    }

    pub fn unmark_orphans_busy(&self, source_id: SourceId) {
        self.0
            .busy_orphans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&source_id);
    }

    pub fn is_orphans_busy(&self, source_id: SourceId) -> bool {
        self.0
            .busy_orphans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&source_id)
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensics_core::filesystem::{DirEntry, FsInfo, NameCompare};

    #[test]
    fn a_line_slow_again_is_counted_and_written_once_a_minute() {
        use std::time::{Duration, Instant};
        let ms = Duration::from_millis;
        let (mut seen, start) = (HashMap::new(), Instant::now());
        let mut slow = |line, after, held| {
            count_slow_access(&mut seen, ("mod.rs", line), start + after, ms(0), held)
        };
        // The first of a line is written at once, whatever another line did.
        assert_eq!(slow(1, ms(0), ms(500)).unwrap().times, 1);
        assert_eq!(slow(2, ms(10), ms(300)).unwrap().times, 1);
        // The next ones wait for the minute, then come together.
        assert_eq!(slow(1, ms(600), ms(500)), None);
        assert_eq!(slow(1, ms(1_200), ms(900)), None);
        let all = slow(1, ms(60_000), ms(500)).unwrap();
        assert_eq!((all.times, all.held, all.longest), (3, ms(1_900), ms(900)));
        assert_eq!(slow(1, ms(60_600), ms(500)), None);
    }

    fn state_with_a_case(dir: &Path) -> AppState {
        let state = AppState::new();
        let case = Case::create(dir, "SAVE", &std::collections::BTreeMap::new(), None).unwrap();
        state.replace_current_case(case);
        state
    }

    /// What a save leaves: everything in the case's file, nothing in its WAL,
    /// and a session that goes on.
    #[test]
    fn a_save_leaves_the_case_in_its_file_and_open() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_with_a_case(dir.path());
        let field = |name: &str| {
            state.with_case(|case| {
                let sql = "INSERT INTO case_field (name, value) VALUES (?1, 'x')";
                case.connection().execute(sql, [name]).unwrap();
            })
        };
        field("zz_1").unwrap();
        state.save_case().unwrap().unwrap();
        let path = state
            .with_case(|case| {
                assert!(!case.has_unsaved_changes());
                assert_eq!(case.wal_bytes(), 0);
                case.path().to_path_buf()
            })
            .unwrap();
        field("zz_2").unwrap();
        assert!(state.with_case(Case::has_unsaved_changes).unwrap());
        // Closed without saving: the first is there, not the second.
        state.take_current_case().unwrap().close(false).unwrap();
        let case = Case::open(&path).unwrap();
        let kept: Vec<String> = case
            .connection()
            .prepare("SELECT name FROM case_field WHERE name LIKE 'zz_%'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(kept, ["zz_1"]);
        assert!(AppState::new().save_case().is_err(), "no case open");
    }

    /// What the interface starts on hearing that a job is over was refused for as long as
    /// the case took to save: the volume is free first, the case still held.
    #[test]
    fn a_volume_is_free_while_the_job_that_had_it_still_saves_the_case() {
        let state = AppState::new();
        let (inventory, _) = state.begin_inventory(7).ok().unwrap();
        state.end_inventory(7);
        assert!(!state.inventory_running(7) && state.case_in_use());
        state.finish_job(inventory);

        let volumes = [VolumeKey::Case(7), VolumeKey::Case(8)];
        let (first, _) = state.begin_treatment(&volumes).ok().unwrap();
        assert_eq!(state.begin_treatment(&volumes[..1]).err(), Some(first));
        state.free_volumes(&volumes, first);
        let (second, _) = state.begin_treatment(&volumes[..1]).ok().unwrap();
        // The end of the first takes nothing from the second.
        state.end_treatment(&volumes, first);
        assert_eq!(state.begin_treatment(&volumes).err(), Some(second));
        state.end_treatment(&volumes[..1], second);
        assert!(!state.case_in_use());
    }

    #[test]
    fn a_case_is_not_closed_nor_replaced_under_its_save() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_with_a_case(dir.path());
        let saving = state.0.saving.lock().unwrap();
        let closing = {
            let state = state.clone();
            std::thread::spawn(move || state.take_current_case_if_idle().unwrap())
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!closing.is_finished());
        // The case itself is free meanwhile.
        assert!(state.with_case(|_| ()).is_ok());
        drop(saving);
        assert!(closing.join().unwrap().is_some());
    }

    /// The status bar asks about the jobs with the case in hand: whoever waits for the
    /// case to close or replace it must not hold them, or both wait for ever.
    #[test]
    fn the_jobs_are_free_while_the_case_to_close_is_waited_for() {
        let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let state = state_with_a_case(dir.path());
        let next = Case::create(other.path(), "NEXT", &Default::default(), None).unwrap();
        type End = Box<dyn FnOnce(&AppState) -> bool + Send>;
        let ends: [End; 2] = [
            Box::new(|s| matches!(s.replace_current_case_if_idle(next), Ok(Some(_)))),
            Box::new(|s| matches!(s.take_current_case_if_idle(), Ok(Some(_)))),
        ];
        for end in ends {
            let theirs = state.clone();
            let ending = state
                .with_case(|_| {
                    let ending = std::thread::spawn(move || end(&theirs));
                    while state.0.waiting.load(Ordering::Relaxed) == 0 {
                        std::thread::yield_now();
                    }
                    assert!(state.0.jobs.try_lock().is_ok());
                    ending
                })
                .unwrap();
            assert!(ending.join().unwrap());
        }
    }

    /// A treatment that takes the case again and again never keeps a command
    /// out for more than the batch it is writing.
    #[test]
    fn whoever_waits_for_the_case_passes_before_the_next_batch() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_with_a_case(dir.path());
        let batches = AtomicU64::new(0);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let passed = std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    state.let_others_pass();
                    let _ = state.with_case(|_| {
                        batches.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    });
                }
            });
            let mut passed = Vec::new();
            while batches.load(Ordering::Relaxed) < 40 {
                let asked = batches.load(Ordering::Relaxed);
                let got = state
                    .with_case(|_| batches.load(Ordering::Relaxed))
                    .unwrap();
                passed.push(got - asked);
            }
            stop.store(true, Ordering::Relaxed);
            passed
        });
        // The one being written, or one begun as the command asked.
        assert!(passed.iter().all(|n| *n <= 2), "{passed:?}");
        // Asked without end, a treatment goes on all the same.
        state.0.waiting.store(1, Ordering::Relaxed);
        let start = std::time::Instant::now();
        state.let_others_pass();
        assert!(start.elapsed() >= LET_OTHERS_PASS);
    }

    #[test]
    fn a_long_question_gives_the_case_back_and_stays_in_it() {
        use forensics_core::case::parts;
        let dir = tempfile::tempdir().unwrap();
        let state = state_with_a_case(dir.path());
        let (steps, passed) = (AtomicU64::new(0), AtomicU64::new(0));
        std::thread::scope(|s| {
            s.spawn(|| {
                while steps.load(Ordering::Relaxed) == 0 {
                    std::thread::yield_now();
                }
                state.with_case(|_| ()).unwrap();
                passed.store(steps.load(Ordering::Relaxed), Ordering::Relaxed);
            });
            parts::steps(&state.in_parts(), |_| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                Ok(steps.fetch_add(1, Ordering::Relaxed) < 100)
            })
            .unwrap();
        });
        let passed = passed.load(Ordering::Relaxed);
        assert!((1..50).contains(&passed), "passed at step {passed}");
        // Another case takes its place: the question ends there, never asked of that one.
        let other = tempfile::tempdir().unwrap();
        let (mut asked, ours) = (false, state.case_no());
        let end = parts::steps(&state.in_parts(), |_| {
            assert_eq!(state.case_no(), ours);
            if !std::mem::replace(&mut asked, true) {
                let (theirs, dir) = (state.clone(), other.path().to_path_buf());
                std::thread::spawn(move || {
                    let case = Case::create(&dir, "AUTRE", &Default::default(), None).unwrap();
                    theirs.replace_current_case(case)
                });
                while state.0.waiting.load(Ordering::Relaxed) == 0 {
                    std::thread::yield_now();
                }
            }
            Ok(true)
        });
        assert!(end.is_err());
        assert!(state
            .with_case(|c| c.path().starts_with(other.path()))
            .unwrap());
    }

    struct FakeFs;
    impl FileSystem for FakeFs {
        fn info(&self) -> Result<FsInfo, ForensicsError> {
            unimplemented!()
        }
        fn name_compare(&self) -> NameCompare {
            NameCompare::Insensitive
        }
        fn read_dir(&self, _path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            unimplemented!()
        }
        fn open_file(&self, _path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            unimplemented!()
        }
        fn read_dir_raw(
            &self,
            _path: &str,
            _address: Option<&str>,
        ) -> Result<Vec<DirEntry>, ForensicsError> {
            unimplemented!()
        }
    }

    #[test]
    fn a_locked_volume_is_remembered_with_the_secret_it_was_tried_at_and_forgotten_on_demand() {
        let state = AppState::default();
        assert!(state.locked_volume(7).is_none());
        state.note_locked_volume(7, 3, "volume APFS chiffré : aucun des 2".to_string());
        assert_eq!(state.locked_volume(7).map(|(tried, _)| tried), Some(3));
        // Forgetting it also drops a mount outcome, so the next command mounts.
        state.cache_mounted_filesystem(7, Err("x".to_string()));
        state.forget_locked_volume(7);
        assert!(state.locked_volume(7).is_none() && state.mounted_filesystem(7).is_none());
    }

    #[test]
    fn a_cached_mounted_filesystem_is_handed_back_by_identity() {
        let state = AppState::new();
        assert!(state.mounted_filesystem(1).is_none());
        let fs: Arc<dyn FileSystem> = Arc::new(FakeFs);
        state.cache_mounted_filesystem(1, Ok(fs.clone()));
        let got = state.mounted_filesystem(1).unwrap().unwrap();
        assert!(Arc::ptr_eq(&fs, &got));
        // A different source id is never served from another's cache.
        assert!(state.mounted_filesystem(2).is_none());
    }

    #[test]
    fn a_failed_mount_is_cached_too_so_it_is_not_retried_every_call() {
        let state = AppState::new();
        state.cache_mounted_filesystem(1, Err("catalog root unreadable".to_string()));
        match state.mounted_filesystem(1).unwrap() {
            Err(e) => assert_eq!(e, "catalog root unreadable"),
            Ok(_) => panic!("expected the cached failure to be handed back"),
        }
    }

    #[test]
    fn clearing_the_unreachable_cache_also_evicts_the_mounted_filesystem() {
        let state = AppState::new();
        state.cache_mounted_filesystem(1, Ok(Arc::new(FakeFs)));
        state.clear_unreachable_cache(1);
        assert!(state.mounted_filesystem(1).is_none());
    }

    /// A panic while the case is in use (a treatment's write, a command)
    /// leaves the case usable: the lock recovers instead of failing every
    /// later command until the app is restarted.
    #[test]
    fn a_panic_with_the_case_lock_held_leaves_the_case_usable() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new();
        let case = forensics_core::case::Case::create(
            dir.path(),
            "POISON",
            &std::collections::BTreeMap::new(),
            None,
        )
        .unwrap();
        state.replace_current_case(case);
        let held = || state.0.held.lock().unwrap().is_some();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = state.with_case(|_| {
                assert!(held());
                panic!("a bug while writing")
            });
        }));
        assert_eq!(
            panicked.unwrap_err().downcast_ref::<&str>(),
            Some(&"a bug while writing")
        );
        assert!(!held(), "nobody is said to hold the case once it is free");
        let reference = state
            .with_case(|case| case.reference().to_string())
            .unwrap();
        assert_eq!(reference, "POISON");
    }

    /// A case another connection keeps locked: a write from the window's
    /// thread gives up in under three seconds (an error shown), never the
    /// tens of seconds the full patience of a worker thread takes.
    #[test]
    fn a_busy_case_does_not_freeze_the_window_thread() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new();
        let case = forensics_core::case::Case::create(
            dir.path(),
            "BUSY",
            &std::collections::BTreeMap::new(),
            None,
        )
        .unwrap();
        let db = case.path().to_path_buf();
        state.replace_current_case(case);
        let other = rusqlite::Connection::open(&db).unwrap();
        other.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let worker_state = state.clone();
        let started = std::time::Instant::now();
        let result = std::thread::Builder::new()
            .name("main".into())
            .spawn(move || {
                worker_state.with_case_retrying(|case| {
                    forensics_core::case::hosts::create_host(case.connection(), "PC")
                })
            })
            .unwrap()
            .join()
            .unwrap();
        let err = result.expect_err("the write gave up").to_string();
        assert!(err.contains("locked") || err.contains("busy"), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        other.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn closing_a_source_evicts_its_mounted_filesystem() {
        let state = AppState::new();
        state.cache_mounted_filesystem(1, Ok(Arc::new(FakeFs)));
        state.close_source(1);
        assert!(state.mounted_filesystem(1).is_none());
    }

    #[test]
    fn only_a_list_exported_here_or_its_folder_may_be_opened() {
        use std::path::{Path, PathBuf};
        let state = AppState::default();
        let list = PathBuf::from("/out/liste.tsv");
        assert!(!state.is_exported_list(&list));
        state.remember_exported_lists(std::slice::from_ref(&list));
        assert!(state.is_exported_list(&list));
        assert!(state.is_exported_list(Path::new("/out")));
        // Not a sibling, not the evidence, not the folder's parent.
        assert!(!state.is_exported_list(Path::new("/out/autre.tsv")));
        assert!(!state.is_exported_list(Path::new("/")));
    }

    /// Replaces the machine's clipboard: run by hand
    /// (`cargo test -p forensics-desktop real_clipboard -- --ignored`), then check
    /// what it holds (macOS: `osascript -e 'the clipboard as «class HTML»'`).
    #[test]
    #[ignore]
    fn real_clipboard_gets_the_rendered_table_and_its_text() {
        // The first write of this window-less process, from a thread that is not the
        // main one, took 14 to 32 s here (once: the next ones 3 ms). The application
        // writes from its main thread and logs how long it took (`clipboard`).
        let state = AppState::default();
        state
            .write_clipboard("a\tb", Some("<table><tr><td>a</td><td>b</td></tr></table>"))
            .unwrap();
    }
}
