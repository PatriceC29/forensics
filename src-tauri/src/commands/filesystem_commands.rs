//! Native filesystem navigation (§8/§9, Phase 5 — FAT12/16/32 first).
//! Same shape as `partition_commands`: `spawn_blocking`, `state.get_source`,
//! stringified errors. `get_filesystem_info` is called by the frontend on
//! source select (like `get_partition_table`) — §8 makes filesystem info
//! automatic, not a manual treatment.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::settings_commands::get_settings;
use forensics_core::case::file_refs::{self, NewFile};
use forensics_core::case::usage_periods::{self, StoredUsagePeriod};
use forensics_core::case::{file_hashes, file_types, hash_matches};
use forensics_core::filesystem::container::SharedSource;
use forensics_core::filesystem::recycle_bin;
use forensics_core::filesystem::{
    scan_usage_period, ChildInfo, ChildKind, DirEntry, FileSystem, FsInfo, FsPropertyValue,
    MetadataField, RecoveryStatus, TimeBasis, UsageExtremum, UsagePeriod,
};
use forensics_core::inventory::{inventory_volume, InventoryPhase, InventorySink, ScanStore};
use forensics_core::scan_cache::{self, DiskScanStore};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::commands::source_commands::{to_source_info, SourceInfo};
use crate::events::{
    InventoryDonePayload, InventoryProgressPayload, OrphansProgressPayload, OrphansReadyPayload,
    PhoneBackupsPayload,
};
use crate::state::{AppState, EntryMeta, JobId, MountResult, SourceId};

/// Refuses a source that's still a locked BitLocker volume before any
/// `FileSystemParser::detect()` gets a chance to run against it -- cheap
/// (the same 512-byte signature-only check `DecryptionProvider::detect`
/// already is) and, more importantly, a clear "still locked" error instead
/// of whatever a parser makes of ciphertext it was never meant to see. No
/// parser here is currently known to mishandle it (`FatParser`, the one
/// closest to being fooled -- see `partition::boot_sector_filesystem`'s own
/// doc comment on the coincidental BPB resemblance -- correctly rejects a
/// raw locked volume in milliseconds, confirmed live against a real
/// fixture), but every mount path shares this one guard rather than
/// trusting each parser's `detect()` to stay that well-behaved forever.
const LOCKED: &str =
    "ce volume chiffré (BitLocker ou LUKS) est verrouillé -- saisissez le bon mot de passe ou la \
                      bonne clé dans la vue du volume, ou ajoutez-le aux secrets du cas (menu \
                      Source) puis rechargez ; un chiffrement que l'application ne lit pas reste \
                      fermé (voir le journal)";

fn refuse_if_locked_bitlocker(
    source: &Arc<dyn forensics_core::datasource::DataSource>,
) -> Result<(), String> {
    use forensics_core::crypto::bitlocker::BitLockerProvider;
    use forensics_core::crypto::DecryptionProvider;
    if BitLockerProvider.detect(source.as_ref()).is_some()
        || forensics_core::crypto::luks::detect(source.as_ref())
    {
        return Err(LOCKED.to_string());
    }
    Ok(())
}

/// A volume still locked, as the mount commands meet it.
enum StillLocked {
    /// An encrypted APFS volume no secret opened (and none added since): why.
    Apfs(String),
    /// A BitLocker volume the case's secrets (tried again first when one was
    /// added since) do not open.
    BitLocker,
}

/// Whether `source_id` is a volume still locked: the one check both mount
/// commands (`mount_volume`, `get_filesystem_info`) start with. A source is an
/// APFS volume or a BitLocker one, never both, so the order of the two does
/// not matter. A locked volume is never cached: a secret added later must get
/// its chance.
fn still_locked(state: &AppState, source_id: SourceId) -> Option<StillLocked> {
    if let Some(refusal) = known_locked_volume(state, source_id) {
        return Some(StillLocked::Apfs(refusal));
    }
    crate::commands::source_commands::retry_if_locked(state, source_id)
        .then_some(StillLocked::BitLocker)
}

/// The on-disk scan cache for this volume (`<case dir>/cache/source-<id>/`),
/// for a filesystem that has a whole-volume scan at all -- `None` otherwise.
/// Valid only for this exact volume (see `scan_cache::fingerprint`); derived
/// data, safe to delete, never part of the case file.
fn disk_scan_store(
    state: &AppState,
    source_id: SourceId,
    row_id: i64,
    case_path: &Path,
    fs: &dyn FileSystem,
) -> Option<DiskScanStore> {
    if !fs.has_unreachable_scan() {
        return None;
    }
    let source = state.get_source(source_id).ok()?;
    // A live device may be written between two sessions without anything
    // the fingerprint sees changing (a file deleted, another of the same
    // size written): scanned again each session, never replayed.
    if forensics_core::datasource::device_path(&source).is_some() {
        return None;
    }
    // The address scheme ("ntfs", "ext", ...) names the filesystem type
    // cheaply -- `info()` can itself cost a bitmap read.
    let root = fs.root_address();
    let fs_type = root.split(':').next().unwrap_or_default();
    let dir = case_path
        .parent()?
        .join("cache")
        .join(format!("source-{row_id}"));
    let volume_state = fs
        .info()
        .map(|i| format!("{}/{}/{}", i.total_bytes, i.used_bytes, i.free_bytes))
        .unwrap_or_default();
    Some(DiskScanStore::new(
        &dir,
        scan_cache::fingerprint(source.as_ref(), fs_type, &volume_state),
    ))
}

/// The filesystem on the already-open volume `source_id` -- mounted once
/// per open volume and cached (`AppState::mounted_filesystem`), not once
/// per call: see that method's own doc comment for why a real remount is
/// too expensive to repeat on every command. `install_unreachable_cache`
/// therefore also runs at most once per open volume, same as before.
///
/// **A failed mount is cached too**, not just a successful one: a volume
/// whose catalog root genuinely can't be resolved (a torn APFS
/// acquisition, see `apfs::mount_volume_with_working_root`'s own doc
/// comment) fails exactly the same way every time, since it's a pure
/// function of the same immutable bytes -- caught live, 2026-09-27: a click
/// on such a volume paid for the whole checkpoint-candidate fallback
/// cascade again on every single command, even though every one of those
/// attempts was always going to end in the same error.
pub(crate) fn mount_volume(
    state: &AppState,
    source_id: SourceId,
) -> Result<Arc<dyn FileSystem>, String> {
    // Still locked: refused again without another derivation until a newer
    // secret exists.
    match still_locked(state, source_id) {
        Some(StillLocked::Apfs(refusal)) => return Err(refusal),
        Some(StillLocked::BitLocker) => return Err(LOCKED.to_string()),
        None => {}
    }
    if let Some(cached) = state.mounted_filesystem(source_id) {
        return cached;
    }
    let tried_with = crate::commands::source_commands::newest_secret(state);
    let mut locked = false;
    let result: MountResult = (|| {
        // A phone backup is read through the volume that holds it.
        if let Some((parent, folder)) = state.backup_opener(source_id) {
            let parent_fs = mount_volume(state, parent)?;
            let row_id = state
                .get_source_case_row_id(source_id)
                .map_err(|e| e.to_string())?;
            return match crate::commands::source_commands::open_backup(
                state, row_id, parent_fs, &folder,
            ) {
                Ok(fs) => Ok(fs),
                Err(e) => {
                    locked = e.is_locked();
                    Err(e.to_string())
                }
            };
        }
        let source = state.volume_source(source_id).map_err(|e| e.to_string())?;
        refuse_if_locked_bitlocker(&source)?;
        let mounted = state.filesystem_registry().mount(Arc::clone(&source));
        let mut fs = match mounted {
            Ok(Some(fs)) => fs,
            // Nothing to read, or nothing that mounts: what carving found in the
            // volume, if it was carved, is still there to open.
            Ok(None) => carved_volume(state, source_id, Arc::clone(&source))
                .ok_or_else(|| "this source is not a recognized filesystem".to_string())?,
            Err(e) => match carved_volume(state, source_id, Arc::clone(&source)) {
                Some(carved) if !e.is_locked() => carved,
                _ => {
                    locked = e.is_locked();
                    return Err(e.to_string());
                }
            },
        };
        // A volume that mounts shows the files carving found in it beside its own.
        push_carved(state, source_id, source, fs.as_ref());
        fs.install_unreachable_cache(state.unreachable_cache(source_id));
        Ok(Arc::from(fs) as Arc<dyn FileSystem>)
    })();
    match &result {
        // Not cached: a secret added later must get its chance.
        Err(e) if locked => {
            state.note_locked_volume(source_id, tried_with, e.clone());
        }
        _ => state.cache_mounted_filesystem(source_id, result.clone()),
    }
    if let Ok(fs) = &result {
        push_included_archives(state, source_id, fs.as_ref());
        keep_phone_keychain(state, source_id, fs.as_ref());
        // An encrypted APFS volume that opened with a secret: said once, at its
        // mount (not one the image already holds decrypted: no secret opened it).
        let encrypted = fs.info().ok().is_some_and(|i| {
            let yes = |key: &str| {
                i.property(key) == Some(&forensics_core::filesystem::FsPropertyValue::Bool(true))
            };
            yes("apfsEncrypted") && !yes("apfsDecryptedOnImage")
        });
        if encrypted {
            let name = state
                .get_source(source_id)
                .map(|s| s.metadata().display_name.clone())
                .unwrap_or_default();
            crate::journal::apfs_volume_unlocked(state, source_id, &name);
        }
    }
    result
}

/// The keychain an extraction keeps with a phone's files gives the case its
/// passwords and certificates as soon as the volume opens, "Artefacts iOS" or
/// not: each once, and what the user deleted does not come back.
pub(crate) fn keep_phone_keychain(state: &AppState, source_id: SourceId, fs: &dyn FileSystem) {
    use forensics_core::case::{certificates, secrets, windows_artifacts, CaseError};
    let name = state
        .get_source(source_id)
        .map(|s| s.metadata().display_name.clone())
        .unwrap_or_default();
    let (passwords, found) = windows_artifacts::phone_keychain_secrets(fs, &name);
    if passwords.is_empty() && found.is_empty() {
        return;
    }
    match state.with_case_retrying(|case| {
        let conn = case.connection();
        Ok::<_, CaseError>((
            secrets::add_discovered_passwords(conn, &passwords)?,
            certificates::add_discovered(conn, &found)?,
        ))
    }) {
        Ok((passwords, certificates)) => {
            if passwords > 0 {
                crate::journal::case_secrets_discovered(state, passwords, &name);
            }
            if certificates > 0 {
                crate::journal::case_certificates_discovered(state, certificates, &name);
            }
        }
        Err(e) => tracing::warn!("keychain's secrets not kept: {e}"),
    }
}

/// The volume `source_id` as the files carving found in it (`[carving]`), when
/// it was carved (`start_carving`): `None` when not.
fn carved_volume(
    state: &AppState,
    source_id: SourceId,
    source: Arc<dyn forensics_core::datasource::DataSource>,
) -> Option<Box<dyn FileSystem>> {
    let row_id = state.get_source_case_row_id(source_id).ok()?;
    let files = state
        .with_case(|case| forensics_core::case::carving::files(case.connection(), row_id))
        .ok()?
        .ok()??;
    Some(forensics_core::filesystem::container::ContainerFs::wrap(
        Box::new(forensics_core::filesystem::carved::CarvedFs::new(
            source, files,
        )),
    ))
}

/// Hands the mounted `fs` the files carving found in the volume `source_id`
/// (its `[carving]` folder), when it was carved.
fn push_carved(
    state: &AppState,
    source_id: SourceId,
    source: Arc<dyn forensics_core::datasource::DataSource>,
    fs: &dyn FileSystem,
) {
    let Ok(row_id) = state.get_source_case_row_id(source_id) else {
        return;
    };
    if let Ok(Ok(Some(files))) =
        state.with_case(|case| forensics_core::case::carving::files(case.connection(), row_id))
    {
        fs.set_carved_files(Some(Arc::new(
            forensics_core::filesystem::carved::CarvedFs::new(source, files),
        )));
    }
}

/// The refusal of `source_id` when it is an encrypted APFS volume already
/// tried with every secret the case has (none was added since).
fn known_locked_volume(state: &AppState, source_id: SourceId) -> Option<String> {
    let (tried, refusal) = state.locked_volume(source_id)?;
    (crate::commands::source_commands::newest_secret(state) <= tried).then_some(refusal)
}

/// Hands the mounted volume `source_id` the archives whose content its case
/// row includes -- the only archives browsing shows (X-Ways' behaviour,
/// `ContainerFs`). At mount, after "Inclure le contenu des archives", after
/// a reset. A source outside any case shows none.
pub(crate) fn push_included_archives(state: &AppState, source_id: SourceId, fs: &dyn FileSystem) {
    let Ok(row_id) = state.get_source_case_row_id(source_id) else {
        return;
    };
    if row_id <= 0 {
        return;
    }
    if let Ok(Ok(archives)) =
        state.with_case(|case| file_refs::included_archives(case.connection(), row_id))
    {
        fs.set_included_archives(archives);
    }
}

/// [`push_included_archives`] for every open runtime source of case row
/// `row_id` that is mounted.
pub(crate) fn refresh_included_archives(state: &AppState, row_id: i64) {
    for source_id in state.sources_of_row(row_id) {
        if let Some(Ok(fs)) = state.mounted_filesystem(source_id) {
            push_included_archives(state, source_id, fs.as_ref());
        }
    }
}

/// How often `run_cancellable` checks `cancel` while waiting for `f` to
/// finish -- the latency the "Annuler" button feels after this.
const CANCEL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);

/// Runs `f` on its own thread and polls `cancel` while waiting for it, for
/// blocking work with no cooperative cancellation point of its own --
/// `mount_volume` is exactly that: an APFS volume whose root needs a
/// checkpoint-candidate retry (§8) can read a real container's whole
/// object map, up to `MAX_CHECKPOINT_CANDIDATES` times, as one blocking
/// call with no cancellation check anywhere inside it. Caught live,
/// 2026-09-27: "Annuler" on the inventory dialog did nothing until the
/// mount itself finished, however long that took -- the dialog looked
/// stuck (no progress event exists for "still mounting" either, since
/// `inventory_volume` hasn't started yet at that point).
///
/// `None` on cancellation: `f`'s thread is simply abandoned (Rust has no
/// safe way to kill a running thread) rather than joined -- it keeps
/// running to completion on its own; its result just goes nowhere.
fn run_cancellable<T: Send + 'static>(
    cancel: &forensics_core::job::CancellationToken,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    // What can stop on its own does (`job::check_cancelled`).
    let token = cancel.clone();
    std::thread::spawn(move || {
        let _ = tx.send(forensics_core::job::with_cancel(&token, f));
    });
    loop {
        match rx.recv_timeout(CANCEL_POLL_INTERVAL) {
            Ok(result) => return Some(result),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if cancel.is_cancelled() {
                    return None;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsInfoDto {
    /// What every date of this volume means -- `utc` or `local` (LT); the UI
    /// marks and converts accordingly.
    pub time_basis: TimeBasis,
    pub fs_type: String,
    pub label: Option<String>,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    /// Rows for the "Propriétés" dialog, in the filesystem's own order --
    /// each module lists only what its format has (no FAT rows on an ext4
    /// volume). The UI translates `key` and formats `value` by its type.
    pub properties: Vec<FsPropertyDto>,
    pub created: Option<FsCreatedDto>,
    /// Bytes of the volume its image does not hold (an acquisition stopped
    /// early): the UI says so above the file list.
    pub missing_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsPropertyDto {
    pub key: &'static str,
    pub value: FsPropertyValueDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum FsPropertyValueDto {
    Text { value: String },
    Timestamp { value: String },
    Number { value: u64 },
    Bytes { value: u64 },
    ByteCount { value: u64 },
    Bool { value: bool },
    Ratio { part: u64, of: u64 },
    NotApplicable,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsCreatedDto {
    pub timestamp: String,
    pub source: String,
    pub basis: TimeBasis,
}

impl From<FsPropertyValue> for FsPropertyValueDto {
    fn from(v: FsPropertyValue) -> Self {
        match v {
            FsPropertyValue::Text(value) => Self::Text { value },
            FsPropertyValue::Timestamp(value) => Self::Timestamp { value },
            FsPropertyValue::Number(value) => Self::Number { value },
            FsPropertyValue::Bytes(value) => Self::Bytes { value },
            FsPropertyValue::ByteCount(value) => Self::ByteCount { value },
            FsPropertyValue::Bool(value) => Self::Bool { value },
            FsPropertyValue::Ratio { part, of } => Self::Ratio { part, of },
            FsPropertyValue::NotApplicable => Self::NotApplicable,
        }
    }
}

impl From<FsInfo> for FsInfoDto {
    fn from(i: FsInfo) -> Self {
        Self {
            time_basis: i.time_basis,
            fs_type: i.fs_type,
            label: i.label,
            total_bytes: i.total_bytes,
            used_bytes: i.used_bytes,
            free_bytes: i.free_bytes,
            properties: i
                .properties
                .into_iter()
                .map(|p| FsPropertyDto {
                    key: p.key,
                    value: p.value.into(),
                })
                .collect(),
            created: i.created.map(|c| FsCreatedDto {
                timestamp: c.timestamp,
                source: c.source,
                basis: c.basis,
            }),
            missing_bytes: 0,
        }
    }
}

/// One row of the "Métadonnées" tab's filesystem-metadata table -- see
/// `forensics_core::filesystem::MetadataField`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataFieldDto {
    pub label: String,
    pub value: String,
    /// A swatch color (`"#RRGGBB"`) to show next to `value` -- see
    /// `forensics_core::filesystem::MetadataField::color`'s own doc comment.
    pub color: Option<String>,
    /// `value` is a date in the volume's own time basis.
    pub timestamp: bool,
}

impl From<MetadataField> for MetadataFieldDto {
    fn from(f: MetadataField) -> Self {
        Self {
            label: f.label,
            value: f.value,
            color: f.color,
            timestamp: f.timestamp,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FsEntryDto {
    pub name: String,
    pub is_dir: bool,
    pub logical_size: u64,
    pub physical_size: u64,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub attributes: Vec<String>,
    pub node_id: u64,
    pub clusters_used: u64,
    pub deleted: bool,
    /// "intact" / "overwritten" -- `None` when the concept doesn't apply
    /// (a live entry, a directory, or a filesystem module that doesn't
    /// implement the check). See `forensics_core::filesystem::RecoveryStatus`.
    pub recovery_status: Option<String>,
    pub virtual_file: bool,
    pub address: String,
    // `DirEntry::filesystem_metadata`/`extended_attributes` deliberately
    // don't travel with the row: only the "Métadonnées" tab of the one
    // selected entry uses them, and on a real `[orphans]` they were 23
    // MB of a 35 MB listing -- set aside by `list_filesystem_dir`
    // (`AppState::cache_listing_meta`), fetched by `get_filesystem_entry_
    // metadata`.
    /// What this file contains besides its own data (a resource fork, an
    /// archive's entries, ...) -- entered like a folder. `None` for nearly
    /// every entry. See `forensics_core::filesystem::DirEntry::children`.
    pub children: Option<ChildInfoDto>,
    /// This entry's own date basis when it isn't its volume's (an archive
    /// entry's local DOS date) -- see `DirEntry::time_basis`.
    pub time_basis: Option<forensics_core::filesystem::TimeBasis>,
    /// File-type identification (§9-adjacent "Traitements" -- see
    /// `forensics_core::typeid`). `None` for a directory; for a file, the
    /// extension-only guess (`typeid::type_from_name`, free, always
    /// present) unless `list_filesystem_dir` found a persisted, verified
    /// result to overlay -- see its own doc comment.
    pub file_type: Option<FileTypeDto>,
    /// The "Hash 1"/"Hash 2" digests of this file, for the algorithms the
    /// settings name *right now* -- `None` when none was computed with that
    /// exact algorithm (a digest is stored with its algorithm and only ever
    /// shown under it: `case::file_hashes`).
    pub hash1: Option<String>,
    pub hash2: Option<String>,
    /// The hash bases the last "Comparaison de hash" found it in, by name,
    /// and the category of each (same order) -- empty when none
    /// (`case::hash_matches`).
    pub hash_sets: Vec<String>,
    pub hash_categories: Vec<String>,
    /// A Recycle Bin `$R…` entry: the name it had before deletion, read from
    /// its `$I…` companion (`filesystem::recycle_bin`). Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTypeDto {
    pub label: String,
    /// Short code, translated in the UI (`fileTypeCategory.<code>`).
    pub category: String,
    /// `"notVerified"` / `"confirmed"` / `"identified"` / `"mismatch"` /
    /// `"unknown"`. See `forensics_core::typeid::TypeStatus`.
    pub status: &'static str,
}

impl From<forensics_core::typeid::TypeInfo> for FileTypeDto {
    fn from(t: forensics_core::typeid::TypeInfo) -> Self {
        use forensics_core::typeid::TypeStatus;
        Self {
            label: t.label,
            category: t.category,
            status: match t.status {
                TypeStatus::NotVerified => "notVerified",
                TypeStatus::Confirmed => "confirmed",
                TypeStatus::Identified => "identified",
                TypeStatus::Mismatch => "mismatch",
                TypeStatus::Unknown => "unknown",
            },
        }
    }
}

/// `forensics_core::filesystem::ChildInfo`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChildInfoDto {
    /// `"resourceFork"` / `"ads"` / `"archive"`.
    pub kind: &'static str,
    /// `None` while unknown (an archive recognized but not opened yet).
    pub count: Option<u32>,
}

impl From<ChildInfo> for ChildInfoDto {
    fn from(c: ChildInfo) -> Self {
        Self {
            kind: match c.kind {
                ChildKind::ResourceFork => "resourceFork",
                ChildKind::Ads => "ads",
                ChildKind::Archive => "archive",
                ChildKind::Resources => "resources",
                ChildKind::AppleDouble => "appleDouble",
                ChildKind::Embedded => "embedded",
            },
            count: c.count,
        }
    }
}

impl From<DirEntry> for FsEntryDto {
    fn from(e: DirEntry) -> Self {
        // Computed from a borrow, before `e.name` is moved into the `name`
        // field below.
        let file_type = (!e.is_dir).then(|| {
            FileTypeDto::from(if forensics_core::typeid::is_symlink(&e.attributes) {
                forensics_core::typeid::symlink_type()
            } else {
                forensics_core::typeid::type_from_name(&e.name)
            })
        });
        Self {
            name: e.name,
            is_dir: e.is_dir,
            logical_size: e.logical_size,
            physical_size: e.physical_size,
            created: e.created,
            modified: e.modified,
            accessed: e.accessed,
            attributes: e.attributes.iter().map(|s| s.to_string()).collect(),
            node_id: e.node_id,
            clusters_used: e.clusters_used,
            deleted: e.deleted,
            recovery_status: e.recovery_status.map(|s| match s {
                RecoveryStatus::Intact => "intact".to_string(),
                RecoveryStatus::Overwritten => "overwritten".to_string(),
            }),
            virtual_file: e.virtual_file,
            address: e.address,
            children: e.children.map(ChildInfoDto::from),
            time_basis: e.time_basis,
            file_type,
            hash1: None,
            hash2: None,
            hash_sets: Vec::new(),
            hash_categories: Vec::new(),
            original_name: None,
        }
    }
}

/// The filesystem on the already-open volume `source_id`, or `None` if no
/// registered parser recognizes it. Cheap (reads the boot sector + scans
/// one FAT copy for the free count).
#[tauri::command]
pub async fn get_filesystem_info(
    state: State<'_, AppState>,
    source_id: SourceId,
) -> Result<Option<FsInfoDto>, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        // A volume already mounted (a host folder, whose filesystem is put in
        // place when it is opened -- there are no bytes to detect it from):
        // asked as is, never mounted again from its raw source.
        if let Some(Ok(fs)) = owned_state.mounted_filesystem(source_id) {
            return fs
                .info()
                .map(FsInfoDto::from)
                .map(Some)
                .map_err(|e| e.to_string());
        }
        // A locked BitLocker volume has no filesystem to report, same as any
        // other still-encrypted source; `VolumeView`'s query treats `None` here
        // exactly like "not a recognized filesystem" and falls back to the raw
        // partition view, which is the right fallback for this case too.
        match still_locked(&owned_state, source_id) {
            Some(StillLocked::Apfs(refusal)) => return Err(refusal),
            Some(StillLocked::BitLocker) => return Ok(None),
            None => {}
        }
        let tried_with = crate::commands::source_commands::newest_secret(&owned_state);
        let source = owned_state
            .volume_source(source_id)
            .map_err(|e| e.to_string())?;
        // Same guard as `mount_volume`, for a volume not yet known to be locked.
        if refuse_if_locked_bitlocker(&source).is_err() {
            return Ok(None);
        }
        // An archive (a phone's extraction: over a million entries, its whole
        // directory read to mount it) is mounted once, for the browser too; one
        // that does not mount is not read again to say so.
        let head = source.read_range(0..forensics_core::filesystem::archive::SNIFF_LEN as u64);
        if head.is_ok_and(|h| forensics_core::filesystem::archive::sniff(&h)) {
            let info = mount_volume(&owned_state, source_id)?.info();
            return info
                .map(|info| FsInfoDto {
                    missing_bytes: source.missing_bytes(),
                    ..FsInfoDto::from(info)
                })
                .map(Some)
                .map_err(|e| e.to_string());
        }
        match owned_state
            .filesystem_registry()
            .mount(Arc::clone(&source))
            .map_err(|e| {
                if e.is_locked() {
                    owned_state.note_locked_volume(source_id, tried_with, e.to_string());
                }
                e.to_string()
            })? {
            Some(fs) => fs
                .info()
                .map(|info| FsInfoDto {
                    missing_bytes: source.missing_bytes(),
                    ..FsInfoDto::from(info)
                })
                .map(Some)
                .map_err(|e| e.to_string()),
            None => Ok(None),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

/// `path` is at or below `folder` (`/name`).
fn at_or_below(path: &str, folder: &str) -> bool {
    path == folder || path.starts_with(&format!("{folder}/"))
}

/// `path` is the volume's orphans folder itself or a recovered folder
/// underneath it -- both backed by the same whole-volume `scan_unreachable`
/// cache. The folder is the one `fs` lists (`[orphans]`, or `[orphans] (2)`...
/// when a real folder of the root bears that name), never a fixed name.
fn is_orphans_path(fs: &dyn FileSystem, path: &str) -> bool {
    fs.orphans_folder()
        .is_some_and(|name| at_or_below(path, &format!("/{name}")))
}

/// Lists directory `path` (`"/"`, `"/DIR/SUB"`). Deleted entries are
/// included with `deleted: true`. Re-mounts each call — the boot-sector
/// read is cheap and navigation is interactive.
#[tauri::command]
pub async fn list_filesystem_dir(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
) -> Result<Vec<FsEntryDto>, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fs = mount_volume(&owned_state, source_id)?;
        // Entering `[orphans]` (or a recovered folder under it) needs the
        // volume's whole-MFT scan. Made ready *before* `read_dir` whenever
        // it isn't already (`ensure_scanned`). Once warm -- the common case
        // -- none of this runs.
        let orphans = is_orphans_path(fs.as_ref(), &path);
        if orphans {
            ensure_scanned(&app, &owned_state, source_id, fs.as_ref());
        }
        // A *deleted* folder (listed in its live parent once the scan is
        // done, or reached from the file table, a search or a tag before)
        // has an empty index of its own: it is found only through the scan.
        // Not done yet, the listing waits for it and tries once more rather
        // than answering "no attribute of type FileName".
        let mut list =
            after_scan_if_missing(&app, &owned_state, source_id, fs.as_ref(), None, || {
                fs.read_dir(&path)
            })?;
        // A deleted entry whose parent is this directory is listed in it, as
        // X-Ways does ("Path unknown" keeps only what has no known parent).
        // Those come from the volume's whole scan: not finished yet, it is
        // started in the background and the listing is asked for again when
        // it is done (`orphans://ready`).
        if !orphans {
            match fs.deleted_children(&path) {
                Some(deleted) => merge_deleted_children(&mut list, deleted),
                None => warm_in_background(&app, &owned_state, source_id),
            }
        }
        let mut entries = set_aside_metadata(&owned_state, source_id, &path, list);
        overlay_stored_file_types(&owned_state, source_id, &mut entries);
        let (hash1, hash2) = get_settings(app.clone()).unwrap_or_default().hash_columns();
        overlay_stored_hashes(
            &owned_state,
            source_id,
            &hash1,
            hash2.as_deref(),
            &mut entries,
        );
        overlay_hash_matches(&owned_state, source_id, &mut entries);
        if recycle_bin::is_recycle_path(&path) {
            let index: Vec<(String, String)> = entries
                .iter()
                .map(|e| (e.name.clone(), e.address.clone()))
                .collect();
            let mut info2 = None;
            for e in entries.iter_mut().filter(|e| !e.virtual_file) {
                e.original_name = recycle_record(fs.as_ref(), &path, &e.name, &index, &mut info2)
                    .map(|r| r.original_name().to_string());
            }
        }
        Ok(entries)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// What the Recycle Bin recorded about the entry `name` of `dir` (its `$I…`,
/// or its line of the folder's `INFO2`), looked up among the folder's
/// `(name, address)` rows. `None` for anything else, or when the index is
/// missing or unreadable. `info2` keeps the folder's `INFO2` once read.
fn recycle_record(
    fs: &dyn FileSystem,
    dir: &str,
    name: &str,
    siblings: &[(String, String)],
    info2: &mut Option<Option<Vec<u8>>>,
) -> Option<recycle_bin::RecycleRecord> {
    let mut read = |wanted: &str| -> Option<Vec<u8>> {
        let is_info2 = wanted == "INFO2";
        if is_info2 {
            if let Some(known) = info2 {
                return known.clone();
            }
        }
        let bytes = (|| {
            let (index_name, address) = siblings
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(wanted))?;
            let source = fs
                .open_entry(
                    &format!("{}/{index_name}", dir.trim_end_matches('/')),
                    Some(address),
                )
                .ok()?;
            let cap = if is_info2 {
                recycle_bin::MAX_INFO2_LEN
            } else {
                recycle_bin::MAX_I_LEN
            };
            source
                .read_range(0..cap.min(source.len() as usize) as u64)
                .ok()
        })();
        if is_info2 {
            *info2 = Some(bytes.clone());
        }
        bytes
    };
    recycle_bin::record_for(name, &mut read)
}

/// The original names of the Recycle Bin's `$R…` rows of a recursive listing,
/// from the `$I…` rows beside them (bounded to the Recycle Bin: nothing is
/// mounted or read when the listing has none).
fn add_recycle_names(
    state: &AppState,
    source_id: SourceId,
    files: &[file_refs::ListedFile],
    entries: &mut [FsEntryDto],
) {
    let in_bin = |f: &file_refs::ListedFile| {
        !f.is_dir && !f.is_virtual && recycle_bin::is_recycle_path(&f.path)
    };
    if !files.iter().any(in_bin) {
        return;
    }
    let Ok(fs) = mount_volume(state, source_id) else {
        return;
    };
    // The Recycle Bin's rows by lower-case path -> address; each folder's
    // `INFO2` is read once.
    let index: std::collections::HashMap<String, &str> = files
        .iter()
        .filter(|f| in_bin(f))
        .map(|f| (f.path.to_lowercase(), f.address.as_str()))
        .collect();
    let mut info2: std::collections::HashMap<&str, Option<Vec<u8>>> = Default::default();
    for (f, e) in files.iter().zip(entries.iter_mut()) {
        let Some((dir, name)) = f.path.rsplit_once('/').filter(|_| in_bin(f)) else {
            continue;
        };
        let mut read = |wanted: &str| -> Option<Vec<u8>> {
            let path = format!("{dir}/{wanted}");
            let is_info2 = wanted == "INFO2";
            if is_info2 {
                if let Some(known) = info2.get(dir) {
                    return known.clone();
                }
            }
            let bytes = (|| {
                let address = index.get(&path.to_lowercase())?;
                let source = fs.open_entry(&path, Some(address)).ok()?;
                let cap = if is_info2 {
                    recycle_bin::MAX_INFO2_LEN
                } else {
                    recycle_bin::MAX_I_LEN
                };
                source
                    .read_range(0..cap.min(source.len() as usize) as u64)
                    .ok()
            })();
            if is_info2 {
                info2.insert(dir, bytes.clone());
            }
            bytes
        };
        if let Some(r) = recycle_bin::record_for(name, &mut read) {
            e.original_name = Some(r.original_name().to_string());
        }
    }
}

/// The recursive view ("explorer récursivement"): every file and folder
/// below `path` at any depth, from the case's file table (the inventory's,
/// archive contents included in the case among them) -- never a walk of the
/// volume. Overlaid with stored types, digests and hash matches like a
/// listing. Compact on purpose: a whole real volume is 320 000 rows,
/// 143 MB as `FsEntryDto` objects -- so rows are arrays, and
/// their folder paths, types, attribute sets and hash-match sets are each
/// sent once and referenced by index.
#[tauri::command]
pub async fn list_filesystem_recursive(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    exclude_embedded: Option<bool>,
    files_only: Option<bool>,
) -> Result<RecursiveListingDto, String> {
    let exclude_embedded = exclude_embedded.unwrap_or(false);
    let files_only = files_only.unwrap_or(false);
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let row_id = owned_state
            .get_source_case_row_id(source_id)
            .map_err(|e| e.to_string())?;
        if row_id <= 0 {
            return Err("source not recorded in the case".to_string());
        }
        let (files, complete) = owned_state
            .with_case(|case| {
                let conn = case.connection();
                Ok::<_, forensics_core::case::CaseError>((
                    // The case's bucket of orphans, by its address.
                    if file_refs::orphans_bucket(conn, row_id)?
                        .is_some_and(|(_, bucket)| at_or_below(&path, &bucket))
                    {
                        file_refs::list_orphans_under(conn, row_id, &path, files_only)?
                    } else {
                        file_refs::list_files_under(
                            conn,
                            row_id,
                            &path,
                            exclude_embedded,
                            files_only,
                        )?
                    },
                    file_refs::inventory_finished(conn, row_id)?,
                ))
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let mut entries: Vec<FsEntryDto> = files.iter().map(FsEntryDto::from).collect();
        overlay_stored_file_types(&owned_state, source_id, &mut entries);
        let (hash1, hash2) = get_settings(app.clone()).unwrap_or_default().hash_columns();
        overlay_stored_hashes(
            &owned_state,
            source_id,
            &hash1,
            hash2.as_deref(),
            &mut entries,
        );
        overlay_hash_matches(&owned_state, source_id, &mut entries);
        add_recycle_names(&owned_state, source_id, &files, &mut entries);
        Ok(RecursiveListingDto::new(complete, &files, entries))
    })
    .await
    .map_err(|e| e.to_string())?
}

impl From<&file_refs::ListedFile> for FsEntryDto {
    fn from(f: &file_refs::ListedFile) -> Self {
        let size = f
            .size_bytes
            .and_then(|s| u64::try_from(s).ok())
            .unwrap_or(0);
        Self {
            name: f.name.clone(),
            is_dir: f.is_dir,
            logical_size: size,
            physical_size: 0,
            created: f.created.clone(),
            modified: f.modified.clone(),
            accessed: f.accessed.clone(),
            attributes: Vec::new(),
            node_id: f
                .fs_node_id
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(0),
            clusters_used: 0,
            deleted: f.is_deleted,
            recovery_status: None,
            virtual_file: f.is_virtual,
            address: f.address.clone(),
            children: None,
            time_basis: match f.time_basis.as_deref() {
                Some("local") => Some(forensics_core::filesystem::TimeBasis::Local),
                Some("utc") => Some(forensics_core::filesystem::TimeBasis::Utc),
                _ => None,
            },
            file_type: (!f.is_dir).then(|| {
                let attributes = f.attributes.as_deref().unwrap_or("");
                let attributes: Vec<&str> = attributes.split(", ").collect();
                FileTypeDto::from(if forensics_core::typeid::is_symlink(&attributes) {
                    forensics_core::typeid::symlink_type()
                } else {
                    forensics_core::typeid::type_from_name(&f.name)
                })
            }),
            hash1: None,
            hash2: None,
            hash_sets: Vec::new(),
            hash_categories: Vec::new(),
            original_name: None,
        }
    }
}

/// [`list_filesystem_recursive`]'s answer. `rows` are arrays:
/// `[name, dir, flags, size, created, modified, accessed, address, nodeId,
/// type, attrs, hash1, hash2, matches]` -- `name` and the dates index
/// `strings` (a system volume's 720 000 rows share 86 000 names and one
/// date), `dir` indexes `dirs`, each `[parent, name]` (`0` is the root,
/// its own parent) rather than a full path (327 000 folders of 110
/// characters on average), `type` `types` (`null` for a folder), `attrs`
/// `attributeSets` (`null`: not known, inventoried before v20), `matches`
/// `matchSets` (`null`: none); `flags` = 1 folder, 2 deleted, 4 virtual,
/// 8 local-time dates, 16 UTC dates (neither: the volume's basis); the last
/// element is the Recycle Bin's original name (`strings` index).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecursiveListingDto {
    /// The volume's inventory ran to its end (otherwise rows are missing).
    pub complete: bool,
    pub strings: Vec<String>,
    pub dirs: Vec<(u32, String)>,
    pub types: Vec<FileTypeDto>,
    pub attribute_sets: Vec<String>,
    /// `(hash sets, their categories)`, as on `FsEntryDto`.
    pub match_sets: Vec<(Vec<String>, Vec<String>)>,
    pub rows: Vec<RecursiveRowDto>,
}

#[derive(Debug, Serialize)]
pub struct RecursiveRowDto(
    u32,
    u32,
    u8,
    u64,
    Option<u32>,
    Option<u32>,
    Option<u32>,
    String,
    u64,
    Option<u32>,
    Option<u32>,
    Option<String>,
    Option<String>,
    Option<u32>,
    Option<u32>,
);

impl RecursiveListingDto {
    fn new(complete: bool, files: &[file_refs::ListedFile], entries: Vec<FsEntryDto>) -> Self {
        use std::collections::HashMap;
        fn intern<K: std::hash::Hash + Eq + Clone, V>(
            map: &mut HashMap<K, u32>,
            list: &mut Vec<V>,
            key: K,
            value: impl FnOnce() -> V,
        ) -> u32 {
            *map.entry(key).or_insert_with(|| {
                list.push(value());
                (list.len() - 1) as u32
            })
        }
        /// `path`'s index in `dirs`, its ancestors added first.
        fn dir_index(
            map: &mut HashMap<String, u32>,
            dirs: &mut Vec<(u32, String)>,
            path: &str,
        ) -> u32 {
            if let Some(&i) = map.get(path) {
                return i;
            }
            let (parent, name) = match path.rfind('/') {
                Some(0) => ("/", &path[1..]),
                Some(i) => (&path[..i], &path[i + 1..]),
                None => ("/", path),
            };
            let parent = dir_index(map, dirs, parent);
            dirs.push((parent, name.to_string()));
            let i = (dirs.len() - 1) as u32;
            map.insert(path.to_string(), i);
            i
        }
        let mut out = Self {
            complete,
            strings: Vec::new(),
            dirs: vec![(0, String::new())],
            types: Vec::new(),
            attribute_sets: Vec::new(),
            match_sets: Vec::new(),
            rows: Vec::with_capacity(entries.len()),
        };
        let mut dirs = HashMap::from([("/".to_string(), 0)]);
        let (mut strings, mut types, mut attrs, mut matches) = (
            HashMap::<String, u32>::new(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
        );
        let mut string = |s: String, pool: &mut Vec<String>| -> u32 {
            if let Some(&i) = strings.get(&s) {
                return i;
            }
            pool.push(s.clone());
            let i = (pool.len() - 1) as u32;
            strings.insert(s, i);
            i
        };
        for (f, e) in files.iter().zip(entries) {
            let parent = match f.path.rfind('/') {
                Some(0) | None => "/",
                Some(i) => &f.path[..i],
            };
            let dir = dir_index(&mut dirs, &mut out.dirs, parent);
            let ty = e.file_type.map(|t| {
                let key = (t.label.clone(), t.category.clone(), t.status);
                intern(&mut types, &mut out.types, key, || t)
            });
            let attr = f
                .attributes
                .as_ref()
                .map(|a| intern(&mut attrs, &mut out.attribute_sets, a.clone(), || a.clone()));
            let matched = (!e.hash_sets.is_empty()).then(|| {
                let key = (e.hash_sets, e.hash_categories);
                intern(&mut matches, &mut out.match_sets, key.clone(), || key)
            });
            let basis = match e.time_basis {
                Some(forensics_core::filesystem::TimeBasis::Local) => 8,
                Some(forensics_core::filesystem::TimeBasis::Utc) => 16,
                None => 0,
            };
            let flags = u8::from(e.is_dir)
                | u8::from(e.deleted) << 1
                | u8::from(e.virtual_file) << 2
                | basis;
            let pool = &mut out.strings;
            out.rows.push(RecursiveRowDto(
                string(e.name, pool),
                dir,
                flags,
                e.logical_size,
                e.created.map(|d| string(d, pool)),
                e.modified.map(|d| string(d, pool)),
                e.accessed.map(|d| string(d, pool)),
                e.address,
                e.node_id,
                ty,
                attr,
                e.hash1,
                e.hash2,
                matched,
                e.original_name.map(|n| string(n, pool)),
            ));
        }
        out
    }
}

/// `list` as rows, with each entry's own metadata kept back in
/// `AppState::listing_meta` rather than sent along (see `FsEntryDto`).
fn set_aside_metadata(
    state: &AppState,
    source_id: SourceId,
    path: &str,
    list: Vec<DirEntry>,
) -> Vec<FsEntryDto> {
    let mut meta = std::collections::HashMap::new();
    let rows = list
        .into_iter()
        .map(|mut e| {
            if !e.filesystem_metadata.is_empty() || !e.extended_attributes.is_empty() {
                meta.insert(
                    e.address.clone(),
                    EntryMeta {
                        filesystem: std::mem::take(&mut e.filesystem_metadata),
                        xattrs: std::mem::take(&mut e.extended_attributes),
                    },
                );
            }
            FsEntryDto::from(e)
        })
        .collect();
    state.cache_listing_meta(source_id, path, meta);
    rows
}

/// Makes `[orphans]`' backing scan (`FileSystem::scan_unreachable`)
/// available before `read_dir` needs it:
/// - **from the on-disk scan cache** when there's a valid one (seconds) --
///   the preload `start_volume_inventory` starts on a volume's first
///   display may not have finished yet, and `read_dir` would otherwise
///   rescan the whole MFT in the meantime (minutes on a large real volume)
///   and then drop the preload's result;
/// - **otherwise by scanning**, reporting `orphans://progress` as it goes
///   (the browser and the tree show it instead of a bare "loading"), and
///   storing the result on disk for next time -- the same cache the
///   inventory's own scan fills.
///
/// Best effort: any failure here just leaves `read_dir` to do what it
/// always did.
fn warm_orphans_cache(app: &AppHandle, state: &AppState, source_id: SourceId, fs: &dyn FileSystem) {
    let store = state
        .get_source_case_row_id(source_id)
        .ok()
        .filter(|&row_id| row_id > 0)
        .zip(state.with_case(|case| case.path().to_path_buf()).ok())
        .and_then(|(row_id, case_path)| disk_scan_store(state, source_id, row_id, &case_path, fs));
    if let Some(entries) = store.as_ref().and_then(|s| s.load()) {
        fs.preload_unreachable(entries);
        return;
    }
    let mut found = Vec::new();
    fs.scan_unreachable_with_progress(
        &mut |u| {
            found.push(u);
            true
        },
        &mut |done, total| {
            let _ = app.emit(
                "orphans://progress",
                OrphansProgressPayload {
                    source_id,
                    done,
                    total,
                },
            );
        },
    );
    if let Some(store) = &store {
        store.store(&found);
    }
}

/// Adds `deleted` to a directory's live `list`. One whose name a live entry
/// already has (the file was created again) is told apart by its record, as
/// siblings of the orphans folder are: two rows must never share a name.
fn merge_deleted_children(list: &mut Vec<DirEntry>, deleted: Vec<DirEntry>) {
    let live: std::collections::HashSet<String> =
        list.iter().map(|e| e.name.to_lowercase()).collect();
    for mut e in deleted {
        let suffix = format!(" (record {})", e.node_id);
        if live.contains(&e.name.to_lowercase()) && !e.name.ends_with(&suffix) {
            e.name.push_str(&suffix);
        }
        list.push(e);
    }
}

/// Makes the volume's whole scan ready (what `[orphans]` and the deleted
/// folders are listed from), under the busy mark a treatment checks
/// (`AppState::mark_orphans_busy`): done here when nothing else is doing it,
/// else waited for -- never a second scan of the volume. Nothing happens
/// when it is already there.
fn ensure_scanned(app: &AppHandle, state: &AppState, source_id: SourceId, fs: &dyn FileSystem) {
    if state.unreachable_cache(source_id).get().is_some() {
        return;
    }
    if state.mark_orphans_busy(source_id) {
        // Cleared on every way out, a panic included: a mark left behind
        // would make every later listing, and every treatment of the
        // volume, wait until restart.
        let _unmark = OrphansUnmark(app.clone(), state.clone(), source_id);
        warm_orphans_cache(app, state, source_id, fs);
    } else {
        // Another listing is warming it right now.
        while state.is_orphans_busy(source_id) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

/// `op` on the volume. A path its filesystem cannot resolve before the
/// volume's whole scan is done -- a deleted folder (its own index is empty),
/// or an entry of one, reached by path alone -- is tried once more when the
/// scan is there, rather than answering "no attribute of type FileName". A
/// row's address resolves without the scan, and a filesystem that does not
/// file its deleted entries through a scan (all but NTFS: `deleted_children`
/// answers at once) has nothing to wait for: no scan for an ordinary error.
fn after_scan_if_missing<T>(
    app: &AppHandle,
    state: &AppState,
    source_id: SourceId,
    fs: &dyn FileSystem,
    address: Option<&str>,
    op: impl Fn() -> Result<T, forensics_core::error::ForensicsError>,
) -> Result<T, String> {
    match op() {
        Ok(v) => Ok(v),
        Err(e)
            if address.is_none()
                && state.unreachable_cache(source_id).get().is_none()
                && fs.deleted_children("/").is_none() =>
        {
            ensure_scanned(app, state, source_id, fs);
            op().map_err(|_| e.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Clears the "scan running" mark of a source however the scan ends, and
/// says so (`orphans://ended`: the status bar stops showing it -- its
/// `orphans://progress` events said it was running).
struct OrphansUnmark(AppHandle, AppState, SourceId);

impl Drop for OrphansUnmark {
    fn drop(&mut self) {
        self.1.unmark_orphans_busy(self.2);
        let _ = self
            .0
            .emit("orphans://ended", OrphansReadyPayload { source_id: self.2 });
    }
}

/// The volume's whole scan, started without holding the listing up; when it
/// is done `orphans://ready` tells the window to ask its listings again.
/// Nothing happens when one is already running.
fn warm_in_background(app: &AppHandle, state: &AppState, source_id: SourceId) {
    if state.unreachable_cache(source_id).get().is_some() || !state.mark_orphans_busy(source_id) {
        return;
    }
    let (app, state) = (app.clone(), state.clone());
    std::thread::spawn(move || {
        {
            let _unmark = OrphansUnmark(app.clone(), state.clone(), source_id);
            if let Ok(fs) = mount_volume(&state, source_id) {
                warm_orphans_cache(&app, &state, source_id, fs.as_ref());
            }
        }
        let _ = app.emit("orphans://ready", OrphansReadyPayload { source_id });
    });
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirChildCountsDto {
    pub address: String,
    pub total: i64,
    pub subdirs: i64,
}

/// A file type of the catalog, for the browser's type filter.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTypeChoiceDto {
    pub category: String,
    pub label: String,
}

/// What the browser's list filters offer beyond the values of the folder
/// shown: the attributes relevant to the volume's file system (its own
/// declared ones, plus any its file table records -- forks, AppleDouble,
/// included archive contents), and every file type of the catalog.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterVocabularyDto {
    pub attributes: Vec<String>,
    pub file_types: Vec<FileTypeChoiceDto>,
}

#[tauri::command]
pub async fn get_filter_vocabulary(
    state: State<'_, AppState>,
    source_id: SourceId,
) -> Result<FilterVocabularyDto, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut attributes: Vec<String> = mount_volume(&owned_state, source_id)
            .map(|fs| fs.attribute_names().into_iter().map(String::from).collect())
            .unwrap_or_default();
        if let Ok(row_id) = owned_state.get_source_case_row_id(source_id) {
            if row_id > 0 {
                let recorded = owned_state
                    .with_case(|case| file_refs::distinct_attributes(case.connection(), row_id))
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                for a in recorded {
                    if !attributes.contains(&a) {
                        attributes.push(a);
                    }
                }
            }
        }
        let file_types = forensics_core::typeid::all_types()
            .into_iter()
            .map(|(category, label)| FileTypeChoiceDto { category, label })
            .collect();
        Ok(FilterVocabularyDto {
            attributes,
            file_types,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// How many entries each of `addresses` (folders of the volume open as
/// `source_id`) holds, and how many of those are subfolders -- from the
/// case's file table (`file_refs::dir_child_counts`), in one call for a
/// whole tree level, so the left-hand tree can draw a folder's [+] and gray
/// "(N)" without listing it through its filesystem. A folder missing from
/// the answer (volume not inventoried yet, transient preview source) is
/// left to the tree's own fallback.
#[tauri::command]
pub async fn get_dir_child_counts(
    state: State<'_, AppState>,
    source_id: SourceId,
    addresses: Vec<String>,
    include_deleted: bool,
) -> Result<Vec<DirChildCountsDto>, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let row_id = match owned_state.get_source_case_row_id(source_id) {
            Ok(id) if id > 0 => id,
            _ => return Ok(Vec::new()),
        };
        let refs: Vec<&str> = addresses.iter().map(String::as_str).collect();
        owned_state
            .with_case(|case| {
                file_refs::dir_child_counts(case.connection(), row_id, &refs, include_deleted)
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
            .map(|counts| {
                counts
                    .into_iter()
                    .map(|c| DirChildCountsDto {
                        address: c.address,
                        total: c.total,
                        subdirs: c.subdirs,
                    })
                    .collect()
            })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Upgrades each entry's extension-only [`FileTypeDto`] (already filled by
/// `From<DirEntry>`) with the identification treatment's own persisted
/// result, when there is one -- looked up for this listing's own files
/// only (`file_types::types_for_addresses`), never the whole volume. A
/// transient preview source (`row_id <= 0`, never case-tracked) or any
/// lookup failure just leaves the extension-only guesses as they are, same
/// tolerance as `SourceHashes`/usage-period reads elsewhere.
/// Overlays the stored digests of `hash1`/`hash2` (the configured
/// algorithms) onto a listing's files -- one batched query, cost
/// proportional to the listing (`file_hashes::hashes_for_addresses`).
fn overlay_stored_hashes(
    state: &AppState,
    source_id: SourceId,
    hash1: &str,
    hash2: Option<&str>,
    entries: &mut [FsEntryDto],
) {
    let Ok(row_id) = state.get_source_case_row_id(source_id) else {
        return;
    };
    if row_id <= 0 {
        return;
    }
    let addresses: Vec<&str> = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.address.as_str())
        .collect();
    if addresses.is_empty() {
        return;
    }
    let algorithms: Vec<&str> = std::iter::once(hash1).chain(hash2).collect();
    let Ok(Ok(stored)) = state.with_case(|case| {
        file_hashes::hashes_for_addresses(case.connection(), row_id, &addresses, &algorithms)
    }) else {
        return;
    };
    // `get`, not `remove`: a hard link's names share one address (and one
    // file-table row), every one of them gets its digests.
    for entry in entries.iter_mut() {
        if let Some(digests) = stored.get(&entry.address) {
            entry.hash1 = digests.get(hash1).cloned();
            entry.hash2 = hash2.and_then(|h| digests.get(h).cloned());
        }
    }
}

/// The hash bases a listing's files were found in by the last comparison
/// (`case::hash_matches`), scoped to the listed addresses.
fn overlay_hash_matches(state: &AppState, source_id: SourceId, entries: &mut [FsEntryDto]) {
    let Ok(row_id) = state.get_source_case_row_id(source_id) else {
        return;
    };
    if row_id <= 0 {
        return;
    }
    let addresses: Vec<&str> = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.address.as_str())
        .collect();
    if addresses.is_empty() {
        return;
    }
    let Ok(Ok(matches)) = state.with_case(|case| {
        hash_matches::matches_for_addresses(case.connection(), row_id, &addresses)
    }) else {
        return;
    };
    for entry in entries.iter_mut() {
        if let Some(found) = matches.get(&entry.address) {
            entry.hash_sets = found.iter().map(|m| m.base_name.clone()).collect();
            entry.hash_categories = found.iter().map(|m| m.category.clone()).collect();
        }
    }
}

fn overlay_stored_file_types(state: &AppState, source_id: SourceId, entries: &mut [FsEntryDto]) {
    let Ok(row_id) = state.get_source_case_row_id(source_id) else {
        return;
    };
    if row_id <= 0 {
        return;
    }
    let addresses: Vec<&str> = entries
        .iter()
        // A link is one whatever was read of it before the volume said so.
        .filter(|e| e.file_type.is_some() && !e.attributes.iter().any(|a| a == "symlink"))
        .map(|e| e.address.as_str())
        .collect();
    if addresses.is_empty() {
        return;
    }
    let Ok(Ok(stored)) = state
        .with_case(|case| file_types::types_for_addresses(case.connection(), row_id, &addresses))
    else {
        return;
    };
    for entry in entries.iter_mut() {
        // `get`: every name of a hard link (see `overlay_stored_hashes`).
        if let Some(row) = stored.get(&entry.address) {
            entry.file_type = Some(FileTypeDto::from(forensics_core::typeid::TypeInfo {
                label: row.label.clone(),
                category: row.category.clone(),
                status: row.status,
            }));
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryMetadataDto {
    /// `DirEntry::filesystem_metadata` of the entry's own listing row.
    pub filesystem_metadata: Vec<MetadataFieldDto>,
    /// `DirEntry::extended_attributes` of that same row.
    pub extended_attributes: Vec<MetadataFieldDto>,
    /// `FileSystem::extra_metadata` -- what only a per-file read gives.
    pub extra: Vec<MetadataFieldDto>,
}

/// Everything the "Métadonnées" tab shows for **one** selected entry: its
/// own row's metadata, set aside when its folder was listed (`set_aside_
/// metadata`; relisting the folder if that listing has since been dropped),
/// plus `FileSystem::extra_metadata` -- paid for once, for the one file
/// actually being looked at, never per row of a directory listing.
#[tauri::command]
pub async fn get_filesystem_entry_metadata(
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    address: Option<String>,
) -> Result<EntryMetadataDto, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fs = mount_volume(&owned_state, source_id)?;
        let row = address.as_deref().and_then(|a| {
            owned_state.find_entry_meta(source_id, a).or_else(|| {
                let parent = canonical_parent(&path);
                let list = fs.read_dir(&parent).ok()?;
                set_aside_metadata(&owned_state, source_id, &parent, list);
                owned_state.find_entry_meta(source_id, a)
            })
        });
        let mut row = row.unwrap_or_default();
        add_thumbnail_origins(&owned_state, &mut row.filesystem);
        let parent = canonical_parent(&path);
        if recycle_bin::is_recycle_path(&parent) {
            let name = path.rsplit('/').next().unwrap_or_default();
            if let Ok(list) = fs.read_dir(&parent) {
                let index: Vec<(String, String)> = list
                    .iter()
                    .map(|e| (e.name.clone(), e.address.clone()))
                    .collect();
                if let Some(r) = recycle_record(fs.as_ref(), &parent, name, &index, &mut None) {
                    row.filesystem.push(MetadataField::new(
                        "Original path (Recycle Bin)",
                        r.original_path.clone(),
                    ));
                    row.filesystem.push(MetadataField::new(
                        "Original size (Recycle Bin)",
                        format!("{} bytes", r.size),
                    ));
                    if let Some(d) = r.deleted {
                        row.filesystem
                            .push(MetadataField::timestamp("Deleted on (Recycle Bin)", d));
                    }
                }
            }
        }
        let dto =
            |fields: Vec<MetadataField>| fields.into_iter().map(MetadataFieldDto::from).collect();
        Ok(EntryMetadataDto {
            filesystem_metadata: dto(row.filesystem),
            extended_attributes: dto(row.xattrs),
            extra: dto(fs
                .extra_metadata(&path, address.as_deref())
                .map_err(|e| e.to_string())?),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A thumbnail cache entry carries the id of the file it was made from: the
/// case's Windows Search indexes (read by "Inclure les fichiers incorporés")
/// say which file that was, with what they knew of it. Added to the entry's
/// own metadata, every index that knows the id.
fn add_thumbnail_origins(state: &AppState, fields: &mut Vec<MetadataField>) {
    let Some(id) = fields
        .iter()
        .find(|f| f.label == "Thumbnail cache id")
        .map(|f| f.value.clone())
    else {
        return;
    };
    let Ok(Ok(origins)) = state
        .with_case(|case| forensics_core::case::thumbnail_origins::lookup(case.connection(), &id))
    else {
        return;
    };
    fn text(out: &mut Vec<MetadataField>, label: &str, v: Option<String>) {
        if let Some(v) = v {
            out.push(MetadataField::new(label, v));
        }
    }
    for o in origins {
        text(
            fields,
            "Original file (Windows Search index)",
            o.path.clone().or(o.display_path.clone()),
        );
        if o.path.is_some() {
            text(
                fields,
                "Original file, as Explorer showed it",
                o.display_path.clone(),
            );
        }
        text(
            fields,
            "Original size (index)",
            o.size.map(|s| format!("{s} bytes")),
        );
        for (label, date) in [
            ("Original modified (index)", &o.modified),
            ("Original created (index)", &o.created),
            ("Original accessed (index)", &o.accessed),
        ] {
            if let Some(d) = date {
                fields.push(MetadataField::timestamp(label, d.clone()));
            }
        }
        text(fields, "Original owner (index)", o.owner.clone());
        text(fields, "Indexed on computer", o.computer.clone());
        text(fields, "Index file", Some(o.index_path.clone()));
    }
}

/// The folder whose listing shows the entry at `path` -- `.`/`..` resolved
/// first (such a row designates a real folder, whose own row is in *its*
/// parent's listing).
fn canonical_parent(path: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    for s in path.split('/').filter(|s| !s.is_empty()) {
        match s {
            "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    segs.pop();
    format!("/{}", segs.join("/"))
}

/// A directory's own entries (§9), interpreted straight from its raw bytes
/// rather than the curated `list_filesystem_dir` view: every record found
/// (`.`/`..`, a stray volume-label entry, a deleted one), and it works on a
/// **deleted** directory too (best-effort, §24) — the "open a directory
/// like a plain file, then interpret its raw bytes" companion to the "Aperçu"
/// tab's hex/text view.
#[tauri::command]
pub async fn read_filesystem_dir_raw(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    address: Option<String>,
) -> Result<Vec<FsEntryDto>, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fs = mount_volume(&owned_state, source_id)?;
        after_scan_if_missing(
            &app,
            &owned_state,
            source_id,
            fs.as_ref(),
            address.as_deref(),
            || fs.read_dir_raw(&path, address.as_deref()),
        )
        .map(|list| list.into_iter().map(FsEntryDto::from).collect())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageExtremumDto {
    pub path: String,
    pub timestamp: String,
    pub size_bytes: u64,
    pub is_dir: bool,
}

impl From<UsageExtremum> for UsageExtremumDto {
    fn from(e: UsageExtremum) -> Self {
        Self {
            path: e.path,
            timestamp: e.timestamp,
            size_bytes: e.size_bytes,
            is_dir: e.is_dir,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsagePeriodDto {
    pub oldest_created: Option<UsageExtremumDto>,
    pub newest_modified: Option<UsageExtremumDto>,
    pub far_future: Option<FarFutureDto>,
}

/// The entries dated far in the future that the period left out.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FarFutureDto {
    pub count: u64,
    pub latest: UsageExtremumDto,
}

impl From<UsagePeriod> for UsagePeriodDto {
    fn from(p: UsagePeriod) -> Self {
        Self {
            oldest_created: p.oldest_created.map(UsageExtremumDto::from),
            newest_modified: p.newest_modified.map(UsageExtremumDto::from),
            far_future: p.far_future.map(|f| FarFutureDto {
                count: f.count,
                latest: f.latest.into(),
            }),
        }
    }
}

/// A usage period with where it came from: `origin` is `inventory` (found
/// by the volume inventory's own walk) or `scan` (the explicit button);
/// `computed_on` an RFC 3339 UTC instant.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredUsagePeriodDto {
    pub period: UsagePeriodDto,
    pub origin: String,
    pub computed_on: String,
}

impl From<StoredUsagePeriod> for StoredUsagePeriodDto {
    fn from(s: StoredUsagePeriod) -> Self {
        Self {
            period: s.period.into(),
            origin: s.origin,
            computed_on: s.computed_on,
        }
    }
}

/// The usage period already computed (and persisted) for the case source
/// `source_row_id` -- by its inventory or by an earlier scan -- so
/// "Propriétés" shows it without walking the volume again.
#[tauri::command(async)]
pub fn get_fs_usage_period(
    state: State<'_, AppState>,
    source_row_id: i64,
) -> Result<Option<StoredUsagePeriodDto>, String> {
    state
        .with_case(|case| usage_periods::load_usage_period(case.connection(), source_row_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|stored| stored.map(StoredUsagePeriodDto::from))
}

/// Full recursive walk of the volume (§8 "Propriétés FS", points 5a/5b/5c)
/// to find the oldest-created and newest-modified entry anywhere in the
/// tree -- generic over any mounted filesystem (`scan_usage_period`'s own
/// doc comment). Deliberately a separate, explicitly-triggered command
/// rather than folded into `get_filesystem_info`: unlike that one (BPB
/// geometry only), this one's cost scales with how much is actually on the
/// volume.
#[tauri::command]
pub async fn scan_fs_usage_period(
    state: State<'_, AppState>,
    source_id: SourceId,
) -> Result<StoredUsagePeriodDto, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fs = mount_volume(&owned_state, source_id)?;
        let period = scan_usage_period(fs.as_ref());
        // Persisted for a source the case tracks (superseding the previous
        // computation); a transient preview has no row to attach to.
        let stored_at = owned_state
            .get_source_case_row_id(source_id)
            .ok()
            .filter(|&row_id| row_id > 0)
            .and_then(|row_id| {
                owned_state
                    .with_case_retrying(|case| {
                        usage_periods::store_usage_period(
                            case.connection(),
                            row_id,
                            &period,
                            usage_periods::ORIGIN_SCAN,
                        )
                    })
                    .ok()
            });
        Ok(StoredUsagePeriodDto {
            period: period.into(),
            origin: usage_periods::ORIGIN_SCAN.to_string(),
            computed_on: stored_at.unwrap_or_else(forensics_core::dates::now),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Opens the file **or directory** at `path` inside the filesystem on
/// `source_id` as a new runtime source (its bytes reassembled from its own
/// cluster/block run-list — for a directory, its own raw entry table) and
/// returns its `SourceInfo`. Transient: `sourceRowId = -1` (not tracked in
/// the case DB in this first slice).
#[tauri::command]
pub async fn open_filesystem_file(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    address: Option<String>,
) -> Result<SourceInfo, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fs = mount_volume(&owned_state, source_id)?;
        let file = after_scan_if_missing(
            &app,
            &owned_state,
            source_id,
            fs.as_ref(),
            address.as_deref(),
            || fs.open_entry(&path, address.as_deref()),
        )?;
        let new_id = owned_state.insert_source(file);
        let src = owned_state.get_source(new_id).map_err(|e| e.to_string())?;
        Ok(to_source_info(new_id, src.as_ref(), -1, -1, None))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Bytes `start..start + len` of the file at `path`/`address` on `source_id`
/// (the whole file when not given), as a new runtime source -- with its
/// `encoding` (gzip, deflate, Brotli, zstd) undone: a cached response's body stored as the
/// browser received it, inside one of its block files or in a file of its
/// own. Transient, like `open_filesystem_file`.
#[tauri::command]
pub async fn open_filesystem_slice(
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    address: Option<String>,
    start: Option<u64>,
    len: Option<u64>,
    encoding: Option<String>,
) -> Result<SourceInfo, String> {
    /// A body decoded in memory at most.
    const MAX_DECODED: u64 = 512 << 20;
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fs = mount_volume(&owned_state, source_id)?;
        let file: Arc<dyn forensics_core::datasource::DataSource> = Arc::from(
            fs.open_entry(&path, address.as_deref())
                .map_err(|e| e.to_string())?,
        );
        let start = start.unwrap_or(0).min(file.len());
        let len = len.unwrap_or(file.len() - start).min(file.len() - start);
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let encoding = encoding.filter(|e| {
            let e = e.trim();
            !e.is_empty() && !e.eq_ignore_ascii_case("identity")
        });
        let shown: Box<dyn forensics_core::datasource::DataSource> = match encoding {
            None => Box::new(
                forensics_core::datasource::partition_view::PartitionViewSource::new(
                    file, start, len, name,
                ),
            ),
            Some(enc) => {
                if len > MAX_DECODED {
                    return Err(format!("{len} bytes compressed: too big to decode here"));
                }
                let bytes = file
                    .read_range(start..start + len)
                    .map_err(|e| e.to_string())?;
                let plain =
                    forensics_core::http_cache::decoded_body(bytes, Some(&enc), MAX_DECODED)
                        .ok_or_else(|| format!("compressed with {enc}: not decoded"))?;
                Box::new(forensics_core::datasource::memory::BytesSource::new(plain))
            }
        };
        let new_id = owned_state.insert_source(shown);
        let src = owned_state.get_source(new_id).map_err(|e| e.to_string())?;
        Ok(to_source_info(new_id, src.as_ref(), -1, -1, None))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// One stored stream of a file (`forensics_core::filesystem::RawStream`),
/// opened as a transient source the hex viewer can read.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawStreamDto {
    pub label: String,
    pub source: SourceInfo,
}

/// The file's data **as stored** ("Données brutes"), each stream opened as
/// a transient source (`sourceRowId = -1`, like a previewed file -- the
/// caller closes them). **Empty when the file is stored as it reads** (every
/// ordinary file and folder): nothing is opened to say so.
#[tauri::command]
pub async fn open_filesystem_raw_streams(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    path: String,
    address: Option<String>,
) -> Result<Vec<RawStreamDto>, String> {
    let owned_state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fs = mount_volume(&owned_state, source_id)?;
        let streams = after_scan_if_missing(
            &app,
            &owned_state,
            source_id,
            fs.as_ref(),
            address.as_deref(),
            || fs.raw_streams(&path, address.as_deref()),
        )?;
        streams
            .into_iter()
            .map(|s| {
                let id = owned_state.insert_source(Box::new(SharedSource(s.source)));
                let src = owned_state.get_source(id).map_err(|e| e.to_string())?;
                Ok(RawStreamDto {
                    label: s.label,
                    source: to_source_info(id, src.as_ref(), -1, -1, None),
                })
            })
            .collect()
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Where a running inventory writes: the case it started in, one directory
/// per short `with_case_retrying` step -- the case lock is released between
/// directories, so saving, tagging or browsing never waits on a whole
/// volume. Every step first checks, under that same lock, that its case is
/// still the open one: a case switch mid-inventory stops it instead of
/// writing into the new case.
struct CaseSink {
    state: AppState,
    case_path: PathBuf,
    source_row_id: i64,
}

impl CaseSink {
    fn write<T>(
        &self,
        f: impl Fn(&forensics_core::case::Case) -> Result<T, forensics_core::case::CaseError>,
    ) -> Result<T, String> {
        self.state
            .with_case_retrying(|case| {
                if case.path() == self.case_path {
                    f(case).map(Some)
                } else {
                    Ok(None)
                }
            })
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "the case was switched during the inventory".to_string())
    }
}

impl InventorySink for CaseSink {
    fn write_dir(&mut self, parent: Option<i64>, files: &[NewFile]) -> Result<Vec<i64>, String> {
        self.write(|case| {
            file_refs::upsert_files(case.connection(), self.source_row_id, parent, files)
        })
    }
}

/// Emitted at most every this many rows -- a volume can hold millions.
const INVENTORY_PROGRESS_EVERY: u64 = 200;

/// Inventories the volume open as `source_id` into the case's file table
/// (§9) in the background, unless that's already done (`None`), or joins
/// the run already in flight for it (its job id). `force` reruns it even if
/// already finished -- "Recharger" in the source tree's context menu, the
/// way to pick up a newer inventory pass (e.g. NTFS deleted/orphan recovery,
/// added after some cases were already inventoried) without recreating the
/// case: every write is an upsert, so existing tags/notes on unchanged
/// entries are untouched. Progress and completion arrive as
/// `inventory://progress` / `inventory://done`, keyed by the volume's case
/// row; `cancel_job` stops it. Idempotent end to end: an interrupted run
/// just starts over on the next call, every write being an upsert.
// `async`: it reads the case, whose lock a treatment may hold -- never on
// the window's thread.
#[tauri::command(async)]
pub fn start_volume_inventory(
    app: AppHandle,
    state: State<'_, AppState>,
    source_id: SourceId,
    force: bool,
) -> Result<Option<JobId>, String> {
    let row_id = state
        .get_source_case_row_id(source_id)
        .map_err(|e| e.to_string())?;
    let (case_path, finished) = state
        .with_case(|case| {
            (
                case.path().to_path_buf(),
                file_refs::inventory_finished(case.connection(), row_id),
            )
        })
        .map_err(|e| e.to_string())?;
    if !force && finished.map_err(|e| e.to_string())? {
        // Already inventoried: nothing to run, but prime the in-memory
        // `[orphans]` index from the on-disk scan cache so browsing it
        // this session doesn't rescan the volume. Once per volume per
        // session -- `VolumeView` only asks on a volume's first display.
        // Mounting can be genuinely slow (an APFS volume whose live root
        // needs several checkpoint retries, §8) -- fire-and-forget in its
        // own thread rather than making the caller wait on a pure cache-
        // priming optimization it doesn't otherwise need (caught live,
        // 2026-09-27: this used to run inline and made "Recharger" -- and
        // every other command sharing Tauri's sync-command pool -- stall
        // for as long as the mount took).
        let owned_state = (*state).clone();
        let app = app.clone();
        std::thread::spawn(move || {
            if let Ok(fs) = mount_volume(&owned_state, source_id) {
                if let Some(store) =
                    disk_scan_store(&owned_state, source_id, row_id, &case_path, fs.as_ref())
                {
                    if let Some(entries) = store.load() {
                        fs.preload_unreachable(entries);
                    }
                }
            }
            // A case inventoried before backups were looked for.
            record_phone_backups(&app, &owned_state, source_id, row_id);
        });
        return Ok(None);
    }
    if force {
        // A stale [orphans] listing would otherwise survive a rescan
        // that just found more (or fewer) deleted/orphaned entries.
        state.clear_unreachable_cache(source_id);
    }
    let (job_id, cancel) = match state.begin_inventory(row_id) {
        Ok(started) => started,
        Err(running) => return Ok(Some(running)),
    };

    let owned_state = (*state).clone();
    std::thread::spawn(move || {
        // A panic inside the walk (a filesystem module hitting a structural
        // anomaly it doesn't handle, §22) must not skip the three cleanup
        // steps below: without them the job stays registered as running
        // forever -- `begin_inventory` then refuses every later attempt for
        // this volume -- and no `inventory://done` is ever emitted, leaving
        // the UI waiting on a job that is already dead. Caught here and
        // reported as an ordinary inventory error instead.
        //
        // The mount itself (`mount_volume`, potentially slow -- see the
        // fast-path branch's own comment above) now happens *inside* this
        // spawned thread rather than before it: `start_volume_inventory`
        // returns its job id the moment the job is registered, never
        // blocking Tauri's synchronous-command dispatch on a slow mount. A
        // mount failure is reported through the exact same `inventory://
        // done` error path as a failure partway through the walk.
        let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let fs = match run_cancellable(&cancel, {
                let owned_state = owned_state.clone();
                move || mount_volume(&owned_state, source_id)
            }) {
                None => {
                    return Ok(forensics_core::inventory::InventoryOutcome {
                        found: 0,
                        cancelled: true,
                        usage_period: None,
                    })
                }
                Some(result) => result.map_err(|e| (0u64, e))?,
            };
            let scan_store =
                disk_scan_store(&owned_state, source_id, row_id, &case_path, fs.as_ref());
            if force {
                // "Recharger" means rescan: never answer it from the cache.
                if let Some(store) = &scan_store {
                    store.clear();
                }
            }
            run_inventory(
                &app,
                &owned_state,
                &InventoryTarget {
                    job_id,
                    row_id,
                    case_path: &case_path,
                },
                fs,
                scan_store.as_ref(),
                &cancel,
            )
        })) {
            Ok(outcome) => outcome,
            Err(_) => Err((
                0,
                "the inventory stopped unexpectedly while reading this volume".to_string(),
            )),
        };
        let (found, cancelled, error) = match outcome {
            Ok(o) => (o.found, o.cancelled, None),
            Err((found, e)) => (found, false, Some(e)),
        };
        crate::journal::volume_inventoried(
            &owned_state,
            row_id,
            found,
            cancelled,
            error.as_deref(),
        );
        let normal_end = !cancelled && error.is_none();
        if normal_end {
            record_phone_backups(&app, &owned_state, source_id, row_id);
        }
        owned_state.end_inventory(row_id);
        crate::commands::timeline_commands::only_saves(&owned_state, job_id, &cancel);
        let _ = app.emit(
            "inventory://done",
            InventoryDonePayload {
                job_id,
                source_row_id: row_id,
                found,
                cancelled,
                error,
            },
        );
        // Saved while the job still holds the case (see `spawn_treatment`).
        if normal_end {
            crate::commands::case_commands::autosave(&app, &owned_state, "inventory");
            crate::commands::timeline_commands::refresh(&app, &owned_state);
        }
        crate::commands::timeline_commands::end_job(&owned_state, job_id);
    });
    Ok(Some(job_id))
}

/// Records the iPhone/iPad backups the inventory of `source_id` found as
/// children of the volume, and tells the interface. Nothing found, nothing
/// said; a failure is not the inventory's (the backup then stays a folder).
fn record_phone_backups(app: &AppHandle, state: &AppState, source_id: SourceId, row_id: i64) {
    use forensics_core::case::sources::{self, IosBackupChild};
    let Ok(host_id) = state.get_source_host(source_id) else {
        return;
    };
    let Ok(folders) =
        state.with_case(|case| file_refs::phone_backup_folders(case.connection(), row_id))
    else {
        return;
    };
    let Ok(folders) = folders else { return };
    if folders.is_empty() {
        return;
    }
    let Ok(fs) = mount_volume(state, source_id) else {
        return;
    };
    let names: Vec<String> = folders
        .iter()
        .map(|f| {
            forensics_core::filesystem::ios_backup::display_name(fs.as_ref(), f)
                .unwrap_or_else(|| f.rsplit('/').next().unwrap_or(f).to_string())
        })
        .collect();
    let children: Vec<IosBackupChild> = folders
        .iter()
        .zip(&names)
        .map(|(folder, display_name)| IosBackupChild {
            display_name,
            folder,
        })
        .collect();
    let recorded = state.with_case_retrying(|case| {
        let conn = case.connection();
        sources::record_ios_backup_children(conn, host_id, row_id, &children)?;
        Ok(sources::list_sources(conn)?
            .into_iter()
            .filter(|s| s.parent_id == Some(row_id) && s.backend_kind == "ios_backup")
            .map(crate::commands::case_commands::CaseSourceDto::from)
            .collect::<Vec<_>>())
    });
    if let Ok(sources) = recorded {
        let _ = app.emit(
            "phone-backups://found",
            PhoneBackupsPayload {
                source_row_id: row_id,
                sources,
            },
        );
    }
}

/// Which run, of which volume, into which case -- what `run_inventory` needs
/// to address its events and its writes.
struct InventoryTarget<'a> {
    job_id: JobId,
    row_id: i64,
    case_path: &'a Path,
}

fn run_inventory(
    app: &AppHandle,
    state: &AppState,
    target: &InventoryTarget,
    fs: Arc<dyn FileSystem>,
    scan_store: Option<&DiskScanStore>,
    cancel: &forensics_core::job::CancellationToken,
) -> Result<forensics_core::inventory::InventoryOutcome, (u64, String)> {
    let InventoryTarget {
        job_id,
        row_id,
        case_path,
    } = *target;
    let mut sink = CaseSink {
        state: state.clone(),
        case_path: case_path.to_path_buf(),
        source_row_id: row_id,
    };
    sink.write(|case| file_refs::start_inventory(case.connection(), row_id))
        .map_err(|e| (0, e))?;
    let mut last_reported = 0u64;
    let mut last_phase = None;
    let outcome = inventory_volume(
        fs.as_ref(),
        &mut sink,
        cancel,
        scan_store.map(|s| s as &dyn ScanStore),
        &mut |p| {
            // A phase change, or a scan/orphan step of known size reporting
            // (already paced by its producer), always goes out; the tree
            // walk reports per directory, so it is throttled by row count
            // even when it has an estimated total.
            let due = last_phase != Some(p.phase)
                || (p.total.is_some() && p.phase != InventoryPhase::Tree)
                || p.found - last_reported >= INVENTORY_PROGRESS_EVERY;
            if due {
                last_phase = Some(p.phase);
                last_reported = p.found;
                let _ = app.emit(
                    "inventory://progress",
                    InventoryProgressPayload {
                        job_id,
                        source_row_id: row_id,
                        step: p.step,
                        steps: p.steps,
                        phase: match p.phase {
                            InventoryPhase::Scan => "scan",
                            InventoryPhase::Tree => "tree",
                            InventoryPhase::Orphans => "orphans",
                        }
                        .to_string(),
                        found: p.found,
                        processed: p.processed,
                        total: p.total,
                    },
                );
            }
        },
    )
    .map_err(|e| (last_reported, e))?;
    if !outcome.cancelled {
        sink.write(|case| file_refs::finish_inventory(case.connection(), row_id, outcome.found))
            .map_err(|e| (outcome.found, e))?;
        // The walk already saw every entry: keep its usage period (the
        // explicit scan stays available to redo it).
        if let Some(period) = &outcome.usage_period {
            sink.write(|case| {
                usage_periods::store_usage_period(
                    case.connection(),
                    row_id,
                    period,
                    usage_periods::ORIGIN_INVENTORY,
                )
            })
            .map_err(|e| (outcome.found, e))?;
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use forensics_core::case::{hosts, sources, Case};

    use super::*;

    #[test]
    fn canonical_parent_resolves_dot_rows_to_the_listing_that_shows_them() {
        assert_eq!(canonical_parent("/a/b/file.txt"), "/a/b");
        assert_eq!(canonical_parent("/file.txt"), "/");
        // `.` designates /a/b itself, listed in /a; `..` designates /a, listed in /.
        assert_eq!(canonical_parent("/a/b/."), "/a");
        assert_eq!(canonical_parent("/a/b/.."), "/");
        assert_eq!(canonical_parent("/[orphans]/x"), "/[orphans]");
    }

    #[test]
    fn run_cancellable_returns_the_result_when_f_finishes_first() {
        let cancel = forensics_core::job::CancellationToken::new();
        assert_eq!(run_cancellable(&cancel, || 42), Some(42));
    }

    #[test]
    fn run_cancellable_returns_none_promptly_once_cancelled() {
        let cancel = forensics_core::job::CancellationToken::new();
        let cancel_after = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(CANCEL_POLL_INTERVAL / 2);
            cancel_after.cancel();
        });
        let started = std::time::Instant::now();
        // `f` itself never finishes within the test -- exactly the "mount
        // with no cancellation point of its own" shape this exists for.
        let result = run_cancellable(&cancel, || {
            std::thread::sleep(std::time::Duration::from_secs(30));
        });
        assert_eq!(result, None);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "took {:?} -- cancellation should be noticed within a couple of poll intervals",
            started.elapsed()
        );
    }

    /// A volume nothing reads mounts as the files carving found in it, from the
    /// moment its run is in the case -- and not before.
    #[test]
    fn a_carved_volume_mounts_as_its_carving_folder() {
        use forensics_core::carving::{self, Options};
        use forensics_core::datasource::memory::BytesSource;
        use forensics_core::filesystem::carved::CarvedFile;

        // Letters and digits (no header), then a PNG at a sector boundary.
        let png = {
            let img = image::RgbImage::from_fn(8, 8, |x, y| image::Rgb([x as u8, y as u8, 3]));
            let mut out = std::io::Cursor::new(Vec::new());
            img.write_to(&mut out, image::ImageFormat::Png).unwrap();
            out.into_inner()
        };
        let mut bytes = vec![b'a'; 1024];
        bytes.extend_from_slice(&png);
        bytes.resize(bytes.len().next_multiple_of(512) + 512, b'b');
        let state = AppState::new();
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "CARVE", &BTreeMap::new(), None).unwrap();
        let host = hosts::create_host(case.connection(), "PC").unwrap();
        let row = sources::add_source(
            case.connection(),
            &sources::NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "raw_image",
                ..Default::default()
            },
        )
        .unwrap();
        state.replace_current_case(case);
        let source = state.insert_source_arc(Arc::new(BytesSource::named(bytes, "disk".into())));
        state.set_source_case_meta(source, host, row, None);

        // Nothing there reads as a filesystem.
        assert!(mount_volume(&state, source).is_err());

        let raw = state.get_source(source).unwrap();
        let report = carving::scan(
            raw.as_ref(),
            0..raw.len(),
            &Options::default(),
            &forensics_core::job::CancellationToken::new(),
            &|_| {},
        )
        .unwrap();
        let files: Vec<CarvedFile> = report.items.iter().map(CarvedFile::from).collect();
        assert_eq!(files.len(), 1);
        state
            .with_case(|c| {
                forensics_core::case::carving::replace(c.connection(), row, &files, 0, false)
            })
            .unwrap()
            .unwrap();
        // The failed mount is remembered until the run drops it (`start_carving`).
        state.clear_unreachable_cache(source);

        let fs = mount_volume(&state, source).unwrap();
        assert_eq!(fs.info().unwrap().fs_type, "carving");
        let kinds = fs.read_dir("/[carving]").unwrap();
        assert_eq!(kinds[0].name, "png");
        let entry = &fs.read_dir("/[carving]/png").unwrap()[0];
        let opened = fs.open_entry("/x", Some(&entry.address)).unwrap();
        assert_eq!(opened.read_range(0..opened.len()).unwrap(), png);
    }

    /// An inventory bound to case A must never write into case B, even
    /// though its source row id may well exist there too.
    #[test]
    fn an_inventory_batch_is_refused_once_the_case_has_switched() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new();
        let source_in = |case: &Case| {
            let host = hosts::create_host(case.connection(), "PC").unwrap();
            sources::add_source(
                case.connection(),
                &sources::NewSource {
                    host_id: host,
                    display_name: "fat.img",
                    backend_kind: "raw_image",
                    origin_path: Some("/tmp/fat.img"),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let case_a = Case::create(dir.path(), "CASE-A", &BTreeMap::new(), None).unwrap();
        let row = source_in(&case_a);
        let mut sink = CaseSink {
            state: state.clone(),
            case_path: case_a.path().to_path_buf(),
            source_row_id: row,
        };
        state.replace_current_case(case_a);
        let file = NewFile {
            address: "fat:4200".into(),
            name: "A.TXT".into(),
            path: "/A.TXT".into(),
            ..Default::default()
        };
        assert!(sink.write_dir(None, std::slice::from_ref(&file)).is_ok());

        let case_b = Case::create(dir.path(), "CASE-B", &BTreeMap::new(), None).unwrap();
        assert_eq!(source_in(&case_b), row, "same row id in both cases");
        state.replace_current_case(case_b);
        assert!(sink.write_dir(None, std::slice::from_ref(&file)).is_err());
        let rows: i64 = state
            .with_case(|case| {
                case.connection()
                    .query_row("SELECT count(*) FROM file_ref", [], |r| r.get(0))
                    .unwrap()
            })
            .unwrap();
        assert_eq!(rows, 0);
    }

    /// `FORENSICS_RECURSIVE_PAYLOAD=<case.sqlite copy>|<source row>|<suffix>`:
    /// what the recursive view of the whole volume sends the interface -- rows,
    /// JSON size, time -- and whether the entries whose name ends with
    /// `suffix` are among them, with their folder.
    #[test]
    #[ignore]
    fn real_the_recursive_view_carries_every_row() {
        use forensics_core::case::{file_refs, Case};
        let Ok(spec) = std::env::var("FORENSICS_RECURSIVE_PAYLOAD") else {
            return;
        };
        let p: Vec<&str> = spec.split('|').collect();
        let case = Case::open(std::path::Path::new(p[0])).unwrap();
        let row: i64 = p[1].parse().unwrap();
        let suffix = p[2].to_lowercase();
        let started = std::time::Instant::now();
        let files = file_refs::list_files_under(case.connection(), row, "/", false, false).unwrap();
        // The orphans, a branch of their own: its folder (by its address) and
        // what it holds, none of it in the root's view.
        if let Some((id, bucket)) = file_refs::orphans_bucket(case.connection(), row).unwrap() {
            let orphans =
                file_refs::list_orphans_under(case.connection(), row, &bucket, false).unwrap();
            let in_root = files
                .iter()
                .filter(|f| f.path.starts_with(&format!("{bucket}/")))
                .count();
            println!(
                "orphans: {bucket} (row {id}), {} rows, {in_root} of them in the root's view",
                orphans.len()
            );
        }
        let in_table = files
            .iter()
            .filter(|f| f.name.to_lowercase().ends_with(&suffix))
            .count();
        println!("{} rows read in {:?}", files.len(), started.elapsed());
        let entries: Vec<FsEntryDto> = files.iter().map(FsEntryDto::from).collect();
        let dto = RecursiveListingDto::new(true, &files, entries);
        let json = serde_json::to_vec(&dto).unwrap();
        println!(
            "payload {} MB in {:?}: {} rows, {} names, {} folders",
            json.len() >> 20,
            started.elapsed(),
            dto.rows.len(),
            dto.strings.len(),
            dto.dirs.len()
        );
        if let Ok(out) = std::env::var("FORENSICS_RECURSIVE_DUMP") {
            std::fs::write(out, &json).unwrap();
        }
        // Read back as the interface does: the names by index.
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let strings = value["strings"].as_array().unwrap();
        let rows = value["rows"].as_array().unwrap();
        let found: Vec<&str> = rows
            .iter()
            .map(|r| strings[r[0].as_u64().unwrap() as usize].as_str().unwrap())
            .filter(|n| n.to_lowercase().ends_with(&suffix))
            .collect();
        println!(
            "'{suffix}': {in_table} in the table, {} in the payload, e.g. {:?}",
            found.len(),
            &found[..found.len().min(4)]
        );
        assert_eq!(found.len(), in_table);
    }
}
