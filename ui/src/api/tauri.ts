import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import { decodeRecursiveListing } from '../utils/fsRecursive'
import type { ExportFormat } from '../utils/exportList'
import type { PerceptualParams } from '../utils/perceptual'
import { open, save } from '@tauri-apps/plugin-dialog'

import type {
  BatteryChart,
  ClockDoubt,
  ArtifactPreview,
  ArtifactPreviewOpened,
  PhoneExtractionsDto,
  AcquireDonePayload,
  AcquisitionRequest,
  AddFileHashesReport,
  AddFolderResult,
  ApfsContainer,
  ApfsSnapshot,
  AppSettings,
  ArtifactFile,
  ArtifactRecording,
  Aff4VerifiedPayload,
  CaseCertificateDto,
  CaseSecretDto,
  CertificateImportDto,
  ExportedPasswordsDto,
  CaseStatus,
  ContentScope,
  CaseSourceSummary,
  CaseSummary,
  CaseRoom,
  CaseVersions,
  CompactedCase,
  CompactionProgress,
  CsvAnalysis,
  DeviceInfo,
  DeviceSubtreeEntry,
  DigestAlgorithm,
  DirChildCounts,
  EntryMetadata,
  FileEntryArg,
  FileMark,
  FilterVocabulary,
  FolderScanDonePayload,
  FolderScanProgressPayload,
  FsEntry,
  FsInfo,
  FsRawStream,
  HashDb,
  HashDbCategory,
  HashDbConversion,
  HashDbImportDonePayload,
  HashDbList,
  HashDonePayload,
  HashImportPlan,
  HostChoiceDto,
  HostSummary,
  MailFileStat,
  MailFolder,
  IndexCounts,
  TimelineChart,
  TimelineCount,
  TimelineDonePayload,
  TimelineElementDate,
  TimelineOdd,
  TimelineOddRow,
  TimelineSavedView,
  TimelineRow,
  TimelineEventKey,
  TimelinePage,
  TimelineProgressPayload,
  TimelineQuery,
  TimelineState,
  LoginsDecryption,
  OcrStatus,
  MailInfo,
  MailMessage,
  MailPage,
  MailProfile,
  MailQuery,
  MailRow,
  MailScope,
  MessengerChat,
  MessengerAccount,
  MessengerAppFiles,
  MessengerContact,
  MessengerCalls,
  MessengerMedia,
  MessengerMessageDetail,
  MessengerMember,
  MessengerPage,
  MessengerAvatar,
  MessengerAvatarRef,
  MessengerPicture,
  MessengerPresence,
  MessengerSummary,
  MailSource,
  InventoryDonePayload,
  PhoneBackupsPayload,
  InventoryProgressPayload,
  JournalEntry,
  LvmPv,
  OrphansProgressPayload,
  OrphansReadyPayload,
  PartitionScanDone,
  PartitionScanFound,
  CarvingDone,
  CarvingProgress,
  PartitionScanProgress,
  PartitionTable,
  ProgressPayload,
  RecordSubtreeResult,
  RecursiveListing,
  RelocationOutcome,
  OpenSource,
  RawHit,
  RawHitPage,
  MailAttachmentOpened,
  FolderOverlap,
  PgpDonePayload,
  PlayerInfo,
  PgpProgressPayload,
  RawSearch,
  RawSearchDonePayload,
  RawSearchProgressPayload,
  RawSearchRequest,
  SearchEncoding,
  TextMatch,
  TextSearch,
  TextSearchHit,
  TextSearchHitPage,
  SourceInfo,
  AddedVolumeFile,
  VolumeFileDetection,
  VolumeFileKind,
  SourceNote,
  SourceTags,
  StoredHash,
  StoredUsagePeriod,
  Tag,
  TaggedItem,
  TreatableSource,
  Thumbnail,
  ThumbnailRequest,
  TreatmentDone,
  TreatmentDonePayload,
  TreatmentPhasePayload,
  TreatmentProgressPayload,
  ViewerRendering,
  VmSnapshot,
  VssSnapshot,
  BrowserArtifactCount,
  WindowsArtifactDef,
  WindowsArtifactRow,
  WindowsArtifactPage,
  WindowsArtifactQuery,
  RegistryFindResult,
  RegistryKeyListing,
  RegistryValueDetail,
} from '../types/bindings'

// Tauri's #[tauri::command] macro accepts camelCase argument keys from JS
// and maps them onto the snake_case Rust parameter names automatically, so
// these wrappers can stay camelCase end to end.

// `multiple: false` narrows the plugin's return type to `string | null`
// (see `OpenDialogReturn` in its .d.ts) — no array case to unwrap.
export function pickFile(): Promise<string | null> {
  return open({ multiple: false, directory: false })
}

// The extractions of a Cellebrite `.ufd` or `.ufdx`: their ZIPs are added as sources.
export function ufedExtractions(path: string): Promise<PhoneExtractionsDto> {
  return invoke('ufed_extractions', { path })
}

export function graykeyExtractions(path: string): Promise<PhoneExtractionsDto> {
  return invoke('graykey_extractions', { path })
}

// `expectedRowId`: set when *reopening* a source already known as that
// case row -- the backend then never records anything, and refuses unless
// the open case really holds that row (a reopen racing a case switch must
// not land in the new case). `null` for a genuine add.
export function openFile(
  path: string,
  host: HostChoiceDto | null = null,
  expectedRowId: number | null = null,
): Promise<SourceInfo> {
  return invoke('open_file', { path, host, expectedRowId })
}

// "Ajouter une image disque…" (§5.3) -- a separate menu entry/command from
// openFile so a disk image's backend_kind (raw_image, later E01/...) is
// exactly what the user asked for, not a guess made from the file's
// extension.
export function openImage(
  path: string,
  host: HostChoiceDto | null = null,
  expectedRowId: number | null = null,
): Promise<SourceInfo> {
  return invoke('open_image', { path, host, expectedRowId })
}

// Opens a disk image's partition as its own addressable source (§5.3) — a
// byte-range view over the already-open parent image, never a privileged
// device open. `parentSourceId` is the parent's *runtime* sourceId (may
// change across reopens); the case row for this partition must already
// exist (see `recordPartitionChildren`).
export function openPartition(
  parentSourceId: number,
  offset: number,
  size: number,
  displayName: string,
): Promise<SourceInfo> {
  return invoke('open_partition', { parentSourceId, offset, size, displayName })
}

// Persists a disk image's partitions as children of its own case row, right
// after "Ajouter une image disque…" succeeds and `getPartitionTable` found
// some — the image counterpart of `recordDeviceSubtree`. Idempotent: a
// partition already recorded (same parent + offset) is returned as-is, not
// duplicated.
export function recordPartitionChildren(
  parentSourceId: number,
  children: {
    displayName: string
    offset: number
    size: number
    apfsVolumes?: {
      displayName: string
      uuid: string
      usedBytes: number
      snapshots?: { displayName: string; xid: string }[]
    }[]
    vssSnapshots?: { displayName: string; storeGuid: string; sizeBytes: number }[]
    lvChildren?: { displayName: string; lvUuid: string; sizeBytes: number }[]
  }[],
): Promise<CaseSourceSummary[]> {
  return invoke('record_partition_children', { parentSourceId, children })
}

// Persists LVM logical volumes directly under an image/device's own case
// row — the physical-volume-with-no-partition-table case (the common real
// LVM deployment), where there's no partition row to nest them under. A
// physical volume typed `Linux LVM` *inside* a real partition instead goes
// through `recordPartitionChildren`'s own `lvChildren`.
export function recordLvmChildren(
  parentSourceId: number,
  lvs: { displayName: string; lvUuid: string; sizeBytes: number }[],
): Promise<CaseSourceSummary[]> {
  return invoke('record_lvm_children', { parentSourceId, lvs })
}

// The other states of a virtual machine disk (§5.4 snapshots): earlier and
// later disks of its snapshot chain, QCOW2's internal snapshots.
export function getFilterVocabulary(sourceId: number): Promise<FilterVocabulary> {
  return invoke('get_filter_vocabulary', { sourceId })
}

export function listVmSnapshots(sourceId: number): Promise<VmSnapshot[]> {
  return invoke('list_vm_snapshots', { sourceId })
}

export function recordVmSnapshotChildren(
  parentSourceId: number,
  snapshots: { displayName: string; key: string; sizeBytes: number }[],
): Promise<CaseSourceSummary[]> {
  return invoke('record_vm_snapshot_children', { parentSourceId, snapshots })
}

export function openVmSnapshot(
  parentSourceId: number,
  key: string,
  displayName: string,
): Promise<SourceInfo> {
  return invoke('open_vm_snapshot', { parentSourceId, key, displayName })
}

// Enumerates the volumes of an APFS container partition (§8) — for an
// `Apple APFS` GPT partition of a disk image. Source-agnostic (E01, RAW/DD,
// device). Enumeration only, no file tree (Phase 6).
export function readApfsContainer(
  sourceId: number,
  containerOffset: number,
): Promise<ApfsContainer> {
  return invoke('read_apfs_container', { sourceId, containerOffset })
}

// Opens an APFS volume as its own addressable source (`crate::apfs`) — a
// real `ApfsVolumeSource` wrapping the already-open parent image,
// `volumeUuid`-selected. Mirrors `openVssSnapshot` exactly (`parentSourceId`
// is the image's sourceId, `partitionOffset` the container partition's own
// byte offset within it); the case row must already exist
// (`recordPartitionChildren`'s own `apfsVolumes`).
export function openApfsVolume(
  parentSourceId: number,
  partitionOffset: number,
  volumeUuid: string,
  displayName: string,
): Promise<SourceInfo> {
  return invoke('open_apfs_volume', { parentSourceId, partitionOffset, volumeUuid, displayName })
}

// Enumerates the local snapshots of an APFS volume (`crate::apfs::
// list_snapshots`) -- e.g. the sealed `com.apple.os.update-...` snapshot
// every Big Sur+ system volume carries. Oldest first; most volumes have
// never had one, so an empty list is the common case, not a failure.
export function listApfsSnapshots(
  sourceId: number,
  containerOffset: number,
  volumeUuid: string,
): Promise<ApfsSnapshot[]> {
  return invoke('list_apfs_snapshots', { sourceId, containerOffset, volumeUuid })
}

// Opens a local APFS snapshot as its own addressable source -- a real
// `ApfsVolumeSource` built via its own `new_snapshot`, `xid`-selected.
// Mirrors `openApfsVolume` one nesting level deeper: `parentSourceId` is
// still the *image's* sourceId (never the volume's, which has no linear
// byte range to open through), `partitionOffset` the container partition's
// own offset, `volumeUuid` its own volume's. The case row must already
// exist (`recordPartitionChildren`'s own `apfsVolumes[].snapshots`).
export function openApfsSnapshot(
  parentSourceId: number,
  partitionOffset: number,
  volumeUuid: string,
  xid: string,
  displayName: string,
): Promise<SourceInfo> {
  return invoke('open_apfs_snapshot', {
    parentSourceId,
    partitionOffset,
    volumeUuid,
    xid,
    displayName,
  })
}

// Enumerates the VSS shadow copies of an NTFS partition. Same
// source-agnostic, enumeration-only shape as `readApfsContainer` -- each one
// found here *is* fully openable (`openVssSnapshot`), same as an APFS
// volume now is via `openApfsVolume` above.
export function readVssCatalog(
  sourceId: number,
  partitionOffset: number,
): Promise<VssSnapshot[]> {
  return invoke('read_vss_catalog', { sourceId, partitionOffset })
}

// Opens a VSS shadow copy as its own addressable source (`crate::vss`) — a
// full volume reconstructed from the parent *image's* already-open source
// (not the partition's own runtime source, which needn't be open at all;
// see `ensureSourceOpen`'s own comment). `parentSourceId` is the image's
// sourceId, `partitionOffset` the NTFS partition's own byte offset within
// it. The case row must already exist (`recordPartitionChildren`).
export function openVssSnapshot(
  parentSourceId: number,
  partitionOffset: number,
  storeGuid: string,
  displayName: string,
): Promise<SourceInfo> {
  return invoke('open_vss_snapshot', { parentSourceId, partitionOffset, storeGuid, displayName })
}

// Reads the LVM2 physical volume label/metadata at `offset` in the
// already-open source — `0` for a physical volume with no partition table
// (directly on the whole image/device), or a partition's own start for one
// typed `Linux LVM`. Rejects (not just an empty result) for anything that
// isn't a recognizable physical volume at all — same convention as
// `readApfsContainer`, so callers `.catch(() => null)` it the same way.
export function readLvmPv(sourceId: number, offset: number): Promise<LvmPv> {
  return invoke('read_lvm_pv', { sourceId, offset })
}

// Opens an LVM logical volume as its own addressable source (`crate::lvm`).
// `parentSourceId` is always the *image's* sourceId (an LV's own reader
// reads through the whole image, offset-adjusted, exactly like a VSS
// snapshot's own `parentSourceId`/`partitionOffset`) -- never an opened
// partition's runtime source, which needn't exist at all. `pvOffset` is `0`
// for the no-partition-table case or the partition's own start otherwise.
// The case row must already exist (`recordPartitionChildren`'s `lvChildren`
// or `recordLvmChildren`).
export function openLv(
  parentSourceId: number,
  pvOffset: number,
  lvUuid: string,
  displayName: string,
): Promise<SourceInfo> {
  return invoke('open_lv', { parentSourceId, pvOffset, lvUuid, displayName })
}

// A file of a volume added as a source of its own: what it is (from its content),
// then the source recorded under the volume and opened -- as `kind` says --, and
// opened again when the case is.
export function detectVolumeFile(
  volumeSourceId: number,
  address: string,
  path: string,
): Promise<VolumeFileDetection> {
  return invoke('detect_volume_file', { volumeSourceId, address, path })
}

export function addVolumeFile(
  volumeSourceId: number,
  address: string,
  path: string,
  kind: VolumeFileKind,
): Promise<AddedVolumeFile> {
  return invoke('add_volume_file', { volumeSourceId, address, path, kind })
}

export function openVolumeFile(
  volumeSourceId: number,
  address: string,
  path: string,
  kind: string,
  expectedRowId: number,
): Promise<SourceInfo> {
  return invoke('open_volume_file', { volumeSourceId, address, path, kind, expectedRowId })
}

// An iPhone/iPad backup found in a volume (`phone-backups://found`), opened
// as a volume of its own: `parentSourceId` is the open volume that holds the
// backup `folder`, `rowId` the backup's own case row.
export function openIosBackup(
  parentSourceId: number,
  folder: string,
  expectedRowId: number,
): Promise<SourceInfo> {
  return invoke('open_ios_backup', { parentSourceId, folder, expectedRowId })
}

export function onPhoneBackupsFound(
  handler: (payload: PhoneBackupsPayload) => void,
): Promise<UnlistenFn> {
  return listen<PhoneBackupsPayload>('phone-backups://found', (e) => handler(e.payload))
}

// Native filesystem navigation (§8/§9). `getFilesystemInfo` returns null
// when the volume isn't a recognized filesystem (FAT12/16/32, exFAT so far).
export function getFilesystemInfo(sourceId: number): Promise<FsInfo | null> {
  return invoke('get_filesystem_info', { sourceId })
}

export function listFilesystemDir(sourceId: number, path: string): Promise<FsEntry[]> {
  return invoke('list_filesystem_dir', { sourceId, path })
}

// The recursive view: every file and folder below `path`, from the case's
// file table (the volume must be in the case and inventoried). The compact
// rows are expanded into ordinary `FsEntry`s, each with its folder (`dir`).
export async function listFilesystemRecursive(
  sourceId: number,
  path: string,
  excludeEmbedded = false,
  filesOnly = false,
): Promise<RecursiveListing> {
  return decodeRecursiveListing(
    await invoke('list_filesystem_recursive', { sourceId, path, excludeEmbedded, filesOnly }),
  )
}

// `excludeEmbedded`: leaves out what files carry (a document's pictures, a
// mailbox's attachments). `filesOnly`: leaves out the folder rows themselves
// (a file's own path still carries its full parent chain).
export function filesystemRecursiveQuery(
  sourceId: number,
  path: string,
  excludeEmbedded = false,
  filesOnly = false,
) {
  return {
    // Under `fsDir`: refreshed by everything that refreshes listings.
    queryKey: ['fsDir', 'recursive', sourceId, path, excludeEmbedded, filesOnly],
    queryFn: () => listFilesystemRecursive(sourceId, path, excludeEmbedded, filesOnly),
    staleTime: Infinity,
    // Hundreds of thousands of rows: a refetch replaces them, no deep
    // comparison with the previous ones.
    structuralSharing: false,
  } as const
}

// Shared react-query configs for the two read-only filesystem queries --
// declared here, like `listDevicesQuery`, so every caller dedupes onto the
// same cache entry *with the same options* instead of each spelling them
// out (they had already drifted: the left tree cached `fsInfo` forever
// while the central panel re-fetched it on every remount).
//
// `staleTime: Infinity` is not a guess: a `DataSource` is immutable and
// read-only by construction, so re-parsing the same bytes can only produce
// the same answer. It matters most for `fsInfo`, which counts free clusters
// by scanning a whole FAT copy — that ran again on every directory change,
// since navigating remounts `VolumeView`.
export function filesystemInfoQuery(sourceId: number) {
  return {
    queryKey: ['fsInfo', sourceId],
    queryFn: () => getFilesystemInfo(sourceId),
    staleTime: Infinity,
  } as const
}

// Child counts of a whole tree level at once, from the case's file table --
// see `DirChildCounts`. Invalidated with the listings themselves (`fsDir`
// prefix) after anything that rewrites the file table.
export function dirChildCountsQuery(sourceId: number, addresses: string[], includeDeleted: boolean) {
  return {
    queryKey: ['fsDir', 'childCounts', sourceId, includeDeleted, addresses],
    queryFn: (): Promise<DirChildCounts[]> =>
      invoke('get_dir_child_counts', { sourceId, addresses, includeDeleted }),
    staleTime: Infinity,
    enabled: addresses.length > 0,
  } as const
}

export function filesystemDirQuery(sourceId: number, path: string) {
  return {
    queryKey: ['fsDir', sourceId, path],
    queryFn: () => listFilesystemDir(sourceId, path),
    staleTime: Infinity,
  } as const
}

// One selected entry's extra metadata (§9 "Métadonnées"), beyond what its
// own `listFilesystemDir` row already carries — see `FileSystem::
// extra_metadata`'s own doc comment: some formats (NTFS) can only afford
// this per selected file, never per row of a whole directory listing.
export function getFilesystemEntryMetadata(
  sourceId: number,
  path: string,
  address: string | null,
): Promise<EntryMetadata> {
  return invoke('get_filesystem_entry_metadata', { sourceId, path, address })
}

export function filesystemEntryMetadataQuery(
  sourceId: number,
  path: string,
  address: string | null,
) {
  return {
    queryKey: ['fsEntryMetadata', sourceId, path, address],
    queryFn: () => getFilesystemEntryMetadata(sourceId, path, address),
    staleTime: Infinity,
  } as const
}

// A directory's own entries read straight from its raw bytes (`.`/`..`, a
// stray volume-label record, a deleted entry — none of them filtered out,
// unlike `listFilesystemDir`'s curated view), for the "Aperçu" tab shown
// when a directory is selected and previewed like a plain file (§9). Also
// works on a deleted directory, which `listFilesystemDir` can't resolve a
// path into.
// `address` picks among same-named directories (deleted ones, typically).
export function readFilesystemDirRaw(
  sourceId: number,
  path: string,
  address: string | null = null,
): Promise<FsEntry[]> {
  return invoke('read_filesystem_dir_raw', { sourceId, path, address })
}

export function filesystemDirRawQuery(sourceId: number, path: string, address: string | null) {
  return {
    queryKey: ['fsDirRaw', sourceId, path, address],
    queryFn: () => readFilesystemDirRaw(sourceId, path, address),
    staleTime: Infinity,
  } as const
}

// Opens a file inside the filesystem as a new (transient) source for the
// hex/text viewer. Its `sourceRowId` is -1 — not tracked in the case DB.
// `address` (the entry's own, as listed) picks the right one when several
// entries share the name — deleted ones typically (FAT's `_XXXX.EXT`).
export function openFilesystemFile(
  sourceId: number,
  path: string,
  address: string | null = null,
): Promise<SourceInfo> {
  return invoke('open_filesystem_file', { sourceId, path, address })
}

// Bytes `start..start + len` of a file of a volume (all of it when not given),
// its `encoding` (gzip, deflate, Brotli, zstd) undone: a cached response's body as the page
// received it. A transient source, like `openFilesystemFile`'s.
export function openFilesystemSlice(
  sourceId: number,
  path: string,
  address: string | null,
  start: number | null,
  len: number | null,
  encoding: string | null,
): Promise<SourceInfo> {
  return invoke('open_filesystem_slice', { sourceId, path, address, start, len, encoding })
}

// The file's data **as stored** ("Données brutes"): each stream opened as a
// transient source, `sourceRowId = -1` -- the caller closes them
// (`closeSource`). Empty for a file stored as it reads (every ordinary file
// and folder).
export function openFilesystemRawStreams(
  sourceId: number,
  path: string,
  address: string | null = null,
): Promise<FsRawStream[]> {
  return invoke('open_filesystem_raw_streams', { sourceId, path, address })
}

// A folder or plain file of the case opened as a volume of its own (so a
// treatment can run on it): the same `SourceInfo` as any opened source.
export function openHostSource(path: string, expectedRowId: number): Promise<SourceInfo> {
  return invoke('open_host_source', { path, expectedRowId })
}

// Inventories the volume open as `sourceId` into the case's file table
// (§9) in the background -- `null` when that's already done and `force` is
// false, else the job id (the one already running for it, if any). `force`
// reruns a finished inventory ("Recharger" in the source tree's context
// menu) -- e.g. to backfill NTFS deleted/orphan recovery into a case
// inventoried before that pass existed. Progress arrives through
// `onInventoryProgress`/`onInventoryDone`, keyed by the volume's case row.
export function startVolumeInventory(sourceId: number, force: boolean): Promise<number | null> {
  return invoke('start_volume_inventory', { sourceId, force })
}

export function onInventoryProgress(
  handler: (payload: InventoryProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<InventoryProgressPayload>('inventory://progress', (e) => handler(e.payload))
}

export function onInventoryDone(
  handler: (payload: InventoryDonePayload) => void,
): Promise<UnlistenFn> {
  return listen<InventoryDonePayload>('inventory://done', (e) => handler(e.payload))
}

// Full recursive walk of the volume (§8 "Propriétés FS", points 5a/5b/5c) --
// not cheap like `filesystemInfoQuery`'s BPB-only geometry, so triggered
// explicitly by a button (`FsUsagePeriod.tsx`) rather than fetched eagerly.
export function scanFsUsagePeriod(sourceId: number): Promise<StoredUsagePeriod> {
  return invoke('scan_fs_usage_period', { sourceId })
}

// The period already computed and persisted for a case source -- by its
// inventory or an earlier scan -- so opening "Propriétés" costs nothing.
export function fsUsagePeriodQuery(sourceRowId: number) {
  return {
    queryKey: ['fsUsagePeriod', sourceRowId],
    queryFn: (): Promise<StoredUsagePeriod | null> =>
      invoke('get_fs_usage_period', { sourceRowId }),
  } as const
}

export function getSourceInfo(sourceId: number): Promise<SourceInfo> {
  return invoke('get_source_info', { sourceId })
}

export function setSourceTimezone(
  sourceId: number,
  timezone: string | null,
): Promise<void> {
  return invoke('set_source_timezone', { sourceId, timezone })
}

export function closeSource(sourceId: number): Promise<void> {
  return invoke('close_source', { sourceId })
}

// `decrypted`: from the source's decrypted view (a wholly encrypted
// BitLocker image or disk, where a raw search's hit was found).
export function readWindow(
  sourceId: number,
  offset: number,
  length: number,
  decrypted = false,
): Promise<number[]> {
  return invoke('read_window', { sourceId, offset, length, decrypted })
}

export function computeHash(
  sourceId: number,
  algorithms: string[],
): Promise<number> {
  return invoke('compute_hash', { sourceId, algorithms })
}

export function listSourceHashes(sourceRowId: number): Promise<StoredHash[]> {
  return invoke('list_source_hashes', { sourceRowId })
}

// Starts a raw search of `sources`; `volumes`: the open volumes under them,
// whose files the hits are given. Returns the job id; the search's id comes
// with its first progress event.
export function startRawSearch(
  request: RawSearchRequest,
  sources: OpenSource[],
  volumes: OpenSource[],
): Promise<number> {
  return invoke('start_raw_search', { request, sources, volumes })
}

export function listRawSearches(): Promise<RawSearch[]> {
  return invoke('list_raw_searches')
}

export function getRawSearchHit(id: number): Promise<RawHit | null> {
  return invoke('get_raw_search_hit', { id })
}

/** A page of a raw search's hits under `query` (column filters, search box, sort, tag). */
export function getRawSearchHits(
  searchId: number,
  query: WindowsArtifactQuery,
  offset: number,
  limit: number,
): Promise<RawHitPage> {
  return invoke('get_raw_search_hits', { searchId, query, offset, limit })
}

export function deleteRawSearch(searchId: number): Promise<void> {
  return invoke('delete_raw_search', { searchId })
}

export function listSearchEncodings(): Promise<SearchEncoding[]> {
  return invoke('list_search_encodings')
}

// "Retrouver les partitions…": a search of the image's volumes by their own
// signatures (`deep`: every sector), with `partitionscan://*` events.
export function startPartitionScan(sourceId: number, deep: boolean): Promise<number> {
  return invoke('start_partition_scan', { sourceId, deep })
}

export function onPartitionScanProgress(
  handler: (payload: PartitionScanProgress) => void,
): Promise<UnlistenFn> {
  return listen<PartitionScanProgress>('partitionscan://progress', (e) => handler(e.payload))
}

export function onPartitionScanFound(
  handler: (payload: PartitionScanFound) => void,
): Promise<UnlistenFn> {
  return listen<PartitionScanFound>('partitionscan://found', (e) => handler(e.payload))
}

export function onPartitionScanDone(
  handler: (payload: PartitionScanDone) => void,
): Promise<UnlistenFn> {
  return listen<PartitionScanDone>('partitionscan://done', (e) => handler(e.payload))
}

export interface CarvingType {
  kind: string
  label: string
  extensions: string
  /** The file browser's category: `fileTypeCategory.<category>`. */
  category: string
}

export function listCarvingTypes(): Promise<CarvingType[]> {
  return invoke('list_carving_types')
}

// `types`: the kinds looked for (null: all).
export function startCarving(sourceId: number, types: string[] | null): Promise<number> {
  return invoke('start_carving', { sourceId, types })
}

export function onCarvingProgress(handler: (payload: CarvingProgress) => void): Promise<UnlistenFn> {
  return listen<CarvingProgress>('carving://progress', (e) => handler(e.payload))
}

export function onCarvingDone(handler: (payload: CarvingDone) => void): Promise<UnlistenFn> {
  return listen<CarvingDone>('carving://done', (e) => handler(e.payload))
}

export function cancelJob(jobId: number): Promise<void> {
  return invoke('cancel_job', { jobId })
}

// "Traitements" (`treatment_commands.rs`): each runs over the already-
// inventoried volumes open as `sourceIds`, one after the other. Progress and
// completion arrive via `onTreatmentProgress`/`onTreatmentDone` (shared
// `treatment://*` topics, same `cancelJob` as every other background job).
export function listTreatableSources(): Promise<TreatableSource[]> {
  return invoke('list_treatable_sources')
}

// How many files of each treatable source `kind` already has a result for
// (`algorithms`: the digests chosen, for hashing); empty for a kind that
// keeps none.
export function getTreatmentDoneCounts(
  kind: string,
  algorithms: string[],
  perceptual: PerceptualParams | null = null,
): Promise<TreatmentDone[]> {
  return invoke('get_treatment_done_counts', { kind, algorithms, perceptual })
}

// `recompute`: also the files that already have a result (skipped
// otherwise -- the stored results are the cache), for every treatment.
// `addresses`: only those entries of the (single) source -- a selection in
// the browser, a folder standing for every file below it. Same for every
// `start*` treatment.
export function startTypeIdentification(
  sourceIds: number[],
  recompute: boolean,
  addresses: string[] | null = null,
): Promise<number> {
  return invoke('start_type_identification', { sourceIds, recompute, addresses })
}

// "Réinitialiser": the source and every source read through it back to how
// they were when added (treatment results and file table erased, the
// inventory to run again). Returns the case rows reset. Run by `withPurge`.
export function resetSource(sourceRowId: number): Promise<number[]> {
  return invoke('reset_source', { sourceRowId })
}

// How far `resetSource`, `deleteSource` or `deleteHost` is: rows erased, about.
export function onPurgeProgress(
  handler: (step: { done: number; total: number }) => void,
): Promise<UnlistenFn> {
  return listen<{ done: number; total: number }>('purge://progress', (e) => handler(e.payload))
}

// "Inclure le contenu des archives" over the volumes open as `sourceIds`.
// `maxSize`: files larger than this many bytes are left alone (`null`: no limit).
export function startThumbnails(
  sourceIds: number[],
  recompute: boolean,
  addresses?: string[],
): Promise<number> {
  return invoke('start_thumbnails', { sourceIds, recompute, addresses })
}

export function getThumbnails(
  sourceId: number,
  sourceRowId: number,
  items: ThumbnailRequest[],
): Promise<Thumbnail[]> {
  return invoke('get_thumbnails', { sourceId, sourceRowId, items })
}

export function startEmbeddedInclusion(
  sourceIds: number[],
  recompute: boolean,
  addresses: string[] | null,
  maxSize: number | null = null,
): Promise<number> {
  return invoke('start_embedded_inclusion', { sourceIds, recompute, addresses, maxSize })
}

export function startArchiveInclusion(
  sourceIds: number[],
  recompute: boolean,
  addresses: string[] | null = null,
  maxSize: number | null = null,
): Promise<number> {
  return invoke('start_archive_inclusion', { sourceIds, recompute, addresses, maxSize })
}

export function startFileHashing(
  sourceIds: number[],
  algorithms: string[],
  freeSpace: boolean,
  recompute: boolean,
  addresses: string[] | null = null,
  maxSize: number | null = null,
): Promise<number> {
  return invoke('start_file_hashing', {
    sourceIds,
    algorithms,
    freeSpace,
    recompute,
    addresses,
    maxSize,
  })
}

export function onTreatmentProgress(
  handler: (payload: TreatmentProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<TreatmentProgressPayload>('treatment://progress', (e) => handler(e.payload))
}

export function onTreatmentPhase(
  handler: (payload: TreatmentPhasePayload) => void,
): Promise<UnlistenFn> {
  return listen<TreatmentPhasePayload>('treatment://phase', (e) => handler(e.payload))
}

export function onTreatmentDone(handler: (payload: TreatmentDonePayload) => void): Promise<UnlistenFn> {
  return listen<TreatmentDonePayload>('treatment://done', (e) => handler(e.payload))
}

// Every algorithm offered for "Hash 1"/"Hash 2", in display order.
export function listHashAlgorithms(): Promise<string[]> {
  return invoke('list_hash_algorithms')
}

export function onOrphansProgress(
  handler: (payload: OrphansProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<OrphansProgressPayload>('orphans://progress', (e) => handler(e.payload))
}

export function onOrphansReady(
  handler: (payload: OrphansReadyPayload) => void,
): Promise<UnlistenFn> {
  return listen<OrphansReadyPayload>('orphans://ready', (e) => handler(e.payload))
}

// A volume's whole scan has ended, however (done, failed, read from the disk
// cache): what the status bar shows while `orphans://progress` comes.
export function onOrphansEnded(
  handler: (payload: OrphansReadyPayload) => void,
): Promise<UnlistenFn> {
  return listen<OrphansReadyPayload>('orphans://ended', (e) => handler(e.payload))
}

// Unprivileged — never triggers the device helper's elevation prompt.
export function listDevices(): Promise<DeviceInfo[]> {
  return invoke('list_devices')
}

// Shared react-query config for `listDevices` — DeviceList and
// AddDeviceSourceModal both use it so they dedupe onto the same cache entry
// (same queryKey) instead of each declaring their own copy.
export const listDevicesQuery = { queryKey: ['listDevices'], queryFn: listDevices } as const

// For the acquisition picker (§19) only: `isOsReserved` can't tell whether
// a device will actually raw-read (it's DiskArbitration's internal-vs-
// external attachment flag, not a real-EPERM predictor — confirmed wrong
// in both directions on real hardware), so the picker instead opens (and
// immediately closes) every device in turn to find out for sure. One
// elevation prompt total, not one per device — but every volume probed is
// briefly unmounted. Deliberately its own call, not baked into
// `listDevices`, since every *other* caller of the device list must never
// trigger elevation just by being displayed.
export function probeCopyableDevices(): Promise<string[]> {
  return invoke('probe_copyable_devices')
}

// The one call that can trigger OS-native elevation (UAC/admin prompt) —
// made directly on click (see `AddedSourcesTree.handleOpenDevice`), the OS
// prompt itself is the real confirmation gate for a device.
export function openDevice(deviceId: string): Promise<SourceInfo> {
  return invoke('open_device', { deviceId })
}

// OS-independent (see `forensics_core::partition`'s doc comment): works
// the same whether `sourceId` is a physical device or a plain file.
export function getPartitionTable(sourceId: number): Promise<PartitionTable> {
  return invoke('get_partition_table', { sourceId })
}

export function readJournal(): Promise<JournalEntry[]> {
  return invoke('read_journal')
}

// The folders of the case that `path` overlaps (a link to one, one inside one,
// one that holds one): adding it would inventory the same files twice.
export function findFolderOverlaps(path: string): Promise<FolderOverlap[]> {
  return invoke('find_folder_overlaps', { path })
}

// "Ajouter un dossier…" (§5.1): records the folder itself as a root case
// source, then walks its contents on a background job — progress/completion
// arrive via `onFolderProgress`/`onFolderDone`, matching `computeHash`'s
// job pattern. `rootRowId` is a case-DB row id, not a runtime sourceId: a
// folder is never a `DataSource`, it never gets one.
export function addFolder(
  path: string,
  host: HostChoiceDto | null = null,
): Promise<AddFolderResult> {
  return invoke('add_folder', { path, host })
}

// The folder's own row plus every descendant recorded under it, read once
// `folder://done` fires — same DTO shape `listCaseSources` already returns,
// rebuildable into a tree via `buildPersistedTree` without new client code.
export function fetchFolderSubtree(rootRowId: number): Promise<CaseSourceSummary[]> {
  return invoke('fetch_folder_subtree', { rootRowId })
}

export function onFolderProgress(
  handler: (payload: FolderScanProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<FolderScanProgressPayload>('folder://progress', (e) => handler(e.payload))
}

export function onFolderDone(
  handler: (payload: FolderScanDonePayload) => void,
): Promise<UnlistenFn> {
  return listen<FolderScanDonePayload>('folder://done', (e) => handler(e.payload))
}

export function pickFolder(defaultPath?: string | null): Promise<string | null> {
  return open({ multiple: false, directory: true, defaultPath: defaultPath ?? undefined })
}

// Destination picker for "Créer une image disque…" (§19) -- the plugin's
// `save()` mode, unused elsewhere in this project until now (every other
// picker so far only ever opens an existing path).
export function pickSaveDestination(
  defaultFileName: string,
  format: 'dd_raw' | 'e01' = 'dd_raw',
  folder?: string | null,
): Promise<string | null> {
  const filters =
    format === 'e01'
      ? [{ name: 'Image E01', extensions: ['E01'] }]
      : [{ name: 'Image disque', extensions: ['dd', 'raw', 'img'] }]
  return save({ defaultPath: inFolder(folder, defaultFileName), filters })
}

// `name` in `folder` (with its own separator) when there is one -- a
// dialog's starting point.
function inFolder(folder: string | null | undefined, name: string): string {
  if (!folder) return name
  const sep = folder.includes('\\') ? '\\' : '/'
  return `${folder.replace(/[\\/]+$/, '')}${sep}${name}`
}

// Where "Exporter la liste…" writes (a name taken is never replaced: the file is
// written beside it, numbered).
export function pickListDestination(format: ExportFormat): Promise<string | null> {
  return save({
    defaultPath: `liste.${format}`,
    filters: [{ name: format.toUpperCase(), extensions: [format] }],
  })
}

// Opens a list written in this session (or its folder) with the system's program.
export function openExportedList(path: string): Promise<void> {
  return invoke('open_exported_list', { path })
}

// The list's text in the system clipboard, natively, with the rendered table beside it.
export function copyListToClipboard(text: string, html: string | null): Promise<void> {
  return invoke('copy_list_to_clipboard', { text, html })
}

// A list is written a chunk at a time: `begin` creates a file (new, never over one) and
// gives its handle and path, `append` writes a chunk, `finish` closes it (`rows` and
// `format` go to the journal) and gives its path.
export function beginExportList(dest: string, index: number, parts: number): Promise<[number, string]> {
  return invoke('begin_export_list', { dest, index, parts })
}

export function appendExportList(id: number, text: string): Promise<void> {
  return invoke('append_export_list', { id, text })
}

export function finishExportList(id: number, rows: number, format: string): Promise<string> {
  return invoke('finish_export_list', { id, rows, format })
}

// Where an extraction's archive goes (never an existing file: the
// extraction refuses to overwrite one).
export function pickArchiveDestination(
  format: 'zip' | '7z',
  folder?: string | null,
): Promise<string | null> {
  return save({
    defaultPath: inFolder(folder, `extraction.${format}`),
    filters: [{ name: format === 'zip' ? 'ZIP' : '7z', extensions: [format] }],
  })
}

// Starts a background acquisition (copy + hashing, §19) and returns
// immediately with a job id; progress/completion arrive via
// `onAcquireProgress`/`onAcquireDone` -- same job pattern as `computeHash`.
// Deliberately callable with no case open (see `start_acquisition`'s own
// doc comment): unlike every other source-opening command, it never gates
// on one.
export function startAcquisition(request: AcquisitionRequest): Promise<number> {
  return invoke('start_acquisition', { request })
}

export function onAcquireProgress(
  handler: (payload: ProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<ProgressPayload>('acquire://progress', (e) => handler(e.payload))
}

export function onAcquireDone(
  handler: (payload: AcquireDonePayload) => void,
): Promise<UnlistenFn> {
  return listen<AcquireDonePayload>('acquire://done', (e) => handler(e.payload))
}

// Separate event from `acquire://progress` -- the copy and the (optional)
// post-copy verification are two distinct passes, each with their own
// done/total, so the frontend needs to tell them apart rather than
// wondering which phase a given percentage belongs to.
export function onAcquireVerifyProgress(
  handler: (payload: ProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<ProgressPayload>('acquire://verify-progress', (e) => handler(e.payload))
}

export function getSettings(): Promise<AppSettings> {
  return invoke('get_settings')
}

export function saveSettings(settings: AppSettings): Promise<void> {
  return invoke('save_settings', { settings })
}

// The machine's own logical core count -- the Réglages screen's own max for
// `treatmentThreads` (see `AppSettings`'s own doc comment).
export function getCpuCount(): Promise<number> {
  return invoke('get_cpu_count')
}

export function createCase(
  reference: string,
  fields: Record<string, string>,
  timezone: string | null,
): Promise<CaseSummary> {
  return invoke('create_case', { reference, fields, timezone })
}

// The error string this rejects with is prefixed with `CASE_LOCKED_PREFIX`
// (see `OpenCaseModal`) when the file is still busy/locked after
// `Case::open`'s own retries -- distinguishable from any other open
// failure (corruption, schema mismatch, ...) so the UI can offer
// "Réessayer"/"Forcer le déverrouillage" specifically for that case.
export const CASE_LOCKED_PREFIX = 'CASE_LOCKED: '

// The case file's schema version beside this build's: lower means the file is
// updated when it opens.
export function getCaseVersions(path: string): Promise<CaseVersions> {
  return invoke('get_case_versions', { path })
}

export function getCaseRoom(path: string): Promise<CaseRoom> {
  return invoke('get_case_room', { path })
}

// "Compacter le cas", on a case that is not open.
export function compactCase(path: string): Promise<CompactedCase> {
  return invoke('compact_case', { path })
}

export function cancelCaseCompaction(): Promise<void> {
  return invoke('cancel_case_compaction')
}

export function onCaseCompactionProgress(
  handler: (progress: CompactionProgress) => void,
): Promise<UnlistenFn> {
  return listen<CompactionProgress>('case-compaction-progress', (e) => handler(e.payload))
}

export function openCase(path: string): Promise<CaseSummary> {
  return invoke('open_case', { path })
}

// Last-resort manual recovery for a case that still won't open after
// `openCase`'s own retries: has SQLite apply the case's write-ahead log
// (refused while another program uses the case); a damaged one is removed
// after the case's files are copied aside -- the folder of that copy, if any.
export function forceUnlockCase(path: string): Promise<string | null> {
  return invoke('force_unlock_case', { path })
}

export function saveCase(): Promise<void> {
  return invoke('save_case')
}

export function closeCase(save: boolean): Promise<void> {
  return invoke('close_case', { save })
}

export function getCurrentCase(): Promise<CaseSummary | null> {
  return invoke('get_current_case')
}

export function listRecentCases(): Promise<string[]> {
  return invoke('list_recent_cases')
}

export function listCaseSources(): Promise<CaseSourceSummary[]> {
  return invoke('list_case_sources')
}

export function recordDeviceSubtree(
  host: HostChoiceDto,
  entries: DeviceSubtreeEntry[],
): Promise<RecordSubtreeResult> {
  return invoke('record_device_subtree', { host, entries })
}

// Removes a source and its whole descendant subtree from the case (§6.4), and
// erases everything that came from them — the persistence counterpart of the
// tree's own recursive removal. Asked again after a failure, it finishes.
export function deleteSource(sourceRowId: number): Promise<void> {
  return invoke('delete_source', { sourceRowId })
}

export function listHosts(): Promise<HostSummary[]> {
  return invoke('list_hosts')
}

// Missing sources and their relocation (§6.4) -- see
// `relocation_commands.rs`.
export function findMissingSources(): Promise<number[]> {
  return invoke('find_missing_sources')
}

export function relocateSource(
  sourceRowId: number,
  location: { path: string } | { deviceId: string },
): Promise<RelocationOutcome> {
  return invoke('relocate_source', {
    sourceRowId,
    path: 'path' in location ? location.path : null,
    deviceId: 'deviceId' in location ? location.deviceId : null,
  })
}

export function recordSourceUnavailable(sourceRowId: number): Promise<void> {
  return invoke('record_source_unavailable', { sourceRowId })
}

export function deleteHost(hostId: number): Promise<void> {
  return invoke('delete_host', { hostId })
}

export function mergeHosts(intoId: number, fromId: number): Promise<void> {
  return invoke('merge_hosts', { intoId, fromId })
}

export function renameHost(hostId: number, name: string): Promise<void> {
  return invoke('rename_host', { hostId, name })
}

export function createHost(name: string): Promise<HostSummary> {
  return invoke('create_host', { name })
}

// Moves a case source (and its whole persisted subtree) to another host
// (§6.4) -- returns the resolved host id, so the caller knows it even for a
// `{kind:'new', ...}` choice.
export function moveSourceToHost(sourceRowId: number, host: HostChoiceDto): Promise<number> {
  return invoke('move_source_to_host', { sourceRowId, host })
}

// Tags and notes (§6.1, §6.5). `sourceRowId` is a case-DB row id (as from
// `CaseSourceSummary.id` / `SourceInfo.sourceRowId`), never a runtime
// `SourceInfo.sourceId` — a source can be tagged while closed.
export function listTags(): Promise<Tag[]> {
  return invoke('list_tags')
}

export function listAllSourceTags(): Promise<SourceTags[]> {
  return invoke('list_all_source_tags')
}

export function createTag(name: string, color: string | null): Promise<Tag> {
  return invoke('create_tag', { name, color })
}

export function renameTag(tagId: number, name: string): Promise<void> {
  return invoke('rename_tag', { tagId, name })
}

export function setTagColor(tagId: number, color: string | null): Promise<void> {
  return invoke('set_tag_color', { tagId, color })
}

export function deleteTag(tagId: number): Promise<void> {
  return invoke('delete_tag', { tagId })
}

// Case-wide secrets trousseau (§17) -- "Secrets du cas…" (Source menu).
// Passwords/recovery keys/BEK files added here are tried automatically
// against any locked BitLocker volume by `open_partition` server-side;
// nothing here triggers an unlock attempt directly. Not BitLocker-only by
// design -- a plain password row is meant to be reused by protected
// archives/LUKS once those modules exist (see `case::secrets`'s own doc
// comment server-side).
export function listCaseSecrets(): Promise<CaseSecretDto[]> {
  return invoke('list_case_secrets')
}

export function addCaseSecretPassword(password: string): Promise<CaseSecretDto> {
  return invoke('add_case_secret_password', { password })
}

export function addCaseSecretRecoveryKey(recoveryKey: string): Promise<CaseSecretDto> {
  return invoke('add_case_secret_recovery_key', { recoveryKey })
}

export function addCaseSecretBekFile(path: string): Promise<CaseSecretDto> {
  return invoke('add_case_secret_bek_file', { path })
}

// A LUKS key file (what `/etc/crypttab` names), its bytes kept as the key.
export function addCaseSecretKeyfile(path: string): Promise<CaseSecretDto> {
  return invoke('add_case_secret_keyfile', { path })
}

export function importCaseSecretPasswordList(path: string): Promise<CaseSecretDto[]> {
  return invoke('import_case_secret_password_list', { path })
}

// Where "Exporter la liste de mots de passe…" writes (a name taken is never replaced:
// the file is written beside it, numbered).
export function pickPasswordListDestination(): Promise<string | null> {
  return save({
    defaultPath: 'mots-de-passe.txt',
    filters: [{ name: 'Texte', extensions: ['txt'] }],
  })
}

// Writes the case's passwords, one a line, to `path` (never over a file there).
export function exportCaseSecretPasswordList(path: string): Promise<ExportedPasswordsDto> {
  return invoke('export_case_secret_password_list', { path })
}

// Whether `password` opens the encrypted APFS volume `sourceId`; when it does
// it is kept (in the case's secrets with `remember`, else until the case is
// closed) and the volume opens on the next try.
// Whether a password opens an encrypted disk image (DMG) that adding refused:
// when it does it is kept (the case's secrets with `remember`, else for the
// session), and adding the image again opens it.
export function tryImagePassword(path: string, password: string, remember: boolean): Promise<boolean> {
  return invoke('try_image_password', { path, password, remember })
}

export function tryVolumePassword(sourceId: number, password: string, remember: boolean): Promise<boolean> {
  return invoke('try_volume_password', { sourceId, password, remember })
}

export function deleteCaseSecret(id: number): Promise<void> {
  return invoke('delete_case_secret', { id })
}

export function listCaseCertificates(): Promise<CaseCertificateDto[]> {
  return invoke('list_case_certificates')
}

// A certificate or a PKCS#12 file, opened with the case's passwords then `password`
// (kept in the case's secrets with `remember`, when it is the one that opened it).
export function importCaseCertificate(
  path: string,
  password: string | null,
  remember: boolean,
): Promise<CertificateImportDto> {
  return invoke('import_case_certificate', { path, password, remember })
}

export function deleteCaseCertificate(id: number): Promise<void> {
  return invoke('delete_case_certificate', { id })
}

export function tagSource(sourceRowId: number, tagId: number): Promise<void> {
  return invoke('tag_source', { sourceRowId, tagId })
}

export function untagSource(sourceRowId: number, tagId: number): Promise<void> {
  return invoke('untag_source', { sourceRowId, tagId })
}

export function listSourceNotes(sourceRowId: number): Promise<SourceNote[]> {
  return invoke('list_source_notes', { sourceRowId })
}

export function addSourceNote(sourceRowId: number, body: string): Promise<SourceNote> {
  return invoke('add_source_note', { sourceRowId, body })
}

export function deleteSourceNote(noteId: number): Promise<void> {
  return invoke('delete_source_note', { noteId })
}

// Tags and notes on individual files/directories inside a mounted volume
// (§9, extending §6.1/§6.5 down from the source level) — `fileId` is a
// `file_ref` row id, resolved (creating on first use) via `resolveFileRef`.
export function resolveFileRef(sourceRowId: number, entry: FileEntryArg): Promise<number> {
  return invoke('resolve_file_ref', { sourceRowId, entry })
}

export function tagFiles(ids: number[], tagId: number): Promise<void> {
  return invoke('tag_files', { ids, tagId })
}

export function untagFiles(ids: number[], tagId: number): Promise<void> {
  return invoke('untag_files', { ids, tagId })
}

export function listFileTags(ids: number[]): Promise<Record<number, Tag[]>> {
  return invoke('list_file_tags', { ids })
}

export function listFileNotes(fileId: number): Promise<SourceNote[]> {
  return invoke('list_file_notes', { fileId })
}

export function addFileNote(fileId: number, body: string): Promise<SourceNote> {
  return invoke('add_file_note', { fileId, body })
}

export function deleteFileNote(noteId: number): Promise<void> {
  return invoke('delete_file_note', { noteId })
}

export function listFilesByTag(tagId: number): Promise<ArtifactFile[]> {
  return invoke('list_files_by_tag', { tagId })
}

// Tags on the rows a treatment derives (a Windows artefact, a mail message).
export function listArtifactTags(ids: number[]): Promise<Record<number, Tag[]>> {
  return invoke('list_artifact_tags', { ids })
}

export function listMailMessageTags(ids: number[]): Promise<Record<number, Tag[]>> {
  return invoke('list_mail_message_tags', { ids })
}

// Many rows at once, in one transaction (a filter's result).
export function tagArtifacts(ids: number[], tagId: number): Promise<void> {
  return invoke('tag_artifacts', { ids, tagId })
}

export function untagArtifacts(ids: number[], tagId: number): Promise<void> {
  return invoke('untag_artifacts', { ids, tagId })
}

export function tagMailMessages(ids: number[], tagId: number): Promise<void> {
  return invoke('tag_mail_messages', { ids, tagId })
}

export function untagMailMessages(ids: number[], tagId: number): Promise<void> {
  return invoke('untag_mail_messages', { ids, tagId })
}

// Instant messages (the "Messageries" node), by `messenger_message` id.
export function tagMessengerMessages(ids: number[], tagId: number): Promise<void> {
  return invoke('tag_messenger_messages', { ids, tagId })
}

export function untagMessengerMessages(ids: number[], tagId: number): Promise<void> {
  return invoke('untag_messenger_messages', { ids, tagId })
}

export function listMessengerMessageTags(ids: number[]): Promise<Record<number, Tag[]>> {
  return invoke('list_messenger_message_tags', { ids })
}

// A message with its conversation and tags, for the bottom of the tags view.
export function getMessengerMessage(id: number): Promise<MessengerMessageDetail | null> {
  return invoke('get_messenger_message', { id })
}

// A message's conversation and how many messages come before it in it (the
// order the conversation lists them in), `null` if it is gone.
export function findMessengerMessagePosition(id: number): Promise<[number, number] | null> {
  return invoke('find_messenger_message_position', { id })
}

// Search results: a raw search's hits (`raw`), an advanced search's items
// (`text`).
export type SearchHitKind = 'raw' | 'text'

export function tagSearchHits(kind: SearchHitKind, ids: number[], tagId: number): Promise<void> {
  return invoke('tag_search_hits', { kind, ids, tagId })
}

export function untagSearchHits(kind: SearchHitKind, ids: number[], tagId: number): Promise<void> {
  return invoke('untag_search_hits', { kind, ids, tagId })
}

export function listSearchHitTags(kind: SearchHitKind, ids: number[]): Promise<Record<number, Tag[]>> {
  return invoke('list_search_hit_tags', { kind, ids })
}

/** Where a result sits in its list (`parentId`: the raw search, or the advanced search's term). */
export function findSearchHitPosition(
  kind: SearchHitKind,
  parentId: number,
  hitId: number,
): Promise<number | null> {
  return invoke('find_search_hit_position', { kind, parentId, hitId })
}

/** Every row of an artefact that `query` keeps (an error past 100 000). */
export function listMatchingArtifactIds(
  kind: string,
  query: WindowsArtifactQuery,
): Promise<number[]> {
  return invoke('list_matching_artifact_ids', { kind, query })
}

/** Every message of `scope` that `query` keeps, discussions unfolded. */
export function listMatchingMailIds(scope: MailScope, query: MailQuery): Promise<number[]> {
  return invoke('list_matching_mail_ids', { scope, query })
}

/** Everything a tag marks: files, Windows artefacts and mail messages. */
export function listTaggedItems(tagId: number): Promise<TaggedItem[]> {
  return invoke('list_tagged_items', { tagId })
}

/** One artefact row, as its table shows it (`null` once a run has replaced it). */
export function getWindowsArtifactRow(id: number): Promise<WindowsArtifactRow | null> {
  return invoke('get_windows_artifact_row', { id })
}

/** One mail message, as the list shows it. */
export function getMailMessageRow(id: number): Promise<MailRow | null> {
  return invoke('get_mail_message_row', { id })
}

/** Where an artefact row sits in its table as first shown, `null` if it isn't there. */
export function findWindowsArtifactPosition(kind: string, id: number): Promise<number | null> {
  return invoke('find_windows_artifact_position', { kind, id })
}

/** Where a message sits in the list of `scope` as first shown. */
export function findMailMessagePosition(scope: MailScope, id: number): Promise<number | null> {
  return invoke('find_mail_message_position', { scope, id })
}

export function listNotedFiles(): Promise<ArtifactFile[]> {
  return invoke('list_noted_files')
}

export function listFileMarks(sourceRowId: number): Promise<FileMark[]> {
  return invoke('list_file_marks', { sourceRowId })
}

// Left-panel navigation restored on the next case reopen (Sources tree
// expand state, central file browser position) -- an opaque JSON string
// the frontend alone interprets, see `AddedSourcesTree`'s own restore/save
// effects. `null` from the getter means nothing was ever saved.
export function getSourcesTreeState(): Promise<string | null> {
  return invoke('get_sources_tree_state')
}

export function setSourcesTreeState(value: string): Promise<void> {
  return invoke('set_sources_tree_state', { value })
}

export function onHashProgress(
  handler: (payload: ProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<ProgressPayload>('hash://progress', (e) => handler(e.payload))
}

export function onHashDone(
  handler: (payload: HashDonePayload) => void,
): Promise<UnlistenFn> {
  return listen<HashDonePayload>('hash://done', (e) => handler(e.payload))
}

// Checks the hashes an AFF4 container recorded (progress on `hash://progress`,
// the outcome on `aff4://verified`).
export function verifyAff4Hashes(sourceId: number): Promise<number> {
  return invoke('verify_aff4_hashes', { sourceId })
}

export function onAff4Verified(
  handler: (payload: Aff4VerifiedPayload) => void,
): Promise<UnlistenFn> {
  return listen<Aff4VerifiedPayload>('aff4://verified', (e) => handler(e.payload))
}

export function onRawSearchProgress(
  handler: (payload: RawSearchProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<RawSearchProgressPayload>('raw-search://progress', (e) => handler(e.payload))
}

export function onRawSearchDone(
  handler: (payload: RawSearchDonePayload) => void,
): Promise<UnlistenFn> {
  return listen<RawSearchDonePayload>('raw-search://done', (e) => handler(e.payload))
}

// Emitted by the native OS-managed menu (src-tauri/src/menu.rs) for every
// menu item it doesn't handle itself (Quit/Minimize/Maximize) — one shared
// topic, the clicked item's id as payload, rather than a `listen()` call
// per item.
export function onMenuAction(handler: (id: string) => void): Promise<UnlistenFn> {
  return listen<string>('menu://action', (e) => handler(e.payload))
}

// "Bases de hashs" (Outils): the application's hash databases.
export function listHashDatabases(): Promise<HashDbList> {
  return invoke('list_hash_databases')
}

export function createHashDatabase(
  name: string,
  algorithms: string[],
  category: HashDbCategory,
): Promise<HashDb> {
  return invoke('create_hash_database', { name, algorithms, category })
}

export function updateHashDatabase(
  id: string,
  name: string,
  category: HashDbCategory,
): Promise<HashDb> {
  return invoke('update_hash_database', { id, name, category })
}

export function deleteHashDatabases(ids: string[]): Promise<void> {
  return invoke('delete_hash_databases', { ids })
}

export function analyzeHashCsv(id: string, path: string): Promise<CsvAnalysis> {
  return invoke('analyze_hash_csv', { id, path })
}

// Runs in the background: `onHashImportProgress` (bytes), then
// `onHashImportDone` with the report; `cancelJob` stops it.
export function startHashImport(id: string, path: string, plan: HashImportPlan): Promise<number> {
  return invoke('start_hash_import', { id, path, plan })
}

// `true` when added, `false` when the base already had it.
export function addHashEntry(id: string, values: string[]): Promise<boolean> {
  return invoke('add_hash_entry', { id, values })
}

export function exportHashDatabases(ids: string[], target: string): Promise<string[]> {
  return invoke('export_hash_databases', { ids, target })
}

export function onHashImportProgress(
  handler: (payload: ProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<ProgressPayload>('hashdb://progress', (e) => handler(e.payload))
}

export function onHashImportDone(
  handler: (payload: HashDbImportDonePayload) => void,
): Promise<UnlistenFn> {
  return listen<HashDbImportDonePayload>('hashdb://done', (e) => handler(e.payload))
}

// Background conversion of first-format (SQLite) bases: progress, and each
// base's end (`finished`).
export function onHashDbConversion(
  handler: (payload: HashDbConversion) => void,
): Promise<UnlistenFn> {
  return listen<HashDbConversion>('hashdb://conversion', (e) => handler(e.payload))
}

// "Comparaison de hash": the case's computed digests against `baseIds`.
// Same `treatment://*` events as every treatment.
// "Empreintes perceptuelles": the pictures of the sources' images and
// recordings hashed by `algorithms`.
export function startPerceptualHashing(
  sourceIds: number[],
  params: {
    algorithms: string[]
    images: boolean
    videos: boolean
    frames: number
    orientations: boolean
    minSide: number
  },
  recompute: boolean,
  addresses: string[] | null = null,
  maxSize: number | null = null,
): Promise<number> {
  return invoke('start_perceptual_hashing', {
    sourceIds,
    ...params,
    recompute,
    addresses,
    maxSize,
  })
}

// "Comparaison d'empreintes perceptuelles": the case's hashes looked up, by
// distance (`thresholds`: bits that may differ, per algorithm), in the
// perceptual bases `baseIds`.
export function startPerceptualComparison(
  sourceIds: number[],
  baseIds: string[],
  thresholds: Record<string, number>,
  minQuality: number,
  addresses: string[] | null = null,
): Promise<number> {
  return invoke('start_perceptual_comparison', {
    sourceIds,
    baseIds,
    thresholds,
    minQuality,
    addresses,
  })
}

export function startHashComparison(
  sourceIds: number[],
  baseIds: string[],
  addresses: string[] | null = null,
): Promise<number> {
  return invoke('start_hash_comparison', { sourceIds, baseIds, addresses })
}

// "Extraire": the files of `sourceIds` (or of the browser's selection,
// `addresses`) copied to `destination`, with their tree (`layout`), dates,
// a digest of each copy (`algorithms`) and a report next to them.
export function startExtraction(
  sourceIds: number[],
  destination: string,
  layout: 'selection' | 'full' | 'flat',
  includeDeleted: boolean,
  includeElements: boolean,
  algorithms: string[],
  language: string,
  addresses: string[] | null,
  format: 'folder' | 'zip' | '7z',
): Promise<number> {
  return invoke('start_extraction', {
    sourceIds,
    destination,
    layout,
    includeDeleted,
    includeElements,
    algorithms,
    language,
    addresses,
    format,
  })
}

// "Déchiffrer" on an OpenPGP file of volume `sourceId`: opened with the keys of
// the GnuPG home of the user whose folder it is in, the case's secrets and
// `passphrase`, if given (kept with `remember` in the case's secrets). A job:
// returns its id (`cancelJob` stops it); progress and the end come tagged with
// `token`, which the caller makes (`onPgpProgress`, `onPgpDone`).
export function startPgpDecryption(
  sourceId: number,
  path: string,
  address: string | null,
  passphrase: string | null,
  remember: boolean,
  token: string,
): Promise<number> {
  return invoke('start_pgp_decryption', { sourceId, path, address, passphrase, remember, token })
}

// "Vérifier" on a detached signature file of volume `sourceId`: checked against
// the file beside it (its own extension off) with the public keys held. A job
// like `startPgpDecryption`: same events, `result.signature` says what it came to.
export function startPgpVerification(
  sourceId: number,
  path: string,
  address: string | null,
  token: string,
): Promise<number> {
  return invoke('start_pgp_verification', { sourceId, path, address, token })
}

export function onPgpProgress(handler: (payload: PgpProgressPayload) => void): Promise<UnlistenFn> {
  return listen<PgpProgressPayload>('pgp://progress', (e) => handler(e.payload))
}

export function onPgpDone(handler: (payload: PgpDonePayload) => void): Promise<UnlistenFn> {
  return listen<PgpDonePayload>('pgp://done', (e) => handler(e.payload))
}

// The "Aperçu" of the file open as `sourceId` (named `name`) -- page
// `page` (from 0) of a document --, rendered by the application's own
// viewers; `null` when none shows this content. Binary answer: a u32 LE
// length, that much JSON, then the rendering.
// A picture of media found in a memory image (a result of "Artefacts mémoire"):
// the PNG the viewers draw of `size` bytes at `offset` of the file `address` of the
// case source `sourceRowId`, or null when there is none.
export async function previewMemoryMedia(
  sourceRowId: number,
  address: string,
  offset: number,
  size: number,
  name: string,
): Promise<Uint8Array | null> {
  const body: ArrayBuffer = await invoke('preview_memory_media', {
    sourceRowId,
    address,
    offset,
    size,
    name,
  })
  return body.byteLength > 0 ? new Uint8Array(body) : null
}

export async function viewFile(
  sourceId: number,
  name: string,
  page = 0,
  encoding: string | null = null,
  // Where the file is, when it is one of a volume: what sits beside it (a
  // database's log, a hive's transaction logs) can then be read with it.
  volume?: { sourceId: number; path: string },
): Promise<ViewerRendering | null> {
  const body: ArrayBuffer = await invoke('view_file', {
    sourceId,
    name,
    page,
    encoding,
    volumeSourceId: volume?.sourceId ?? null,
    volumePath: volume?.path ?? null,
  })
  const bytes = new Uint8Array(body)
  const metaLen = new DataView(body).getUint32(0, true)
  const meta = JSON.parse(new TextDecoder().decode(bytes.subarray(4, 4 + metaLen)))
  if (meta == null) return null
  return { ...meta, data: bytes.subarray(4 + metaLen) }
}

// The registry viewer: a hive open as a source, read as it is browsed.
// `origin` says where the hive is (a volume's file), so its transaction logs
// are applied when it was not cleanly closed.
export interface RegistryOrigin {
  name: string
  volumeSourceId: number | null
  volumePath: string | null
}

export function registryList(
  sourceId: number,
  path: string,
  origin?: RegistryOrigin,
): Promise<RegistryKeyListing | null> {
  return invoke('registry_list', { sourceId, path, origin })
}

export function registryKeyQuery(sourceId: number, path: string, origin?: RegistryOrigin) {
  return {
    queryKey: ['registryKey', sourceId, path],
    queryFn: () => registryList(sourceId, path, origin),
    // A file open as a source does not change.
    staleTime: Infinity,
  } as const
}

export function registryValueQuery(
  sourceId: number,
  path: string,
  name: string,
  origin?: RegistryOrigin,
) {
  return {
    queryKey: ['registryValue', sourceId, path, name],
    queryFn: (): Promise<RegistryValueDetail | null> =>
      invoke('registry_value', { sourceId, path, name, origin }),
    staleTime: Infinity,
  } as const
}

export function registryFind(
  sourceId: number,
  from: string,
  query: string,
  keys: boolean,
  values: boolean,
  data: boolean,
  origin?: RegistryOrigin,
): Promise<RegistryFindResult> {
  return invoke('registry_find', { sourceId, from, query, keys, values, data, origin })
}

// Adds the digests the case has of the selected files (a folder: every
// file below it) to the hash base `baseId`.
export function addFileHashesToBase(
  sourceId: number,
  addresses: string[],
  baseId: string,
): Promise<AddFileHashesReport> {
  return invoke('add_file_hashes_to_base', { sourceId, addresses, baseId })
}

// What the case's files have digests of (none: nothing to compare yet).
export function caseDigestAlgorithms(): Promise<DigestAlgorithm[]> {
  return invoke('case_digest_algorithms')
}

// The perceptual algorithms the case's files have hashes of, with how many files.
export function casePerceptualAlgorithms(): Promise<DigestAlgorithm[]> {
  return invoke('case_perceptual_algorithms')
}

// "Artefacts Windows": the catalogue (fixed), the rows per artefact in the
// case, and one artefact's rows.
export function getWindowsArtifactCatalog(): Promise<WindowsArtifactDef[]> {
  return invoke('get_windows_artifact_catalog')
}

export function getWindowsArtifactCounts(): Promise<Record<string, number>> {
  return invoke('get_windows_artifact_counts')
}

// The browsers' rows per browser and artefact.
export function getBrowserArtifactCounts(): Promise<BrowserArtifactCount[]> {
  return invoke('get_browser_artifact_counts')
}

// Rows per source and artefact for the artefacts whose id starts with `prefix`
// (`ios.`): a phone backup's node of the tree.
export function getSourceArtifactCounts(
  prefix: string,
): Promise<{ sourceId: number; kind: string; count: number }[]> {
  return invoke('get_source_artifact_counts', { prefix })
}

// One page of an artefact's rows, filtered, searched and sorted by the case.
export function queryWindowsArtifacts(
  kind: string,
  query: WindowsArtifactQuery,
  offset: number,
  limit: number,
): Promise<WindowsArtifactPage> {
  return invoke('query_windows_artifacts', { kind, query, offset, limit })
}

// When the devices' clocks were wrong, as their own logs tell.
export function getClockDoubts(): Promise<ClockDoubt[]> {
  return invoke('get_clock_doubts')
}

// A phone's battery, with its locks and starts (`sourceId`: the case's; `folder`: where its files
// are in it, `phoneFolder`).
export function getBatteryChart(sourceId: number, folder: string): Promise<BatteryChart> {
  return invoke('get_battery_chart', { sourceId, folder })
}

// The recording a row names (a voicemail's `.amr`), when the volume has it.
export function findArtifactRecording(artifactId: number): Promise<ArtifactRecording | null> {
  return invoke('find_artifact_recording', { artifactId })
}

// What an artefact row's "Aperçu" tab lists: its values worth reading whole
// (JSON, XML, long text) and the files they hold (pictures as `data:`
// addresses or base64), from the case's copy of the row.
export function listArtifactPreviews(artifactId: number): Promise<ArtifactPreview[]> {
  return invoke('list_artifact_previews', { artifactId })
}

// One of them opened as a transient source for the viewer (to close with
// `closeSource` once no longer shown).
export function openArtifactPreview(artifactId: number, index: number): Promise<ArtifactPreviewOpened> {
  return invoke('open_artifact_preview', { artifactId, index })
}

// The values of an artefact's text columns with at most `max` of them.
export function getWindowsArtifactValues(
  kind: string,
  max: number,
): Promise<Record<string, [string, number][]>> {
  return invoke('get_windows_artifact_values', { kind, max })
}

// "Artefacts Windows" over the volumes open as `sourceIds`, for the
// artefacts named (a group stands for its children).
export function startWindowsArtifacts(
  sourceIds: number[],
  artifacts: string[],
  eventChannels?: string,
  eventIds?: string,
): Promise<number> {
  return invoke('start_windows_artifacts', { sourceIds, artifacts, eventChannels, eventIds })
}

// "Navigateurs web" over the volumes open as `sourceIds`, for the browser
// artefacts named (the `browsers` group stands for all its children).
export function startMacosArtifacts(sourceIds: number[], artifacts: string[]): Promise<number> {
  return invoke('start_macos_artifacts', { sourceIds, artifacts })
}

// "Artefacts iOS" over the volumes open as `sourceIds`, for the iOS artefacts
// named (a group stands for all its children).
export function startIosArtifacts(sourceIds: number[], artifacts: string[]): Promise<number> {
  return invoke('start_ios_artifacts', { sourceIds, artifacts })
}

// "Artefacts Android" over the volumes open as `sourceIds`, for the Android
// artefacts named (a group stands for all its children).
export function startAndroidArtifacts(sourceIds: number[], artifacts: string[]): Promise<number> {
  return invoke('start_android_artifacts', { sourceIds, artifacts })
}

// "Artefacts Linux" over the volumes open as `sourceIds`, for the Linux
// artefacts named (a group stands for all its children).
export function startDvrArtifacts(sourceIds: number[], artifacts: string[]): Promise<number> {
  return invoke('start_dvr_artifacts', { sourceIds, artifacts })
}

export function startLinuxArtifacts(sourceIds: number[], artifacts: string[]): Promise<number> {
  return invoke('start_linux_artifacts', { sourceIds, artifacts })
}

// "Artefacts mémoire" over the volumes open as `sourceIds` (memory images), for the
// memory artefacts named (a group stands for all its children).
export function startMemoryArtifacts(sourceIds: number[], artifacts: string[]): Promise<number> {
  return invoke('start_memory_artifacts', { sourceIds, artifacts })
}

// `embedded`: the embedded elements of the browsers' files are included too
// (those the case already has are left alone; with no artefact, only that).
export function startBrowserArtifacts(
  sourceIds: number[],
  artifacts: string[],
  embedded: boolean,
): Promise<number> {
  return invoke('start_browser_artifacts', { sourceIds, artifacts, embedded })
}

export function getMessengerChats(): Promise<MessengerChat[]> {
  return invoke('get_messenger_chats')
}

// `limit` messages of a conversation from the `offset`th, oldest first.
export function getMessengerMessages(
  chatId: number,
  offset: number,
  limit: number,
): Promise<MessengerPage> {
  return invoke('get_messenger_messages', { chatId, offset, limit })
}

export function getMessengerMembers(chatId: number): Promise<MessengerMember[]> {
  return invoke('get_messenger_members', { chatId })
}

// The conversations (their ids, the most recent first) a contact is in.
export function getMessengerContactChats(contactId: number): Promise<number[]> {
  return invoke('get_messenger_contact_chats', { contactId })
}

// What each application's account holds: the counts of the tree's nodes.
export function getMessengerSummaries(): Promise<MessengerSummary[]> {
  return invoke('get_messenger_summaries')
}

// The people the applications know: the address book's first.
export function getMessengerContacts(): Promise<MessengerContact[]> {
  return invoke('get_messenger_contacts')
}

// The media (files) the messages of an account carry, newest first, `limit`
// at most (`total` says how many match).
export function getMessengerMedia(
  accountId: number,
  presence: MessengerPresence,
  search: string,
  limit: number,
): Promise<MessengerMedia> {
  return invoke('get_messenger_media', { accountId, presence, search, limit })
}

// The calls of an account, newest first, `limit` at most (`total` says how
// many match).
export function getMessengerCalls(
  accountId: number,
  search: string,
  limit: number,
): Promise<MessengerCalls> {
  return invoke('get_messenger_calls', { accountId, search, limit })
}

// One account's page: what the store says of its owner, its databases, its
// messages counted.
export function getMessengerAccount(accountId: number): Promise<MessengerAccount | null> {
  return invoke('get_messenger_account', { accountId })
}

// The files of an application (databases, preferences, logs, media...) in the
// sources it was read from; `category`: `all` or one of the categories.
export function getMessengerAppFiles(
  app: string,
  category: string,
  search: string,
  limit: number,
): Promise<MessengerAppFiles> {
  return invoke('get_messenger_app_files', { app, category, search, limit })
}

// The pictures of files of the volume (`file_ref` rows), as a conversation
// draws them: an image, a sticker, a video's frame.
export function getMessengerPictures(fileIds: number[]): Promise<MessengerPicture[]> {
  return invoke('get_messenger_pictures', { fileIds })
}

// The profile pictures the case keeps for people, groups and accounts.
export function getMessengerAvatars(refs: MessengerAvatarRef[]): Promise<MessengerAvatar[]> {
  return invoke('get_messenger_avatars', { refs })
}

// --- Messengers ---

// "Messageries" over the volumes open as `sourceIds`: the conversations of
// the messaging applications found in them (WhatsApp...).
export function startMessengers(sourceIds: number[]): Promise<number> {
  return invoke('start_messengers', { sourceIds })
}

// "Extractions mobiles" over the volumes open as `sourceIds`: what a phone
// extraction keeps of its own (the iPhone's Messages).
export function startPhone(sourceIds: number[]): Promise<number> {
  return invoke('start_phone', { sourceIds })
}

// --- Mail ---

// "Mail" over the volumes open as `sourceIds`.
// `decryptSubjects` (on by default): the OpenPGP messages are opened with their
// profile's keys to give the list their real subject.
export function startMailArtifacts(sourceIds: number[], decryptSubjects?: boolean): Promise<number> {
  return invoke('start_mail_artifacts', { sourceIds, decryptSubjects })
}

export function getMailTree(): Promise<MailProfile[]> {
  return invoke('get_mail_tree')
}

export function getMailFolders(scope: MailScope): Promise<MailFolder[]> {
  return invoke('get_mail_folders', { scope })
}

// The files behind a profile or an account, with their message statistics.
export function getMailFileStats(scope: MailScope): Promise<MailFileStat[]> {
  return invoke('get_mail_file_stats', { scope })
}

// Tries a profile's master password (the empty one, the one given, then the
// case's secrets); `remember` adds a typed one that worked to the secrets.
export function decryptMailLogins(
  profileId: number,
  password: string | null,
  remember: boolean,
): Promise<LoginsDecryption> {
  return invoke('decrypt_mail_logins', { profileId, password, remember })
}

export function getMailInfo(scope: MailScope): Promise<MailInfo> {
  return invoke('get_mail_info', { scope })
}

// A window of the list, filtered/sorted/grouped by the case.
export function queryMailMessages(
  scope: MailScope,
  query: MailQuery,
  offset: number,
  limit: number,
): Promise<MailPage> {
  return invoke('query_mail_messages', { scope, query, offset, limit })
}

export function getMailColumnValues(scope: MailScope): Promise<Record<string, [string, number][]>> {
  return invoke('get_mail_column_values', { scope })
}

// `sourceId`: the runtime id of the volume the message is in.
export function getMailMessage(sourceId: number, id: number): Promise<MailMessage> {
  return invoke('get_mail_message', { sourceId, id })
}

export function getMailSource(sourceId: number, id: number): Promise<MailSource> {
  return invoke('get_mail_source', { sourceId, id })
}

// A passphrase typed for an encrypted message the profile's keys did not
// open: whether it opens it (and, with `remember`, it joins the case's secrets).
export function unlockMailPgp(
  sourceId: number,
  id: number,
  passphrase: string,
  remember: boolean,
): Promise<boolean> {
  return invoke('unlock_mail_pgp', { sourceId, id, passphrase, remember })
}

/** Writes attachment `index` of message `id` into `folder`; returns the path written. */
export function saveMailAttachment(
  sourceId: number,
  id: number,
  index: number,
  folder: string,
): Promise<string> {
  return invoke('save_mail_attachment', { sourceId, id, index, folder })
}

export function openMailAttachment(
  sourceId: number,
  id: number,
  index: number,
): Promise<MailAttachmentOpened> {
  return invoke('open_mail_attachment', { sourceId, id, index })
}

// "Indexer le contenu": the words of the volumes' files, mail messages and
// artefacts, written to the case's full-text index.
export function startContentIndexing(
  sourceIds: number[],
  scope: ContentScope,
  recompute: boolean,
  addresses?: string[],
  ocrLanguages?: string[],
  decryptMail?: boolean,
): Promise<number> {
  return invoke('start_content_indexing', {
    sourceIds,
    ...scope,
    recompute,
    addresses: addresses ?? null,
    ocrLanguages: ocrLanguages ?? null,
    decryptMail: decryptMail ?? null,
  })
}

// "Recherche avancée" over `sourceIds`: each line of `terms` on its own.
export function startTextSearch(
  sourceIds: number[],
  terms: string,
  scope: ContentScope,
  useIndex: boolean,
  addresses?: string[] | null,
  // Every line is a regular expression / a line after `re:` is one.
  regex: { all: boolean; prefixed: boolean } = { all: false, prefixed: true },
): Promise<number> {
  return invoke('start_text_search', {
    sourceIds,
    terms,
    ...scope,
    useIndex,
    addresses: addresses ?? null,
    regexAll: regex.all,
    regexPrefixed: regex.prefixed,
  })
}

export function listTextSearches(): Promise<TextSearch[]> {
  return invoke('list_text_searches')
}

export function getTextSearchHit(hitId: number): Promise<TextSearchHit | null> {
  return invoke('get_text_search_hit', { hitId })
}

/** A page of a term's items under `query` (column filters, search box, sort, tag). */
export function getTextSearchHits(
  termId: number,
  query: WindowsArtifactQuery,
  offset: number,
  limit: number,
): Promise<TextSearchHitPage> {
  return invoke('get_text_search_hits', { termId, query, offset, limit })
}

export function getTextSearchMatches(hitId: number): Promise<TextMatch[]> {
  return invoke('get_text_search_matches', { hitId })
}

// Matches of an item past those the search kept, found in its text read
// again (its volume must be open).
export function getTextSearchMoreMatches(
  hitId: number,
  offset: number,
  limit: number,
): Promise<TextMatch[]> {
  return invoke('get_text_search_more_matches', { hitId, offset, limit })
}

export function deleteTextSearch(searchId: number): Promise<void> {
  return invoke('delete_text_search', { searchId })
}

// The OCR engine: what is installed.
export function getOcrStatus(): Promise<OcrStatus> {
  return invoke('get_ocr_status')
}

// The status bar: the memory the application holds, and the case's figures
// (`null`: none open).
export function getMemoryUsage(): Promise<number | null> {
  return invoke('get_memory_usage')
}

export function getCaseStatus(): Promise<CaseStatus | null> {
  return invoke('get_case_status')
}

// What the content index holds, by kind.
export function getContentIndexCounts(): Promise<IndexCounts> {
  return invoke('get_content_index_counts')
}

// The media player: a recording of the file open as `sourceId` is decoded by the media
// helper and played here (pictures on a canvas, sound with WebAudio). One at a time.
export function mediaPlayerOpen(sourceId: number): Promise<PlayerInfo> {
  return invoke('media_player_open', { sourceId })
}

export interface PlayerRequest {
  playerId: number
  // Where to go first (microseconds from the start); none: on from where it is.
  seekUs: number | null
  // How much media time to decode.
  spanMs: number
  // One picture in `every` is sent (all are decoded).
  every: number
  // Only the key pictures are decoded: a fast scan.
  keyframesOnly: boolean
  audio: boolean
  maxSide: number
}

// The next stretch, packed (see `parseSlab`).
export function mediaPlayerNext(r: PlayerRequest): Promise<ArrayBuffer> {
  // The times are whole microseconds (the application reads an i64).
  return invoke('media_player_next', {
    ...r,
    seekUs: r.seekUs == null ? null : Math.round(r.seekUs),
    spanMs: Math.round(r.spanMs),
  })
}

export function mediaPlayerClose(playerId: number): Promise<void> {
  return invoke('media_player_close', { playerId })
}

// The Timeline: its index is prepared once on demand (`startTimeline`), then
// kept up to date by itself after each inventory and treatment.
export function getTimelineState(): Promise<TimelineState> {
  return invoke('get_timeline_state')
}

export function startTimeline(): Promise<number> {
  return invoke('start_timeline')
}

export function getTimelineBounds(query: TimelineQuery): Promise<[number, number] | null> {
  return invoke('get_timeline_bounds', { query })
}

// `unit`: `null` for the finest giving at most `bars` bars.
export function getTimelineChart(
  query: TimelineQuery,
  unit: string | null,
  by: 'none' | 'category' | 'source' | 'type',
  bars: number,
): Promise<TimelineChart> {
  return invoke('get_timeline_chart', { query, unit, by, bars })
}

export function getTimelineCounts(query: TimelineQuery): Promise<TimelineCount[]> {
  return invoke('get_timeline_counts', { query })
}

export function getTimelinePage(
  query: TimelineQuery,
  desc: boolean,
  offset: number,
  limit: number,
): Promise<TimelinePage> {
  return invoke('get_timeline_page', { query, desc, offset, limit })
}

// The dates of elements of the case, by type: where to look around.
export function getTimelineDates(
  family: TimelineRow['family'],
  ids: number[],
  zone: string | null,
): Promise<{ dates: TimelineElementDate[]; odd: number }> {
  return invoke('get_timeline_dates', { family, ids, zone })
}

export function getTimelinePosition(
  query: TimelineQuery,
  desc: boolean,
  event: TimelineEventKey,
): Promise<number | null> {
  return invoke('get_timeline_position', { query, desc, event })
}

// The rows holding `text` and one of `tags`, under a name the queries then give
// (`TimelineQuery.matched`): ready at once, or after the job returned.
export function prepareTimelineFilter(
  text: string,
  kinds: string[],
  words: string[],
  tags: number[],
): Promise<{ name: string; jobId: number | null }> {
  return invoke('prepare_timeline_filter', { text, kinds, words, tags })
}

// The dates listed apart (never filled, unreadable...), of the sources and types
// of `query`.
export function getTimelineOddCounts(query: TimelineQuery): Promise<{ reason: TimelineOdd; count: number }[]> {
  return invoke('get_timeline_odd_counts', { query })
}

export function getTimelineOdd(
  query: TimelineQuery,
  reason: TimelineOdd | null,
  offset: number,
  limit: number,
): Promise<TimelineOddRow[]> {
  return invoke('get_timeline_odd', { query, reason, offset, limit })
}

export function listTimelineViews(): Promise<TimelineSavedView[]> {
  return invoke('list_timeline_views')
}

// `id` null: a new one; else its name, its content, or both.
export function saveTimelineView(
  id: number | null,
  name: string | null,
  config: string | null,
): Promise<TimelineSavedView> {
  return invoke('save_timeline_view', { id, name, config })
}

export function deleteTimelineView(id: number): Promise<void> {
  return invoke('delete_timeline_view', { id })
}

export function onTimelineProgress(
  handler: (payload: TimelineProgressPayload) => void,
): Promise<UnlistenFn> {
  return listen<TimelineProgressPayload>('timeline://progress', (e) => handler(e.payload))
}

export function onTimelineDone(handler: (payload: TimelineDonePayload) => void): Promise<UnlistenFn> {
  return listen<TimelineDonePayload>('timeline://done', (e) => handler(e.payload))
}
