// Hand-mirrored Rust DTOs (see src-tauri/src/commands/*.rs and events.rs).
// Flagged as a spot to generate automatically (e.g. via tauri-specta) once
// the command surface stabilizes past Phase 1 — kept manual for now to
// avoid an extra dependency this early.

import type { ColumnFilter } from '../utils/fsColumns'

export interface SourceInfo {
  sourceId: number
  hostId: number
  sourceRowId: number
  displayName: string
  backendKind: string
  originPath: string | null
  size: number
  created: number | null
  modified: number | null
  accessed: number | null
  readonlyVerified: boolean
  displayTimezone: string | null
  /** true only for a BitLocker-detected partition none of the case's own trousseau secrets could unlock. */
  locked: boolean
  /** Where a file of a volume added as a source was found (sources down to its volume, then its path); null for any other source. */
  volumeFileOrigin: string | null
  /** Secret-free BitLocker facts (Détails tab), set whether or not the volume could be unlocked; null for every other source. */
  bitlockerInfo: BitLockerInfo | null
}

export interface BitLockerInfo {
  version: number
  volumeIdentifier: string
  encryptionMethod: string
  creationTime: string | null
  bytesPerSector: number
  sectorCount: number
  keyProtectors: BitLockerKeyProtector[]
  // The case secret that unlocked it; null while still locked.
  unlockedWith: BitLockerUnlock | null
}

export interface BitLockerUnlock {
  kind: string
  label: string
  // When the case first recorded this secret as the one opening the volume.
  recordedOn: string | null
}

export interface BitLockerKeyProtector {
  identifier: string
  protectionType: string
  lastModificationTime: string | null
}

export interface ProgressPayload {
  jobId: number
  done: number
  total: number
}

export interface HashResultEntry {
  algorithm: string
  digestHex: string
}

export interface StoredHash {
  algorithm: string
  digestHex: string
  computedOn: string
}

export interface HashDonePayload {
  jobId: number
  results: HashResultEntry[]
  error: string | null
}

// One hash an AFF4 container recorded, against the hash of the bytes it covers.
export interface Aff4HashCheck {
  urn: string
  algorithm: string
  recorded: string
  computed: string
  matches: boolean
}

export interface Aff4VerifiedPayload {
  jobId: number
  checks: Aff4HashCheck[]
  error: string | null
}

// A cold `[orphans]` scan's progress, for the listing it's holding up.
export interface OrphansProgressPayload {
  sourceId: number
  done: number
  total: number
}

// The volume's whole scan is done: its directory listings can be asked again.
export interface OrphansReadyPayload {
  sourceId: number
}

// "Traitements" (`treatment_commands.rs`): progress across every selected
// source -- files, and bytes for a treatment weighed by size (hashing).
// What a treatment is doing before its first progress event (its startup can be
// long): `phase` is a key (`treatmentProgress.phase.<key>`), `files` the count
// the phase is about, once known.
export type TreatmentPhase = 'waitingScan' | 'preparing' | 'listing' | 'selecting' | 'mounting'

export interface TreatmentPhasePayload {
  jobId: number
  phase: TreatmentPhase
  sourceIndex: number
  sourceCount: number
  files: number | null
}

export interface TreatmentProgressPayload {
  jobId: number
  filesDone: number
  filesTotal: number
  bytesDone: number
  bytesTotal: number
  sourceIndex: number
  sourceCount: number
  // Results found so far by a search, all terms together; null for a
  // treatment that finds none.
  hits: number | null
  // Large or slow files being processed right now, largest first.
  current: TreatmentCurrentFile[]
}

export interface TreatmentCurrentFile {
  path: string
  done: number
  // 0: this file's progress isn't measured (only the time it has taken).
  total: number
  elapsedMs: number
  // Elements found so far in the file (an archive's entries); 0: none counted.
  items: number
  // What the treatment says it is doing in this file: a key of
  // `treatmentProgress.phase` ('' when it says nothing), and how far it is when that
  // is a count (`phaseTotal` 0 otherwise).
  phase: string
  phaseDone: number
  phaseTotal: number
}

export interface TreatmentDonePayload {
  jobId: number
  processed: number
  cancelled: boolean
  // Also lists the selected sources that couldn't be treated.
  error: string | null
  // What the run produced outside the case: an extraction's report.
  output: string | null
  // Files left alone for being larger than the size limit asked for.
  skippedBySize: number
  // Rows the run added to the file table (an inclusion's new elements); null for a treatment that adds none.
  added: number | null
  // Files read in part only (a damaged database, a limit reached): named in the case's journal.
  incomplete: number
}

// A case source a treatment can run on (it has an inventoried file table).
// How many files of a source a treatment already has a result for.
export interface TreatmentDone {
  sourceRowId: number
  done: number
}

export interface TreatableSource {
  sourceRowId: number
  files: number
  // A folder or file of this machine, not inventoried yet: opened and
  // inventoried when the treatment starts.
  pending: boolean
  // Read through this machine's own filesystem: a folder, or a plain file
  // whose table was made that way (never a file mounted as its own volume).
  host: boolean
}

// "Recherche simple": a text (in each encoding ticked) or bytes, looked for
// in the bytes of the chosen sources.
export interface RawSearchRequest {
  kind: 'text' | 'hex'
  query: string
  caseSensitive: boolean
  encodings: string[]
}

// A case source open in this session.
export interface OpenSource {
  rowId: number
  sourceId: number
}

export interface SearchEncoding {
  id: string
  label: string
  default: boolean
}

export type RawSearchState = 'running' | 'done' | 'capped' | 'cancelled' | 'failed'

export interface RawSearch {
  id: number
  query: string
  kind: 'text' | 'hex'
  caseSensitive: boolean
  encodings: string[]
  sources: string
  hits: number
  state: RawSearchState
  // Lines `skipped:<ids>`, `unreadable:<bytes>`, `error:<message>`.
  note: string | null
  createdOn: string
}

// Where a hit lies: a file's content, its slack, its record of the volume's
// table (NTFS $MFT), a volume but no known file, no volume.
export type RawHitPlace = 'file' | 'slack' | 'record' | 'volume' | 'outside'

export interface RawHit {
  id: number
  searchId: number
  // Found in the source's decrypted view (a wholly encrypted BitLocker image
  // or disk): its hex view reads that view.
  decrypted: boolean
  sourceRowId: number
  sourceName: string
  offset: number
  length: number
  encodings: string[]
  before: string
  matched: string
  after: string
  volumeRowId: number | null
  volumeName: string | null
  fileId: number | null
  fileName: string | null
  filePath: string | null
  fileAddress: string | null
  fileOffset: number | null
  place: RawHitPlace
  // The hit's own tags.
  tags: Tag[]
}

export interface RawHitPage {
  items: RawHit[]
  // Hits the query keeps, and hits the search has.
  matched: number
  total: number
}

// "Recherche avancée": each term looked for on its own in the text of the
// case's files, mail messages and artefacts.
export interface TextSearchTerm {
  id: number
  term: string
  // Items it was found in, matches in all.
  items: number
  matches: number
}

export interface TextSearch {
  id: number
  terms: TextSearchTerm[]
  // `journal`/`no_journal`: whether the file systems' journals (FSEvents) of
  // the case were read with its artefacts.
  kinds: ('file' | 'mail' | 'artifact' | 'messenger' | 'journal' | 'no_journal')[]
  sources: string
  usedIndex: boolean
  state: 'running' | 'done' | 'cancelled' | 'failed'
  note: string | null
  createdOn: string
}

// An item a term was found in: the row it stands for (as the tag view lists
// it), how many times.
// `tags` are none (the item's are in its own view); `hitTags` the result's.
export type TextSearchHit = TaggedItem & { hitId: number; matches: number; hitTags: Tag[] }

export interface TextSearchHitPage {
  items: TextSearchHit[]
  // Items the query keeps, and items the term was found in.
  matched: number
  total: number
}

export interface TextMatch {
  // Where in the item's text (characters).
  position: number
  before: string
  matched: string
  after: string
}

export interface RawSearchProgressPayload {
  jobId: number
  searchId: number
  done: number
  total: number
  phase: 'scan' | 'files'
  // Hits found so far, all sources together.
  hits: number
}

export interface RawSearchDonePayload {
  jobId: number
  searchId: number
  state: RawSearchState
  note: string | null
}

export interface PartitionRow {
  start: number
  end: number
  size: number
  name: string | null
  partitionType: string | null
  identifier: string | null
  detectedFilesystem: string | null
  volumeLabel: string | null
  // GPT's attribute bits, `0x` and 16 hexadecimal digits.
  attributes: string | null
  isUnallocated: boolean
}

// A volume found by "Retrouver les partitions…" (`start_partition_scan`).
export interface FoundVolume {
  start: number
  // The size its header gives, when it does.
  size: number | null
  filesystem: string
  label: string | null
  // `start`, or `backupBoot` (found through the volume's last sector).
  by: 'start' | 'backupBoot'
}

// "Récupérer des fichiers (carving)…" (`start_carving`): `searching` the
// headers, then `validating` the candidates.
export interface CarvingProgress {
  jobId: number
  phase: 'searching' | 'validating'
  done: number
  total: number
  found: number
}

export interface CarvingDone {
  jobId: number
  sourceId: number
  files: number
  unreadable: number
  // The scan stopped at its cap of files.
  truncated: boolean
  cancelled: boolean
  error: string | null
}

export interface PartitionScanProgress {
  jobId: number
  done: number
  total: number
}

export interface PartitionScanFound {
  jobId: number
  volume: FoundVolume
}

export interface PartitionScanDone {
  jobId: number
  rows: PartitionRow[]
  cancelled: boolean
  error: string | null
}

export interface PartitionTable {
  scheme: string | null
  rows: PartitionRow[]
  // Bytes the partitions declare past the end of the image (an acquisition
  // stopped early).
  missingBytes: number
  // A GPT disk's own identifier.
  diskIdentifier: string | null
  // A GPT's backup table: the same as the primary one, or not; null when unread.
  backupMatches: boolean | null
}

// APFS container enumeration (§8) — the volumes inside an `Apple APFS`
// partition of a disk image. `openApfsVolume` opens one as a real, fully
// browsable volume (Phase 6 §24), same as `openVssSnapshot`/`openLv` below.
export interface ApfsVolume {
  index: number
  name: string
  /** Raw `apfs_role` bitfield (0 = none); map to a label via `apfsRoleKey`. */
  role: number
  uuid: string
  usedBytes: number
}

export interface ApfsContainer {
  uuid: string
  volumes: ApfsVolume[]
}

// One local snapshot of an APFS volume (`crate::apfs::list_snapshots`) --
// e.g. the sealed `com.apple.os.update-...` snapshot every Big Sur+ system
// volume carries (the state macOS boots from). `openApfsSnapshot` opens one as a
// real, fully browsable volume, `xid`-selected.
export interface ApfsSnapshot {
  /** The snapshot's own transaction id, as text (its permanent identity). */
  xid: string
  name: string
  /** `null` when the snapshot's own creation-time field was unreadable. */
  createdAt: string | null
}

// One VSS shadow copy found on an NTFS partition (`crate::vss`). Like an
// ApfsVolume, opening one yields a real, fully browsable volume.
export interface VssSnapshot {
  storeGuid: string
  /** `null` when the shadow copy's own FILETIME field was unreadable. */
  createdAt: string | null
  sizeBytes: number
}

// One LVM logical volume found on a physical volume (`crate::lvm`). Like a
// VssSnapshot, opening one yields a real, fully browsable volume.
export interface Lv {
  uuid: string
  name: string
  sizeBytes: number
}

export interface LvmPv {
  vgName: string
  vgUuid: string
  logicalVolumes: Lv[]
}

// Native filesystem navigation (§8/§9) — FAT12/16/32 first, then exFAT.
export type FsPropertyValue =
  | { type: 'text'; value: string }
  | { type: 'timestamp'; value: string }
  | { type: 'number'; value: number }
  | { type: 'bytes'; value: number }
  | { type: 'byteCount'; value: number }
  | { type: 'bool'; value: boolean }
  | { type: 'ratio'; part: number; of: number }
  | { type: 'notApplicable' }

// One row of the "Propriétés" dialog: `key` names a `fsProperties.<key>`
// translation, `value`'s type says how to format it. Each filesystem
// module lists only the rows its own format has.
export interface FsProperty {
  key: string
  value: FsPropertyValue
}

// When the filesystem was created, and which on-disk field says so
// (`$MFT`, `superblock (s_mkfs_time)`, ...). Naive "YYYY-MM-DD HH:MM:SS".
export interface FsCreated {
  timestamp: string
  source: string
  basis: TimeBasis
}

// What a volume's naive date strings mean: `utc` (NTFS, ext, APFS, HFS+) or
// `local` (FAT, exFAT: the writer's wall clock, "LT").
export type TimeBasis = 'utc' | 'local'

export interface FsInfo {
  timeBasis: TimeBasis
  fsType: string
  label: string | null
  totalBytes: number
  usedBytes: number
  freeBytes: number
  properties: FsProperty[]
  created: FsCreated | null
  // Bytes of the volume its image does not hold (an acquisition stopped early).
  missingBytes: number
}

// One extremum found by a `scanFsUsagePeriod` call (§8 "Propriétés FS",
// points 5a/5b).
export interface UsageExtremum {
  path: string
  timestamp: string
  sizeBytes: number
  isDir: boolean
}

// The volume's likely usage window -- `null` fields mean nothing in the
// whole tree carried that kind of timestamp at all (an empty volume).
export interface UsagePeriod {
  oldestCreated: UsageExtremum | null
  newestModified: UsageExtremum | null
  // Entries dated far in the future (year 2100 on), left out of the two above:
  // how many, and the latest.
  farFuture: { count: number; latest: UsageExtremum } | null
}

// A usage period and where it comes from: found by the volume inventory's own
// walk (`inventory`, refreshed by "Recharger") or by the explicit scan
// button (`scan`). `computedOn` is an RFC 3339 UTC instant.
export interface StoredUsagePeriod {
  period: UsagePeriod
  origin: 'inventory' | 'scan'
  computedOn: string
}

export interface FsEntry {
  name: string
  isDir: boolean
  logicalSize: number
  physicalSize: number
  /** Naive local wall-clock "YYYY-MM-DD HH:MM:SS" (FAT stores no timezone). */
  created: string | null
  modified: string | null
  accessed: string | null
  attributes: string[]
  /** The filesystem's own node id ("inode or equivalent", §9). FAT: first cluster. */
  nodeId: number
  clustersUsed: number
  deleted: boolean
  // Best-effort recovery assessment for a deleted *file* (§24): whether its
  // own data is still where it was, cross-referenced against the volume's
  // current allocation state. `null` when the concept doesn't apply (a live
  // entry, a directory, or a filesystem module that doesn't implement the
  // check -- currently only NTFS does).
  recoveryStatus: 'intact' | 'overwritten' | null
  // A synthetic "virtual file for analysis" (§9, X-Ways' own term) -- the
  // volume's boot sector (VBR), a FAT copy, or every free cluster
  // concatenated into one pseudo-file -- rather than a real directory
  // entry. `nodeId`/`clustersUsed` are meaningless for one (always 0).
  virtualFile: boolean
  // The entry's identity within its volume -- where its own record lives
  // (FAT: `fat:<hex offset>`, `fat:root`, `fat:virtual:<name>`; exFAT:
  // `exfat:<hex offset>`, `exfat:root`, `exfat:virtual:<name>`). Unique even
  // for two deleted entries shown under the same name; what the case's file
  // table keys on. A `.`/`..` row from `listFilesystemDir` carries the
  // address of the directory it designates (this one / its parent) -- exFAT
  // never lists either, having no such records at all.
  address: string
  // (The entry's own format-specific metadata and extended attributes are
  // not on the row -- fetched for the selected entry only,
  // `getFilesystemEntryMetadata`.)
  // What this *file* contains besides its own data -- a resource fork, an
  // archive's entries, ... -- entered like a folder (double-click, or the
  // chevron). `null` for nearly every entry. `count` is `null` while
  // unknown (an archive recognized but not opened yet).
  children: FsChildInfo | null
  // Its own date basis when it isn't its volume's (an archive entry).
  timeBasis: TimeBasis | null
  // File-type identification ("Traitements" > "Identification des types de
  // fichiers"). `null` for a directory; for a file, the extension-only
  // guess (free, always present, `status: 'notVerified'`) unless the
  // treatment has already stored a verified result for it.
  fileType: FileTypeDto | null
  // Digests for the algorithms "Hash 1"/"Hash 2" name *right now* -- null
  // when none was computed with that exact algorithm (a digest is stored
  // with its algorithm and only ever shown under it).
  hash1: string | null
  hash2: string | null
  // Hash bases the last "Comparaison de hash" found it in, and each one's
  // category (same order); empty when none.
  hashSets: string[]
  hashCategories: string[]
  // A Recycle Bin `$R…` entry: its name before deletion (from its `$I…`
  // companion). Absent for everything else.
  originalName?: string
  // The recursive view only: the folder this entry is in (a listing's rows
  // are all in the listed folder).
  dir?: string
}

// `listFilesystemRecursive`'s raw answer (`RecursiveListingDto`): rows as
// arrays referencing shared tables -- decoded by `utils/fsRecursive.ts`.
export type RecursiveRow = [
  name: number,
  dir: number,
  flags: number,
  size: number,
  created: number | null,
  modified: number | null,
  accessed: number | null,
  address: string,
  nodeId: number,
  type: number | null,
  attrs: number | null,
  hash1: string | null,
  hash2: string | null,
  matches: number | null,
  // The Recycle Bin's original name (index of `strings`).
  original: number | null,
]

export interface RecursiveListingDto {
  complete: boolean
  // Names and dates, referenced by index from the rows.
  strings: string[]
  // `[parent index, name]`; `0` is the root.
  dirs: [number, string][]
  types: FileTypeDto[]
  attributeSets: string[]
  matchSets: [string[], string[]][]
  rows: RecursiveRow[]
}

// Every file and folder below a folder, from the case's file table.
export interface RecursiveListing {
  entries: FsEntry[]
  // The volume's inventory ran to its end (otherwise entries are missing).
  complete: boolean
  // Some rows were inventoried before attributes were kept (the volume's
  // inventory runs again by itself), or written by an archive inclusion
  // run from before then (run it again, recomputing).
  attributesMissing: boolean
  archiveAttributesMissing: boolean
}

// A folder's size as the left-hand tree needs it, from the case's file
// table (`getDirChildCounts`) rather than a listing of the folder itself.
export interface DirChildCounts {
  address: string
  total: number
  // Subfolders -- decides whether it gets a [+].
  subdirs: number
}

export interface FileTypeDto {
  label: string
  /** Short code, translated via `fileTypeCategory.<category>`. */
  category: string
  status: 'notVerified' | 'confirmed' | 'identified' | 'mismatch' | 'unknown'
}

// One stored stream of a file ("Données brutes"): `label` is a technical
// name shown verbatim (`com.apple.decmpfs`, ...), `source` a transient
// source the hex viewer reads (the caller closes it).
export interface FsRawStream {
  label: string
  source: SourceInfo
}

export interface FsChildInfo {
  kind: 'resourceFork' | 'ads' | 'archive' | 'resources' | 'appleDouble' | 'embedded'
  count: number | null
}

// Everything the "Métadonnées" tab shows for the selected entry.
export interface EntryMetadata {
  // Format-specific fields of the entry's own record (§9: "autres
  // métadonnées spécifiques au système de fichiers").
  filesystemMetadata: MetadataFieldDto[]
  // Extended attributes (xattr name/value pairs) -- HFS+ and APFS only.
  extendedAttributes: MetadataFieldDto[]
  // What only a per-file read gives (`FileSystem::extra_metadata`).
  extra: MetadataFieldDto[]
}

/** One metadata field (`EntryMetadata`) -- shown verbatim, not translated. */
export interface MetadataFieldDto {
  label: string
  value: string
  // A swatch color ("#RRGGBB") to show next to `value` -- currently only
  // set for a real Finder tag (HFS+/APFS); null everywhere else.
  color: string | null
  // `value` is a date in the volume's `timeBasis`: format it like an entry's own dates.
  timestamp: boolean
}

export interface DeviceInfo {
  deviceId: string
  displayName: string
  vendor: string | null
  model: string | null
  serial: string | null
  busType: string | null
  sizeBytes: number
  sectorSize: number
  isRemovable: boolean
  isOsReserved: boolean
  isSnapshot: boolean
  kind: 'physical' | 'logical'
  parentDeviceId: string | null
  volumeUuid: string | null
  filesystemName: string | null
  usedBytes: number | null
  freeBytes: number | null
}

export interface Tag {
  id: number
  name: string
  color: string | null
}

export interface SourceNote {
  id: number
  body: string
  createdOn: string
}

// Case-wide secrets trousseau (§17) -- one row per password/BitLocker
// recovery key/BEK file added from "Secrets du cas…". A plain password
// row is reusable beyond BitLocker (protected archives, a future LUKS
// passphrase prompt, …), which is why this DTO -- and the table behind
// it -- isn't BitLocker-specific even though nothing else consumes it
// yet. `label` is the display value (the password/recovery key text
// itself, or a BEK file's origin path); raw key material never reaches
// the frontend.
export interface CaseSecretDto {
  id: number
  kind: 'password' | 'recovery_key' | 'bek' | 'keyfile'
  label: string
}

// A certificate of the case's (`case::certificates`): never its key, only its size.
export interface CaseCertificateDto {
  id: number
  subject: string
  issuer: string
  serial: string
  notBefore: string
  notAfter: string
  thumbprint: string
  keyBits: number | null
  origin: string
  createdOn: string
}

export interface CertificateImportDto {
  outcome: 'done' | 'needsPassword' | 'unsupported' | 'notACertificate'
  certificates: number
  withKey: number
  new: number
  // What stayed closed in the file (an encryption the application does not read).
  unread: number
}

// Where `export_case_secret_password_list` wrote the passwords (the name asked
// for, or ` (2)`... when it was taken), how many, and how many were left out
// (one holding a line break would come back as two).
export interface ExportedPasswordsDto {
  path: string
  count: number
  skipped: number
}

// Flat per-source tag list from `list_all_source_tags` — the frontend
// folds it into a `sourceId -> Tag[]` map for the tree's chips.
export interface SourceTags {
  sourceId: number
  tags: Tag[]
}

// One file/directory shown in the Artefacts tab's central table (§9) --
// wherever it lives in the case, not scoped to whatever volume is
// currently open. `sourceId` here is the case-DB row id, like
// `SourceInfo.sourceRowId` — never a runtime `SourceInfo.sourceId`. Same
// shape for both `listFilesByTag` (every row shares the tag just filtered
// on, plus whatever else it carries) and `listNotedFiles` (every row has
// at least one note) — `tags`/`noteCount` are always populated either way,
// so the table renders identical "Tags"/"Notes" columns regardless of
// which view is active, exactly like `FilesystemBrowser`'s own.
// The recording a voicemail row names, as a file of its volume.
export interface ArtifactRecording {
  fileId: number
  sourceId: number
  path: string
  address: string | null
  sizeBytes: number | null
}

export interface ArtifactFile {
  fileId: number
  sourceId: number
  sourceDisplayName: string
  path: string
  // The entry's address (`FsEntry.address`) -- `null` only for a mark from
  // before the file table (v7) not yet re-attached by the volume inventory.
  address: string | null
  sizeBytes: number | null
  tags: Tag[]
  noteCount: number
}

/** Everything a tag marks, wherever it comes from (`list_tagged_items`). */
export interface TaggedItem {
  /**
   * Where it comes from: a file of a volume, a Windows artefact, a mail
   * message, an instant message, a raw search's hit, an advanced search's item.
   */
  origin: 'file' | 'artifact' | 'mail' | 'messenger' | 'rawHit' | 'textHit'
  /** The file's `file_ref` id, the artefact row's id, the message's id, the result's id. */
  id: number
  sourceId: number
  sourceDisplayName: string
  /** The file's path, the artefact's title, the message's subject. */
  name: string
  /** The file's path, the artefact's origin file, the message's account and folder. */
  detail: string
  sizeBytes: number | null
  /** The artefact's or the message's own date. */
  when: string | null
  address: string | null
  artifactKind: string | null
  folderId: number | null
  tags: Tag[]
  noteCount: number
  /** A search result's search, and an advanced search's term. */
  searchId: number | null
  termId: number | null
}

// A file/directory's own marks within one source (§9) -- fetched once per
// directory listing shown in `FilesystemBrowser` (its "Tags"/note-presence
// columns), rather than once per row.
// Matched to listed entries by `address`; `path` only matters for a mark
// from before the file table (v7) that has no address yet.
export interface FileMark {
  address: string | null
  path: string | null
  tags: Tag[]
  noteCount: number
}

// A browser entry to draw a miniature of (`getThumbnails`).
export interface ThumbnailRequest {
  address: string
  name: string
  path: string
}

// Its miniature: `ok` with a JPEG `dataUrl`, `none` (nothing to draw) or
// `failed` (damaged) -- the standard icon then.
export interface Thumbnail {
  address: string
  state: 'ok' | 'none' | 'failed'
  width: number
  height: number
  dataUrl: string | null
}

// The entry being tagged/noted (`resolveFileRef`) -- a listed `FsEntry`'s
// attributes, with `path`/`name` those of the file it designates.
export interface FileEntryArg {
  address: string
  name: string
  path: string
  isDir: boolean
  deleted: boolean
  virtualFile: boolean
  nodeId: number
  logicalSize: number
  created: string | null
  modified: string | null
  accessed: string | null
}

export interface JournalEntry {
  timestamp: string
  level: string
  event: string
  details: string
}

export interface AppSettings {
  casesFolder: string | null
  diskImagesFolder: string | null
  tempFilesFolder: string | null
  extractedDataFolder: string | null
  // Unset: the app's own data folder (`hash-databases`).
  hashDatabasesFolder: string | null
  recentCases: string[]
  caseFieldDefaults: Record<string, string>
  language: string
  // 'system' | 'light' | 'dark'
  theme: string
  defaultTimezone: string | null
  imageCacheMb: number
  /** Worker threads a "Traitements" job uses; `0` = every core. */
  treatmentThreads: number
  /** "Hash 1" algorithm (`list_hash_algorithms`), SHA-1 by default. */
  hash1Algorithm: string
  /** "Hash 2" algorithm, optional; never the same as Hash 1. */
  hash2Algorithm: string | null
  /** Save the case when a treatment or an inventory ends normally. */
  autoSave: boolean
  /** The size limit a treatment window starts with the first time. */
  defaultSizeLimit: { on: boolean; value: number; unit: 'MB' | 'GB' }
}

// What the status bar shows of the case (`get_case_status`).
export interface CaseStatus {
  // Top-level sources and the bytes they hold.
  sources: number
  evidenceBytes: number
  files: number
  // The case's own file.
  caseBytes: number
  // Documents in the content index.
  documents: number
  // A source the index lacks something of; none: up to date.
  stale: { sourceId: number; source: string; kinds: ('file' | 'mail' | 'artifact' | 'messenger')[] }[]
}

// A case file's schema version and the one this build writes.
export interface CaseVersions {
  found: number
  current: number
}

// What compacting a case would give back (`get_case_room`).
export interface CaseRoom {
  fileBytes: number
  freeBytes: number
  neededBytes: number
  diskFreeBytes: number | null
  // Artefacts, files and indexed texts that removed sources left, erased first.
  removedRows: number
  // Worth proposing when the case opens.
  proposed: boolean
}

export interface CompactedCase {
  beforeBytes: number
  afterBytes: number
}

export interface CompactionProgress {
  // `erase` counts rows, `copy` bytes.
  stage: 'erase' | 'checkpoint' | 'indexes' | 'copy' | 'check'
  done: number
  total: number
}

export interface CaseSummary {
  reference: string
  path: string
  displayTimezone: string | null
}

export interface HostSummary {
  id: number
  name: string
}

// One extraction of a phone: its ZIP and the device it is of.
export interface PhoneExtractionDto {
  zipPath: string
  device: string | null
}

// What a picked file or folder gives. GrayKey (its folder or its ZIP): the ZIPs to add (`device`: its
// identifier), `others` what else the folder holds; both empty when it is not one. UFED (`.ufd`, `.ufdx`):
// `others` the files named that are not there.
export interface PhoneExtractionsDto {
  extractions: PhoneExtractionDto[]
  others: string[]
}

export type HostChoiceDto =
  | { kind: 'existing'; hostId: number }
  | { kind: 'new'; name: string }

export interface CaseSourceSummary {
  id: number
  parentId: number | null
  hostId: number
  displayName: string
  backendKind: string
  originPath: string | null
  deviceId: string | null
  volumeUuid: string | null
  deviceKind: string | null
  isSnapshot: boolean
  sizeBytes: number | null
  displayTimezone: string | null
  partitionOffset: number | null
  // The host filesystem's own timestamps (§5.1) -- only set for a
  // folder/file added via "Ajouter un dossier…", captured once at walk
  // time (same convention as `SourceInfo.created/modified/accessed`: millis
  // since the epoch, not `FsEntry`'s naive local-wall-clock strings).
  createdOn: number | null
  modifiedOn: number | null
  accessedOn: number | null
}

export interface DeviceSubtreeEntry {
  deviceId: string
  parentDeviceId: string | null
  volumeUuid: string | null
  displayName: string
  deviceKind: string | null
  isSnapshot: boolean
  sizeBytes: number
}

export interface RecordSubtreeResult {
  hostId: number
  rowIds: Record<string, number>
}

export interface AddFolderResult {
  jobId: number
  rootRowId: number
  hostId: number
  displayName: string
}

export interface FolderScanProgressPayload {
  jobId: number
  found: number
}

export interface FolderScanDonePayload {
  jobId: number
  rootRowId: number
  cancelled: boolean
  found: number
  error: string | null
}

// Volume inventory (§9) events, keyed by the volume's case row id.
export type InventoryPhase = 'scan' | 'tree' | 'orphans'

export interface InventoryProgressPayload {
  jobId: number
  sourceRowId: number
  phase: InventoryPhase
  step: number
  steps: number
  found: number
  // Records examined of `total` for a step of known size (the orphan scan);
  // both null for the tree walk.
  processed: number | null
  total: number | null
}

export interface InventoryDonePayload {
  jobId: number
  sourceRowId: number
  found: number
  cancelled: boolean
  error: string | null
}

export interface PhoneBackupsPayload {
  sourceRowId: number
  sources: CaseSourceSummary[]
}

export interface AcquisitionSourceDto {
  /** A source already open in the app, exported as it reads (`deviceId` then ignored). */
  openSourceId?: number | null
  deviceId: string
  partitionOffset: number | null
  partitionSize: number | null
  vendor: string | null
  model: string | null
  serial: string | null
}

export interface AcquisitionRequest {
  source: AcquisitionSourceDto
  destPath: string
  algorithms: string[]
  verify: boolean
  operator: string
  caseNumber: string
  evidenceId: string
  description: string
  notes: string
  /** 'dd_raw' | 'e01' */
  format: string
  /** 'none' | 'fast' | 'best' — only meaningful when format === 'e01' */
  compression: string
}

export interface VerificationEntry {
  algorithm: string
  digestHex: string
  matches: boolean
}

export interface AcquireDonePayload {
  jobId: number
  cancelled: boolean
  bytesCopied: number
  hashes: HashResultEntry[]
  verification: VerificationEntry[] | null
  reportText: string
  destPath: string
}

// A picked location refused for a source (§6.4, `case::relocation::
// Incompatibility`) -- nothing was written.
export type RelocationIncompatibility =
  | { reason: 'notAFile' }
  | { reason: 'notAFolder' }
  | { reason: 'alreadyInCase' }
  | { reason: 'sizeMismatch'; expected: number; found: number }
  | { reason: 'formatMismatch'; expected: string; found: string }
  | { reason: 'imageTooSmall'; needed: number; found: number }
  | { reason: 'unrelatedFolder' }
  | { reason: 'deviceNotFound' }
  | { reason: 'deviceKindMismatch'; expected: string; found: string }
  | { reason: 'volumeMismatch' }

export type RelocationOutcome =
  | { status: 'relocated'; sources: CaseSourceSummary[] }
  | { status: 'incompatible'; incompatibility: RelocationIncompatibility }

// "Bases de hashs" (`hashdb_commands.rs`).
export type HashDbCategory = 'notable' | 'irrelevant' | 'uncategorized'

// A file viewer's rendering (`view_file`, `forensics_core::viewer`).
export type ViewerNote =
  | { kind: 'partial' }
  | { kind: 'unreadable' }
  | { kind: 'embeddedPreview'; from: string }
  | { kind: 'reduced' }
  | { kind: 'oneOfSeveral'; count: number }
  | { kind: 'largerSizesNotDecoded' }
  | { kind: 'animated'; count: number }
  | { kind: 'truncated' }
  | { kind: 'missingFonts' }
  | { kind: 'substitutedFonts' }
  | { kind: 'encrypted' }
  | { kind: 'decrypted' }

// A folder of the case that one about to be added overlaps.
export interface FolderOverlap {
  displayName: string
  originPath: string
  // `same` (another name for it), `inside` (all of it is already there) or `contains`.
  relation: 'same' | 'inside' | 'contains'
}

// An attachment opened for the viewer.
// An item of an artefact row's "Aperçu" tab: a value worth reading whole
// (JSON, XML, a long text) or a file its values hold (a picture as a `data:`
// address or base64), from the case's copy of the row.
export interface ArtifactPreview {
  index: number
  name: string
  mime: string
  size: number
  // `JSON`, `XML`, `text`, `data: URI`, `base64`; `embedded` or `file` for a file of the volume.
  form: string
  // The column it comes from.
  column: string
  // A file of the volume (an element of the row's file -- the body of a cached
  // response --, a file a column names): opened through its volume.
  // `start`/`len`: only these bytes (a body inside a cache's block file);
  // `encoding`: to undo when shown (a body stored as received).
  volumeFile: {
    sourceRowId: number
    path: string
    address: string | null
    start: number | null
    len: number | null
    encoding: string | null
  } | null
}

export interface ArtifactPreviewOpened {
  source: SourceInfo
  name: string
}

export interface MailAttachmentOpened {
  source: SourceInfo
  // The attachment's name (what it holds, when it was decrypted).
  name: string
  // It was an OpenPGP file the profile's keys opened: the name it had.
  decryptedFrom: string | null
}

// What decrypting an OpenPGP file of a volume came to.
export interface PgpFileResult {
  state: 'decrypted' | 'noKey' | 'passphrase' | 'verified' | 'noFile' | 'failed'
  // The content, opened as a transient source (`decrypted` only).
  source: SourceInfo | null
  // The name of what it holds.
  name: string
  key: { fingerprint: string; userIds: string[]; origin: string } | null
  detail: string | null
  // What checking a signature came to (`verified` only).
  signature: MailPgpSignature | null
}

export interface PgpProgressPayload {
  token: string
  done: number
  total: number
}

export interface PgpDonePayload {
  token: string
  result: PgpFileResult | null
  error: string | null
  cancelled: boolean
}

// A recording open in the media player (the application's own: FFmpeg in a sandboxed
// helper, never the platform's players).
export interface PlayerInfo {
  playerId: number
  format: string
  durationUs: number | null
  hasVideo: boolean
  videoCodec: string
  width: number
  height: number
  fps: number | null
  hasAudio: boolean
  audioCodec: string
  sampleRate: number
  channels: number
  sandboxed: boolean
  // What the recording says of itself (a song).
  title: string | null
  artist: string | null
  album: string | null
}

export interface ViewerRendering {
  viewer: string
  mimeType: string
  width: number
  height: number
  originalWidth: number
  originalHeight: number
  // The page shown (from 0) and how many the document has (1 for a picture).
  page: number
  pages: number
  notes: ViewerNote[]
  // Structured content (text, document, sheet, listing, media properties) -- no picture then.
  content?: ViewerContent
  // The rendering itself (a PNG for a picture).
  data: Uint8Array
}

// A run of text with one formatting (tracked changes included).
export interface ViewerRun {
  text: string
  bold?: boolean
  italic?: boolean
  underline?: boolean
  deleted?: boolean
  inserted?: boolean
}

export type ViewerBlock =
  | { kind: 'heading'; level: number; runs: ViewerRun[] }
  | { kind: 'paragraph'; runs: ViewerRun[] }
  | { kind: 'table'; rows: string[][] }
  | { kind: 'section'; title: string }
  | { kind: 'pageBreak' }

export interface ViewerListingEntry {
  path: string
  isDir: boolean
  size: number
  modified: string | null
  // What `modified` means (a ZIP's DOS date is local, its extended one UTC).
  timeBasis: TimeBasis
  attributes: string[]
}

// A value of a property list's tree (`viewer::plist::Node`).
export type PlistNode =
  | { t: 'dict'; entries: [string, PlistNode][]; class?: string }
  | { t: 'array'; items: PlistNode[]; class?: string }
  // `note`: how the value reads decoded (a date...).
  | { t: 'str'; v: string; note?: string }
  | { t: 'int'; v: string; note?: string }
  | { t: 'real'; v: string; note?: string }
  | { t: 'bool'; v: boolean }
  | { t: 'date'; v: string }
  | {
      t: 'data'
      len: number
      // The first bytes in hexadecimal.
      hex: string
      text?: string
      // What they are (`property list`, `bookmark`, `PNG image`...).
      what?: string
      decoded?: PlistNode
    }
  | { t: 'uid'; v: number }
  | { t: 'null'; note?: string }

// What the viewer decoded, when it isn't a picture (`ViewerContent`).
export type ViewerContent =
  | {
      kind: 'text'
      text: string
      // The encoding used (WHATWG name), detected or asked for.
      encoding: string
      detected: boolean
      syntax: 'json' | 'xml' | null
      // Laid out again (a one-line JSON), not as stored.
      reformatted: boolean
    }
  | { kind: 'strings'; strings: { offset: number; text: string; wide: boolean }[] }
  | {
      kind: 'document'
      // (code, value) -- codes translated by `viewer.property.*`.
      properties: [string, string][]
      blocks: ViewerBlock[]
      pageLabels: string[]
    }
  | {
      kind: 'sheet'
      properties: [string, string][]
      // A hidden sheet ends with " [hidden]".
      sheetNames: string[]
      rows: string[][]
    }
  | {
      // A database: the list on the left (the schema, the tables, the views), the
      // rows of the entry at `page` on the right. A view shows its definition.
      kind: 'database'
      // `empty`: a table with no row at all (none there, none deleted and recovered).
      objects: { name: string; kind: 'schema' | 'table' | 'view'; empty: boolean }[]
      rows: string[][]
      // Index in `rows` of the first row that was deleted and recovered (they run
      // to the end, bar a closing "…" note), null when there are none.
      deletedFrom: number | null
      // What the view says of those rows (how many, where they were found), shown
      // beside the filter and never among the rows; null with them.
      deletedNote: string | null
      // The columns of the page that are the view's own (rowid, frame, recovery…), not
      // the table's: drawn apart.
      derivedColumns: number[]
    }
  | { kind: 'listing'; entries: ViewerListingEntry[] }
  | { kind: 'plist'; format: 'xml' | 'binary'; archived: boolean; nodes: number; root: PlistNode }
  | {
      kind: 'properties'
      // (group, [(code, value)]) -- a track's group is `video:2`; codes
      // translated by `viewer.media.*`.
      groups: [string, [string, string][]][]
    }  | {
      // A registry hive browsed like Regedit: only its description here; the
      // keys and values come with `registryList` as they are opened.
      kind: 'registry'
      hiveName: string
      lastWritten: string | null
      version: string
      // Being written when copied: what its transaction logs hold is missing.
      dirty: boolean
      // Transaction log entries applied (a dirty hive of a volume).
      logsApplied: number
      root: RegistryKeyInfo
    }

// A key of a registry hive (`""` is the root's path).
export interface RegistryKeyInfo {
  name: string
  path: string
  // Naive UTC.
  lastWritten: string | null
  subkeyCount: number
  valueCount: number
}

export interface RegistryValueInfo {
  // `""` is the key's default value.
  name: string
  kind: string
  size: number
  preview: string
}

export interface RegistryKeyListing {
  key: RegistryKeyInfo
  subkeys: RegistryKeyInfo[]
  values: RegistryValueInfo[]
  // Beyond what is listed.
  moreSubkeys: number
  moreValues: number
}

export interface RegistryValueDetail {
  name: string
  kind: string
  size: number
  // The bytes, in hexadecimal (cut at 64 KiB: `truncated`).
  hex: string
  truncated: boolean
  // (label, text) -- what the bytes can read as.
  readings: [string, string][]
}

export interface RegistryFindHit {
  path: string
  value: string | null
  matched: 'key' | 'value' | 'data'
}

export interface RegistryFindResult {
  hits: RegistryFindHit[]
  // Stopped before the end (too many hits, or too long).
  partial: boolean
  visited: number
}

// "Ajouter les hashs à une base de hashs" (`add_file_hashes_to_base`).
export interface AddFileHashesReport {
  // Files the selection stands for.
  files: number
  // Of those, without a digest of every algorithm of the base.
  withoutDigest: number
  added: number
  // Already in the base, or the same digests on several files.
  duplicates: number
  // A perceptual base: pictures left out for a quality too low to match on.
  lowQuality: number
}

export interface HashDb {
  id: string
  name: string
  category: HashDbCategory
  // One or two, distinct.
  algorithms: string[]
  // Distinct digests per algorithm, in `algorithms`' order.
  counts: number[]
  entries: number
  createdOn: string
  modifiedOn: string
  // An import is running into it.
  importing: boolean
  // A hash comparison is using it.
  comparing: boolean
  // Its entries are perceptual hashes (compared by distance, not equality).
  perceptual: boolean
}

// A base of the first (SQLite) format being converted, or waiting to be.
export interface HashDbConversion {
  name: string
  done: number
  total: number
  // `onHashDbConversion` only: this base's conversion ended.
  finished: boolean
  error: string | null
}

export interface HashDbList {
  folder: string
  bases: HashDb[]
  conversions: HashDbConversion[]
}

export interface CsvColumn {
  index: number
  header: string | null
  samples: string[]
}

export interface CsvAnalysis {
  delimiter: string
  hasHeader: boolean
  columns: CsvColumn[]
  // Per algorithm of the base: the column guessed.
  mapping: (number | null)[]
}

export interface HashImportPlan {
  delimiter: string
  hasHeader: boolean
  // Per algorithm of the base: the column holding it.
  columns: number[]
}

export interface HashImportReport {
  lines: number
  imported: number
  duplicates: number
  rejected: number
  cancelled: boolean
}

export interface HashDbImportDonePayload {
  jobId: number
  report: HashImportReport | null
  error: string | null
}

// The algorithms the case's files have digests of (`case_digest_algorithms`).
export interface DigestAlgorithm {
  algorithm: string
  files: number
}

// One other state of a virtual machine disk (`list_vm_snapshots`).
export interface VmSnapshot {
  key: string
  name: string
  // UTC, `YYYY-MM-DD HH:MM:SS`, when recorded.
  created: string | null
  kind: 'earlier' | 'later' | 'internal'
  sizeBytes: number
}

// What the browser's list filters offer beyond the shown folder's values
// (`get_filter_vocabulary`): the volume's relevant attributes, every
// catalogued file type.
export interface FilterVocabulary {
  attributes: string[]
  fileTypes: { category: string; label: string }[]
}

// "Artefacts Windows" (`windows_artifact_commands.rs`): the catalogue, and
// the rows one artefact has in the case.
export type WindowsArtifactColumnKind = 'text' | 'date' | 'number' | 'list'

export interface WindowsArtifactColumn {
  id: string
  kind: WindowsArtifactColumnKind
  // A date in the machine's local time, not UTC.
  local: boolean
}

// Rows of a browser artefact for one browser (the tree's browser sub-nodes).
export interface BrowserArtifactCount {
  // The source the rows are of: a phone backup's are under its own node.
  sourceId: number
  browser: string
  kind: string
  count: number
}

export interface WindowsArtifactDef {
  id: string
  // A group (`mru`, `srum`) is the parent of its children.
  parent: string | null
  // False: listed for the phases to come, no reader yet.
  implemented: boolean
  // A file system's own journal, by the hundred million rows: ticked on its own only.
  journal: boolean
  columns: WindowsArtifactColumn[]
}

// What an artefact table asks the case for: its column filters (the file
// browser's model, `utils/fsColumns.ts`, each with its column), the search
// box, the sort.
export interface WindowsArtifactQuery {
  filters: ({ column: string } & ColumnFilter)[]
  search: string
  /** This application's own words `search` stands for as they are shown (`wordsSaying`). */
  words?: string[]
  sort: { column: string; desc: boolean } | null
  /** Kept when carrying any of these tags (none: no tag filter). */
  tags: number[]
  /** Only this source's rows (a phone backup's node of the tree). */
  source?: number | null
  /** None of these sources' rows: the case's lists leave the phone backups'
   * out, they are under each backup's own node. */
  excludeSources?: number[]
}

// When a device's clock was wrong (`get_clock_doubts`): the first and last seconds
// as it said them, what to add to a date it wrote then (`null`: not known), and up
// to when it gave these times while it was right too.
export interface ClockDoubt {
  sourceId: number
  start: number
  end: number
  correction: number | null
  twice: number | null
}

// What a phone's battery chart shows (`get_battery_chart`): seconds since 1970, each
// series in order.
export interface BatteryChart {
  // When, and the percentage.
  levels: [number, number][]
  // The levels (their time) read first after the phone had gone off.
  restarts: number[]
  // `begun` is false where `start` is only when the phone was first seen plugged in; `end` is
  // `null` when it is not known: it was plugged in until `seen` at least, or until the record
  // stops. `supply` is one of the application's own words.
  charges: { start: number; begun: boolean; end: number | null; seen: number | null; supply: string }[]
  // Unlocked (`true`), locked, or one of the two (`null`: erased since).
  locks: [number, boolean | null][]
  power: [number, 'start' | 'stop' | 'either'][]
  // The times of `power` that are only bounds, on an Android phone: it stopped then or later, it was
  // started then or earlier.
  loose: number[]
}

export interface WindowsArtifactPage {
  rows: WindowsArtifactRow[]
  // Rows the query keeps, and rows the artefact has.
  matched: number
  total: number
  // Another one: the rows changed, the same place may hold another.
  state: string
}

export interface WindowsArtifactRow {
  id: number
  // The case's `source.id`.
  sourceId: number
  kind: string
  user: string | null
  occurred: string | null
  title: string | null
  // Column id -> value (a string, a number, or a list of strings).
  data: Record<string, unknown>
  // Where it came from: the file's row, its path, a locator inside it.
  originFileId: number | null
  originPath: string | null
  originLocator: string | null
  // The origin file's entry address: what the file browser reopens it by.
  originAddress: string | null
  tags: Tag[]
}

// --- Mail (`mail_commands.rs`) ---

export interface MailScope {
  kind: 'all' | 'profile' | 'account' | 'folder'
  id: number
}

export interface MailAccount {
  id: number
  name: string
  email: string
  kind: string
  serverDir: string
  messages: number
  deleted: number
}

export interface MailProfile {
  id: number
  // The case's `source.id` the profile was found in.
  sourceId: number
  client: string
  root: string
  name: string
  accounts: MailAccount[]
}

export interface MailFolder {
  id: number
  accountId: number
  parentId: number | null
  name: string
  path: string
  special: string | null
  messages: number
  deleted: number
}

export interface MailFile {
  fileId: number
  sourceId: number
  accountId: number | null
  role: 'mailbox' | 'config'
  path: string
  address: string | null
  size: number | null
}

export interface MailInfo {
  details: Record<string, unknown> | null
  files: MailFile[]
}

// What trying to decrypt a profile's saved logins came to.
export interface LoginsDecryption {
  state: 'nothing' | 'locked' | 'decrypted'
  // The master password that worked: the empty one, one of the case's
  // secrets, or the one typed.
  with: 'empty' | 'case' | 'typed' | null
  fields: number
  total: number
}

// A result of the content search: the row it stands for, shaped like a
// tagged item (so the lists that show those, and their navigation, show it).
export interface IndexCounts {
  files: number
  mail: number
  artifacts: number
  messengers: number
  // Rows of the file systems' journals (FSEvents) in the case, and whether
  // they are among `artifacts`.
  journalRows: number
  journals: boolean
}

// What a run indexes, or a search looks into: `journals` go with `artifacts`.
export interface ContentScope {
  files: boolean
  mail: boolean
  artifacts: boolean
  journals: boolean
  messages: boolean
}

// What the OCR engine needs and what is there.
export interface OcrStatus {
  // A run can start: the helper, Tesseract's library and a language.
  usable: boolean
  helper: boolean
  library: boolean
  languages: string[]
  // Where the engine's lib/ and tessdata/ are looked for.
  folder: string
  // Whether the helper can sandbox itself on this system.
  sandbox: boolean
}

export interface MailFileStat {
  fileId: number
  sourceId: number
  accountId: number | null
  account: string
  role: 'mailbox' | 'config'
  path: string
  address: string | null
  size: number | null
  folder: string
  messages: number
  unread: number
  replied: number
  forwarded: number
  starred: number
  deleted: number
  withAttachments: number
  encrypted: number
  signed: number
  threads: number
  first: string | null
  last: string | null
}

export interface MailRow {
  id: number
  sourceId: number
  fileId: number
  filePath: string
  fileAddress: string | null
  folderId: number
  folder: string
  account: string
  offset: number
  size: number
  subject: string
  fromName: string
  fromAddr: string
  to: string
  cc: string
  date: string | null
  messageId: string
  attachments: number
  flags: number
  status: string[]
  deleted: boolean
  pgp: string | null
  threadId: number | null
  depth: number
  threadCount: number
  tags: Tag[]
}

export interface MailPage {
  rows: MailRow[]
  matched: number
  total: number
  // Another one: the messages changed, the same place may hold another.
  state: string
}

export interface MailHeaderLine {
  name: string
  value: string
  original: string | null
}

export interface MailAttachment {
  index: number
  name: string
  mime: string
  size: number
  contentId: string | null
  inline: boolean
  isMessage: boolean
}

export interface MailDetail {
  headers: MailHeaderLine[]
  text: string | null
  html: string | null
  truncated: boolean
  attachments: MailAttachment[]
  pgp: { kind: 'encrypted' | 'signed' | null; form: string; notes: string[] }
  size: number
}

/** An attachment as a row of the file table (written by the Mail treatment). */
export interface MailAttachmentElement {
  fileId: number
  sourceId: number
  path: string
  address: string | null
  size: number | null
}

export interface MailMessage {
  row: MailRow
  detail: MailDetail | null
  error: string | null
  /** One per attachment of `detail`; `null` while the treatment hasn't written it. */
  attachmentElements: (MailAttachmentElement | null)[]
  /** An OpenPGP message: whether it opened, and to which keys it was written. */
  pgp: MailPgp | null
}

export type MailPgpState = 'decrypted' | 'signed' | 'noKey' | 'passphrase' | 'noKeyring' | 'failed'

/** What checking a signature against the profile's public keys came to. */
export interface MailPgpSignature {
  // The key that checked it is the one the message carries in its Autocrypt header.
  autocrypt: boolean
  verdict: 'valid' | 'invalid' | 'unknownKey' | 'unverified'
  signer: string | null
  fingerprint: string | null
  keyId: string | null
}

export interface MailPgpRecipient {
  keyId: string
  /** Whose key it is, when a keyring of the profile says. */
  name: string | null
  /** The profile holds the secret key. */
  held: boolean
}

export interface MailPgp {
  /** `smime`: opened with the case's certificates. */
  scheme: 'openpgp' | 'smime'
  state: MailPgpState
  recipients: MailPgpRecipient[]
  key: { fingerprint: string; userIds: string[]; origin: string } | null
  /** `profile` (the passphrase Thunderbird keeps), `case` (a secret of the case) or `empty`. */
  passphraseFrom: 'profile' | 'case' | 'empty' | null
  signed: boolean
  signature: MailPgpSignature | null
  /** Written to a passphrase alone, not to keys. */
  symmetric: boolean
  detail: string | null
}

export interface MailSource {
  text: string
  size: number
  truncated: boolean
}

// The list's request: the table's filters/search/sort plus the discussions.
export interface MailQuery {
  filters: ({ column: string } & ColumnFilter)[]
  search: string
  sort: { column: string; desc: boolean } | null
  threaded: boolean
  expanded: number[]
  /** Kept when carrying any of these tags (none: no tag filter). */
  tags: number[]
}


// --- Messengers ---

// A conversation of the "Messageries" treatment's result.
export interface MessengerChat {
  id: number
  accountId: number
  sourceId: number
  // The source the store was read from (a volume, a snapshot).
  sourceName: string
  // The application: `whatsapp`, `signal`, `telegram`. `telegram`.
  app: string
  account: string | null
  key: string
  // `direct`, `group`, `broadcast`, `status` or `other:<code>`.
  kind: string
  name: string | null
  archived: boolean
  hidden: boolean
  removed: boolean
  unread: number
  lastMessage: string | null
  created: string | null
  creator: string | null
  messages: number
  // A profile picture is kept for it (its own, or its person's).
  picture: boolean
}

// The volume's file a message carries.
export interface MessengerFile {
  fileId: number
  sourceId: number
  path: string
  address: string | null
  size: number | null
}

export interface MessengerMessage {
  id: number
  messageId: string | null
  fromMe: boolean
  sender: string | null
  senderName: string | null
  // UTC.
  sent: string | null
  // `text`, `image`, `video`, `audio`, `contact`, `location`, `link`,
  // `document`, `gif`, `sticker`, `system`, `call`, `deleted` or `other:<code>`.
  kind: string
  body: string | null
  status: number | null
  starred: boolean
  event: number | null
  attPath: string | null
  attUrl: string | null
  attTitle: string | null
  attSize: number | null
  attDuration: number | null
  attLatitude: number | null
  attLongitude: number | null
  attContact: string | null
  // Who and what it answers, when it is a reply.
  quote: string | null
  // The reactions to it, by emoji (`👍 Ada, Bob; ❤️ Eve`).
  reactions: string | null
  // Its earlier versions, oldest first, one line each (`date UTC: text`).
  edits: string | null
  // Who it reached and when, one line each (`name: Read date UTC`).
  receipts: string | null
  forwarded: number | null
  file: MessengerFile | null
  // The miniature the application kept, when the volume has it.
  thumb: MessengerFile | null
  // The miniature the store keeps in its own database (a link's preview...), a `data:` URL.
  thumbDataUrl: string | null
  tags: Tag[]
}

// A message with the conversation it is in (the bottom of the tags view).
export interface MessengerMessageDetail {
  chat: MessengerChat
  message: MessengerMessage
}

// What a part of the "Messageries" node shows: all of them, an application's
// overview, one of its lists, or one conversation.
export type MessengerScope =
  // `phone`: the phone's own applications only (the "Téléphone" node), else the messengers'.
  | { kind: 'all'; phone?: boolean }
  // An account: one application's store as read from one source -- its
  // overview, then its own lists: the account page, conversations, statuses,
  // contacts, media.
  | { kind: 'account'; account: number }
  | { kind: 'info' | 'chats' | 'statuses' | 'contacts' | 'media' | 'calls'; account: number }
  // The files of an application itself (databases, preferences...), whatever
  // account they belong to.
  | { kind: 'files'; app: string }
  | { kind: 'chat'; id: number }

export interface MessengerContact {
  id: number
  accountId: number
  app: string
  identifier: string
  // The owner's name for the person (the address book's).
  name: string | null
  // The name they gave themselves.
  pushName: string | null
  phone: string | null
  phoneLabel: string | null
  lid: string | null
  about: string | null
  aboutDate: string | null
  // When the application last saw them online (UTC).
  lastSeen: string | null
  addressBook: boolean
  // Conversations they are in.
  chats: number
  picture: boolean
}

// A profile picture asked for: whose (`owner`: `account`, `contact` or `chat`).
export interface MessengerAvatarRef {
  accountId: number
  owner: string
  key: string
}

export interface MessengerAvatar {
  accountId: number
  owner: string
  key: string
  // The miniature, as a `data:` URL.
  dataUrl: string
}

export interface MessengerMediaRow {
  messageId: number
  accountId: number
  chatId: number
  chatName: string | null
  chatKind: string
  app: string
  sent: string | null
  kind: string
  fromMe: boolean
  senderName: string | null
  title: string | null
  path: string
  size: number | null
  // None: the application names it but the acquisition lacks it.
  file: MessengerFile | null
}

export interface MessengerCallRow {
  messageId: number
  chatId: number
  chatName: string | null
  chatKey: string
  // UTC.
  sent: string | null
  fromMe: boolean
  senderName: string | null
  // What the application's log says (`call: voice, outgoing, 24 s`).
  text: string | null
}

export interface MessengerCalls {
  total: number
  rows: MessengerCallRow[]
}

export interface MessengerMedia {
  total: number
  rows: MessengerMediaRow[]
}

export interface MessengerFact {
  // `jid`, `phone`, `lid`, `profilePicture`, `devices`, `blocked`; Signal: `phone`, `serviceId`, `pni`, `deviceName`, `device`, `locked`; Telegram: `phone`, `username`.
  key: string
  value: string
}

// A database of the application, with the dates the volume gives it.
export interface MessengerDatabase {
  file: MessengerFile
  created: string | null
  modified: string | null
  accessed: string | null
  timeBasis: string | null
}

export interface MessengerStats {
  messages: number
  sent: number
  received: number
  firstMessage: string | null
  lastMessage: string | null
  direct: number
  groups: number
  otherChats: number
  archived: number
  hidden: number
  removed: number
  // Groups the owner administers.
  adminOf: number
  addressBook: number
}

export interface MessengerAccount {
  summary: MessengerSummary
  identifier: string | null
  name: string | null
  facts: MessengerFact[]
  // The owner's profile picture, when the volume has it.
  picture: MessengerFile | null
  databases: MessengerDatabase[]
  stats: MessengerStats
}

export type MessengerFileCategory =
  | 'database'
  | 'preferences'
  | 'log'
  | 'notification'
  | 'media'
  | 'thumbnail'
  | 'application'
  | 'other'

export interface MessengerAppFile {
  file: MessengerFile
  category: MessengerFileCategory
  created: string | null
  modified: string | null
  accessed: string | null
  timeBasis: string | null
}

export interface MessengerAppFiles {
  total: number
  // How many files each category has (the search applied, not the category).
  counts: { category: MessengerFileCategory; count: number }[]
  rows: MessengerAppFile[]
}

export type MessengerPresence = 'all' | 'present' | 'absent'

export interface MessengerSummary {
  accountId: number
  app: string
  sourceId: number
  // The source the store was read from (a volume, a snapshot).
  sourceName: string
  chats: number
  statuses: number
  messages: number
  contacts: number
  filesPresent: number
  filesAbsent: number
  // Media messages with no file recorded (never downloaded, or deleted).
  mediaWithoutFile: number
  // Calls the application's log holds.
  calls: number
  // The databases read, and the files beside them.
  databases: MessengerFile[]
}

export interface MessengerPicture {
  fileId: number
  // `ok` (dataUrl is a JPEG), `none` (nothing to draw) or `failed`.
  state: 'ok' | 'none' | 'failed'
  width: number
  height: number
  dataUrl: string | null
}

export interface MessengerMember {
  identifier: string
  name: string | null
  admin: boolean
  active: boolean
}

export interface MessengerPage {
  total: number
  messages: MessengerMessage[]
}

// What a file of a volume is, told from its content (`detect_volume_file`): `kind` is
// `disk`, `memory`, `archive` or `virtual_disk`, `null` when nothing tells.
export interface VolumeFileDetection {
  kind: VolumeFileKind | null
  label: string
  name: string
  size: number
}

export type VolumeFileKind = 'disk' | 'memory' | 'archive' | 'virtual_disk'

// A file of a volume added as a source (`add_volume_file`).
export interface AddedVolumeFile {
  source: CaseSourceSummary
  info: SourceInfo
}

/** The Timeline (`timeline_commands.rs`): what is looked at, when, in which zone. */
export interface TimelineQuery {
  /** `null`: all; empty: none. */
  sourceIds: number[] | null
  eventTypes: string[] | null
  users: string[] | null
  /** The name `prepareTimelineFilter` gave a filter on the text or the tags. */
  matched: string | null
  /** An IANA zone; `null`: UTC. */
  zone: string | null
  start: number
  end: number
}

export interface TimelinePart {
  sourceId: number
  family: 'file' | 'artifact' | 'mail' | 'messenger'
  state: 'missing' | 'stale' | 'ready'
  rows: number
  events: number
  odd: number
  undated: number
  builtOn: string | null
}

export interface TimelineState {
  prepared: boolean
  revision: number
  jobId: number | null
  sizeBytes: number
  parts: TimelinePart[]
}

export interface TimelineChart {
  unit: string
  /** The unit asked for gave more bars than can be drawn. */
  tooFine: boolean
  /** One instant more than there are bars. */
  bounds: number[]
  series: { key: string; counts: number[] }[]
  total: number
}

export interface TimelineCount {
  sourceId: number
  eventType: string
  category: string
  user: string
  count: number
}

export interface TimelineEventKey {
  eventType: string
  rowId: number
  local: boolean
  ts: number
  ns: number
}

export interface TimelineRow {
  key: TimelineEventKey
  /** The same from one build to the next. */
  id: string
  utc: number
  fall: 'ambiguous' | 'missing' | null
  family: TimelinePart['family']
  category: string
  sourceId: number
  user: string
  title: string
  detail: string | null
  path: string | null
  fileId: number | null
  address: string | null
  locator: string | null
  /** The date as the case has it. */
  raw: string | null
  precision: 'day' | 'minute' | 'second' | 'fraction' | null
  /** Dated by another clock than the device's: a mail, a message received. */
  elsewhere: boolean
  deleted: boolean
  isDir: boolean
  tags: Tag[]
  /** No longer in the case: the index is behind it. */
  gone: boolean
}

export interface TimelineElementDate {
  eventType: string
  /** The first and last of the elements asked for, on the axis. */
  first: number
  last: number
  count: number
  /** The event of the first. */
  key: TimelineEventKey
}

export interface TimelinePage {
  revision: number
  total: number
  rows: TimelineRow[]
}

export type TimelineOdd = 'unreadable' | 'zero' | 'tooOld' | 'future'

export interface TimelineOddRow {
  reason: TimelineOdd
  /** `raw` is the date as the case has it; its instants mean nothing. */
  row: TimelineRow
}

export interface TimelineSavedView {
  id: number
  name: string
  /** `SavedConfig` (utils/timeline.ts), as JSON. */
  config: string
  createdOn: string
  updatedOn: string
}

export interface TimelineProgressPayload {
  jobId: number
  phase: 'build' | 'search'
  done: number
  total: number
  sourceId: number
  family: TimelinePart['family']
}

export interface TimelineDonePayload {
  jobId: number
  phase: 'build' | 'search'
  cancelled: boolean
  error: string | null
}
