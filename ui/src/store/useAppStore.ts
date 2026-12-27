import { create } from 'zustand'
import { invalidateFileMarks, queryClient } from '../api/queryClient'
import { closeSource, deleteHost, deleteSource, listAllSourceTags, listTags } from '../api/tauri'
import type {
  AddedVolumeFile,
  CaseSourceSummary,
  CaseSummary,
  DeviceInfo,
  HostSummary,
  InventoryPhase,
  MailScope,
  MessengerScope,
  SourceInfo,
  Tag,
  TreatmentCurrentFile,
  TreatmentPhasePayload,
} from '../types/bindings'
import {
  addOrAbsorb,
  applyRelocatedSources,
  buildDeviceSubtree,
  buildPersistedTree,
  collectSourceIds,
  fileNodeId,
  findNodeById,
  flattenOpenedInfo,
  markDeviceOpened as markDeviceOpenedIn,
  markPersistedSourceOpened as markPersistedSourceOpenedIn,
  withPersistedChildren,
  nodeRowId,
  moveSubtreeHostId,
  reassignHostId,
  removeNode,
  setSourceInfoTimezone,
  type AddedSourceNode,
} from '../utils/addedSources'

export interface HighlightRange {
  offset: number
  len: number
}

interface AppStore {
  // The byte offset currently at the top of the hex/text viewport. Written
  // by HexViewer as the user scrolls, read by TextView so switching views
  // keeps looking at the same region without prop-drilling through
  // MainPanel.
  viewOffset: number
  setViewOffset: (offset: number) => void

  // The currently highlighted search match, if any. Written by SearchPanel,
  // read by HexViewer — one-way, so it cannot create a feedback loop with
  // the scroll-driven `viewOffset` above.
  highlightRange: HighlightRange | null
  setHighlightRange: (range: HighlightRange | null) => void

  resetViewport: () => void

  // The open case (§6), if any — `null` means no case is open, which gates
  // adding a source (backend-enforced too, this is just what drives the
  // UI: the case banner and the disabled state of the add-source actions).
  currentCase: CaseSummary | null
  setCurrentCase: (summary: CaseSummary | null) => void

  // Called after the backend `closeCase` command succeeds, to empty the
  // window (§6.5: closing a case clears the content, not the app) without
  // re-closing already-closed backend sources.
  clearCaseState: () => void

  // Sources explicitly added to the left panel (spec: the panel starts
  // empty and only ever shows what's been added, never the live system
  // device list on its own). See `utils/addedSources.ts` for the tree
  // shape and merge/absorb logic this only wires up to `set()`.
  addedSources: AddedSourceNode[]

  // Every non-deleted host in the case (§6.4), for host-grouping labels in
  // the tree (`groupRootsByHost`) and, later, the host picker. Populated
  // via `listHosts()` right after a case opens, alongside
  // `loadPersistedSources`.
  hosts: HostSummary[]
  setHosts: (hosts: HostSummary[]) => void
  // What "Ajouter comme source…" hands a file of a volume to once the backend
  // recorded it: AppShell's pipeline (partitions found, a root of the volume's host
  // added to the tree and selected), registered by AppShell for its lifetime.
  volumeFileAdded: ((added: AddedVolumeFile) => Promise<void>) | null
  setVolumeFileAdded: (handler: ((added: AddedVolumeFile) => Promise<void>) | null) => void

  // Tags and notes (§6.1, §6.5). `allTags` is the case's whole tag
  // vocabulary (for the picker and the manager); `sourceTags` maps a case
  // source row id to the tags currently on it (for the tree's chips and
  // the InfoPanel). Both are loaded when a case opens and refreshed by
  // `reloadTags()` after any tag mutation — kept in the store rather than
  // fetched per component so one round trip feeds the whole tree.
  allTags: Tag[]
  sourceTags: Record<number, Tag[]>
  reloadTags: () => Promise<void>

  // The host id most recently resolved by a file or device add, this
  // session — the `HostPicker`'s default and `handleOpenFile`'s silent
  // reuse target (§6.4's "adding a file stays silent" decision). `null`
  // only before any source has been added yet this session. Set as a side
  // effect of `addFileSource`/`addDeviceSource`/`reassignHost`, not its
  // own setter — nothing needs to set it independently of one of those.
  lastUsedHostId: number | null

  // Adding a FILE opens it immediately (files have no lock/subtree
  // concept, matching the app's original single-file-open behavior) and
  // activates it. Deliberately asymmetric with `addDeviceSource` below,
  // which activates nothing -- there is no single obvious node to select
  // when a whole disk subtree was just pinned. The backend has no
  // dedup-by-path of its own (`open_file` always allocates a fresh
  // sourceId), so a re-add of an already-present path closes the
  // redundant just-opened backend source and re-activates the existing
  // entry instead of keeping a leaked, untracked duplicate open.
  // `children` is only ever non-empty for a disk image whose partition
  // table was detected and persisted at add time (§5.3) — see
  // `AppShell.tsx`'s `handleAddPathLike`.
  addFileSource: (info: SourceInfo, children?: AddedSourceNode[]) => SourceInfo

  // Pins `device`'s full descendant subtree (from the already-fetched
  // unprivileged `allDevices` list) into `addedSources`, absorbing any
  // previously-standalone entries it now covers and carrying their open
  // state forward. `hostId`/`rowIds` are already resolved by the caller
  // (awaited `recordDeviceSubtree`) before this runs — unlike
  // `addFileSource`, a device pin never happens ahead of its backend
  // persistence. Does not open/activate anything itself.
  addDeviceSource: (
    device: DeviceInfo,
    allDevices: DeviceInfo[],
    hostId: number,
    rowIds: Record<string, number>,
  ) => void

  // Called once a locked device node has actually been opened (privileged
  // read, direct click-to-open, see `AddedSourcesTree.handleOpenDevice`) —
  // records its SourceInfo in place and activates it.
  markDeviceOpened: (deviceId: string, info: SourceInfo) => void

  // Populates the tree with a case's already-recorded sources (§6.4) as
  // "not open" nodes right after `openCase` succeeds — replaces rather
  // than merges, since `addedSources` is always empty at that point
  // (add-a-source is gated on an open case, and closing one already clears
  // it via `clearCaseState`).
  loadPersistedSources: (sources: CaseSourceSummary[]) => void

  // Flips once the *whole* case-open sequence (`AppShell`'s `onOpened`
  // promise chain -- sources, hosts, tags, and `refreshCaseImageChildren`'s
  // own idempotent partition/APFS-child detection) has settled -- not on
  // the first `loadPersistedSources` alone, which fires again from inside
  // `refreshCaseImageChildren` and would otherwise race a still-in-flight
  // restore: `AddedSourcesTree`'s restore effect opens the previously
  // active node via `markPersistedSourceOpened`, and that second
  // `loadPersistedSources` rebuilds the whole tree from scratch (every
  // node's `sourceInfo` back to `null`), silently undoing it if it lands
  // after. Also covers a genuinely sourceless case, unlike inferring
  // "loaded" from `addedSources.length > 0`.
  sourcesLoaded: boolean
  markSourcesLoaded: () => void

  // Appends a single already-built `'persisted'` root node — used once a
  // folder walk (§5.1) finishes: `fetchFolderSubtree`'s flat result, run
  // through `buildPersistedTree`, always yields exactly one root (the
  // folder itself has no parent). Unlike `loadPersistedSources`, this
  // merges into the existing tree rather than replacing it — the folder
  // is a brand new addition mid-session, not the case's whole known state.
  addPersistedRoot: (root: AddedSourceNode) => void
  // Nests sources recorded under an existing volume since the tree was drawn
  // (a volume's phone backups, found by its inventory) below its node.
  addPersistedChildren: (parentRowId: number, rows: CaseSourceSummary[]) => void

  // Called once a persisted node's lazy reopen (direct click-to-open, see
  // `AddedSourcesTree.handleReopenPersisted`) succeeds — records its
  // SourceInfo in place and activates it, the
  // `persisted`-node counterpart of `markDeviceOpened`.
  markPersistedSourceOpened: (nodeId: string, info: SourceInfo) => void
  // Same, without making it the active source -- for opening sources in the
  // background (a treatment over several volumes): activating each one
  // switched the browser to another volume under its unchanged path, whose
  // addresses then pointed into the wrong MFT (2026-10-01).
  recordPersistedSourceOpened: (nodeId: string, info: SourceInfo) => void

  // Source ids confirmed to fail every read after a successful open —
  // macOS's EPERM-at-open case is deferred to read time (see
  // `OpenDevice::Failed` in the helper), so whether a device is actually
  // locked by the system can only be known after a probe read, not from
  // `DeviceInfo` alone. `isOsReserved` is the pre-open advisory guess;
  // this is the confirmed fact once known.
  lockedSourceIds: Set<number>
  markSourceLocked: (sourceId: number) => void

  // What is being done that takes a while and has no window of its own: adding
  // a source, opening a case, opening a source of the tree (`withActivity`).
  // `ActivityModal` shows them once one has lasted a moment; none is ever left
  // without a word on what the application is doing.
  activities: Activity[]
  beginActivity: (title: string, detail?: string | null) => number
  updateActivity: (id: number, patch: ActivityPatch) => void
  endActivity: (id: number) => void

  // Missing sources left unavailable (§6.4): case row ids of the top-most
  // missing sources found at case open (`findMissingSources`) -- anything
  // read through one of them is unavailable too (`isNodeUnavailable`).
  // Re-checked at every case open, never persisted.
  unavailableRowIds: Set<number>
  setUnavailableRowIds: (ids: number[]) => void
  // Missing sources still to be offered a new location, one dialog at a
  // time (`RelocateSourceModal`) -- filled at case open, or with one row
  // by the tree's "Choisir un nouvel emplacement…".
  relocationQueue: number[]
  enqueueRelocation: (ids: number[]) => void
  dequeueRelocation: (id: number) => void
  // A successful `relocateSource`: the tree gets the new locations, and
  // the source is available again.
  applyRelocation: (sourceRowId: number, rows: CaseSourceSummary[]) => void

  // The source currently shown in the main panel (hex/text/details) and
  // driving the search bar — at most one at a time, regardless of how many
  // sources are added.
  activeSourceInfo: SourceInfo | null
  setActiveSourceInfo: (info: SourceInfo | null) => void

  // The folder node (§5.1) currently browsed in the main panel's directory
  // browser (`DirectoryBrowser`, X-Ways-style) -- a folder has no
  // `SourceInfo` (never a `DataSource`, see `record_folder_tree`'s doc
  // comment), so it needs a selection concept of its own rather than
  // reusing `activeSourceInfo`. Mutually exclusive with it in practice
  // (`AppShell.handleFolderSelected`/`handleSourceSelected` each clear the
  // other), but not enforced at the type level here -- `MainPanel` just
  // gives `activeSourceInfo` priority when both happen to be set.
  activeFolderNode: Extract<AddedSourceNode, { kind: 'persisted' }> | null
  setActiveFolderNode: (node: Extract<AddedSourceNode, { kind: 'persisted' }> | null) => void

  // A tag or "Notes" picked in the Artefacts tab (§9) -- the main panel
  // shows `ArtifactFilesList` instead of a source/folder/APFS view while
  // this is set. Mutually exclusive with the three fields above (selecting
  // any of them, or opening a file from the list itself, clears this).
  // `{ kind: 'empty' }` is distinct from `null`: it means the Artefacts tab
  // itself is active but nothing has been picked in it yet, so the central
  // panel shows a plain "choose an artefact" invite instead of falling
  // back to whatever source/folder was active before switching tabs --
  // `null` means the Sources tab is active (or no case is open), where
  // that fallback is exactly what's wanted. See `LeftTree`'s tab buttons.
  activeArtifactView:
    | { kind: 'tag'; tagId: number; tagName: string }
    | { kind: 'notes' }
    | { kind: 'windows'; artifactId: string; browser?: string; source?: number }
    | { kind: 'mail'; scope: MailScope }
    | { kind: 'messenger'; scope: MessengerScope }
    | { kind: 'empty' }
    | null
  setActiveArtifactView: (
    view:
      | { kind: 'tag'; tagId: number; tagName: string }
      | { kind: 'notes' }
      | { kind: 'windows'; artifactId: string; browser?: string; source?: number }
      | { kind: 'mail'; scope: MailScope }
      | { kind: 'messenger'; scope: MessengerScope }
      | { kind: 'empty' }
      | null,
  ) => void

  // What the Recherche tab shows: a raw search's hits, or an advanced
  // search's term. `null`: nothing picked yet.
  activeSearchView: SearchView | null
  setActiveSearchView: (view: SearchView | null) => void
  // "Recherche simple…" open.
  rawSearchDialog: boolean
  setRawSearchDialog: (open: boolean) => void
  // The raw searches running, by search id: their progress.
  rawSearchProgress: Record<number, RawSearchProgress>
  setRawSearchProgress: (searchId: number, progress: RawSearchProgress | null) => void

  // When `activeSourceInfo` is a mounted filesystem volume, the POSIX path
  // (`/`, `/DIR/SUB`) the central `FilesystemBrowser` should open at --
  // driven by a directory pick in the left tree's lazy subtree (X-Ways-
  // style). `null` means the volume root. The directory listing itself is
  // never persisted (the browser re-reads `list_filesystem_dir` on
  // demand), but this path's own value is, as part of the Sources tree's
  // UI state -- see `AddedSourcesTree`'s restore/save effects.
  fsBrowsePath: string | null
  setFsBrowsePath: (path: string | null) => void
  // Bumped by a click on the volume or a folder of the Sources tree, even when
  // it changes no path: `FilesystemBrowser` then drops its selection and picks
  // its default again (nothing for the volume itself, "." for a folder).
  browseResetTick: number
  bumpBrowseReset: () => void

  // A one-shot hint for `FilesystemBrowser`: the next time it lands on
  // `dir` (right after `fsBrowsePath` is set to it), select the entry at
  // `address` (or, for a pre-file-table mark with none, named `name`) instead of its usual default ("." if that entry exists) --
  // consumed and cleared as soon as the browser acts on it (a match or not,
  // see `FilesystemBrowser`'s own effect), so it never lingers to misfire
  // against a later, unrelated navigation to the same directory. Set by
  // `AppShell.handleArtifactFileOpen` ("Aller à la source" / a double click
  // in the Artefacts table) so the file itself ends up selected, not just
  // its containing directory.
  pendingFsSelection: PendingFsSelection | null
  setPendingFsSelection: (selection: PendingFsSelection | null) => void
  // A row of the Windows artefacts / a mail message to land on, set when the
  // list of what a tag marks sends the examiner to its origin: the table
  // opens the page holding it and selects it, then clears this.
  pendingArtifactSelection: { artifactId: string; id: number } | null
  setPendingArtifactSelection: (selection: { artifactId: string; id: number } | null) => void
  pendingMailSelection: { id: number } | null
  // A message of a conversation to land on (opened from the tags view): where
  // it sits, so the conversation loads the page holding it.
  pendingMessengerSelection: { chatId: number; messageId: number; position: number } | null
  setPendingMailSelection: (selection: { id: number } | null) => void
  setPendingMessengerSelection: (
    selection: { chatId: number; messageId: number; position: number } | null,
  ) => void

  // Mirrors whichever row is currently selected in the central
  // `FilesystemBrowser` (kept there as the richer, local `volumeSelection`
  // -- this is only the slice `AddedSourcesTree`'s own save/restore effect
  // needs to persist it into `ui_state` alongside `fsBrowsePath`, the same
  // way that effect already persists which directory is open). Written by
  // `MainPanel`'s `onEntrySelected` on every selection change, `null` when
  // nothing is selected. Restored via `setPendingFsSelection` -- once
  // `fsBrowsePath`'s own restored directory has loaded, `FilesystemBrowser`
  // auto-selects it exactly as it would for "Aller à la source".
  fsBrowseSelection: PendingFsSelection | null
  setFsBrowseSelection: (selection: PendingFsSelection | null) => void

  // Each case volume's inventory into the file table (§9), by case row id
  // -- fed by `AppShell`'s `inventory://*` listeners, started by
  // `VolumeView`. Absent = never started this session.
  inventories: Record<number, InventoryState>
  setInventory: (sourceRowId: number, state: InventoryState) => void

  // The "Traitements" job currently shown by `TreatmentProgressModal`, if
  // any -- one at a time (unlike `inventories`, an explicitly-started
  // action, not a per-volume background job). `null` when none is running
  // or being shown.
  treatmentJob: TreatmentJobState | null
  setTreatmentJob: (job: TreatmentJobState | null) => void
  // The "Traitements" dialog choosing the sources to run a treatment on
  // (`TreatmentSourcesModal`) -- `null` when closed. Opened from the
  // browser's context menu, it runs on that selection instead.
  treatmentDialog: TreatmentKind | null
  treatmentSelection: TreatmentSelection | null
  // Sources ticked when the window opens (the status bar's "à mettre à jour"):
  // none otherwise.
  treatmentPreset: number[] | null
  setTreatmentDialog: (
    kind: TreatmentKind | null,
    selection?: TreatmentSelection | null,
    preset?: number[] | null,
  ) => void

  // A source of the tree being exported as a disk image (§18,
  // `AcquisitionModal`'s `openSource`) -- `null` when closed.
  imageExportSource: SourceInfo | null
  setImageExportSource: (info: SourceInfo | null) => void

  // A file single-clicked in the central `FilesystemBrowser`, opened as a
  // transient `fs_file` source just to drive the panel's bottom half
  // (hex/text/details) and the search bar without leaving the browser --
  // `activeSourceInfo` stays the volume. The setter releases the previously
  // previewed transient source. `null` = no preview (bottom half falls back
  // to the volume).
  previewSource: SourceInfo | null
  setPreviewSource: (info: SourceInfo | null) => Promise<void>

  // In-memory counterpart of a successful `setSourceTimezone` IPC call
  // (§6.6, InfoPanel) -- updates `activeSourceInfo` (if it's the same
  // source) and the matching node in `addedSources`, wherever it sits, so
  // the new override is reflected without waiting for a case reopen. Does
  // not itself call `setSourceTimezone` -- the caller awaits that first.
  updateActiveSourceTimezone: (timezone: string | null) => void

  // Removes the currently active source from the tree, wherever it sits
  // Removes the node with the given tree id, wherever it sits (top-level
  // or nested, a whole added disk or a single opened descendant) — its own
  // children, if any, go with it. Every backend resource held anywhere in
  // that subtree (the node itself plus any already-opened descendants) is
  // explicitly closed first, not just dropped from state, to avoid leaking
  // open handles/unmounted volumes. Also soft-deletes the node's own case
  // row (and its whole descendant subtree, cascaded server-side — see
  // `sources::soft_delete`) via `deleteSource` when its row id is known
  // (`nodeRowId`) — a real persisted removal (§6.4), not just hiding it
  // from this session's tree, so it doesn't reappear on the next case
  // reopen. Rejects (state left untouched) if that delete fails; callers
  // should surface the error rather than assume success. The tree's own
  // right-click "Supprimer" (§6.5, behind a confirmation) is the only
  // caller — deliberately the sole removal path, so every deletion goes
  // through the same warning regardless of which node it targets.
  removeSourceNode: (nodeId: string) => Promise<void>

  // In-memory counterpart of a successful `mergeHosts(intoId, fromId)` IPC
  // call (§6.4, `ManageHostsModal`) -- regroups every node under `fromId`
  // to `intoId` immediately, drops `fromId` from `hosts`, and updates
  // `lastUsedHostId` if it pointed at the now-merged-away host. Does not
  // itself call `mergeHosts` -- the caller awaits that first, so the tree
  // never shows a merge the case file doesn't have too.
  reassignHost: (fromId: number, intoId: number) => void

  // Deletes `hostId` and every source under it (`deleteHost`, persisted
  // first, so a rejection leaves the tree untouched), then closes whatever
  // of those sources is open and drops them from the tree -- the host-level
  // counterpart of `removeSourceNode`.
  removeHost: (hostId: number) => Promise<void>

  // In-memory counterpart of a successful `moveSourceToHost(rowId, ...)` IPC
  // call (§6.4, "Déplacer vers un hôte…") -- moves just `rowId`'s own
  // subtree to `hostId`, unlike `reassignHost` above (every node sharing
  // one host). Does not itself call `moveSourceToHost` -- the caller awaits
  // that first, same convention as `reassignHost`.
  moveSourceHost: (rowId: number, hostId: number) => void
}

export interface PendingFsSelection {
  dir: string
  name: string
  address: string | null
}

// `jobId` is `null` until `startVolumeInventory` answers (events for the
// job may arrive before that and are taken). `done` with `found === 0`
// means inventoried in an earlier session -- nothing to report.
export interface InventoryState {
  jobId: number | null
  found: number
  // Current step and its own progress -- absent until the first progress
  // event of a run.
  phase?: InventoryPhase
  step?: number
  steps?: number
  processed?: number | null
  total?: number | null
  done: boolean
  cancelled: boolean
  error: string | null
}

// `jobId` is `null` until `startTypeIdentification` answers.
// The "Traitements" jobs (`treatment_commands.rs`).
export type TreatmentKind =
  | 'typeId'
  | 'hashing'
  | 'archives'
  | 'embedded'
  | 'thumbnails'
  | 'perceptual'
  | 'hashCompare'
  | 'perceptualCompare'
  | 'extraction'
  | 'windowsArtifacts'
  | 'browsers'
  | 'macos'
  | 'ios'
  | 'android'
  | 'linux'
  | 'dvr'
  | 'memory'
  | 'mail'
  | 'messengers'
  | 'phone'
  | 'indexing'
  | 'textSearch'

// Entries selected in the browser a treatment runs on (a folder: every
// file below it), on the volume open as `sourceId`.
export interface TreatmentSelection {
  sourceId: number
  addresses: string[]
}

export interface TreatmentJobState {
  kind: TreatmentKind
  jobId: number | null
  filesDone: number
  filesTotal: number
  // 0/0 for a treatment not weighed by size (type identification).
  bytesDone: number
  bytesTotal: number
  sourceIndex: number
  sourceCount: number
  // Results found so far by a search (all terms together); null for a
  // treatment that finds none.
  hits?: number | null
  // Large files in progress (hashing), shown under the overall bar.
  current: TreatmentCurrentFile[]
  // What the startup is doing, until the first progress event.
  phase?: TreatmentPhasePayload | null
  finished: boolean
  cancelled: boolean
  error: string | null
  // What the run produced outside the case: an extraction's report.
  output?: string | null
  // Files left alone for their size, and the rows an inclusion added.
  skippedBySize?: number
  added?: number | null
  // Files read in part only: named in the case's journal.
  incomplete?: number
}

// `landOn`: a result to open the page of and select (from the tag view) --
// a new object each time, so landing again on the same one does it again.
export type SearchView =
  | { kind: 'raw'; searchId: number; landOn?: { hitId: number } }
  | { kind: 'text'; searchId: number; termId: number; landOn?: { hitId: number } }

export interface RawSearchProgress {
  jobId: number
  done: number
  total: number
  phase: 'scan' | 'files'
  hits: number
}

// A long operation the interface is waiting for (`withActivity`).
export interface Activity {
  id: number
  title: string
  // What it is doing now: a step, a name.
  detail: string | null
  // How far, when it is known (3 of 7 images read).
  step: { done: number; total: number } | null
  startedAt: number
}
export type ActivityPatch = Partial<Pick<Activity, 'title' | 'detail' | 'step'>>
let nextActivityId = 0

export const useAppStore = create<AppStore>((set, get) => ({
  viewOffset: 0,
  setViewOffset: (offset) => set({ viewOffset: offset }),
  highlightRange: null,
  setHighlightRange: (range) => set({ highlightRange: range }),
  resetViewport: () => set({ viewOffset: 0, highlightRange: null }),

  currentCase: null,
  setCurrentCase: (summary) => set({ currentCase: summary }),
  clearCaseState: () => {
    // Release every backend handle the tree still holds before forgetting
    // it. An open source is a real OS resource -- a file descriptor, an
    // EWF decoder's buffers, or a physical device the privileged helper
    // unmounted for exclusive access -- and closing a case used to just
    // drop the references, leaving all of that open for the rest of the
    // session. Same fire-and-forget shape as `removeSubtree`'s own closes.
    const { addedSources, previewSource } = get()
    addedSources.flatMap(collectSourceIds).forEach((id) => void closeSource(id))
    if (previewSource) void closeSource(previewSource.sourceId)
    // Cached reads are keyed on runtime source ids (all closed now) or on
    // case-DB row ids the next case reuses -- none of it may carry over.
    queryClient.clear()
    set({
      currentCase: null,
      addedSources: [],
      hosts: [],
      allTags: [],
      sourceTags: {},
      lastUsedHostId: null,
      activeSourceInfo: null,
      activeFolderNode: null,
      activeArtifactView: null,
      activeSearchView: null,
      rawSearchDialog: false,
      fsBrowsePath: null,
      pendingFsSelection: null,
      pendingArtifactSelection: null,
      pendingMailSelection: null,
      pendingMessengerSelection: null,
      fsBrowseSelection: null,
      inventories: {},
      treatmentJob: null,
      treatmentDialog: null,
      treatmentSelection: null,
      treatmentPreset: null,
      imageExportSource: null,
      previewSource: null,
      lockedSourceIds: new Set(),
      unavailableRowIds: new Set(),
      relocationQueue: [],
      sourcesLoaded: false,
    })
  },

  addedSources: [],
  sourcesLoaded: false,

  hosts: [],
  setHosts: (hosts) => set({ hosts }),
  volumeFileAdded: null,
  setVolumeFileAdded: (handler) => set({ volumeFileAdded: handler }),

  allTags: [],
  sourceTags: {},
  reloadTags: async () => {
    const [allTags, perSource] = await Promise.all([listTags(), listAllSourceTags()])
    const sourceTags: Record<number, Tag[]> = {}
    for (const entry of perSource) sourceTags[entry.sourceId] = entry.tags
    set({ allTags, sourceTags })
    // Every tag mutation ends here -- the per-file lists showing tag
    // chips (browser column, Artefacts tables) follow along.
    invalidateFileMarks()
  },

  lastUsedHostId: null,

  addFileSource: (info, children = []) => {
    const id = fileNodeId(info)
    const existing = get().addedSources.find((n) => n.kind === 'file' && n.id === id)
    if (existing && existing.kind === 'file') {
      // The caller already opened `info` via `openFile` before this runs
      // (dedup can only happen after the fact — the path isn't known until
      // the native picker returns) — close that redundant backend source
      // rather than leaking an untracked open file handle.
      void closeSource(info.sourceId)
      set({ activeSourceInfo: existing.sourceInfo })
      return existing.sourceInfo
    }
    const node: AddedSourceNode = { kind: 'file', id, hostId: info.hostId, sourceInfo: info, children }
    set((s) => ({
      addedSources: [...s.addedSources, node],
      activeSourceInfo: info,
      lastUsedHostId: info.hostId,
    }))
    return info
  },

  addDeviceSource: (device, allDevices, hostId, rowIds) => {
    const roots = get().addedSources
    const previouslyOpened = flattenOpenedInfo(roots)
    const newRoot = buildDeviceSubtree(device, allDevices, previouslyOpened, hostId, rowIds)
    set({ addedSources: addOrAbsorb(roots, newRoot), lastUsedHostId: hostId })
  },

  markDeviceOpened: (deviceId, info) => {
    set((s) => ({
      addedSources: markDeviceOpenedIn(s.addedSources, deviceId, info),
      activeSourceInfo: info,
    }))
  },

  loadPersistedSources: (sources) => set({ addedSources: buildPersistedTree(sources) }),
  markSourcesLoaded: () => set({ sourcesLoaded: true }),

  addPersistedRoot: (root) =>
    set((s) => ({
      addedSources: [...s.addedSources, root],
      lastUsedHostId: root.hostId,
    })),

  addPersistedChildren: (parentRowId, rows) =>
    set((s) => ({ addedSources: withPersistedChildren(s.addedSources, parentRowId, rows) })),

  markPersistedSourceOpened: (nodeId, info) => {
    set((s) => ({
      addedSources: markPersistedSourceOpenedIn(s.addedSources, nodeId, info),
      activeSourceInfo: info,
    }))
  },

  recordPersistedSourceOpened: (nodeId, info) => {
    set((s) => ({ addedSources: markPersistedSourceOpenedIn(s.addedSources, nodeId, info) }))
  },

  lockedSourceIds: new Set(),
  markSourceLocked: (sourceId) =>
    set((s) => ({ lockedSourceIds: new Set(s.lockedSourceIds).add(sourceId) })),

  activities: [],
  beginActivity: (title, detail = null) => {
    const id = ++nextActivityId
    set((s) => ({
      activities: [...s.activities, { id, title, detail, step: null, startedAt: Date.now() }],
    }))
    return id
  },
  updateActivity: (id, patch) =>
    set((s) => ({
      activities: s.activities.map((a) => (a.id === id ? { ...a, ...patch } : a)),
    })),
  endActivity: (id) => set((s) => ({ activities: s.activities.filter((a) => a.id !== id) })),

  unavailableRowIds: new Set(),
  setUnavailableRowIds: (ids) => set({ unavailableRowIds: new Set(ids) }),
  relocationQueue: [],
  enqueueRelocation: (ids) =>
    set((s) => ({
      relocationQueue: [...s.relocationQueue, ...ids.filter((id) => !s.relocationQueue.includes(id))],
    })),
  dequeueRelocation: (id) =>
    set((s) => ({ relocationQueue: s.relocationQueue.filter((q) => q !== id) })),
  applyRelocation: (sourceRowId, rows) =>
    set((s) => {
      const unavailableRowIds = new Set(s.unavailableRowIds)
      unavailableRowIds.delete(sourceRowId)
      return {
        addedSources: applyRelocatedSources(s.addedSources, rows),
        unavailableRowIds,
        relocationQueue: s.relocationQueue.filter((q) => q !== sourceRowId),
      }
    }),

  activeSourceInfo: null,
  setActiveSourceInfo: (info) => set({ activeSourceInfo: info }),

  activeFolderNode: null,
  setActiveFolderNode: (node) => set({ activeFolderNode: node }),

  activeArtifactView: null,
  setActiveArtifactView: (view) => set({ activeArtifactView: view }),
  activeSearchView: null,
  setActiveSearchView: (view) => set({ activeSearchView: view }),
  rawSearchDialog: false,
  setRawSearchDialog: (open) => set({ rawSearchDialog: open }),
  rawSearchProgress: {},
  setRawSearchProgress: (searchId, progress) =>
    set((s) => {
      const next = { ...s.rawSearchProgress }
      if (progress) next[searchId] = progress
      else delete next[searchId]
      return { rawSearchProgress: next }
    }),

  fsBrowsePath: null,
  setFsBrowsePath: (path) => set({ fsBrowsePath: path }),
  browseResetTick: 0,
  bumpBrowseReset: () => set((s) => ({ browseResetTick: s.browseResetTick + 1 })),

  pendingFsSelection: null,
  setPendingFsSelection: (selection) => set({ pendingFsSelection: selection }),
  pendingArtifactSelection: null,
  setPendingArtifactSelection: (selection) => set({ pendingArtifactSelection: selection }),
  pendingMailSelection: null,
  setPendingMailSelection: (selection) => set({ pendingMailSelection: selection }),
  pendingMessengerSelection: null,
  setPendingMessengerSelection: (selection) => set({ pendingMessengerSelection: selection }),

  fsBrowseSelection: null,
  setFsBrowseSelection: (selection) => set({ fsBrowseSelection: selection }),

  inventories: {},
  setInventory: (sourceRowId, state) =>
    set((s) => ({ inventories: { ...s.inventories, [sourceRowId]: state } })),

  treatmentJob: null,
  setTreatmentJob: (job) => set({ treatmentJob: job }),
  treatmentDialog: null,
  treatmentSelection: null,
  treatmentPreset: null,
  setTreatmentDialog: (kind, selection = null, preset = null) =>
    set({
      treatmentDialog: kind,
      treatmentSelection: kind ? selection : null,
      treatmentPreset: kind ? preset : null,
    }),
  imageExportSource: null,
  setImageExportSource: (info) => set({ imageExportSource: info }),

  previewSource: null,
  setPreviewSource: async (info) => {
    const prev = get().previewSource
    set({ previewSource: info })
    if (prev && prev.sourceId !== info?.sourceId) {
      try {
        await closeSource(prev.sourceId)
      } catch {
        // transient source; a failed close just leaks one handle for the
        // rest of the session, not worth surfacing
      }
    }
  },

  updateActiveSourceTimezone: (timezone) => {
    set((s) => ({
      activeSourceInfo: s.activeSourceInfo
        ? { ...s.activeSourceInfo, displayTimezone: timezone }
        : null,
      addedSources: s.activeSourceInfo
        ? setSourceInfoTimezone(s.addedSources, s.activeSourceInfo.sourceId, timezone)
        : s.addedSources,
    }))
  },

  removeSourceNode: async (nodeId) => {
    const node = findNodeById(get().addedSources, nodeId)
    if (node) await removeSubtree(node, get, set)
  },

  removeHost: async (hostId) => {
    await deleteHost(hostId)
    const { addedSources, activeSourceInfo, lastUsedHostId, hosts } = get()
    const removed = addedSources.filter((n) => n.hostId === hostId)
    const removedSourceIds = removed.flatMap(collectSourceIds)
    removedSourceIds.forEach((id) => void closeSource(id))
    const wasActive = activeSourceInfo && removedSourceIds.includes(activeSourceInfo.sourceId)
    set({
      addedSources: addedSources.filter((n) => n.hostId !== hostId),
      ...(wasActive ? { activeSourceInfo: null, ...dropPreview() } : {}),
      hosts: hosts.filter((h) => h.id !== hostId),
      lastUsedHostId: lastUsedHostId === hostId ? null : lastUsedHostId,
    })
    // What was found in its sources leaves the views with them.
    void queryClient.invalidateQueries()
  },

  reassignHost: (fromId, intoId) => {
    set((s) => ({
      addedSources: reassignHostId(s.addedSources, fromId, intoId),
      hosts: s.hosts.filter((h) => h.id !== fromId),
      lastUsedHostId: s.lastUsedHostId === fromId ? intoId : s.lastUsedHostId,
    }))
  },

  moveSourceHost: (rowId, hostId) => {
    set((s) => ({ addedSources: moveSubtreeHostId(s.addedSources, rowId, hostId) }))
  },
}))

// A preview (a file previewed inside a volume) always belongs to the active
// volume: when that volume goes away, the preview's own transient backend
// source is closed and forgotten with it.
function dropPreview(): Partial<AppStore> {
  const { previewSource } = useAppStore.getState()
  if (previewSource) void closeSource(previewSource.sourceId)
  return { previewSource: null }
}

// `removeSourceNode`'s own helper: persists the removal
// first (`deleteSource`, cascading server-side to the whole subtree — see
// `sources::soft_delete`) when `node`'s own case row id is known
// (`nodeRowId`), so a rejection leaves the tree untouched instead of
// showing a source as gone that the case file still has. Only then closes
// every backend resource held anywhere in `node`'s own subtree (not just
// dropped from state, to avoid leaking an open handle/unmounted volume),
// removes it from the tree, and clears `activeSourceInfo` if the removed
// subtree was what it pointed to.
async function removeSubtree(
  node: AddedSourceNode,
  get: () => AppStore,
  set: (partial: Partial<AppStore>) => void,
) {
  const rowId = nodeRowId(node)
  if (rowId != null) {
    await deleteSource(rowId)
  }
  // Read now: erasing what came from it can take minutes, and other sources (or
  // volumes of this one) may have been opened meanwhile.
  const { addedSources, activeSourceInfo } = get()
  const removedSourceIds = collectSourceIds(findNodeById(addedSources, node.id) ?? node)
  removedSourceIds.forEach((sourceId) => void closeSource(sourceId))
  const wasActive = activeSourceInfo && removedSourceIds.includes(activeSourceInfo.sourceId)
  set({
    addedSources: removeNode(addedSources, node.id),
    ...(wasActive ? { activeSourceInfo: null, ...dropPreview() } : {}),
  })
  // What was found in it leaves the views with it.
  void queryClient.invalidateQueries()
}
