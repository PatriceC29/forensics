import { useTimelineStore } from '../../store/useTimelineStore'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  getSourceInfo,
  getSourcesTreeState,
  listHosts,
  moveSourceToHost,
  openDevice,
  resetSource,
  readWindow,
  setSourcesTreeState,
  startVolumeInventory,
} from '../../api/tauri'
import { queryClient } from '../../api/queryClient'
import { useAppStore, type PendingFsSelection } from '../../store/useAppStore'
import type { DeviceInfo, HostChoiceDto, SourceInfo } from '../../types/bindings'
import {
  deviceIdentity,
  deviceKindIcon,
  deviceKindTitle,
  ensureSourceOpen,
  fileKindIcon,
  fileKindTitle,
  findNodeById,
  findNodeBySourceId,
  groupRootsByHost,
  isByteRange,
  unavailableNodeIds,
  nodeDisplayName,
  nodeRowId,
  relocationKind,
  type AddedSourceNode,
  type HostGroup,
} from '../../utils/addedSources'
import { withPurge } from '../../utils/activity'
import { formatBytes } from '../../utils/format'
import {
  groupIdsContaining,
  sourceGroupId,
  splitSourceGroups,
  type SourceGroup,
} from '../../utils/sourceGroups'
import { NO_TAGS } from '../../utils/tags'
import { ChooseHostModal } from './ChooseHostModal'
import { ContextMenu } from './ContextMenu'
import { ConfirmDeleteModal } from './ConfirmDeleteModal'
import { FsPropertiesModal } from './FsPropertiesModal'
import { VolumeFsChildren } from './FsTree'
import { FsIcon } from '../icons/FsIcon'
import { SourceNotesModal } from './SourceNotesModal'
import { TagChips } from './TagChips'
import { TagPickerModal } from './TagPickerModal'

interface AddedSourcesTreeProps {
  onSourceSelected: (info: SourceInfo) => void
  onFolderSelected: (node: Extract<AddedSourceNode, { kind: 'persisted' }>) => void
  onFsDirSelected: (volume: SourceInfo, path: string) => void
  onError: (message: string) => void
}

// The shape saved/restored via `getSourcesTreeState`/`setSourcesTreeState`
// (an opaque JSON string as far as the backend's concerned -- see
// `forensics_core::case::ui_state`'s own doc comment for why). `activeKind`
// says which of the two mutually-exclusive "active *" store slots
// `activeNodeId` addresses; `fsBrowsePath` only applies to `'source'`.
interface SourcesTreeUiState {
  collapsedIds: string[]
  fsExpandedIds: string[]
  activeNodeId: string | null
  activeKind: 'source' | 'folder' | null
  fsBrowsePath: string | null
  // Whichever row was selected in the central `FilesystemBrowser`, if any
  // -- restored via `pendingFsSelection`, the exact mechanism "Aller à la
  // source" already uses to land on a specific file, not just its folder.
  fsSelection: PendingFsSelection | null
}

// Collapse-state key for the case-root row -- distinct from every real
// AddedSourceNode id (origin paths, device/volume ids, `persisted-<n>`),
// so no collision risk.
const CASE_ROOT_ID = 'case-root'

// Renders the left "Sources" panel: only what's been explicitly added via
// the Source menu (never the live system device list on its own — see
// DeviceList, which is the picker used to add to this tree, not to browse
// it). A locked (not-yet-open) node -- file, device, or persisted -- opens
// directly on click, no confirmation step: read-only is a structural
// guarantee of the whole app, not a per-open risk worth nagging about, and
// for a device specifically the OS's own admin-authorization prompt is
// already the real gate (unmounting its volumes for exclusive access only
// actually happens once that's granted). Clicking any element in the tree,
// at any depth, is enough: `ensureSourceOpen` cascades through whatever
// not-yet-open ancestors it needs first (currently only a partition child
// has one, since it wraps its parent image's already-open runtime source).
// A failure (permission denied, device disconnected, moved file, ...)
// surfaces through `onError` (the same top-of-window banner every other
// open failure already uses) rather than a dedicated modal.
export function AddedSourcesTree({
  onSourceSelected,
  onFolderSelected,
  onFsDirSelected,
  onError,
}: AddedSourcesTreeProps) {
  const { t } = useTranslation()
  const currentCase = useAppStore((s) => s.currentCase)
  const addedSources = useAppStore((s) => s.addedSources)
  const sourcesLoaded = useAppStore((s) => s.sourcesLoaded)
  const hosts = useAppStore((s) => s.hosts)
  const setHosts = useAppStore((s) => s.setHosts)
  const moveSourceHost = useAppStore((s) => s.moveSourceHost)
  const removeHost = useAppStore((s) => s.removeHost)
  const fsBrowsePath = useAppStore((s) => s.fsBrowsePath)
  const fsBrowseSelection = useAppStore((s) => s.fsBrowseSelection)
  const setPendingFsSelection = useAppStore((s) => s.setPendingFsSelection)
  const markDeviceOpened = useAppStore((s) => s.markDeviceOpened)
  const markPersistedSourceOpened = useAppStore((s) => s.markPersistedSourceOpened)
  const recordPersistedSourceOpened = useAppStore((s) => s.recordPersistedSourceOpened)
  const lockedSourceIds = useAppStore((s) => s.lockedSourceIds)
  const markSourceLocked = useAppStore((s) => s.markSourceLocked)
  const removeSourceNode = useAppStore((s) => s.removeSourceNode)
  const sourceTags = useAppStore((s) => s.sourceTags)
  const activeSourceId = useAppStore((s) => s.activeSourceInfo?.sourceId ?? null)
  const activeFolderNodeId = useAppStore((s) => s.activeFolderNode?.id ?? null)
  const unavailableRowIds = useAppStore((s) => s.unavailableRowIds)
  const unavailableIds = useMemo(
    () => unavailableNodeIds(addedSources, unavailableRowIds),
    [addedSources, unavailableRowIds],
  )
  const enqueueRelocation = useAppStore((s) => s.enqueueRelocation)
  // Full objects (not just ids, as above) -- the restore/save effects below
  // need to tell which of the three is active and, for a source, its
  // durable row id (`sourceId` is reassigned every reopen).
  const activeSourceInfo = useAppStore((s) => s.activeSourceInfo)
  const activeFolderNode = useAppStore((s) => s.activeFolderNode)
  const setActiveSourceInfo = useAppStore((s) => s.setActiveSourceInfo)
  const setActiveFolderNode = useAppStore((s) => s.setActiveFolderNode)
  const setFsBrowsePath = useAppStore((s) => s.setFsBrowsePath)
  const setImageExportSource = useAppStore((s) => s.setImageExportSource)
  const setInventory = useAppStore((s) => s.setInventory)
  const [openingId, setOpeningId] = useState<string | null>(null)
  const [collapsedIds, setCollapsedIds] = useState<Set<string>>(new Set())
  // Volume nodes whose filesystem directory subtree (`VolumeFsChildren`,
  // lazily loaded, never persisted) the user has expanded -- and the groups of
  // snapshots / phone backups (`sourceGroupId`) opened. Separate from
  // `collapsedIds` (which defaults to expanded): the FS tree defaults to
  // collapsed so opening a volume doesn't parse its whole directory tree, and a
  // group so that tens of snapshots do not push their volume's content away.
  const [fsExpandedIds, setFsExpandedIds] = useState<Set<string>>(new Set())
  const [contextMenu, setContextMenu] = useState<{
    x: number
    y: number
    node: AddedSourceNode
    // Whether `node` is a "master" source, pinned directly under a host --
    // gates "Déplacer vers un hôte…" (moving a nested partition/volume on
    // its own would split it from the image/disk it physically belongs to).
    isHostRoot: boolean
  } | null>(null)
  const [pendingDelete, setPendingDelete] = useState<AddedSourceNode | null>(null)
  // Right-click on a host row, then the host awaiting delete confirmation
  // (same dialog as `ManageHostsModal`'s, listing the sources that go too).
  const [hostMenu, setHostMenu] = useState<{ x: number; y: number; group: HostGroup } | null>(
    null,
  )
  const [pendingHostDelete, setPendingHostDelete] = useState<HostGroup | null>(null)
  // "Réinitialiser la source…": the node awaiting confirmation.
  const [resetTarget, setResetTarget] = useState<AddedSourceNode | null>(null)
  const [moveHostTarget, setMoveHostTarget] = useState<{ rowId: number; name: string } | null>(
    null,
  )
  const [isMovingHost, setIsMovingHost] = useState(false)
  const [tagTarget, setTagTarget] = useState<{ rowId: number; name: string } | null>(null)
  const [notesTarget, setNotesTarget] = useState<{ rowId: number; name: string } | null>(null)
  const [fsPropertiesTarget, setFsPropertiesTarget] = useState<SourceInfo | null>(null)

  // Restores this tree's expand state and last-browsed position, once per
  // case-open, gated on `sourcesLoaded` (not `addedSources.length > 0` -- a
  // case with zero sources would never set that, and would then never save
  // any tree state either). `sourcesLoaded` only flips once the *whole*
  // case-open sequence has settled, including `refreshCaseImageChildren`'s
  // own tree rebuild (see its own doc comment) -- opening the previously
  // active node here calls `markPersistedSourceOpened`, and running before
  // that rebuild would have it silently undone (every node's `sourceInfo`
  // reset to `null` again).
  const restoredForRef = useRef<string | null>(null)
  const readyToSaveRef = useRef(false)
  useEffect(() => {
    const ref = currentCase?.reference ?? null
    if (ref === null) {
      restoredForRef.current = null
      readyToSaveRef.current = false
      return
    }
    if (restoredForRef.current === ref || !sourcesLoaded) return
    restoredForRef.current = ref
    void (async () => {
      let raw: string | null = null
      try {
        raw = await getSourcesTreeState()
      } catch {
        // best effort -- an unreadable saved state just starts fresh
      }
      if (raw) {
        try {
          const restored = JSON.parse(raw) as Partial<SourcesTreeUiState>
          if (Array.isArray(restored.collapsedIds)) setCollapsedIds(new Set(restored.collapsedIds))
          if (Array.isArray(restored.fsExpandedIds)) setFsExpandedIds(new Set(restored.fsExpandedIds))
          const node = restored.activeNodeId ? findNodeById(addedSources, restored.activeNodeId) : null
          if (node && node.kind === 'persisted') {
            if (restored.activeKind === 'source') {
              const info = await ensureSourceOpen(node, addedSources, markPersistedSourceOpened)
              setActiveFolderNode(null)
              setActiveSourceInfo(info)
              if (restored.fsBrowsePath) setFsBrowsePath(restored.fsBrowsePath)
              if (restored.fsSelection) setPendingFsSelection(restored.fsSelection)
            } else if (restored.activeKind === 'folder') {
              setActiveSourceInfo(null)
              setActiveFolderNode(node)
            }
          }
        } catch {
          // corrupt/foreign saved state -- ignore, start fresh
        }
      }
      readyToSaveRef.current = true
    })()
  }, [
    currentCase,
    sourcesLoaded,
    addedSources,
    markPersistedSourceOpened,
    setActiveFolderNode,
    setActiveSourceInfo,
    setFsBrowsePath,
    setPendingFsSelection,
  ])

  // ...and saves it back on every relevant change, once restore has settled
  // (otherwise the very first render's still-default empty state would
  // overwrite whatever was just read above). Same "write on every user
  // action, only durable at 'Enregistrer le cas'" model as tags/notes --
  // no debounce, a write into the case's already-open transaction is cheap.
  useEffect(() => {
    if (!currentCase || !readyToSaveRef.current) return
    const activeKind: SourcesTreeUiState['activeKind'] = activeSourceInfo
      ? 'source'
      : activeFolderNode
        ? 'folder'
        : null
    const activeNodeId =
      activeKind === 'source'
        ? activeSourceInfo && activeSourceInfo.sourceRowId >= 0
          ? `persisted-${activeSourceInfo.sourceRowId}`
          : null
        : activeKind === 'folder'
          ? (activeFolderNode?.id ?? null)
          : null
    const state: SourcesTreeUiState = {
      collapsedIds: [...collapsedIds],
      fsExpandedIds: [...fsExpandedIds],
      activeNodeId,
      activeKind: activeNodeId ? activeKind : null,
      fsBrowsePath: activeKind === 'source' ? fsBrowsePath : null,
      fsSelection: activeKind === 'source' ? fsBrowseSelection : null,
    }
    void setSourcesTreeState(JSON.stringify(state)).catch(() => {
      // best effort -- a failed save just means the next reopen starts fresh
    })
  }, [
    currentCase,
    collapsedIds,
    fsExpandedIds,
    activeSourceInfo,
    fsBrowseSelection,
    activeFolderNode,
    fsBrowsePath,
  ])

  // Landing in a snapshot or a phone backup (a click, a restored selection, a
  // link from a result) opens the group that holds it, once: the selected row
  // is never hidden, and the examiner's own fold of the group stays.
  useEffect(() => {
    if (activeSourceId == null && activeFolderNodeId == null) return
    const ids = groupIdsContaining(
      addedSources,
      (n) =>
        n.id === activeFolderNodeId ||
        (activeSourceId != null && n.kind !== 'device' && n.sourceInfo?.sourceId === activeSourceId),
    )
    if (ids.length === 0) return
    setFsExpandedIds((prev) => (ids.every((id) => prev.has(id)) ? prev : new Set([...prev, ...ids])))
    // Not on every change of the tree: a fold of the group would be undone.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeSourceId, activeFolderNodeId])

  // Browsing somewhere inside a volume's own FS subtree opens that volume's
  // node, once per place browsed (the node and the folder): it then follows
  // the examiner's location, but a collapse with [-] is the examiner's choice
  // and stays -- re-opening on every render (and forcing the node open while
  // it is browsed) made a browsed volume impossible to fold.
  const followed = useRef('')
  useEffect(() => {
    if (fsBrowsePath == null || activeSourceId == null) return
    const node = findNodeBySourceId(addedSources, activeSourceId)
    if (!node) return
    const place = `${node.id}|${fsBrowsePath}`
    if (followed.current === place) return
    followed.current = place
    setFsExpandedIds((prev) => (prev.has(node.id) ? prev : new Set(prev).add(node.id)))
    setCollapsedIds((prev) => {
      if (!prev.has(node.id)) return prev
      const next = new Set(prev)
      next.delete(node.id)
      return next
    })
  }, [fsBrowsePath, activeSourceId, addedSources])

  // A persisted source (§6.4) is reopened directly on click, no confirmation
  // step -- read-only is a structural guarantee of the whole app (see
  // `DataSource`'s doc comment), not a per-open risk worth nagging about,
  // and the OS's own elevation prompt is already the real gate for a
  // device. If the source (or one of the ancestors `ensureSourceOpen` cascades
  // through) is no longer reachable (moved/deleted file, disconnected
  // device, ...), the failure surfaces through `onError` (the same
  // top-of-window banner every other open failure already uses) rather
  // than a dedicated modal.
  async function handleReopenPersisted(node: Extract<AddedSourceNode, { kind: 'persisted' }>) {
    setOpeningId(node.id)
    try {
      const info = await ensureSourceOpen(node, addedSources, markPersistedSourceOpened)
      onSourceSelected(info)
      // Open succeeds even for a device the system won't actually let us
      // read (see `OpenDevice::Failed`) — a tiny probe read is the only way
      // to know before the user tries the hex view themselves.
      void readWindow(info.sourceId, 0, 1).catch(() => markSourceLocked(info.sourceId))
    } catch (e) {
      onError(String(e))
    } finally {
      setOpeningId(null)
    }
  }

  // A locked device node added this session opens the same way -- direct
  // click, no confirmation modal. Mirrors `handleReopenPersisted` almost
  // exactly; kept separate since a live `'device'` node carries a
  // `DeviceInfo`, not a `CaseSourceSummary`, so it opens by `deviceId`
  // unconditionally rather than branching on origin/partition shape.
  async function handleOpenDevice(device: DeviceInfo) {
    setOpeningId(deviceIdentity(device))
    try {
      const info = await openDevice(device.deviceId)
      markDeviceOpened(deviceIdentity(device), info)
      onSourceSelected(info)
      // Open succeeds even for a device the system won't actually let us
      // read (see `OpenDevice::Failed`) — a tiny probe read is the only way
      // to know before the user tries the hex view themselves.
      void readWindow(info.sourceId, 0, 1).catch(() => markSourceLocked(info.sourceId))
    } catch (e) {
      onError(String(e))
    } finally {
      setOpeningId(null)
    }
  }

  // A folder (§5.1) is never a `DataSource` -- "Propriétés FS…" (which
  // needs to actually open and mount one) has nothing to show for it, so
  // the context menu skips offering it there rather than opening a modal
  // that always says "not recognized". An APFS volume (§8, Phase 6) is a
  // real `FileSystem`-mountable source now, same as a VSS snapshot or LV,
  // so it's no longer excluded here.
  function canShowFsProperties(node: AddedSourceNode): boolean {
    return !(node.kind === 'persisted' && node.source.backendKind === 'folder')
  }

  // Resolves `node` to an open `SourceInfo` the same way a direct click
  // would (reopening it first if needed) and shows its "Propriétés FS…"
  // modal -- reuses `ensureSourceOpen`/`handleOpenDevice`'s own open path
  // rather than a third one, so this never mounts a differently-opened
  // copy of the same volume.
  async function handleShowFsProperties(node: AddedSourceNode) {
    await withOpenedNode(node, setFsPropertiesTarget)
  }

  // Opens `node` like the two handlers around it (never switching the
  // browser to it) and hands its info to `then`.
  async function withOpenedNode(node: AddedSourceNode, then: (info: SourceInfo) => void) {
    setOpeningId(node.id)
    try {
      let info: SourceInfo
      if (node.kind === 'file') {
        info = node.sourceInfo
      } else if (node.kind === 'device') {
        info = node.sourceInfo ?? (await openDevice(node.device.deviceId))
        if (!node.sourceInfo) markDeviceOpened(deviceIdentity(node.device), info)
      } else {
        info = await ensureSourceOpen(node, addedSources, recordPersistedSourceOpened)
      }
      then(info)
    } catch (e) {
      onError(String(e))
    } finally {
      setOpeningId(null)
    }
  }

  // "Exporter en image disque" (§18): anything read as a run of bytes --
  // a disk, an image, a partition, a shadow copy, a logical volume. Not a
  // folder, a lone file, or an APFS volume/snapshot (no byte range of
  // their own).
  const canExportImage = isByteRange

  // "Recharger" -- reruns the volume's inventory even though it already
  // finished, the way to pick up a newer inventory pass on an older case
  // (e.g. NTFS deleted/orphan recovery) without recreating it: every write
  // is an upsert, so tags/notes on unchanged entries survive untouched.
  // Opens the volume first if needed (same path as "Propriétés FS…" above),
  // then drives `useAppStore`'s `inventories` state exactly like
  // `VolumeView`'s own first-open effect, so its progress UI picks it up
  // whether or not that volume happens to be the active view right now.
  // `quiet`: after a reset, a source with no file system of its own (a
  // partitioned image: its volumes inventory when displayed) is expected,
  // not an error to show.
  async function handleReloadInventory(node: AddedSourceNode, quiet = false) {
    const rowId = nodeRowId(node)
    if (rowId == null) return
    setOpeningId(node.id)
    try {
      let info: SourceInfo
      if (node.kind === 'file') {
        info = node.sourceInfo
      } else if (node.kind === 'device') {
        info = node.sourceInfo ?? (await openDevice(node.device.deviceId))
        if (!node.sourceInfo) markDeviceOpened(deviceIdentity(node.device), info)
      } else {
        // Opened to reinventory it only: never switches the browser to it.
        info = await ensureSourceOpen(node, addedSources, recordPersistedSourceOpened)
      }
      // A still-locked BitLocker volume has no filesystem to inventory --
      // `ensureSourceOpen` above already retried the case's trousseau
      // (that retry *is* "test this password/key"), so if it's still
      // locked here, no secret matched. Surface that directly instead of
      // handing the raw encrypted bytes to `startVolumeInventory`, which
      // would otherwise report "not a recognized filesystem" -- accurate,
      // but the wrong message for what actually happened.
      // A source opened earlier in the session isn't reopened above: asking
      // for its info again retries a secret added since (`retry_if_locked`).
      if (info.locked) info = await getSourceInfo(info.sourceId)
      if (info.locked) {
        onError(t('addedSourcesTree.bitlockerStillLockedError'))
        return
      }
      setInventory(rowId, { jobId: null, found: 0, done: false, cancelled: false, error: null })
      const jobId = await startVolumeInventory(info.sourceId, true)
      const current = useAppStore.getState().inventories[rowId]
      if (!current || current.done) return
      setInventory(rowId, jobId === null ? { ...current, done: true } : { ...current, jobId })
    } catch (e) {
      // The progress dialog is driven by this slice: leaving it "running"
      // after a failed start (`startVolumeInventory` refusing an APFS
      // volume, say) would keep the dialog up forever with no job to end it.
      const current = useAppStore.getState().inventories[rowId]
      if (current && !current.done) {
        setInventory(rowId, { ...current, done: true, error: quiet ? null : String(e) })
      }
      if (!quiet) onError(String(e))
    } finally {
      setOpeningId(null)
    }
  }

  // "Réinitialiser" -- the source (and everything read through it) back to
  // how it was when added: the backend erases its treatment results and file
  // table, then this reloads it like "Recharger" (a volume) -- its
  // partitions and volumes inventory again when next displayed.
  async function handleReset(node: AddedSourceNode) {
    const rowId = nodeRowId(node)
    if (rowId == null) return
    await withPurge(t('activity.resetSource', { name: nodeDisplayName(node) }), () =>
      resetSource(rowId),
    )
    // Listings, counts, types, hashes, treatable sources: all stale now.
    await queryClient.invalidateQueries()
    if (canShowFsProperties(node)) await handleReloadInventory(node, true)
  }

  async function handleMoveHost(choice: HostChoiceDto) {
    if (!moveHostTarget) return
    const { rowId } = moveHostTarget
    setIsMovingHost(true)
    try {
      const hostId = await moveSourceToHost(rowId, choice)
      moveSourceHost(rowId, hostId)
      // A `{kind:'new', ...}` choice just created a host the tree doesn't
      // know about yet -- `moveSourceHost` above already points the node at
      // it, but `groupRootsByHost` also needs its name, hence the refresh.
      setHosts(await listHosts())
      setMoveHostTarget(null)
    } catch (e) {
      onError(String(e))
    } finally {
      setIsMovingHost(false)
    }
  }

  // Tag chips for whichever case row this node maps to (`nodeRowId` covers
  // every node kind, or null for a device not yet persisted).
  function chipsFor(node: AddedSourceNode) {
    const rowId = nodeRowId(node)
    if (rowId == null) return null
    return <TagChips tags={sourceTags[rowId] ?? NO_TAGS} />
  }

  function renderRow(node: AddedSourceNode, hasChildren: boolean, isHostRoot: boolean) {
    // The "master" source (an image, a whole disk, a folder pinned directly
    // under a host) reads at a glance from everything nested under it
    // (partitions, volumes, snapshots) -- same bold treatment the case-root
    // row already uses, just per source instead of per case.
    const rootNameClass = 'device-row-name' + (isHostRoot ? ' device-row-name--root' : '')
    if (node.kind === 'file') {
      const isActive = node.sourceInfo.sourceId === activeSourceId
      return (
        <button
          type="button"
          className={'device-row' + (isActive ? ' device-row--active' : '')}
          onClick={() => onSourceSelected(node.sourceInfo)}
        >
          <span
            className={
              'device-row-kind' + (node.sourceInfo.volumeFileOrigin ? ' device-row-kind--from-volume' : '')
            }
            aria-hidden="true"
            title={
              node.sourceInfo.volumeFileOrigin
                ? t('addedSourcesTree.volumeFileFrom', {
                    kind: fileKindTitle(t, node.sourceInfo.backendKind),
                    origin: node.sourceInfo.volumeFileOrigin,
                  })
                : fileKindTitle(t, node.sourceInfo.backendKind)
            }
          >
            <FsIcon kind={fileKindIcon(node.sourceInfo.backendKind)} />
          </span>
          <span className={rootNameClass}>{node.sourceInfo.displayName}</span>
          {chipsFor(node)}
          <span className="device-row-size">{formatBytes(node.sourceInfo.size)}</span>
        </button>
      )
    }

    if (node.kind === 'persisted') {
      const { source, sourceInfo } = node
      const isActive = sourceInfo !== null && sourceInfo.sourceId === activeSourceId
      // A folder (§5.1) is a pure container -- never a `DataSource`, so
      // clicking one never opens it (no 💤 icon). Instead it selects it as
      // the main panel's directory browser target (`DirectoryBrowser`,
      // X-Ways-style) -- a different "active" concept from `sourceInfo`,
      // so highlighting compares tree ids (`activeFolderNodeId`) rather
      // than `sourceInfo.sourceId`.
      if (source.backendKind === 'folder') {
        const isFolderActive = node.id === activeFolderNodeId
        return (
          <button
            type="button"
            className={'device-row' + (isFolderActive ? ' device-row--active' : '')}
            onClick={() => onFolderSelected(node)}
          >
            <span
              className="device-row-kind"
              aria-hidden="true"
              title={fileKindTitle(t, source.backendKind)}
            >
              <FsIcon kind={fileKindIcon(source.backendKind)} />
            </span>
            <span className={rootNameClass}>{source.displayName}</span>
            {chipsFor(node)}
            <span className="device-row-size">—</span>
          </button>
        )
      }
      // Any non-device backend renders as a file-style row (icon varies by
      // `backendKind` -- see `fileKindIcon`) rather than a device-style one
      // -- future-proof for other file-like backends (E01, ...) landing
      // later without needing another branch added here.
      const isFile = source.backendKind !== 'physical_device'
      const isPhysical = source.deviceKind === 'physical'
      const icon = isFile ? fileKindIcon(source.backendKind, source.deviceKind) : deviceKindIcon(source.isSnapshot, hasChildren, isPhysical)
      const fromVolume = source.backendKind === 'volume_file'
      const kindTitle = isFile
        ? fileKindTitle(t, source.backendKind, source.deviceKind)
        : deviceKindTitle(t, source.isSnapshot, hasChildren, isPhysical)
      const isReopening = openingId === node.id
      return (
        <button
          type="button"
          className={'device-row' + (isActive ? ' device-row--active' : '')}
          disabled={isReopening}
          onClick={() => {
            if (sourceInfo) onSourceSelected(sourceInfo)
            else void handleReopenPersisted(node)
          }}
        >
          <span
            className={'device-row-kind' + (fromVolume ? ' device-row-kind--from-volume' : '')}
            aria-hidden="true"
            title={
              fromVolume && sourceInfo?.volumeFileOrigin
                ? t('addedSourcesTree.volumeFileFrom', {
                    kind: kindTitle,
                    origin: sourceInfo.volumeFileOrigin,
                  })
                : kindTitle
            }
          >
            <FsIcon kind={icon} />
          </span>
          <span className={rootNameClass}>{source.displayName}</span>
          {chipsFor(node)}
          {sourceInfo === null && (
            <span
              className="device-row-warning"
              aria-hidden="true"
              title={t('addedSourcesTree.notReopenedTitle')}
            >
              {isReopening ? '…' : <FsIcon kind="dormant" />}
            </span>
          )}
          <span className="device-row-size">
            {source.sizeBytes != null ? formatBytes(source.sizeBytes) : '—'}
          </span>
        </button>
      )
    }

    const { device, sourceInfo } = node
    const isActive = sourceInfo !== null && sourceInfo.sourceId === activeSourceId
    const confirmedLocked = sourceInfo !== null && lockedSourceIds.has(sourceInfo.sourceId)
    const isPhysical = device.kind === 'physical'
    const icon = deviceKindIcon(device.isSnapshot, hasChildren, isPhysical)
    const kindTitle = deviceKindTitle(t, device.isSnapshot, hasChildren, isPhysical)
    const isOpeningDevice = openingId === node.id
    return (
      <button
        type="button"
        className={'device-row' + (isActive ? ' device-row--active' : '')}
        disabled={isOpeningDevice}
        onClick={() => {
          if (sourceInfo) onSourceSelected(sourceInfo)
          else void handleOpenDevice(device)
        }}
      >
        <span className="device-row-kind" aria-hidden="true" title={kindTitle}>
          {isOpeningDevice ? '…' : <FsIcon kind={icon} />}
        </span>
        <span className={rootNameClass}>{device.displayName}</span>
        {chipsFor(node)}
        {(device.isOsReserved || confirmedLocked) && (
          <span
            className="device-row-warning"
            aria-hidden="true"
            title={
              confirmedLocked
                ? t('addedSourcesTree.confirmedLockedTitle')
                : t('addedSourcesTree.osReservedTitle')
            }
          >
            <FsIcon kind="lock" />
          </span>
        )}
        <span className="device-row-size">{formatBytes(device.sizeBytes)}</span>
      </button>
    )
  }

  // A file discovered by a folder walk (§5.1) never gets its own tree row
  // -- only the folder hierarchy is navigable here; its files only ever
  // show up in the main panel's directory browser once the containing
  // folder is selected (`DirectoryBrowser`, X-Ways-style). Harmless applied
  // to any node: a `backendKind: 'local_file'` persisted node is never a
  // child of anything but a folder.
  function treeChildren(node: AddedSourceNode): AddedSourceNode[] {
    return node.children.filter(
      (c) => !(c.kind === 'persisted' && c.source.backendKind === 'local_file'),
    )
  }

  // Same X-Ways-style recursive connector-line rendering as DeviceList,
  // walking the already-nested AddedSourceNode tree directly instead of a
  // flat list + parent/child map (nothing to compute here, it's nested by
  // construction).
  function renderNode(
    node: AddedSourceNode,
    depth: number,
    ancestorIsLast: boolean[],
    isLast: boolean,
    isHostRoot = false,
  ) {
    const children = treeChildren(node)
    // Snapshots and phone backups, once there are several, sit under a row each.
    const { plain, groups } = splitSourceGroups(children)
    const collapsed = collapsedIds.has(node.id)
    const hasPersistedChildren = children.length > 0
    const unavailable = unavailableIds.has(node.id)
    // A mounted source (partition, image, ...) can *also* offer its own
    // filesystem directory subtree (X-Ways-style), loaded on demand and
    // never persisted -- independently of whether it has persisted
    // children of its own. Deliberately not `children.length === 0`
    // anymore: an APFS volume with a recorded local snapshot (§8) has a
    // persisted child (the snapshot) *and* files of its own to browse --
    // gating this on an empty `children` hid the volume's whole folder
    // tree the moment it got its first snapshot (caught live, 2026-09-27).
    // A disk or partition added this session (a live `'device'` node, until the
    // case is reopened) has its folders too: leaving it out hid them once opened.
    const openSource = node.sourceInfo ?? null
    const canExpandFs = openSource != null
    // One toggle governs everything under this row: when there are
    // persisted children, `collapsedIds` already tracks that expand state
    // and now also gates the volume's own folder tree alongside them;
    // otherwise (the common case -- most volumes have no snapshot child)
    // the folder tree keeps its own separate `fsExpandedIds` state exactly
    // as before.
    const expanded = hasPersistedChildren ? !collapsed : fsExpandedIds.has(node.id)
    // Shared by the [+]/[−] toggle button and a double click on the row --
    // the only two gestures allowed to change expand/collapse state; a
    // plain click on the row (`renderRow`) only ever selects.
    function toggleExpand() {
      if (hasPersistedChildren) {
        setCollapsedIds((prev) => {
          const next = new Set(prev)
          if (next.has(node.id)) next.delete(node.id)
          else next.add(node.id)
          return next
        })
      } else if (canExpandFs) {
        setFsExpandedIds((prev) => {
          const next = new Set(prev)
          if (next.has(node.id)) next.delete(node.id)
          else next.add(node.id)
          return next
        })
      }
    }
    return (
      <div key={node.id} className="device-tree-group">
        <div className="device-row-with-toggle">
          {ancestorIsLast.map((last, i) => (
            <span
              key={i}
              className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
            />
          ))}
          {depth > 0 && (
            <span
              className={'device-tree-branch' + (isLast ? ' device-tree-branch--last' : '')}
            />
          )}
          {hasPersistedChildren || canExpandFs ? (
            <button
              type="button"
              className="device-row-toggle"
              aria-label={expanded ? t('addedSourcesTree.collapse') : t('addedSourcesTree.expand')}
              onClick={toggleExpand}
            >
              {expanded ? '−' : '+'}
            </button>
          ) : (
            <span className="device-row-toggle device-row-toggle--empty" />
          )}
          <div
            className={'device-row-line' + (unavailable ? ' device-row-line--unavailable' : '')}
            title={unavailable ? t('relocation.unavailableTitle') : undefined}
            onContextMenu={(e) => {
              e.preventDefault()
              setContextMenu({ x: e.clientX, y: e.clientY, node, isHostRoot })
            }}
            onDoubleClick={toggleExpand}
          >
            {renderRow(node, hasPersistedChildren, isHostRoot)}
            {unavailable && (
              <span className="source-unavailable-badge">{t('relocation.unavailableBadge')}</span>
            )}
          </div>
        </div>
        {expanded &&
          plain.map((child, i) =>
            renderNode(
              child,
              depth + 1,
              [...ancestorIsLast, isLast],
              i === plain.length - 1 && groups.length === 0,
            ),
          )}
        {expanded &&
          groups.map((group, i) =>
            renderSourceGroup(
              node,
              group,
              depth + 1,
              [...ancestorIsLast, isLast],
              i === groups.length - 1,
            ),
          )}
        {canExpandFs && expanded && openSource != null && (
          <VolumeFsChildren
            quietIfNotFs={hasPersistedChildren}
            volume={openSource}
            ancestorIsLast={[...ancestorIsLast, isLast]}
            activePath={fsBrowsePath}
            activeSourceId={activeSourceId}
            onSelect={onFsDirSelected}
          />
        )}
      </div>
    )
  }

  // The row of a group of snapshots or phone backups under `parent`: one click
  // (it selects nothing) opens or folds it. Folded by default.
  function renderSourceGroup(
    parent: AddedSourceNode,
    group: SourceGroup,
    depth: number,
    ancestorIsLast: boolean[],
    isLast: boolean,
  ) {
    const id = sourceGroupId(parent.id, group.kind)
    const open = fsExpandedIds.has(id)
    const toggle = () =>
      setFsExpandedIds((prev) => {
        const next = new Set(prev)
        if (next.has(id)) next.delete(id)
        else next.add(id)
        return next
      })
    const label = t(
      group.kind === 'snapshots' ? 'addedSourcesTree.groupSnapshots' : 'addedSourcesTree.groupBackups',
      { count: group.nodes.length },
    )
    return (
      <div key={id} className="device-tree-group">
        <div className="device-row-with-toggle">
          {ancestorIsLast.map((last, i) => (
            <span
              key={i}
              className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
            />
          ))}
          <span className={'device-tree-branch' + (isLast ? ' device-tree-branch--last' : '')} />
          <button
            type="button"
            className="device-row-toggle"
            aria-label={open ? t('addedSourcesTree.collapse') : t('addedSourcesTree.expand')}
            onClick={toggle}
          >
            {open ? '−' : '+'}
          </button>
          <div className="device-row-line" onDoubleClick={toggle}>
            <button type="button" className="device-row" onClick={toggle}>
              <span className="device-row-kind" aria-hidden="true" title={label}>
                <FsIcon kind={group.kind === 'snapshots' ? 'snapshot' : 'phone'} />
              </span>
              <span className="device-row-name">{label}</span>
            </button>
          </div>
        </div>
        {open &&
          group.nodes.map((child, i) =>
            renderNode(
              child,
              depth + 1,
              [...ancestorIsLast, isLast],
              i === group.nodes.length - 1,
            ),
          )}
      </div>
    )
  }

  // One row per case host (§6.4), between the case root and the sources
  // actually pinned under it — same collapse/connector-line mechanism as
  // `renderNode`, not selectable; right-click offers deleting the host.
  function renderHostGroup(
    group: HostGroup,
    depth: number,
    ancestorIsLast: boolean[],
    isLast: boolean,
  ) {
    const hostRowId = `host-${group.hostId}`
    const collapsed = collapsedIds.has(hostRowId)
    return (
      <div key={hostRowId} className="device-tree-group">
        <div className="device-row-with-toggle">
          {ancestorIsLast.map((last, i) => (
            <span
              key={i}
              className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
            />
          ))}
          <span className={'device-tree-branch' + (isLast ? ' device-tree-branch--last' : '')} />
          <button
            type="button"
            className="device-row-toggle"
            aria-label={collapsed ? t('addedSourcesTree.expand') : t('addedSourcesTree.collapse')}
            onClick={() =>
              setCollapsedIds((prev) => {
                const next = new Set(prev)
                if (next.has(hostRowId)) next.delete(hostRowId)
                else next.add(hostRowId)
                return next
              })
            }
          >
            {collapsed ? '+' : '−'}
          </button>
          <div
            className="device-row device-row--case-root"
            onContextMenu={(e) => {
              e.preventDefault()
              setHostMenu({ x: e.clientX, y: e.clientY, group })
            }}
          >
            <span className="device-row-kind" aria-hidden="true" title={t('addedSourcesTree.hostTitle')}>
              <FsIcon kind="host" />
            </span>
            <span className="device-row-name">{group.hostName}</span>
          </div>
        </div>
        {!collapsed &&
          (group.roots.length > 0 ? (
            group.roots.map((root, i) =>
              renderNode(
                root,
                depth + 1,
                [...ancestorIsLast, isLast],
                i === group.roots.length - 1,
                true,
              ),
            )
          ) : (
            // A host created empty (`ManageHostsModal`) or emptied by
            // moving its only source elsewhere -- still its own row (§6.4),
            // rather than only ever appearing once something is pinned
            // under it.
            <div className="device-list-status device-list-status--host-empty">
              {t('addedSourcesTree.hostEmpty')}
            </div>
          ))}
      </div>
    )
  }

  // X-Ways-style "case root": every added source nests under one row for
  // the case itself, rather than sitting as its own top-level tree entry --
  // a visual anchor for a future recursive whole-case operation/view (§6.2)
  // to target, not itself clickable yet since no such operation exists.
  // Case-level actions (Enregistrer/Fermer) stay on the banner above the
  // tree, not here.
  function renderCaseRoot(reference: string, children: AddedSourceNode[]) {
    const collapsed = collapsedIds.has(CASE_ROOT_ID)
    // An empty host (`ManageHostsModal`) still gets a row of its own below,
    // so it -- not just a pinned source -- is what decides whether the case
    // root has anything to expand.
    const hasChildren = children.length > 0 || hosts.length > 0
    return (
      <div className="device-tree-group">
        <div className="device-row-with-toggle">
          {hasChildren ? (
            <button
              type="button"
              className="device-row-toggle"
              aria-label={collapsed ? t('addedSourcesTree.expand') : t('addedSourcesTree.collapse')}
              onClick={() =>
                setCollapsedIds((prev) => {
                  const next = new Set(prev)
                  if (next.has(CASE_ROOT_ID)) next.delete(CASE_ROOT_ID)
                  else next.add(CASE_ROOT_ID)
                  return next
                })
              }
            >
              {collapsed ? '+' : '−'}
            </button>
          ) : (
            <span className="device-row-toggle device-row-toggle--empty" />
          )}
          <div className="device-row device-row--case-root">
            <span className="device-row-kind" aria-hidden="true" title={t('addedSourcesTree.caseRootTitle')}>
              <FsIcon kind="case" />
            </span>
            <span className="device-row-name">{reference}</span>
          </div>
        </div>
        {!collapsed &&
          (hasChildren ? (
            groupRootsByHost(children, hosts).map((group, i, groups) =>
              renderHostGroup(group, 1, [true], i === groups.length - 1),
            )
          ) : (
            <div className="device-list-status">{t('addedSourcesTree.empty')}</div>
          ))}
      </div>
    )
  }

  return (
    <div className="device-list">
      {currentCase ? (
        renderCaseRoot(currentCase.reference, addedSources)
      ) : addedSources.length === 0 ? (
        <div className="device-list-status">{t('addedSourcesTree.empty')}</div>
      ) : (
        addedSources.map((node, i) =>
          renderNode(node, 0, [], i === addedSources.length - 1),
        )
      )}
      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          onClose={() => setContextMenu(null)}
          items={[
            ...(nodeRowId(contextMenu.node) != null
              ? [
                  {
                    label: t('timeline.show'),
                    // The source and everything under it, the rest as it was.
                    onSelect: () => {
                      const ids: number[] = []
                      const walk = (n: AddedSourceNode) => {
                        const id = nodeRowId(n)
                        if (id != null) ids.push(id)
                        n.children.forEach(walk)
                      }
                      walk(contextMenu.node)
                      useTimelineStore.getState().show({ sources: new Set(ids) })
                    },
                  },
                  {
                    label: t('addedSourcesTree.tagSource'),
                    onSelect: () =>
                      setTagTarget({
                        rowId: nodeRowId(contextMenu.node) as number,
                        name: nodeDisplayName(contextMenu.node),
                      }),
                  },
                  {
                    label: t('addedSourcesTree.noteSource'),
                    onSelect: () =>
                      setNotesTarget({
                        rowId: nodeRowId(contextMenu.node) as number,
                        name: nodeDisplayName(contextMenu.node),
                      }),
                  },
                ]
              : []),
            ...(canShowFsProperties(contextMenu.node)
              ? [
                  {
                    label: t('addedSourcesTree.fsProperties'),
                    onSelect: () => void handleShowFsProperties(contextMenu.node),
                  },
                ]
              : []),
            ...(canShowFsProperties(contextMenu.node) && nodeRowId(contextMenu.node) != null
              ? [
                  {
                    label: t('addedSourcesTree.reloadVolume'),
                    onSelect: () => void handleReloadInventory(contextMenu.node),
                  },
                ]
              : []),
            ...(canExportImage(contextMenu.node) && !unavailableIds.has(contextMenu.node.id)
              ? [
                  {
                    label: t('addedSourcesTree.exportImage'),
                    onSelect: () => void withOpenedNode(contextMenu.node, setImageExportSource),
                  },
                ]
              : []),
            ...(nodeRowId(contextMenu.node) != null
              ? [
                  {
                    label: t('addedSourcesTree.resetSource'),
                    onSelect: () => setResetTarget(contextMenu.node),
                  },
                ]
              : []),
            // Only a "master" source (a whole image/disk/folder pinned
            // directly under a host, never one of its nested partitions or
            // volumes) can be moved -- moving a nested one alone would
            // split it from the evidence item it physically belongs to.
            ...(contextMenu.isHostRoot && nodeRowId(contextMenu.node) != null
              ? [
                  {
                    label: t('addedSourcesTree.moveToHost'),
                    onSelect: () =>
                      setMoveHostTarget({
                        rowId: nodeRowId(contextMenu.node) as number,
                        name: nodeDisplayName(contextMenu.node),
                      }),
                  },
                ]
              : []),
            // Relocation (§6.4): a source pointing outside the case (file,
            // image, folder, device), not open right now -- an open one is
            // being read from where it is.
            ...(contextMenu.node.kind === 'persisted' &&
            contextMenu.node.sourceInfo === null &&
            relocationKind(contextMenu.node.source.backendKind) !== null
              ? [
                  {
                    label: t('relocation.relocateMenu'),
                    onSelect: () =>
                      enqueueRelocation([nodeRowId(contextMenu.node) as number]),
                  },
                ]
              : []),
            {
              label: t('common.removeSource'),
              danger: true,
              onSelect: () => setPendingDelete(contextMenu.node),
            },
          ]}
        />
      )}

      {hostMenu && (
        <ContextMenu
          x={hostMenu.x}
          y={hostMenu.y}
          onClose={() => setHostMenu(null)}
          items={[
            {
              label: t('addedSourcesTree.deleteHost'),
              danger: true,
              onSelect: () => setPendingHostDelete(hostMenu.group),
            },
          ]}
        />
      )}
      {pendingHostDelete && (
        <ConfirmDeleteModal
          heading={t('manageHostsModal.deleteConfirmHeading')}
          message={t('manageHostsModal.deleteConfirmMessage', { name: pendingHostDelete.hostName })}
          warning={
            pendingHostDelete.roots.length > 0
              ? t('manageHostsModal.deleteSourcesWarning', {
                  count: pendingHostDelete.roots.length,
                })
              : undefined
          }
          items={pendingHostDelete.roots.map(nodeDisplayName)}
          confirmLabel={t('manageHostsModal.delete')}
          onCancel={() => setPendingHostDelete(null)}
          onConfirm={async () => {
            const group = pendingHostDelete
            setPendingHostDelete(null)
            try {
              await withPurge(t('activity.delete', { name: group.hostName }), () =>
                removeHost(group.hostId),
              )
            } catch (e) {
              onError(String(e))
            }
          }}
        />
      )}

      {tagTarget && (
        <TagPickerModal
          target={{ kind: 'source', id: tagTarget.rowId }}
          targetName={tagTarget.name}
          onClose={() => setTagTarget(null)}
        />
      )}

      {resetTarget && (
        <ConfirmDeleteModal
          heading={t('addedSourcesTree.resetHeading')}
          message={t('addedSourcesTree.resetMessage', { name: nodeDisplayName(resetTarget) })}
          warning={t('addedSourcesTree.resetWarning')}
          confirmLabel={t('addedSourcesTree.resetConfirm')}
          onCancel={() => setResetTarget(null)}
          onConfirm={async () => {
            const node = resetTarget
            setResetTarget(null)
            try {
              await handleReset(node)
            } catch (e) {
              onError(String(e))
            }
          }}
        />
      )}
      {notesTarget && (
        <SourceNotesModal
          target={{ kind: 'source', id: notesTarget.rowId }}
          targetName={notesTarget.name}
          onClose={() => setNotesTarget(null)}
        />
      )}
      {moveHostTarget && !isMovingHost && (
        <ChooseHostModal
          heading={t('chooseHostModal.moveHeading', { name: moveHostTarget.name })}
          confirmLabel={t('common.save')}
          fallbackName={moveHostTarget.name}
          onCancel={() => setMoveHostTarget(null)}
          onConfirm={(choice) => void handleMoveHost(choice)}
        />
      )}

      {pendingDelete && (
        <ConfirmDeleteModal
          heading={t('deleteSourceModal.heading')}
          message={t('deleteSourceModal.message', { name: nodeDisplayName(pendingDelete) })}
          warning={t('deleteSourceModal.cascadeWarning')}
          confirmLabel={t('deleteSourceModal.confirm')}
          onCancel={() => setPendingDelete(null)}
          onConfirm={async () => {
            const node = pendingDelete
            setPendingDelete(null)
            try {
              await withPurge(t('activity.delete', { name: nodeDisplayName(node) }), () =>
                removeSourceNode(node.id),
              )
            } catch (e) {
              onError(String(e))
            }
          }}
        />
      )}

      {fsPropertiesTarget && (
        <FsPropertiesModal
          sourceInfo={fsPropertiesTarget}
          onClose={() => setFsPropertiesTarget(null)}
        />
      )}
    </div>
  )
}
