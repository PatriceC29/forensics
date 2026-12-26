import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  getMailMessageRow,
  addFolder,
  findFolderOverlaps,
  cancelJob,
  closeCase,
  getCaseRoom,
  openCase,
  closeSource,
  fetchFolderSubtree,
  getPartitionTable,
  listApfsSnapshots,
  listCaseSources,
  getCurrentCase,
  findMissingSources,
  recordSourceUnavailable,
  listHosts,
  onFolderDone,
  onFolderProgress,
  onInventoryDone,
  onPhoneBackupsFound,
  onInventoryProgress,
  onMenuAction,
  onRawSearchDone,
  onRawSearchProgress,
  listTextSearches,
  onTreatmentDone,
  onTreatmentPhase,
  onTreatmentProgress,
  openFile,
  graykeyExtractions,
  ufedExtractions,
  openHostSource,
  openImage,
  tryImagePassword,
  pickFile,
  pickFolder,
  readApfsContainer,
  readLvmPv,
  readVssCatalog,
  recordDeviceSubtree,
  recordLvmChildren,
  recordVmSnapshotChildren,
  listVmSnapshots,
  openVmSnapshot,
  recordPartitionChildren,
  saveCase,
  onOrphansReady,
  startVolumeInventory,
} from '../../api/tauri'
import { invalidateFileMarks, queryClient } from '../../api/queryClient'
import { useAppStore } from '../../store/useAppStore'
import type {
  AcquireDonePayload,
  AddedVolumeFile,
  ArtifactFile,
  TaggedItem,
  TimelineRow,
  CaseSourceSummary,
  CaseRoom,
  CaseSummary,
  DeviceInfo,
  HostChoiceDto,
  InventoryProgressPayload,
  MailScope,
  MessengerScope,
  PartitionRow,
  PhoneExtractionDto,
  TreatmentProgressPayload,
  SourceInfo,
} from '../../types/bindings'
import {
  buildPersistedTree,
  findNodeByCaseRowId,
  findNodeByOriginPath,
  flattenSubtree,
  hostFolderRootOf,
  isHostSourceNode,
  hostPathWithin,
  openVolumeOrHostByCaseRowId,
  partitionDisplayName,
  relocationKind,
  type AddedSourceNode,
  isImageKind,
  isVirtualDiskKind,
} from '../../utils/addedSources'
import { withActivity } from '../../utils/activity'
import { isLockedImageError } from '../../utils/lockedVolume'
import { apfsRoleLabel } from '../../utils/apfs'
import { parentFsPath } from '../../utils/fsPath'
import { openMessengerMessage } from '../../utils/openMessengerMessage'
import { perFrame } from '../../utils/perFrame'
import type { HexViewerHandle } from '../hexviewer/HexViewer'
import { AcquisitionModal } from './AcquisitionModal'
import { AcquisitionReportModal } from './AcquisitionReportModal'
import { AddDeviceSourceModal } from './AddDeviceSourceModal'
import { CaseMenu } from './CaseMenu'
import { CaseSecretsModal } from './CaseSecretsModal'
import { CompactCaseModal } from './CompactCaseModal'
import { CreateCaseModal } from './CreateCaseModal'
import { ErrorModal } from './ErrorModal'
import { ActivityModal } from './ActivityModal'
import { FolderProgressModal } from './FolderProgressModal'
import { InventoryProgressModal } from './InventoryProgressModal'
import { JournalModal } from './JournalModal'
import { LeftTree } from './LeftTree'
import { MainPanel } from './MainPanel'
import { RawSearchModal } from './RawSearchModal'
import { StatusBar } from './StatusBar'
import { RawSearchView } from './RawSearchView'
import { TextSearchView } from './TextSearchView'
import { AroundModal } from './timeline/AroundModal'
import { SavedViewModal } from './timeline/SavedViews'
import { TimelineView } from './timeline/TimelineView'
import { useTimelineStore } from '../../store/useTimelineStore'
import { ChooseHostModal } from './ChooseHostModal'
import { LockedVolumeNotice } from './LockedVolumeNotice'
import { ManageHostsModal } from './ManageHostsModal'
import { CarvingModal, type CarvingRun } from './CarvingModal'
import { CarvingProgressModal } from './CarvingProgressModal'
import { PartitionRecoveryModal } from './PartitionRecoveryModal'
import { AboutModal } from './AboutModal'
import { HashDatabasesModal } from './HashDatabasesModal'
import { ManageTagsModal } from './ManageTagsModal'
import { OpenCaseModal } from './OpenCaseModal'
import { RelocateSourceModal } from './RelocateSourceModal'
import { SettingsModal } from './SettingsModal'
import { TreatmentProgressModal } from './TreatmentProgressModal'
import { TreatmentSourcesModal } from './TreatmentSourcesModal'

const MIN_LEFT_WIDTH = 160
const MAX_LEFT_WIDTH = 600
const DEFAULT_LEFT_WIDTH = 320

export function AppShell() {
  const { t } = useTranslation()
  const [error, setError] = useState<string | null>(null)
  const [leftWidth, setLeftWidth] = useState(DEFAULT_LEFT_WIDTH)
  const leftPanelRef = useRef<HTMLElement | null>(null)
  const [isAddDeviceModalOpen, setIsAddDeviceModalOpen] = useState(false)
  const [isJournalModalOpen, setIsJournalModalOpen] = useState(false)
  // "Compacter le cas…": the open case, closed (saved) only once the user
  // confirms, and opened again however the window ends.
  const [compactTarget, setCompactTarget] = useState<{
    path: string
    reference: string
    room: CaseRoom
  } | null>(null)
  const compactClosedCase = useRef(false)
  const [isSettingsModalOpen, setIsSettingsModalOpen] = useState(false)
  const [isCreateCaseModalOpen, setIsCreateCaseModalOpen] = useState(false)
  const [isOpenCaseModalOpen, setIsOpenCaseModalOpen] = useState(false)
  const [isManageHostsModalOpen, setIsManageHostsModalOpen] = useState(false)
  // The disk image "Retrouver les partitions…" is run on.
  const [recoveryTarget, setRecoveryTarget] = useState<SourceInfo | null>(null)
  const [carvingDialog, setCarvingDialog] = useState(false)
  const [carvingRun, setCarvingRun] = useState<CarvingRun | null>(null)
  const setInventory = useAppStore((s) => s.setInventory)
  const [isManageTagsModalOpen, setIsManageTagsModalOpen] = useState(false)
  const [isHashDatabasesModalOpen, setIsHashDatabasesModalOpen] = useState(false)
  const [isPerceptualDatabasesModalOpen, setIsPerceptualDatabasesModalOpen] = useState(false)
  const [isAboutOpen, setIsAboutOpen] = useState(false)
  const [isCaseSecretsModalOpen, setIsCaseSecretsModalOpen] = useState(false)
  const [folderJob, setFolderJob] = useState<{ jobId: number; found: number } | null>(null)
  const setTreatmentJob = useAppStore((s) => s.setTreatmentJob)
  const [isAcquisitionModalOpen, setIsAcquisitionModalOpen] = useState(false)
  const [acquisitionResult, setAcquisitionResult] = useState<{
    payload: AcquireDonePayload
  } | null>(null)
  const imageExportSource = useAppStore((s) => s.imageExportSource)
  const setImageExportSource = useAppStore((s) => s.setImageExportSource)
  const [isAddingAcquiredImage, setIsAddingAcquiredImage] = useState(false)
  const hexViewerRef = useRef<HexViewerHandle | null>(null)
  const resetViewport = useAppStore((s) => s.resetViewport)
  const activeSourceInfo = useAppStore((s) => s.activeSourceInfo)
  const setActiveSourceInfo = useAppStore((s) => s.setActiveSourceInfo)
  const setPreviewSource = useAppStore((s) => s.setPreviewSource)
  const activeFolderNode = useAppStore((s) => s.activeFolderNode)
  const setActiveFolderNode = useAppStore((s) => s.setActiveFolderNode)
  const activeArtifactView = useAppStore((s) => s.activeArtifactView)
  const setActiveArtifactView = useAppStore((s) => s.setActiveArtifactView)
  // Which of `LeftTree`'s own two tabs is showing -- local, ephemeral UI
  // state (same rationale as `LeftTree`'s own `tab` state, which this
  // mirrors), not case data. Needed here, not just in `LeftTree`, because
  // `MainPanel` must tell the Artefacts tab being merely active (nothing
  // picked yet) apart from the Sources tab being active -- `activeArtifactView`
  // alone can't do that once it survives switching tabs (see below).
  const [leftTab, setLeftTab] = useState<'sources' | 'artifacts' | 'search' | 'timeline'>('sources')
  const activeSearchView = useAppStore((s) => s.activeSearchView)
  const setActiveSearchView = useAppStore((s) => s.setActiveSearchView)
  const rawSearchDialog = useAppStore((s) => s.rawSearchDialog)
  // The raw search just started here: shown once its id arrives.
  const pendingRawSearchJob = useRef<number | null>(null)
  const markPersistedSourceOpened = useAppStore((s) => s.markPersistedSourceOpened)
  const fsBrowsePath = useAppStore((s) => s.fsBrowsePath)
  const setFsBrowsePath = useAppStore((s) => s.setFsBrowsePath)
  const setPendingFsSelection = useAppStore((s) => s.setPendingFsSelection)
  const addFileSource = useAppStore((s) => s.addFileSource)
  const addDeviceSource = useAppStore((s) => s.addDeviceSource)
  const addedSources = useAppStore((s) => s.addedSources)
  const setHosts = useAppStore((s) => s.setHosts)
  const lastUsedHostId = useAppStore((s) => s.lastUsedHostId)
  const currentCase = useAppStore((s) => s.currentCase)
  const setCurrentCase = useAppStore((s) => s.setCurrentCase)
  const clearCaseState = useAppStore((s) => s.clearCaseState)
  const loadPersistedSources = useAppStore((s) => s.loadPersistedSources)
  const markSourcesLoaded = useAppStore((s) => s.markSourcesLoaded)
  const addPersistedRoot = useAppStore((s) => s.addPersistedRoot)
  const reloadTags = useAppStore((s) => s.reloadTags)

  // Pointer-drag resize, same pattern as the hex viewer's custom
  // scrollbar thumbs (setPointerCapture + window-level move/up listeners)
  // rather than the native HTML drag API.
  function onLeftResizePointerDown(e: React.PointerEvent) {
    e.preventDefault()
    const startX = e.clientX
    const startWidth = leftWidth
    const target = e.currentTarget
    target.setPointerCapture(e.pointerId)
    // While dragging, only the panel's own style changes (re-rendering the
    // tree and the main panel on every pointer move made it lag); the width
    // is committed on release.
    const aside = leftPanelRef.current
    let width: number | null = null

    function onMove(ev: PointerEvent) {
      const next = startWidth + (ev.clientX - startX)
      width = Math.max(MIN_LEFT_WIDTH, Math.min(MAX_LEFT_WIDTH, next))
      if (aside) aside.style.width = `${width}px`
    }
    function onUp(ev: PointerEvent) {
      if (width != null) setLeftWidth(width)
      target.releasePointerCapture(ev.pointerId)
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerup', onUp)
    }
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup', onUp)
  }

  // Disk images should behave like physical disks (§5.3): if the partition
  // table found via `getPartitionTable` (already used by `PartitionTable.tsx`
  // in the main panel) has any real partitions, persist them as children of
  // the image's own case row (`recordPartitionChildren`, the image
  // counterpart of `recordDeviceSubtree`) and return them as locked
  // (`sourceInfo: null`) `'persisted'` tree nodes -- the same shape a case
  // reopen recovers them in, since `recordPartitionChildren` already returns
  // full `CaseSourceSummary` objects. A no-op (empty array) for a plain file
  // or an image with no recognized table.
  // `picked`: the partitions to record instead of the table's own ("Retrouver
  // les partitions…").
  const detectPartitions = useCallback(
    async (info: SourceInfo, picked?: PartitionRow[]): Promise<AddedSourceNode[]> => {
      // A disk's own table is the OS's (its partitions are devices of their own);
      // what "Retrouver les partitions…" picked is recorded under a disk too.
      if (!picked && !isImageKind(info.backendKind)) return []
      let rows =
        picked ?? (await getPartitionTable(info.sourceId)).rows.filter((r) => !r.isUnallocated)
      const node = (
        s: CaseSourceSummary,
        children: AddedSourceNode[] = [],
      ): AddedSourceNode => ({
        kind: 'persisted' as const,
        id: `persisted-${s.id}`,
        hostId: s.hostId,
        source: s,
        sourceInfo: null,
        children,
      })

      if (rows.length === 0) {
        // A *bare* APFS container: an image of a container saved without any
        // partition table (a `.dmg` made by `hdiutil create` or a clone of an
        // APFS container, whose first block is the NX superblock). Taken as
        // one partition covering the image, so its volumes come as children
        // exactly as for an `Apple APFS` partition of a disk.
        const apfs = await readApfsContainer(info.sourceId, 0).catch(() => null)
        if (apfs && apfs.volumes.length > 0) {
          rows = [
            {
              start: 0,
              end: info.size,
              size: info.size,
              name: t('addedSourcesTree.apfsContainerName'),
              partitionType: 'Apple APFS',
              identifier: null,
              detectedFilesystem: 'APFS',
              volumeLabel: null,
              attributes: null,
              isUnallocated: false,
            },
          ]
        }
      }

      if (rows.length === 0) {
        // No recognized partition scheme at all -- still worth a try as a
        // *bare* LVM physical volume (`pvcreate /dev/sdb` directly, the
        // common real-world LVM deployment, no partition table involved).
        // Not an error case: most images genuinely have no partition table
        // recognized here at all, or a real one already handled below.
        const pv = await readLvmPv(info.sourceId, 0).catch(() => null)
        if (!pv || pv.logicalVolumes.length === 0) return []
        const summaries = await recordLvmChildren(
          info.sourceId,
          pv.logicalVolumes.map((lv) => ({
            displayName: lv.name,
            lvUuid: lv.uuid,
            sizeBytes: lv.sizeBytes,
          })),
        )
        return summaries.filter((s) => s.parentId === info.sourceRowId).map((s) => node(s))
      }

      // For each Apple APFS partition, enumerate its volumes (§8, Phase 6
      // §24) so they land as real, openable child rows one level deeper. A
      // failure to read the container is non-fatal -- the partition just
      // stays a leaf. For each NTFS partition, likewise enumerate its VSS
      // shadow copies (§9) -- discovered and recorded the exact same way.
      // Most NTFS volumes have never had a shadow copy made, so an empty
      // list here is the normal case, not a sign anything failed. For a
      // partition typed `Linux LVM`, likewise enumerate its logical volumes
      // -- also real, openable volumes, same treatment as a VSS snapshot.
      const specs = await Promise.all(
        rows.map(async (r, i) => {
          const isApfs = r.partitionType === 'Apple APFS' || r.detectedFilesystem === 'APFS'
          const container = isApfs
            ? await readApfsContainer(info.sourceId, r.start).catch(() => null)
            : null
          // For each volume, its own local snapshots (§8) -- e.g. the
          // sealed `com.apple.os.update-...` every Big Sur+ system volume
          // carries. Most volumes have never had one, so an empty list is
          // the normal case, same reasoning as VSS below.
          const volumeSnapshots = await Promise.all(
            (container?.volumes ?? []).map((v) =>
              listApfsSnapshots(info.sourceId, r.start, v.uuid).catch(() => []),
            ),
          )
          const isNtfs = r.detectedFilesystem === 'NTFS'
          const snapshots = isNtfs
            ? await readVssCatalog(info.sourceId, r.start).catch(() => [])
            : []
          const isLvm = r.partitionType === 'Linux LVM'
          const pv = isLvm ? await readLvmPv(info.sourceId, r.start).catch(() => null) : null
          return {
            displayName: partitionDisplayName(t, r, i + 1),
            offset: r.start,
            size: r.size,
            apfsVolumes: (container?.volumes ?? []).map((v, i) => {
              const label = apfsRoleLabel(t, v.role)
              return {
                displayName: label ? `${label} — ${v.name}` : v.name,
                uuid: v.uuid,
                usedBytes: v.usedBytes,
                snapshots: volumeSnapshots[i].map((s) => ({
                  displayName: s.name,
                  xid: s.xid,
                })),
              }
            }),
            vssSnapshots: snapshots.map((s) => ({
              displayName: s.createdAt
                ? t('vssSnapshot.label', { date: s.createdAt })
                : t('vssSnapshot.labelUnknownDate'),
              storeGuid: s.storeGuid,
              sizeBytes: s.sizeBytes,
            })),
            lvChildren: (pv?.logicalVolumes ?? []).map((lv) => ({
              displayName: lv.name,
              lvUuid: lv.uuid,
              sizeBytes: lv.sizeBytes,
            })),
          }
        }),
      )

      const summaries = await recordPartitionChildren(info.sourceId, specs)

      // `summaries` is flat: partitions (parentId === the image's row),
      // their APFS volumes / VSS snapshots / LVM volumes (parentId === a
      // partition's row), and an APFS volume's own local snapshots
      // (parentId === the volume's row, one level deeper still). Nest them
      // -- a partition is at most one of {APFS container, NTFS-with-
      // snapshots, Linux-LVM-with-volumes}, but grouping all four
      // generically here means none needs its own separate tree-building
      // pass.
      const partitions = summaries.filter((s) => s.parentId === info.sourceRowId)
      const childrenByPartition = new Map<number, typeof summaries>()
      const snapshotsByVolume = new Map<number, typeof summaries>()
      for (const s of summaries) {
        if (s.parentId === null) continue
        if (s.backendKind === 'apfs_snapshot') {
          const list = snapshotsByVolume.get(s.parentId) ?? []
          list.push(s)
          snapshotsByVolume.set(s.parentId, list)
        } else if (
          s.backendKind === 'apfs_volume' ||
          s.backendKind === 'vss_snapshot' ||
          s.backendKind === 'lv'
        ) {
          const list = childrenByPartition.get(s.parentId) ?? []
          list.push(s)
          childrenByPartition.set(s.parentId, list)
        }
      }
      return partitions.map((p) =>
        node(
          p,
          (childrenByPartition.get(p.id) ?? []).map((v) =>
            node(v, (snapshotsByVolume.get(v.id) ?? []).map((s) => node(s))),
          ),
        ),
      )
    },
    [t],
  )

  // An image's children: its partitions (above) and, for a virtual machine
  // disk (§5.4), its snapshots -- other states of the disk (earlier and
  // later disks of its chain, QCOW2 internal snapshots), each recorded under
  // the image and opened just long enough to detect its own partitions.
  const detectPartitionChildren = useCallback(
    async (info: SourceInfo): Promise<AddedSourceNode[]> => {
      const partitions = await detectPartitions(info)
      if (!isVirtualDiskKind(info.backendKind)) return partitions
      const snapshots = await listVmSnapshots(info.sourceId).catch(() => [])
      if (snapshots.length === 0) return partitions
      const summaries = await recordVmSnapshotChildren(
        info.sourceId,
        snapshots.map((s, i) => ({
          // Numbered in the order listed (oldest state first).
          displayName:
            `#${i + 1} ${t(`vmSnapshot.${s.kind}`)} — ${s.name}` +
            (s.created ? ` (${s.created} UTC)` : ''),
          key: s.key,
          sizeBytes: s.sizeBytes,
        })),
      )
      const nodes: AddedSourceNode[] = []
      for (const s of summaries) {
        let children: AddedSourceNode[] = []
        if (s.volumeUuid != null) {
          try {
            const snapshotInfo = await openVmSnapshot(info.sourceId, s.volumeUuid, s.displayName)
            try {
              children = await detectPartitions(snapshotInfo)
            } finally {
              await closeSource(snapshotInfo.sourceId)
            }
          } catch {
            // Unreadable now (a missing file of its chain): listed, with
            // no partitions until it opens.
          }
        }
        nodes.push({
          kind: 'persisted',
          id: `persisted-${s.id}`,
          hostId: s.hostId,
          source: s,
          sourceInfo: null,
          children,
        })
      }
      return [...partitions, ...nodes]
    },
    [detectPartitions, t],
  )

  // On case open, re-run partition + APFS-volume detection for every image
  // source the case already has -- so a case whose E01/RAW image was added
  // before APFS enumeration existed (or before any partition was
  // detectable) picks the volumes up now. `recordPartitionChildren` is
  // idempotent (known partitions by offset, known APFS volumes by UUID),
  // so this only ever adds what's missing. Each image is opened just long
  // enough to read its tables, then closed again; an unreachable image
  // (moved/disconnected) is skipped, not an error.
  //
  // Bound to the case it started for: a switch to another case mid-loop
  // (several seconds with a few E01s) stops it -- each reopen also passes
  // its case row id, so one already in flight is refused by the backend
  // rather than recorded into the new case.
  const refreshCaseImageChildren = useCallback(
    async (report?: (done: number, total: number, name: string) => void) => {
      const casePath = useAppStore.getState().currentCase?.path
      const stillCurrent = () => useAppStore.getState().currentCase?.path === casePath
      const collectImages = (nodes: AddedSourceNode[]): AddedSourceNode[] =>
        nodes.flatMap((n) => [
          ...(n.kind === 'persisted' && isImageKind(n.source.backendKind) && n.source.originPath
            ? [n]
            : []),
          ...collectImages(n.children),
        ])

      const images = collectImages(useAppStore.getState().addedSources)
      if (images.length === 0) return

      for (const [index, image] of images.entries()) {
        if (!stillCurrent()) return
        if (image.kind !== 'persisted' || !image.source.originPath) continue
        // Missing at case open (§6.4): nothing to read until relocated.
        if (useAppStore.getState().unavailableRowIds.has(image.source.id)) continue
        report?.(index, images.length, image.source.displayName)
        try {
          const info = await openImage(image.source.originPath, null, image.source.id)
          try {
            if (stillCurrent()) await detectPartitionChildren(info)
          } finally {
            await closeSource(info.sourceId)
          }
        } catch {
          // image moved / unreadable -- leave its subtree as recorded
        }
      }
      // Rebuild the tree from the (idempotently) updated case DB, so any
      // newly-recorded partition / APFS-volume rows show up nested correctly.
      const sources = await listCaseSources()
      if (stillCurrent()) loadPersistedSources(sources)
    },
    [detectPartitionChildren, loadPersistedSources],
  )

  // Commits an already-picked path under an already-resolved host choice --
  // `open()` resolving means the source (and, for a `{kind:'new', ...}`
  // choice, a brand-new host) is already committed on the backend, so from
  // here on a failure must never hide that from the UI or skip the host-list
  // refresh, or a host that really was created looks exactly like one that
  // wasn't (the same bug class §6.4's `add_folder` had -- 361c3b0 -- just
  // reached through a partition-detection failure instead of a missing
  // refresh call). Shared by the frictionless file-add path below and
  // "Ajouter une image disque…"'s own explicit host choice.
  // An image adding refused as encrypted and locked: asks for its password.
  const [lockedImage, setLockedImage] = useState<{
    open: (path: string, host: HostChoiceDto | null) => Promise<SourceInfo>
    path: string
    host: HostChoiceDto | null
    message: string
  } | null>(null)
  const commitPathLikeSource = useCallback(
    async (
      open: (path: string, host: HostChoiceDto | null) => Promise<SourceInfo>,
      path: string,
      host: HostChoiceDto | null,
    ) => {
      try {
        // On a slow disk the first reading of an image lasts: the window says
        // what is being done, and for how long (`ActivityModal`).
        const name = path.split(/[\\/]/).pop() || path
        const { info, children } = await withActivity(
          t('activity.addSource', { name }),
          t('activity.addSourceOpening'),
          async (update) => {
            const info = await open(path, host)
            update({ detail: t('activity.addSourceParts') })
            let children: AddedSourceNode[] = []
            try {
              children = await detectPartitionChildren(info)
            } catch {
              // no partition/APFS children this time -- the source itself
              // still gets added and the host list still gets refreshed below.
            }
            return { info, children }
          },
        )
        addFileSource(info, children)
        resetViewport()
        setHosts(await listHosts())
      } catch (e) {
        // An encrypted image no password of the case opens: ask for it, then add again.
        if (isLockedImageError(String(e))) setLockedImage({ open, path, host, message: String(e) })
        else setError(String(e))
      }
    },
    [addFileSource, resetViewport, setHosts, detectPartitionChildren, t],
  )

  // "Ajouter comme source…" (file browser): the file is already recorded as a source of
  // the volume's host and open; it goes through the same pipeline as an image added
  // by hand -- its partitions found, a root of the host added to the tree, selected.
  useEffect(() => {
    const handler = async (added: AddedVolumeFile) => {
      let children: AddedSourceNode[] = []
      try {
        children = await detectPartitionChildren(added.info)
      } catch {
        // No parts found this time: the source is still added, the tree shows it.
      }
      addFileSource(added.info, children)
      resetViewport()
      setHosts(await listHosts())
    }
    useAppStore.getState().setVolumeFileAdded(handler)
    return () => useAppStore.getState().setVolumeFileAdded(null)
  }, [detectPartitionChildren, addFileSource, resetViewport, setHosts])

  // The ZIPs of a phone's extractions, each device under a host of its own named after it. One already in
  // the case is skipped.
  const addExtractions = useCallback(
    async (dumps: PhoneExtractionDto[]) => {
      if (dumps.length > 0 && dumps.every((d) => findNodeByOriginPath(addedSources, d.zipPath))) {
        setError(t('common.sourceAlreadyAdded'))
        return
      }
      const hostOf = new Map<string, number>()
      for (const dump of dumps) {
        if (findNodeByOriginPath(addedSources, dump.zipPath)) continue
        const name = dump.device ?? 'UFED'
        const hostId = hostOf.get(name)
        const choice: HostChoiceDto =
          hostId != null ? { kind: 'existing', hostId } : { kind: 'new', name }
        await commitPathLikeSource(
          async (p) => {
            const info = await openFile(p, choice)
            hostOf.set(name, info.hostId)
            return info
          },
          dump.zipPath,
          choice,
        )
      }
    },
    [addedSources, commitPathLikeSource, t],
  )

  // A picked file that stands for a phone's extraction: Cellebrite's `.ufd` or `.ufdx`, or the ZIP of a GrayKey
  // one (its keychain beside it, which its volume lists). Its ZIPs are added. `false`: a file like any other.
  const addPhoneExtraction = useCallback(
    async (path: string): Promise<boolean> => {
      const ufed = /\.ufdx?$/i.test(path)
      try {
        const { extractions, others } = await (ufed ? ufedExtractions(path) : graykeyExtractions(path))
        if (!ufed && extractions.length === 0) return false
        // Said first: an error of the opening replaces it.
        if (others.length > 0) setError(t('ufed.missing', { names: others.join(', ') }))
        else if (extractions.length === 0) setError(t('ufed.noExtraction'))
        await addExtractions(extractions)
      } catch (e) {
        setError(String(e))
      }
      return true
    },
    [addExtractions, t],
  )

  // Checks a picked path isn't already in the case (before opening anything,
  // rather than after, like `addFileSource`'s own same-session dedup still
  // does as a fallback, so a duplicate never costs a wasted backend handle --
  // and checked against `'persisted'` nodes too, not just `'file'` ones, so a
  // source recorded in an earlier session but not yet reopened this one
  // still counts as "already in the case"). `null` when nothing is left to add:
  // no path picked, a duplicate (an error is set), or a phone's extraction, added
  // here -- asked first: its `.ufd` may be in the case already, as a plain file.
  const pickNewPathLike = useCallback(async (): Promise<string | null> => {
    setError(null)
    const path = await pickFile()
    if (!path || (await addPhoneExtraction(path))) return null
    const existing = findNodeByOriginPath(addedSources, path)
    if (existing) {
      setError(t('common.sourceAlreadyAdded'))
      if (existing.kind === 'file') setActiveSourceInfo(existing.sourceInfo)
      return null
    }
    return path
  }, [addPhoneExtraction, addedSources, setActiveSourceInfo, t])

  // "Ajouter un fichier…" (§5.3): `host: null` when no host has been
  // resolved yet this session (the backend then falls back to auto-naming,
  // §6.4's original behavior for the very first source in a case) --
  // otherwise silently reuses `lastUsedHostId`, deliberately without ever
  // prompting: adding a plain file stays a single, frictionless gesture.
  const handleOpenFile = useCallback(async () => {
    const path = await pickNewPathLike()
    if (!path) return
    const host: HostChoiceDto | null =
      lastUsedHostId != null ? { kind: 'existing', hostId: lastUsedHostId } : null
    await commitPathLikeSource(openFile, path, host)
  }, [pickNewPathLike, lastUsedHostId, commitPathLikeSource])

  // "Ajouter une image disque…" (§5.3): unlike a plain file, a disk image is
  // more often a genuinely different machine (the same reasoning
  // `HostPicker`'s own doc comment already gives for a physical device) --
  // silently reusing `lastUsedHostId` here meant every image added after the
  // very first source of a case landed under that same host, with no new
  // one ever created. `pendingImagePath` holds the picked path while
  // `ChooseHostModal` (rendered below, in the JSX) asks which host it's
  // from, defaulting to a brand-new one named after the file.
  const [pendingImagePath, setPendingImagePath] = useState<string | null>(null)
  const handleOpenImage = useCallback(async () => {
    const path = await pickNewPathLike()
    if (path) setPendingImagePath(path)
  }, [pickNewPathLike])

  // "Ajouter un dossier…" (§5.1) -- a folder is never a `DataSource` (see
  // `record_folder_tree`'s doc comment), so it never goes through
  // `handleAddPathLike`/`addFileSource`: the walk of its contents runs as a
  // background job instead, tracked here rather than inside
  // `FolderProgressModal` itself. Listeners are registered *before*
  // `addFolder` starts the job -- the same race `InfoPanel.handleComputeHash`
  // already guards against (a small folder can finish before a listener
  // attached afterwards would ever see it).
  const handleAddFolder = useCallback(async () => {
    setError(null)
    const path = await pickFolder()
    if (!path) return
    // A GrayKey extraction: its ZIP is the volume, which lists the keychain beside it. Asked
    // first: the folder may be in the case already, added as a plain one.
    const graykey = await graykeyExtractions(path)
    if (graykey.extractions.length > 0) {
      // Said first: an error of the opening replaces it.
      if (graykey.others.length > 0) {
        setError(t('graykey.others', { names: graykey.others.join(', ') }))
      }
      await addExtractions(graykey.extractions)
      return
    }
    const existing = findNodeByOriginPath(addedSources, path)
    if (existing) {
      setError(t('common.sourceAlreadyAdded'))
      return
    }
    // Under, over or another name for a folder already in the case: its files
    // would be inventoried twice, so it is not added (the other one is).
    const overlap = (await findFolderOverlaps(path).catch(() => []))[0]
    if (overlap) {
      setError(
        t(`common.folderOverlap.${overlap.relation}`, {
          name: overlap.displayName,
          path: overlap.originPath,
        }),
      )
      return
    }

    const jobIdBox: { current: number | null } = { current: null }
    const applyProgress = perFrame((jobId: number, found: number) => setFolderJob({ jobId, found }))
    const unlistenProgress = await onFolderProgress((payload) => {
      if (jobIdBox.current !== null && payload.jobId !== jobIdBox.current) return
      applyProgress(payload.jobId, payload.found)
    })
    const unlistenDone = await onFolderDone((payload) => {
      if (jobIdBox.current !== null && payload.jobId !== jobIdBox.current) return
      applyProgress.cancel()
      unlistenProgress()
      unlistenDone()
      setFolderJob(null)
      if (payload.error) setError(payload.error)
      void fetchFolderSubtree(payload.rootRowId).then((rows) => {
        const [root] = buildPersistedTree(rows)
        if (root) addPersistedRoot(root)
        // Unlike every sibling add flow (file/image/device), this one had
        // no `listHosts()` refresh at all -- when the folder created a
        // brand-new host (no `lastUsedHostId` yet this session), the tree's
        // `groupRootsByHost` couldn't find it in the stale `hosts` list and
        // fell back to the folder's own name as the group header, reading
        // exactly like "no host was created" even though one was.
        void listHosts().then(setHosts)
      })
    })

    try {
      const host: HostChoiceDto | null =
        lastUsedHostId != null ? { kind: 'existing', hostId: lastUsedHostId } : null
      const result = await addFolder(path, host)
      jobIdBox.current = result.jobId
      setFolderJob({ jobId: result.jobId, found: 0 })
    } catch (e) {
      unlistenProgress()
      unlistenDone()
      setError(String(e))
    }
  }, [addedSources, lastUsedHostId, t, addPersistedRoot, setHosts, addExtractions])

  // Persists the subtree's full shape into the case file first (§6.4) --
  // unlike the old fire-and-forget order, the client-side pin only happens
  // once the host is actually resolved, so `addedSources` never carries a
  // node whose host id doesn't match what's on disk.
  const handleAddDevice = useCallback(
    async (device: DeviceInfo, allDevices: DeviceInfo[], host: HostChoiceDto) => {
      const entries = flattenSubtree(device, allDevices).map((d) => ({
        deviceId: d.deviceId,
        parentDeviceId: d.deviceId === device.deviceId ? null : d.parentDeviceId,
        volumeUuid: d.volumeUuid,
        displayName: d.displayName,
        deviceKind: d.kind,
        isSnapshot: d.isSnapshot,
        sizeBytes: d.sizeBytes,
      }))
      try {
        const { hostId, rowIds } = await recordDeviceSubtree(host, entries)
        addDeviceSource(device, allDevices, hostId, rowIds)
        setHosts(await listHosts())
      } catch (e) {
        setError(String(e))
      }
    },
    [addDeviceSource, setHosts],
  )

  const handleSaveCase = useCallback(async () => {
    setError(null)
    try {
      await withActivity(t('activity.saveCase'), null, saveCase)
    } catch (e) {
      setError(String(e))
    }
  }, [t])

  const handleCloseCase = useCallback(
    async (save: boolean) => {
      setError(null)
      try {
        await withActivity(t('activity.closeCase'), null, () => closeCase(save))
        clearCaseState()
      } catch (e) {
        setError(String(e))
      }
    },
    [clearCaseState, t],
  )

  const handleSourceSelected = useCallback(
    (info: SourceInfo) => {
      useAppStore.getState().bumpBrowseReset()
      // Re-clicking the already-active source while already showing its own
      // root is a no-op: it's already selected, nothing to reset. But if a
      // folder inside it is currently open (`fsBrowsePath` set -- e.g. from
      // clicking a subfolder row in the tree's own expanded FS subtree,
      // §9's "tree follows navigation"), clicking the *volume* row itself
      // must still reset back to its root -- that's the whole point of
      // clicking it. Only skip the reset when there is truly nothing to
      // reset (already the active source *and* already at its root).
      if (activeSourceInfo?.sourceId === info.sourceId && fsBrowsePath == null) return
      setError(null)
      setActiveFolderNode(null)
      setFsBrowsePath(null)
      void setPreviewSource(null)
      setActiveSourceInfo(info)
      resetViewport()
    },
    [
      activeSourceInfo,
      fsBrowsePath,
      resetViewport,
      setActiveFolderNode,
      setFsBrowsePath,
      setPreviewSource,
      setActiveSourceInfo,
    ],
  )

  // A folder (§5.1) is never a `DataSource` -- selecting one shows its
  // direct contents in the main panel's directory browser instead of the
  // hex viewer, mutually exclusive with an active file (see
  // `activeFolderNode`'s doc comment in the store).
  const showFolderListing = useCallback(
    (node: Extract<AddedSourceNode, { kind: 'persisted' }>) => {
      setError(null)
      setActiveSourceInfo(null)
      setFsBrowsePath(null)
      void setPreviewSource(null)
      setActiveFolderNode(node)
      resetViewport()
    },
    [resetViewport, setActiveFolderNode, setFsBrowsePath, setPreviewSource, setActiveSourceInfo],
  )

  // A directory picked from the left tree's lazy filesystem subtree: the
  // volume itself becomes the active source (so the central panel's bottom
  // half -- hex/text/details -- works exactly as for any other source),
  // and `fsBrowsePath` tells the `FilesystemBrowser` which directory to
  // open at. None of these four Sources-side selection handlers touch
  // `activeArtifactView` (unlike the other "clear the other three, set this
  // one" fields above) -- a tag/notes picked in the Artefacts tab must
  // survive ordinary browsing on the Sources tab, exactly like the file
  // browser's own navigation state survives a trip to the Artefacts tab
  // and back (§9). Only an explicit new tag/notes pick, or closing the
  // case, changes it.
  const handleFsDirSelected = useCallback(
    (volumeInfo: SourceInfo, path: string) => {
      useAppStore.getState().bumpBrowseReset()
      setError(null)
      setActiveFolderNode(null)
      void setPreviewSource(null)
      setFsBrowsePath(path)
      setActiveSourceInfo(volumeInfo)
      resetViewport()
    },
    [resetViewport, setActiveFolderNode, setFsBrowsePath, setPreviewSource, setActiveSourceInfo],
  )

  // A folder added on its own is read through the host's own filesystem
  // (`openHostSource`): selecting it, or a folder below it, opens the file
  // browser on that path -- the same browser, preview, marks and treatments
  // as any volume. Anything else keeps the plain listing of its contents.
  const handleFolderSelected = useCallback(
    (node: Extract<AddedSourceNode, { kind: 'persisted' }>) => {
      const root = hostFolderRootOf(addedSources, node)
      if (!root) {
        showFolderListing(node)
        return
      }
      openHostSource(root.source.originPath, root.source.id)
        .then((info) => handleFsDirSelected(info, hostPathWithin(root, node)))
        .catch((e) => {
          setError(String(e))
          showFolderListing(node)
        })
    },
    [addedSources, handleFsDirSelected, showFolderListing],
  )

  // A plain file (no filesystem, no partition table) is browsed as a host
  // volume: the folder it sits in when it was found by a folder walk, else a
  // volume of that single file -- with the file selected.
  const handlePlainFile = useCallback(
    (info: SourceInfo) => {
      const node = findNodeByCaseRowId(addedSources, info.sourceRowId)
      if (!node || node.kind !== 'persisted' || !info.originPath) return
      const root = hostFolderRootOf(addedSources, node)
      const base = root ?? (isHostSourceNode(node) ? node : null)
      // A folder root is already a host volume: nothing to switch to.
      if (!base || (!root && node.source.backendKind === 'folder')) return
      const path = root ? hostPathWithin(root, node) : '/' + (info.displayName ?? '')
      const dir = parentFsPath(path)
      const name = path.split('/').filter(Boolean).pop() ?? ''
      openHostSource(base.source.originPath, base.source.id)
        .then((volume) => {
          handleFsDirSelected(volume, dir)
          setPendingFsSelection({ dir, name, address: `host:${dir === '/' ? '' : dir}/${name}` })
        })
        .catch((e) => setError(String(e)))
    },
    [addedSources, handleFsDirSelected, setPendingFsSelection],
  )

  // A tag or "Notes" picked in the Artefacts tab (§9): the main panel
  // swaps to `ArtifactFilesList` instead of a source/folder view.
  // Deliberately leaves `activeSourceInfo`/`activeFolderNode` untouched --
  // `MainPanel` already checks `artifactView` first, before either of them,
  // so it hides whatever was active without discarding it, and switching
  // back to the Sources tab (`handleSourcesTabSelected` below) needs
  // nothing to restore.
  const handleArtifactTagSelected = useCallback(
    (tagId: number, tagName: string) => {
      setError(null)
      void setPreviewSource(null)
      setActiveArtifactView({ kind: 'tag', tagId, tagName })
    },
    [setActiveArtifactView, setPreviewSource],
  )

  // An artefact of the "Windows" node (`TraitementsPanel`).
  const handleWindowsArtifactSelected = useCallback(
    (artifactId: string, browser?: string, source?: number) => {
      setError(null)
      void setPreviewSource(null)
      setActiveArtifactView({ kind: 'windows', artifactId, browser, source })
    },
    [setActiveArtifactView, setPreviewSource],
  )

  const handleMailSelected = useCallback(
    (scope: MailScope) => {
      setError(null)
      void setPreviewSource(null)
      setActiveArtifactView({ kind: 'mail', scope })
    },
    [setActiveArtifactView, setPreviewSource],
  )

  const handleMessengerSelected = useCallback(
    (scope: MessengerScope) => {
      setError(null)
      void setPreviewSource(null)
      setActiveArtifactView({ kind: 'messenger', scope })
    },
    [setActiveArtifactView, setPreviewSource],
  )

  // A Windows artefact or a mail message of a tag's list: back to its table,
  // landing on its row (`WindowsArtifactsTable` / `MailList` read the
  // pending selection and find the page).
  const handleTaggedItemOpen = useCallback(
    (item: TaggedItem) => {
      setError(null)
      void setPreviewSource(null)
      if (item.origin === 'artifact' && item.artifactKind) {
        useAppStore
          .getState()
          .setPendingArtifactSelection({ artifactId: item.artifactKind, id: item.id })
        setActiveArtifactView({ kind: 'windows', artifactId: item.artifactKind })
      } else if (item.origin === 'messenger') {
        void openMessengerMessage(item.id)
      } else if (item.origin === 'mail' && item.folderId != null) {
        useAppStore.getState().setPendingMailSelection({ id: item.id })
        setActiveArtifactView({ kind: 'mail', scope: { kind: 'folder', id: item.folderId } })
      } else if (item.origin === 'rawHit' && item.searchId != null) {
        setActiveSearchView({ kind: 'raw', searchId: item.searchId, landOn: { hitId: item.id } })
        setLeftTab('search')
      } else if (item.origin === 'textHit' && item.searchId != null && item.termId != null) {
        setActiveSearchView({
          kind: 'text',
          searchId: item.searchId,
          termId: item.termId,
          landOn: { hitId: item.id },
        })
        setLeftTab('search')
      }
    },
    [setActiveArtifactView, setActiveSearchView, setPreviewSource],
  )

  // The Recherche tab: a raw search's hits, or the content search.
  const handleRawSearchSelected = useCallback(
    (searchId: number) => {
      setError(null)
      setActiveSearchView({ kind: 'raw', searchId })
    },
    [setActiveSearchView],
  )

  const handleTextSearchSelected = useCallback(
    (searchId: number, termId: number) => {
      setError(null)
      setActiveSearchView({ kind: 'text', searchId, termId })
    },
    [setActiveSearchView],
  )

  const handleArtifactNotesSelected = useCallback(() => {
    setError(null)
    void setPreviewSource(null)
    setActiveArtifactView({ kind: 'notes' })
  }, [setActiveArtifactView, setPreviewSource])

  // The two `LeftTree` tab buttons (§9): purely a display toggle in
  // `MainPanel` (`leftTab`) -- neither direction touches
  // `activeArtifactView`, so a tag or "Notes" picked earlier is still
  // there, tree-highlighted and central-panel-restored, on a later trip
  // back to the Artefacts tab. Symmetric with the Sources side, whose own
  // `activeSourceInfo`/`fsBrowsePath` already survive the same round trip
  // untouched.
  const handleSourcesTabSelected = useCallback(() => {
    setLeftTab('sources')
  }, [])

  const handleArtefactsTabSelected = useCallback(() => {
    setLeftTab('artifacts')
  }, [])

  const handleSearchTabSelected = useCallback(() => {
    setLeftTab('search')
  }, [])

  const handleTimelineTabSelected = useCallback(() => {
    setLeftTab('timeline')
  }, [])
  // « Afficher dans la Timeline », from another tab.
  const timelineTarget = useTimelineStore((s) => s.target)
  const timelineAsk = useTimelineStore((s) => s.ask)
  const timelineAsked = useTimelineStore((s) => s.asked)
  useEffect(() => {
    if (timelineAsked > 0) setLeftTab('timeline')
  }, [timelineAsked])

  // The volume's whole scan finished in the background: its directory
  // listings gain the deleted entries filed under them (NTFS), so they are
  // asked for again.
  useEffect(() => {
    const unlisten = onOrphansReady((p) => {
      void queryClient.invalidateQueries({ queryKey: ['fsDir', p.sourceId] })
    })
    return () => {
      void unlisten.then((f) => f())
    }
  }, [])

  // A raw search's progress and end, whichever window started it: the tree
  // shows the progress, the search appears once it exists, the one started
  // here is selected.
  useEffect(() => {
    const seen = new Set<number>()
    const unlistenProgress = onRawSearchProgress((p) => {
      useAppStore.getState().setRawSearchProgress(p.searchId, {
        jobId: p.jobId,
        done: p.done,
        total: p.total,
        phase: p.phase,
        hits: p.hits,
      })
      if (!seen.has(p.searchId)) {
        seen.add(p.searchId)
        void queryClient.invalidateQueries({ queryKey: ['rawSearches'] })
        if (pendingRawSearchJob.current === p.jobId) {
          pendingRawSearchJob.current = null
          setLeftTab('search')
          useAppStore.getState().setActiveSearchView({ kind: 'raw', searchId: p.searchId })
        }
      }
    })
    const unlistenDone = onRawSearchDone((p) => {
      useAppStore.getState().setRawSearchProgress(p.searchId, null)
      void queryClient.invalidateQueries({ queryKey: ['rawSearches'] })
      void queryClient.invalidateQueries({ queryKey: ['rawSearchHits', p.searchId] })
      if (p.state === 'failed' && p.searchId === 0) setError(p.note ?? 'error')
      if (pendingRawSearchJob.current === p.jobId) pendingRawSearchJob.current = null
    })
    return () => {
      void unlistenProgress.then((f) => f())
      void unlistenDone.then((f) => f())
    }
  }, [])

  // Opening a tagged/noted file from the Artefacts list (§9) -- a double
  // click on its row, or the context menu's "Aller à la source": reopens
  // its volume if needed (`openVolumeByCaseRowId`, the same path a tree click
  // uses), lands the central browser on the file's *containing directory*
  // -- simpler than also resolving whether `f.path` itself names a file or
  // a directory (`file_ref` doesn't record that), and the target is
  // visible in that listing either way -- and switches back to the Sources
  // tab so the left tree (already auto-expanding to `fsBrowsePath`, see
  // `AddedSourcesTree`) and the central panel show the same thing.
  // `pendingFsSelection` additionally tells `FilesystemBrowser` to select
  // the file itself once that directory's listing loads, rather than
  // leaving the user to find and click it again.
  const handleArtifactFileOpen = useCallback(
    async (f: ArtifactFile) => {
      setError(null)
      try {
        const info = await openVolumeOrHostByCaseRowId(
          addedSources,
          f.sourceId,
          markPersistedSourceOpened,
          f.address,
        )
        const dir = parentFsPath(f.path)
        const name = f.path.split('/').filter(Boolean).pop() ?? f.path
        handleFsDirSelected(info, dir)
        setPendingFsSelection({ dir, name, address: f.address })
        setLeftTab('sources')
      } catch (e) {
        setError(String(e))
      }
    },
    [addedSources, handleFsDirSelected, markPersistedSourceOpened, setPendingFsSelection],
  )

  // An event of the Timeline: the element it comes from, in its own view.
  const handleTimelineOpen = async (row: TimelineRow) => {
    const item: TaggedItem = {
      origin: row.family,
      id: row.key.rowId,
      sourceId: row.sourceId,
      sourceDisplayName: '',
      name: row.title,
      detail: row.path ?? '',
      sizeBytes: null,
      when: row.raw,
      address: row.address,
      artifactKind: row.family === 'artifact' ? row.key.eventType.slice(0, row.key.eventType.lastIndexOf('.')) : null,
      folderId: null,
      tags: row.tags,
      noteCount: 0,
      searchId: null,
      termId: null,
    }
    if (row.family === 'file') {
      await handleArtifactFileOpen({ ...item, fileId: item.id, path: item.detail })
      return
    }
    try {
      if (row.family === 'mail') item.folderId = (await getMailMessageRow(item.id))?.folderId ?? null
      handleTaggedItemOpen(item)
      setLeftTab('artifacts')
    } catch (e) {
      setError(String(e))
    }
  }

  // Offered from `AcquisitionReportModal` once a case is open (§19) --
  // never automatic. Reuses the exact same pipeline `handleAddPathLike`
  // already uses for a manually-picked image (`openImage` →
  // `detectPartitionChildren` → `addFileSource`): a freshly-acquired image
  // is just a file on disk like any other at this point, nothing about how
  // it got there changes how it's added.
  const handleAddAcquiredImageToCase = useCallback(async () => {
    if (!acquisitionResult) return
    setIsAddingAcquiredImage(true)
    try {
      const host: HostChoiceDto | null =
        lastUsedHostId != null ? { kind: 'existing', hostId: lastUsedHostId } : null
      const info = await openImage(acquisitionResult.payload.destPath, host)
      addFileSource(info, await detectPartitionChildren(info))
      resetViewport()
      setHosts(await listHosts())
      setAcquisitionResult(null)
    } catch (e) {
      setError(String(e))
    } finally {
      setIsAddingAcquiredImage(false)
    }
  }, [
    acquisitionResult,
    lastUsedHostId,
    addFileSource,
    detectPartitionChildren,
    resetViewport,
    setHosts,
  ])

  // Volume inventories (§9) run in the background, started by `VolumeView`
  // -- listened to once here, for the app's lifetime, so no event can land
  // before a listener exists. Only a row `VolumeView` registered this case
  // (`clearCaseState` resets them) takes events, and once its job id is
  // known, only that job's.
  useEffect(() => {
    const isOurs = (sourceRowId: number, jobId: number) => {
      const current = useAppStore.getState().inventories[sourceRowId]
      return current && (current.jobId === null || current.jobId === jobId) ? current : null
    }
    // Latest event per frame only (`perFrame`). One inventory runs at a
    // time in practice; were two to overlap, the other's skipped progress
    // value is simply refreshed by its next event.
    const applyProgress = perFrame((p: InventoryProgressPayload) => {
      const current = isOurs(p.sourceRowId, p.jobId)
      if (current && !current.done) {
        const { phase, step, steps, found, processed, total } = p
        useAppStore
          .getState()
          .setInventory(p.sourceRowId, { ...current, phase, step, steps, found, processed, total })
      }
    })
    const unlistenProgress = onInventoryProgress(applyProgress)
    const unlistenDone = onInventoryDone(({ jobId, sourceRowId, found, cancelled, error }) => {
      if (!isOurs(sourceRowId, jobId)) return
      applyProgress.cancel()
      useAppStore
        .getState()
        .setInventory(sourceRowId, { jobId, found, done: true, cancelled, error })
      // A pre-file-table mark gets its address once its entry is inventoried.
      invalidateFileMarks()
      // The tree's folder counts come from that same file table.
      void queryClient.invalidateQueries({ queryKey: ['fsDir', 'childCounts'] })
      // ...and so does the recursive view.
      void queryClient.invalidateQueries({ queryKey: ['fsDir', 'recursive'] })
    })
    // The phone backups an inventory found in the volume join its node.
    const unlistenBackups = onPhoneBackupsFound(({ sourceRowId, sources }) =>
      useAppStore.getState().addPersistedChildren(sourceRowId, sources),
    )
    return () => {
      applyProgress.cancel()
      void unlistenProgress.then((f) => f())
      void unlistenDone.then((f) => f())
      void unlistenBackups.then((f) => f())
    }
  }, [])

  // "Traitements" -- one job at a time, shown by `TreatmentProgressModal`.
  // Only the job id this session itself started is taken, same "not ours
  // yet" guard as the inventory listener above.
  useEffect(() => {
    const isOurs = (jobId: number) => {
      const current = useAppStore.getState().treatmentJob
      return current && (current.jobId === null || current.jobId === jobId) ? current : null
    }
    // Latest event per frame only -- see `perFrame`.
    const applyProgress = perFrame((p: TreatmentProgressPayload) => {
      const current = isOurs(p.jobId)
      if (current && !current.finished) {
        const { jobId, filesDone, filesTotal, bytesDone, bytesTotal, sourceIndex, sourceCount } = p
        setTreatmentJob({
          ...current,
          jobId,
          filesDone,
          filesTotal,
          bytesDone,
          bytesTotal,
          sourceIndex,
          sourceCount,
          hits: p.hits,
          current: p.current,
        })
      }
    })
    const unlistenProgress = onTreatmentProgress(applyProgress)
    // The startup's steps, until the first progress event says what the run is.
    const unlistenPhase = onTreatmentPhase((p) => {
      const current = isOurs(p.jobId)
      if (current && !current.finished && current.filesTotal === 0) {
        setTreatmentJob({ ...current, jobId: p.jobId, phase: p })
      }
    })
    const unlistenDone = onTreatmentDone(({ jobId, processed, cancelled, error, output, skippedBySize, added, incomplete }) => {
      const current = isOurs(jobId)
      if (!current) return
      applyProgress.cancel()
      setTreatmentJob({
        ...current,
        jobId,
        filesDone: processed,
        current: [],
        finished: true,
        cancelled,
        error,
        output,
        skippedBySize,
        added,
        incomplete,
      })
      // `fsDir` queries are `staleTime: Infinity` (a listing never refetches
      // on its own) -- the treatment just wrote new, persisted results for
      // rows already shown, so every open directory listing needs a fresh
      // read to pick them up.
      void queryClient.invalidateQueries({ queryKey: ['fsDir'] })
      void queryClient.invalidateQueries({ queryKey: ['windowsArtifactCounts'] })
      void queryClient.invalidateQueries({ queryKey: ['windowsArtifacts'] })
      // A row's "Aperçu" lists the elements its file has once included.
      void queryClient.invalidateQueries({ queryKey: ['artifactPreviews'] })
      void queryClient.invalidateQueries({ queryKey: ['mail'] })
      void queryClient.invalidateQueries({ queryKey: ['messenger'] })
      void queryClient.invalidateQueries({ queryKey: ['contentIndexCounts'] })
      void queryClient.invalidateQueries({ queryKey: ['caseStatus'] })
      // An advanced search just ended: shown, on its first term.
      if (current.kind === 'textSearch') {
        void listTextSearches()
          .then((searches) => {
            queryClient.setQueryData(['textSearches'], searches)
            const newest = searches[0]
            if (newest?.terms[0]) {
              setLeftTab('search')
              useAppStore
                .getState()
                .setActiveSearchView({ kind: 'text', searchId: newest.id, termId: newest.terms[0].id })
            }
          })
          .catch(() => {})
      }
    })
    return () => {
      applyProgress.cancel()
      void unlistenProgress.then((f) => f())
      void unlistenPhase.then((f) => f())
      void unlistenDone.then((f) => f())
    }
  }, [setTreatmentJob])

  // The menu bar itself is native (macOS menu bar / Windows & Linux window
  // menu, see src-tauri/src/menu.rs) — this wires its app-specific items
  // back to the same handlers a custom in-webview bar used to call directly.
  //
  // **One listener for the window's whole life**, calling the latest
  // handler: re-registering it on every change (active source, case...)
  // with an asynchronous unlisten left a window where an old listener --
  // registered at startup, before the case was loaded -- still answered,
  // with its stale state ("no case open" over the real dialog).
  const menuHandler = useRef<(id: string) => void>(() => {})
  useEffect(() => {
    menuHandler.current = (id: string) => {
      switch (id) {
        case 'menu-compact-case': {
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          const { path, reference } = currentCase
          void getCaseRoom(path)
            .then((room) => setCompactTarget({ path, reference, room }))
            .catch((e) => setError(String(e)))
          break
        }
        case 'menu-open-journal':
          setIsJournalModalOpen(true)
          break
        case 'menu-open-settings':
          setIsSettingsModalOpen(true)
          break
        case 'menu-add-file':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          void handleOpenFile()
          break
        case 'menu-add-folder':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          void handleAddFolder()
          break
        case 'menu-add-image':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          void handleOpenImage()
          break
        case 'menu-add-device':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          setIsAddDeviceModalOpen(true)
          break
        case 'menu-recover-partitions':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          if (
            !activeSourceInfo ||
            (!isImageKind(activeSourceInfo.backendKind) &&
              activeSourceInfo.backendKind !== 'physical_device')
          ) {
            setError(t('partitionRecovery.needImage'))
            break
          }
          setRecoveryTarget(activeSourceInfo)
          break
        case 'menu-carving':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          setCarvingDialog(true)
          break
        case 'menu-manage-hosts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          setIsManageHostsModalOpen(true)
          break
        case 'menu-about':
          setIsAboutOpen(true)
          break
        // "Outils": application-level, with or without a case.
        case 'menu-hash-databases':
          setIsHashDatabasesModalOpen(true)
          break
        case 'menu-perceptual-databases':
          setIsPerceptualDatabasesModalOpen(true)
          break
        case 'menu-manage-tags':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          setIsManageTagsModalOpen(true)
          break
        case 'menu-manage-case-secrets':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          setIsCaseSecretsModalOpen(true)
          break
        case 'menu-identify-file-types':
        case 'menu-hash-files':
        case 'menu-include-archives':
        case 'menu-include-embedded':
        case 'menu-generate-thumbnails':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          // Which sources to run it on is chosen in `TreatmentSourcesModal`.
          useAppStore
            .getState()
            .setTreatmentDialog(
              id === 'menu-hash-files'
                ? 'hashing'
                : id === 'menu-include-archives'
                  ? 'archives'
                  : id === 'menu-include-embedded'
                    ? 'embedded'
                    : id === 'menu-generate-thumbnails'
                      ? 'thumbnails'
                      : 'typeId',
            )
          break
        case 'menu-windows-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('windowsArtifacts')
          break
        case 'menu-browser-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('browsers')
          break
        case 'menu-macos-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('macos')
          break
        case 'menu-ios-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('ios')
          break
        case 'menu-android-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('android')
          break
        case 'menu-linux-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('linux')
          break
        case 'menu-dvr-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('dvr')
          break
        case 'menu-memory-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('memory')
          break
        case 'menu-mail-artifacts':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('mail')
          break
        case 'menu-phone':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('phone')
          break
        case 'menu-messengers':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('messengers')
          break
        case 'menu-raw-search':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setRawSearchDialog(true)
          break
        case 'menu-text-search':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('textSearch')
          break
        case 'menu-index-content':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('indexing')
          break
        case 'menu-extract-files':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('extraction')
          break
        case 'menu-compare-hashes':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('hashCompare')
          break
        case 'menu-perceptual-hash':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('perceptual')
          break
        case 'menu-compare-perceptual':
          if (!currentCase) {
            setError(t('appShell.noCaseOpenError'))
            break
          }
          useAppStore.getState().setTreatmentDialog('perceptualCompare')
          break
        case 'menu-create-image':
          // §19: deliberately no `currentCase` gate, unlike every other
          // "menu-add-*"/"menu-*-case" entry above -- acquisition works
          // with or without a case open.
          setIsAcquisitionModalOpen(true)
          break
        case 'menu-new-case':
          setIsCreateCaseModalOpen(true)
          break
        case 'menu-open-case':
          setIsOpenCaseModalOpen(true)
          break
        case 'menu-save-case':
          void handleSaveCase()
          break
        case 'menu-close-case':
          void handleCloseCase(true)
          break
        case 'menu-close-case-discard':
          void handleCloseCase(false)
          break
      }
    }
  })
  useEffect(() => {
    let disposed = false
    let unlisten: (() => void) | null = null
    void onMenuAction((id) => menuHandler.current(id)).then((f) => {
      if (disposed) f()
      else unlisten = f
    })
    return () => {
      disposed = true
      unlisten?.()
    }
  }, [])

  // Loads a case the backend just opened into the interface -- its tree,
  // hosts, tags, missing sources -- both after "Ouvrir un cas" and when the
  // interface starts while the backend already has one open (below).
  const loadCase = useCallback(
    async (summary: CaseSummary) => {
      clearCaseState()
      setCurrentCase(summary)
      // Every step re-checks that this case is still the open one before
      // writing into the store -- a switch to another case mid-chain must
      // not get this one's sources/hosts dropped on top of it.
      const stillCurrent = () => useAppStore.getState().currentCase?.path === summary.path
      // The images are read again one after the other (their partitions): on slow
      // disks the case is long to open, and the window says where it is.
      const activity = useAppStore
        .getState()
        .beginActivity(
          t('activity.openCase', { name: summary.reference }),
          t('activity.openCaseLoading'),
        )
      try {
        const sources = await listCaseSources()
        if (!stillCurrent()) return
        loadPersistedSources(sources)
        const hosts = await listHosts()
        if (!stillCurrent()) return
        setHosts(hosts)
        await reloadTags()
        if (!stillCurrent()) return
        // Sources moved since the case was last open (§6.4): marked
        // unavailable, and each offered a new location -- the dialog
        // runs alongside the rest, which skips them. A bonus, never a
        // gate, run alongside the rest: a failed or slow check (device
        // enumeration, a folder of 100 000 files to stat, ...) must
        // neither stop nor delay the case finishing to open -- an
        // image it would have flagged just fails to reopen, quickly,
        // in `refreshCaseImageChildren`, which skips it.
        void findMissingSources()
          .then((missing) => {
            if (!stillCurrent()) return
            const store = useAppStore.getState()
            store.setUnavailableRowIds(missing)
            store.enqueueRelocation(missing)
          })
          .catch((e) => console.warn('missing-source check failed', e))
        await refreshCaseImageChildren((done, total, name) =>
          useAppStore.getState().updateActivity(activity, {
            detail: t('activity.openCaseImage', { name }),
            // The image being read, counted from 1.
            step: { done: done + 1, total },
          }),
        )
        // Only now, not from `loadPersistedSources` itself (which
        // `refreshCaseImageChildren` also calls, rebuilding the whole
        // tree) -- see `markSourcesLoaded`'s own doc comment.
        if (stillCurrent()) markSourcesLoaded()
      } catch (e) {
        setError(String(e))
      } finally {
        useAppStore.getState().endActivity(activity)
      }
    },
    [
      t,
      clearCaseState,
      setCurrentCase,
      loadPersistedSources,
      setHosts,
      reloadTags,
      refreshCaseImageChildren,
      markSourcesLoaded,
    ],
  )

  // The interface can start while the backend already has a case open: a
  // reload of the web view (Vite reloads the page when a translation file
  // changes in dev; a crash of the view itself) resets every store while
  // the Rust side keeps its state -- the "Traitements"/"Source" menus stay
  // enabled over an interface that thinks no case is open, and every menu
  // action says "Aucun cas ouvert" (2026-10-01). Pick the open case back up.
  useEffect(() => {
    void getCurrentCase().then((summary) => {
      if (summary && !useAppStore.getState().currentCase) void loadCase(summary)
    })
  }, [loadCase])

  // The Recherche tab, unless it shows the content search (`MainPanel`'s).
  const showSearch = leftTab === 'search'
  const showTimeline = leftTab === 'timeline'

  return (
    <div className="app-shell">
      <div className="app-body">
        <aside className="app-left" ref={leftPanelRef} style={{ width: leftWidth }}>
          <div className="case-banner">
            {currentCase ? (
              <CaseMenu
                caseName={currentCase.reference}
                onSave={() => void handleSaveCase()}
                onClose={() => void handleCloseCase(true)}
                onCloseWithoutSaving={() => void handleCloseCase(false)}
                onAddFile={() => void handleOpenFile()}
                onAddFolder={() => void handleAddFolder()}
                onAddImage={() => void handleOpenImage()}
                onAddDevice={() => setIsAddDeviceModalOpen(true)}
              />
            ) : (
              <span className="case-banner-empty">{t('appShell.noCaseOpen')}</span>
            )}
          </div>
          <LeftTree
            onSourceSelected={handleSourceSelected}
            onFolderSelected={handleFolderSelected}
            onFsDirSelected={handleFsDirSelected}
            onTagSelected={handleArtifactTagSelected}
            onNotesSelected={handleArtifactNotesSelected}
            onRawSearchSelected={handleRawSearchSelected}
            onTextSearchSelected={handleTextSearchSelected}
            onWindowsArtifactSelected={handleWindowsArtifactSelected}
            onMailSelected={handleMailSelected}
            onMessengerSelected={handleMessengerSelected}
            activeArtifactView={activeArtifactView}
            tab={leftTab}
            onSourcesTabSelected={handleSourcesTabSelected}
            onArtefactsTabSelected={handleArtefactsTabSelected}
            onSearchTabSelected={handleSearchTabSelected}
            onTimelineTabSelected={handleTimelineTabSelected}
            onError={setError}
          />
        </aside>
        <div
          className="app-left-resize-handle"
          onPointerDown={onLeftResizePointerDown}
        />

        <main className="app-main">
          {/* The Sources and Artefacts views stay mounted, hidden while a
              search's results fill the panel. */}
          <div style={{ display: showSearch || showTimeline ? 'none' : 'contents' }}>
            <MainPanel
              sourceInfo={activeSourceInfo}
              folderNode={activeFolderNode}
              artifactView={
                leftTab === 'artifacts' ? (activeArtifactView ?? { kind: 'empty' }) : null
              }
              keptArtifactView={activeArtifactView?.kind === 'empty' ? null : activeArtifactView}
              fsBrowsePath={fsBrowsePath}
              hexViewerRef={hexViewerRef}
              onSourceSelected={handleSourceSelected}
              onFolderSelected={handleFolderSelected}
              onPlainFile={handlePlainFile}
              onArtifactFileOpen={(f) => void handleArtifactFileOpen(f)}
              onTaggedItemOpen={handleTaggedItemOpen}
              onError={setError}
            />
          </div>
          {/* Kept mounted too (hidden), so a trip to another tab keeps the
              page, filters, sort and selection. */}
          <div style={{ display: showSearch ? 'contents' : 'none' }}>
            {activeSearchView?.kind === 'text' ? (
              <TextSearchView
                searchId={activeSearchView.searchId}
                termId={activeSearchView.termId}
                landOn={activeSearchView.landOn}
                onOpenItem={(item) => {
                  if (item.origin === 'file') {
                    void handleArtifactFileOpen({
                      fileId: item.id,
                      sourceId: item.sourceId,
                      sourceDisplayName: item.sourceDisplayName,
                      path: item.detail,
                      address: item.address,
                      sizeBytes: item.sizeBytes,
                      tags: item.tags,
                      noteCount: item.noteCount,
                    })
                  } else {
                    handleTaggedItemOpen(item)
                    setLeftTab('artifacts')
                  }
                }}
              />
            ) : (
              <RawSearchView
                searchId={activeSearchView?.kind === 'raw' ? activeSearchView.searchId : null}
                landOn={activeSearchView?.kind === 'raw' ? activeSearchView.landOn : undefined}
                onOpenFile={(f) => void handleArtifactFileOpen(f)}
                onError={setError}
              />
            )}
          </div>
          <div style={{ display: showTimeline ? 'contents' : 'none' }}>
            <TimelineView
              visible={showTimeline}
              onOpen={(row) => void handleTimelineOpen(row)}
              onFileOpen={(f) => void handleArtifactFileOpen(f)}
              onError={setError}
            />
          </div>
        </main>
      </div>
      <StatusBar />

      {timelineTarget && <AroundModal target={timelineTarget} />}
      {timelineAsk && <SavedViewModal key={timelineAsk.kind} ask={timelineAsk} />}
      {rawSearchDialog && (
        <RawSearchModal
          onClose={() => useAppStore.getState().setRawSearchDialog(false)}
          onStarted={(jobId) => {
            pendingRawSearchJob.current = jobId
          }}
        />
      )}

      {error && <ErrorModal message={error} onClose={() => setError(null)} />}

      <ActivityModal />
      {folderJob && (
        <FolderProgressModal
          found={folderJob.found}
          onCancel={() => void cancelJob(folderJob.jobId)}
        />
      )}

      {/* Progress windows subscribe to their own job state: a progress
          event must never re-render this whole shell (that, repeated per
          event, is what overflowed React's update limit, 2026-09-30). */}
      <ActiveTreatmentDialog />
      <ActiveTreatmentModal />
      <ActiveInventoryModal />
      <ActiveRelocationModal />

      {(isAcquisitionModalOpen || imageExportSource) && (
        <AcquisitionModal
          openSource={imageExportSource}
          onClose={() => {
            setIsAcquisitionModalOpen(false)
            setImageExportSource(null)
          }}
          onDone={(payload) => {
            setIsAcquisitionModalOpen(false)
            setImageExportSource(null)
            setAcquisitionResult({ payload })
          }}
        />
      )}

      {acquisitionResult && (
        <AcquisitionReportModal
          reportText={acquisitionResult.payload.reportText}
          hasOpenCase={currentCase !== null}
          isAdding={isAddingAcquiredImage}
          onClose={() => setAcquisitionResult(null)}
          onAddToCase={() => void handleAddAcquiredImageToCase()}
        />
      )}

      {isAddDeviceModalOpen && (
        <AddDeviceSourceModal
          onClose={() => setIsAddDeviceModalOpen(false)}
          onAdd={handleAddDevice}
        />
      )}

      {isManageHostsModalOpen && (
        <ManageHostsModal onClose={() => setIsManageHostsModalOpen(false)} />
      )}

      {recoveryTarget && (
        <PartitionRecoveryModal
          sourceId={recoveryTarget.sourceId}
          imageName={recoveryTarget.displayName}
          onAdd={async (rows) => {
            // Recorded under the image like a table's own, then the tree rebuilt
            // from the case so they show up nested.
            await detectPartitions(recoveryTarget, rows)
            loadPersistedSources(await listCaseSources())
          }}
          onClose={() => setRecoveryTarget(null)}
        />
      )}

      {carvingDialog && (
        <CarvingModal
          initialRowId={activeSourceInfo && activeSourceInfo.sourceRowId >= 0 ? activeSourceInfo.sourceRowId : null}
          onStart={(run) => {
            setCarvingDialog(false)
            setCarvingRun(run)
          }}
          onClose={() => setCarvingDialog(false)}
        />
      )}
      {carvingRun && (
        <CarvingProgressModal
          run={carvingRun}
          onVolumeDone={(info) => {
            // The volume now lists what was found: everything asked of it again,
            // and its file table rebuilt so the treatments and searches reach it.
            void queryClient.invalidateQueries()
            const rowId = info.sourceRowId
            setInventory(rowId, {
              jobId: null,
              found: 0,
              done: false,
              cancelled: false,
              error: null,
            })
            startVolumeInventory(info.sourceId, true)
              .then((jobId) => {
                const current = useAppStore.getState().inventories[rowId]
                if (!current || current.done) return
                setInventory(
                  rowId,
                  jobId === null ? { ...current, done: true } : { ...current, jobId },
                )
              })
              .catch(() => {
                // A source that is no volume (a disk with a table) has no inventory
                // of its own: its partitions inventory when displayed.
                const current = useAppStore.getState().inventories[rowId]
                if (current && !current.done) setInventory(rowId, { ...current, done: true })
              })
          }}
          onClose={() => setCarvingRun(null)}
        />
      )}

      {lockedImage && (
        <div className="modal-backdrop">
          <div className="modal" data-size-key="LockedImageModal" role="dialog" aria-modal="true">
            <LockedVolumeNotice
              message={lockedImage.message}
              tryPassword={(password, remember) => tryImagePassword(lockedImage.path, password, remember)}
              onUnlocked={() => {
                const { open, path, host } = lockedImage
                setLockedImage(null)
                void commitPathLikeSource(open, path, host)
              }}
            />
            <div className="modal-actions">
              <button type="button" onClick={() => setLockedImage(null)}>
                {t('common.cancel')}
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingImagePath && (
        <ChooseHostModal
          heading={t('chooseHostModal.imageHeading')}
          confirmLabel={t('common.add')}
          fallbackName={pendingImagePath.split(/[/\\]/).pop() ?? pendingImagePath}
          onCancel={() => setPendingImagePath(null)}
          onConfirm={(choice) => {
            const path = pendingImagePath
            setPendingImagePath(null)
            void commitPathLikeSource(openImage, path, choice)
          }}
        />
      )}

      {isManageTagsModalOpen && (
        <ManageTagsModal onClose={() => setIsManageTagsModalOpen(false)} />
      )}

      {isAboutOpen && <AboutModal onClose={() => setIsAboutOpen(false)} />}
      {isPerceptualDatabasesModalOpen && (
        <HashDatabasesModal perceptual onClose={() => setIsPerceptualDatabasesModalOpen(false)} />
      )}
      {isHashDatabasesModalOpen && (
        <HashDatabasesModal onClose={() => setIsHashDatabasesModalOpen(false)} />
      )}

      {isCaseSecretsModalOpen && (
        <CaseSecretsModal onClose={() => setIsCaseSecretsModalOpen(false)} />
      )}

      {compactTarget && (
        <CompactCaseModal
          path={compactTarget.path}
          room={compactTarget.room}
          skipLabel={t('common.cancel')}
          beforeCompact={async () => {
            await closeCase(true)
            clearCaseState()
            compactClosedCase.current = true
          }}
          onFinished={() => {
            const { path, reference } = compactTarget
            setCompactTarget(null)
            if (!compactClosedCase.current) return
            compactClosedCase.current = false
            void withActivity(t('activity.openCase', { name: reference }), null, () => openCase(path))
              .then((summary) => loadCase(summary))
              .catch((e) => setError(String(e)))
          }}
        />
      )}

      {isJournalModalOpen && (
        <JournalModal onClose={() => setIsJournalModalOpen(false)} />
      )}

      {isSettingsModalOpen && (
        <SettingsModal onClose={() => setIsSettingsModalOpen(false)} />
      )}

      {isCreateCaseModalOpen && (
        <CreateCaseModal
          onClose={() => setIsCreateCaseModalOpen(false)}
          onCreated={(summary) => {
            // Drops whatever the previous case (if any) left in the store --
            // `handleCloseCase`'s own `clearCaseState()` call only runs when
            // `closeCase()` itself succeeds, and neither menu item requires
            // a case to already be closed before creating/opening another.
            // Without this, a case switch straight from an already-open
            // case (or from one whose close silently failed) could leave
            // the previous case's tree, active selection, and even a live,
            // readable hex view fully intact under the new case's name --
            // reproduced live, see HISTORY.md.
            clearCaseState()
            setCurrentCase(summary)
            setIsCreateCaseModalOpen(false)
            // A new case starts with no tags — clear any left in the store
            // from a previously-open one.
            void reloadTags().catch(() => {})
          }}
        />
      )}

      {isOpenCaseModalOpen && (
        <OpenCaseModal
          onClose={() => setIsOpenCaseModalOpen(false)}
          onOpened={(summary) => {
            setIsOpenCaseModalOpen(false)
            void loadCase(summary)
          }}
        />
      )}
    </div>
  )
}

/** A "Traitements" job's progress -- see the note where it's rendered. */
function ActiveTreatmentModal() {
  const job = useAppStore((s) => s.treatmentJob)
  const setTreatmentJob = useAppStore((s) => s.setTreatmentJob)
  if (!job) return null
  return (
    <TreatmentProgressModal
      job={job}
      onCancel={() => {
        // A job id may not have come back yet (the IPC round trip is slow
        // under load) -- the user must still be able to back out of the
        // modal; `TreatmentSourcesModal` cancels the job once its id
        // arrives and no job is shown for it any more.
        if (job.jobId != null) void cancelJob(job.jobId)
        setTreatmentJob(null)
      }}
      onClose={() => setTreatmentJob(null)}
    />
  )
}

/** "Traitements" > a treatment: choosing the sources to run it on. */
function ActiveTreatmentDialog() {
  const kind = useAppStore((s) => s.treatmentDialog)
  const selection = useAppStore((s) => s.treatmentSelection)
  if (!kind) return null
  return (
    <TreatmentSourcesModal
      kind={kind}
      selection={selection}
      onClose={() => useAppStore.getState().setTreatmentDialog(null)}
    />
  )
}

/** The running volume inventory, blocking. With `VolumeView` only ever
 * mounting one active volume, and "Recharger" only reachable through the
 * tree (itself blocked once this modal is up), more than one running at
 * once isn't expected in practice. */
function ActiveInventoryModal() {
  // An existing store object (or undefined): a stable selector result.
  const inventory = useAppStore((s) => Object.values(s.inventories).find((inv) => !inv.done))
  if (!inventory) return null
  return (
    <InventoryProgressModal
      found={inventory.found}
      phase={inventory.phase ?? 'tree'}
      step={inventory.step ?? 1}
      steps={inventory.steps ?? 2}
      processed={inventory.processed ?? null}
      total={inventory.total ?? null}
      canCancel={inventory.jobId != null}
      onCancel={() => {
        if (inventory.jobId != null) void cancelJob(inventory.jobId)
      }}
    />
  )
}

/** The next source waiting for a new location (§6.4) -- missing ones found
 * at case open, or one picked from the tree's menu. */
function ActiveRelocationModal() {
  const queue = useAppStore((s) => s.relocationQueue)
  const unavailableRowIds = useAppStore((s) => s.unavailableRowIds)
  const addedSources = useAppStore((s) => s.addedSources)
  const id = queue.at(0)
  const node = id != null ? findNodeByCaseRowId(addedSources, id) : null
  const kind = node?.kind === 'persisted' ? relocationKind(node.source.backendKind) : null

  // A queued row no longer in the tree (deleted meanwhile, case switched):
  // nothing to relocate, move on.
  useEffect(() => {
    if (id != null && (node?.kind !== 'persisted' || kind === null)) {
      useAppStore.getState().dequeueRelocation(id)
    }
  }, [id, node, kind])

  if (id == null || node?.kind !== 'persisted' || kind === null) return null
  const missing = unavailableRowIds.has(id)

  return (
    <RelocateSourceModal
      key={id}
      source={node.source}
      kind={kind}
      missing={missing}
      remaining={queue.length - 1}
      onRelocated={(rows) => {
        const store = useAppStore.getState()
        store.applyRelocation(id, rows)
        // A relocated folder or disk may bring back some of what was under
        // it, not necessarily all: the rest is now reported on its own.
        void findMissingSources().then((ids) => {
          const { unavailableRowIds: before, setUnavailableRowIds, enqueueRelocation } =
            useAppStore.getState()
          setUnavailableRowIds(ids)
          enqueueRelocation(ids.filter((i) => !before.has(i)))
        })
      }}
      onSkip={() => {
        if (missing) void recordSourceUnavailable(id)
        useAppStore.getState().dequeueRelocation(id)
      }}
      onSkipAll={() => {
        const { relocationQueue, dequeueRelocation } = useAppStore.getState()
        for (const q of relocationQueue) {
          if (unavailableRowIds.has(q)) void recordSourceUnavailable(q)
          dequeueRelocation(q)
        }
      }}
    />
  )
}
