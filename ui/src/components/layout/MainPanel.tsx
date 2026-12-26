import { useQuery, useQueryClient } from '@tanstack/react-query'
import { type RefObject, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  closeSource,
  filesystemInfoQuery,
  getPartitionTable,
  listDevicesQuery,
  getMailMessageRow,
  getMessengerMessage,
  getRawSearchHit,
  getTextSearchHit,
  getWindowsArtifactRow,
  listArtifactPreviews,
  openFilesystemFile,
} from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import {
  deviceOf,
  findNodeByCaseRowId,
  findNodeBySourceId,
  findParentNode,
  type AddedSourceNode,
} from '../../utils/addedSources'
import type {
  ArtifactFile,
  FsEntry,
  SourceInfo,
  TaggedItem,
  WindowsArtifactRow,
} from '../../types/bindings'
import { BATTERY_KINDS } from '../../utils/battery'
import { entryPath } from '../../utils/fsPath'
import { openCaseFile } from '../../utils/openCaseFile'
import {
  deviceVolumeFieldRows,
  imageVolumeFieldRows,
  lvFieldRows,
  partitionFieldRows,
} from '../../utils/partitionFields'
import { HexViewer, type HexViewerHandle } from '../hexviewer/HexViewer'
import { ArtifactFilesList, type ArtifactView } from './ArtifactFilesList'
import { WindowsArtifactsTable } from './WindowsArtifactsTable'
import { MailMessagePane } from './MailMessagePane'
import { MessengerMessagePane } from './MessengerMessagePane'
import { RawHitHex } from './RawHitHex'
import { TextMatchesPane } from './TextMatchesPane'
import { MailView } from './MailView'
import { MessengerView } from './MessengerView'
import { DirectoryBrowser } from './DirectoryBrowser'
import { FileNoteDetails } from './FileNoteDetails'
import { FolderDetails } from './FolderDetails'
import { FsEntryDetails } from './FsEntryDetails'
import { FsEntryMetadata } from './FsEntryMetadata'
import { FileViewer } from './FileViewer'
import { FsRawDirPreview } from './FsRawDirPreview'
import { RawDataView } from './RawDataView'
import { FsProperties } from './FsProperties'
import { InfoPanel } from './InfoPanel'
import { PartitionDetails } from './PartitionDetails'
import type { PartitionSelection } from './PartitionTable'
import { SourceNotesModal } from './SourceNotesModal'
import { TextView } from './TextView'
import { VolumeView } from './VolumeView'
import { BatteryPane } from './BatteryPane'
import { WindowsArtifactDetails } from './WindowsArtifactDetails'
import { ArtifactPreviewPane } from './ArtifactPreviewPane'

type ViewKey = 'hex' | 'text' | 'details' | 'preview' | 'metadata' | 'raw'

// Which table of artefacts a node of the tree opens.
const tableOf = (view: Extract<ArtifactView, { kind: 'windows' }>) =>
  `${view.artifactId}|${view.browser ?? ''}|${view.source ?? ''}`

interface MainPanelProps {
  sourceInfo: SourceInfo | null
  folderNode: Extract<AddedSourceNode, { kind: 'persisted' }> | null
  // A tag or "Notes" picked in the Artefacts tab -- swaps the top half for
  // `ArtifactFilesList` instead of a volume's own browser, but shares the
  // same bottom half (hex/text/details) a selected row drives exactly like
  // `FilesystemBrowser` does. `{ kind: 'empty' }` is the Artefacts tab
  // itself being active with nothing picked in it yet: the top half shows
  // a plain invite instead, and there's no bottom half at all (nothing to
  // preview) -- see `showBottomHalf` below.
  artifactView: ArtifactView | { kind: 'empty' } | null
  // The tag or "Notes" picked in the Artefacts tab, whichever tab shows:
  // its list stays mounted (hidden) on the Sources tab, so a trip there and
  // back keeps its sort, filters and scroll -- as the volume's browser
  // keeps its own (recursive view, filters) on the Artefacts tab.
  keptArtifactView: ArtifactView | null
  // When `sourceInfo` is a mounted filesystem volume, the directory the
  // central `FilesystemBrowser` opens at (`null` = root).
  fsBrowsePath: string | null
  hexViewerRef: RefObject<HexViewerHandle | null>
  onSourceSelected: (info: SourceInfo) => void
  onFolderSelected: (node: Extract<AddedSourceNode, { kind: 'persisted' }>) => void
  // A plain file with no filesystem or partition table: browse it as a host volume.
  onPlainFile: (info: SourceInfo) => void
  onArtifactFileOpen: (f: ArtifactFile) => void
  // A Windows artefact or a mail message of the tag list: its table, on its row.
  onTaggedItemOpen: (item: TaggedItem) => void
  onError: (message: string) => void
}

export function MainPanel({
  sourceInfo,
  folderNode,
  artifactView,
  keptArtifactView,
  fsBrowsePath,
  hexViewerRef,
  onSourceSelected,
  onFolderSelected,
  onPlainFile,
  onArtifactFileOpen,
  onTaggedItemOpen,
  onError,
}: MainPanelProps) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const [activeView, setActiveView] = useState<ViewKey>('hex')
  // The result picked in a "Windows" artefact's table (`table`: whose, a node of the
  // tree): its detail fills the bottom half.
  const [windowsSelection, setWindowsSelection] = useState<{
    table: string
    row: WindowsArtifactRow
  } | null>(null)
  // The artefact bottom half's tab: its details, its "Aperçu" (values, files), or a
  // phone's battery.
  const [artifactTab, setArtifactTab] = useState<'details' | 'preview' | 'battery'>('details')
  // A file single-clicked in the central `FilesystemBrowser` (or a row in
  // `ArtifactFilesList`), opened as a transient `fs_file` source just to
  // feed the bottom half; the volume stays `sourceInfo`. This is the ONE
  // global slot the search bar / offset bar read (per `HexViewer`'s own
  // doc comment), so only one of the two selections below ever drives it
  // at a time -- whichever the "restore on return" effect further down
  // last pointed it at.
  const previewSource = useAppStore((s) => s.previewSource)
  const setPreviewSource = useAppStore((s) => s.setPreviewSource)
  // Written directly here (unlike `fsBrowsePath` itself, still a prop from
  // `AppShell`) so the browser's own navigation feeds straight back into
  // the same store field a left-tree directory pick writes — the single
  // mechanism behind both "actualiser la position dans l'arborescence" and
  // the browser staying on whatever directory it was navigated to.
  const setFsBrowsePath = useAppStore((s) => s.setFsBrowsePath)
  const setFsBrowseSelection = useAppStore((s) => s.setFsBrowseSelection)
  const addedSources = useAppStore((s) => s.addedSources)
  const markPersistedSourceOpened = useAppStore((s) => s.markPersistedSourceOpened)
  const sourceId = sourceInfo?.sourceId ?? null
  // A folder added via "Ajouter un dossier…" (§5.1) is the active view --
  // never a `DataSource`, so `sourceId` stays null. Distinct from `artifactView`
  // being set (an Artefacts-tab pick, checked separately below): both
  // `folderNode` and `artifactView` can be non-null at once (browsing
  // Sources stays around while Artefacts is merely shown, see the "leaves
  // untouched" doc comment further down), so callers gate on `artifactView
  // == null` too wherever that matters.
  const isAddedFolderMode = folderNode != null && sourceId === null
  // The volume browser's own last-selected item (§9) -- kept distinct from
  // `artifactSelection` below so switching to the Artefacts tab and back
  // restores this exactly as `FilesystemBrowser`'s own navigation state
  // already does, instead of the two flows fighting over one slot. Tagged
  // with the `sourceId` it was selected on: the reset effect below only
  // clears this on the *next* render after `sourceId`/`fsBrowsePath`
  // change, so the restore effect further down would otherwise see this
  // render's still-stale value and reopen the *previous* volume's path
  // against the *new* `sourceId` -- exactly the "no such directory" crash
  // a volume-to-volume switch right after selecting something used to hit.
  const [volumeSelection, setVolumeSelection] = useState<{
    entry: FsEntry
    dir: string
    sourceId: number
  } | null>(null)
  // The `ArtifactFilesList` row last selected, if any, for whichever
  // tag/notes view `key` names -- distinct from `volumeSelection` above
  // for the same reason, plus the "Détails" tab needs to show the note's
  // own content for it in the "Notes" view (`FileNoteDetails`) rather than
  // `entry`'s filesystem metadata.
  const [artifactSelection, setArtifactSelection] = useState<{
    key: string
    file: ArtifactFile
    volumeSourceId: number
    entry: { entry: FsEntry; dir: string } | null
  } | null>(null)
  const [noteModalTarget, setNoteModalTarget] = useState<ArtifactFile | null>(null)

  // Draggable split between the top (list / partition table) and the
  // bottom (hex / text / details). `null` = the CSS default height. Same
  // pointer-capture pattern as `AppShell`'s left-panel resize handle.
  const panelRef = useRef<HTMLDivElement | null>(null)
  const [tableHeight, setTableHeight] = useState<number | null>(null)

  function onSplitPointerDown(e: React.PointerEvent) {
    e.preventDefault()
    const panel = panelRef.current
    if (!panel) return
    const target = e.currentTarget
    target.setPointerCapture(e.pointerId)
    // While dragging, only the table's own style changes (no React render
    // of the whole panel per pointer move); the height is committed on
    // release.
    const table = panel.querySelector<HTMLElement>(':scope > .main-panel-table')
    let height: number | null = null
    const onMove = (ev: PointerEvent) => {
      const top = panel.getBoundingClientRect().top
      const max = panel.clientHeight - 140
      height = Math.max(120, Math.min(max, ev.clientY - top))
      if (table) table.style.flex = `0 0 ${height}px`
    }
    const onUp = (ev: PointerEvent) => {
      if (height != null) setTableHeight(height)
      target.releasePointerCapture(ev.pointerId)
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerup', onUp)
    }
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup', onUp)
  }

  // The Artefacts tab's actual "show a filtered file list" state -- distinct
  // from the tab being merely active with nothing picked yet
  // (`{ kind: 'empty' }`, see the prop's own doc comment) -- and a stable
  // key for it (tag id, or the literal "notes"), used below to tell a
  // genuine switch to a *different* tag/notes apart from merely returning
  // to this same one after a trip to the Sources tab.
  const tagOrNotesView =
    artifactView &&
    artifactView.kind !== 'empty' &&
    artifactView.kind !== 'windows' &&
    artifactView.kind !== 'mail' &&
    artifactView.kind !== 'messenger'
      ? artifactView
      : null
  // An artefact of the "Windows" node: its own table, no bottom half.
  const windowsView = artifactView?.kind === 'windows' ? artifactView : null
  // "Mail": its own three panes, filling the panel.
  const mailView = artifactView?.kind === 'mail'
  // "Messageries": a conversation, filling the panel.
  const messengerView = artifactView?.kind === 'messenger'
  // What the tag list has picked, whatever it is: the bottom half takes the
  // shape of its origin -- a file's tabs, a Windows artefact's details, a
  // mail message's panes -- as in the view the row comes from.
  const [taggedPick, setTaggedPick] = useState<TaggedItem | null>(null)
  const pickedOrigin = tagOrNotesView ? (taggedPick?.origin ?? 'file') : null
  const { data: pickedArtifact } = useQuery({
    queryKey: ['taggedArtifactRow', taggedPick?.id],
    queryFn: () => getWindowsArtifactRow(taggedPick!.id),
    enabled: tagOrNotesView != null && taggedPick?.origin === 'artifact',
  })
  const { data: pickedMail } = useQuery({
    queryKey: ['taggedMailRow', taggedPick?.id],
    queryFn: () => getMailMessageRow(taggedPick!.id),
    enabled: tagOrNotesView != null && taggedPick?.origin === 'mail',
  })
  const { data: pickedMessenger } = useQuery({
    queryKey: ['messenger', 'message', taggedPick?.id],
    queryFn: () => getMessengerMessage(taggedPick!.id),
    enabled: tagOrNotesView != null && taggedPick?.origin === 'messenger',
  })
  const { data: pickedRawHit } = useQuery({
    queryKey: ['taggedSearchHit', 'raw', taggedPick?.id],
    queryFn: () => getRawSearchHit(taggedPick!.id),
    enabled: tagOrNotesView != null && taggedPick?.origin === 'rawHit',
  })
  const { data: pickedTextHit } = useQuery({
    queryKey: ['taggedSearchHit', 'text', taggedPick?.id],
    queryFn: () => getTextSearchHit(taggedPick!.id),
    enabled: tagOrNotesView != null && taggedPick?.origin === 'textHit',
  })
  const artifactKey = tagOrNotesView
    ? tagOrNotesView.kind === 'tag'
      ? `tag:${tagOrNotesView.tagId}`
      : tagOrNotesView.kind
    : null

  // The item driving the bottom half right now -- whichever of the two
  // selections above is the active one -- and, for a directory, "Aperçu"
  // (see `previewIsDir` below).
  // A partition selected in the partition table: its own bottom half --
  // "Hexadécimal" of its bytes, "Détails", and "Métadonnées" only when a
  // filesystem is recognized on it. Not a `previewSource` (a transient source
  // the store closes when replaced): the partition is the Sources tree's own,
  // and stays open.
  const [partitionSel, setPartitionSel] = useState<
    (PartitionSelection & { parent: number }) | null
  >(null)
  // The active source is itself a partition of an image (selected in the
  // Sources tree): with nothing selected inside it, it gets the same bottom
  // half as from the table -- its row is found in its parent's table.
  const activeNode = sourceId != null ? findNodeBySourceId(addedSources, sourceId) : null
  const partitionOffset =
    activeNode?.kind === 'persisted' ? activeNode.source.partitionOffset : null
  // An image's APFS volume selected in the tree: the same bottom half as from
  // its container's table (no bytes of its own, so no hexadecimal).
  // An iPhone/iPad backup found in a volume: a volume without bytes either.
  const apfsVolume =
    activeNode?.kind === 'persisted' &&
    (activeNode.source.backendKind === 'apfs_volume' || activeNode.source.backendKind === 'ios_backup')
  // An LVM logical volume: its bytes are linear (hexadecimal applies).
  const lvVolume = activeNode?.kind === 'persisted' && activeNode.source.backendKind === 'lv'
  // The same for a live/recorded device: a partition of a physical disk (its
  // row found by size in the disk's table), or a volume of a container.
  const dev = deviceOf(activeNode)
  const devParent = dev && !dev.isSnapshot && activeNode ? findParentNode(addedSources, activeNode) : null
  const devParentKind = devParent ? (deviceOf(devParent)?.kind ?? null) : null
  const devPartition = devParentKind === 'physical'
  const devVolume = devParentKind === 'logical'
  const { data: liveDevices } = useQuery({ ...listDevicesQuery, enabled: devVolume || devPartition })
  const parentSourceId =
    partitionOffset != null && activeNode?.kind === 'persisted' && activeNode.source.parentId != null
      ? (findNodeByCaseRowId(addedSources, activeNode.source.parentId)?.sourceInfo?.sourceId ?? null)
      : devPartition
        ? (devParent?.sourceInfo?.sourceId ?? null)
        : null
  const { data: parentTable } = useQuery({
    queryKey: ['partitionTable', parentSourceId],
    queryFn: () => getPartitionTable(parentSourceId!),
    enabled: parentSourceId != null,
  })
  const sizeMatches = devPartition
    ? (parentTable?.rows.filter((r) => !r.isUnallocated && r.size === dev?.sizeBytes) ?? [])
    : []
  const treeRow = devPartition
    ? sizeMatches.length === 1
      ? sizeMatches[0]
      : undefined
    : parentTable?.rows.find((r) => !r.isUnallocated && r.start === partitionOffset)
  const treeFields = (): Array<[string, string]> => {
    if (apfsVolume && activeNode?.kind === 'persisted') {
      return imageVolumeFieldRows(t, i18n.language, activeNode.source.displayName, activeNode.source.sizeBytes)
    }
    if (lvVolume && activeNode?.kind === 'persisted') {
      const s = activeNode.source
      return lvFieldRows(t, i18n.language, s.displayName, s.volumeUuid, s.sizeBytes)
    }
    if (treeRow) return partitionFieldRows(t, i18n.language, treeRow)
    if (dev && (devVolume || devPartition)) {
      const live = liveDevices?.find((d) => d.deviceId === dev.deviceId)
      return deviceVolumeFieldRows(t, i18n.language, dev.displayName, live, dev.sizeBytes)
    }
    return []
  }
  const partition =
    tagOrNotesView || artifactView
      ? null
      : partitionSel?.parent === sourceId
        ? partitionSel
        : (partitionOffset != null || apfsVolume || lvVolume || devPartition || devVolume) &&
            sourceInfo &&
            fsBrowsePath == null &&
            volumeSelection?.sourceId !== sourceId &&
            previewSource == null
          ? {
              // Its row loads with the parent's table: the mode is already the partition's meanwhile.
              fields: treeFields(),
              info: sourceInfo,
              raw: !(apfsVolume || devVolume),
            }
          : null
  const { data: partitionFs } = useQuery({
    ...filesystemInfoQuery(partition?.info?.sourceId ?? -1),
    enabled: partition?.info != null,
  })
  const currentCase = useAppStore((s) => s.currentCase)
  const fsEntry = partition ? null : tagOrNotesView ? (artifactSelection?.entry ?? null) : volumeSelection
  const fsEntrySourceId = partition
    ? null
    : tagOrNotesView
      ? (artifactSelection?.volumeSourceId ?? null)
      : (volumeSelection?.sourceId ?? null)
  const previewIsDir = fsEntry?.entry.isDir ?? false

  // No parent-level "reset volumeSelection on directory change" effect here
  // on purpose (removed after a real bug): `FilesystemBrowser` already
  // does this itself, in the right order, every time -- its own
  // reset-on-path-change effect calls `onEntrySelected(null)` synchronously
  // *before* its auto-select-"." effect can call `onEntrySelected(dotEntry)`
  // right after. A parallel effect here, on the same `[sourceId,
  // fsBrowsePath]` deps, raced that: whenever the new directory's listing
  // was already cached (`staleTime: Infinity` -- any directory revisited
  // in the same session), both of `FilesystemBrowser`'s effects **and**
  // this one fired within the same commit, and this one (a parent effect,
  // which React runs *after* its child's effects in a shared commit) ran
  // last -- clobbering the child's just-set correct selection back to
  // `null`. Symptom: the row still *looked* selected (that highlight is
  // `FilesystemBrowser`'s own local `selected` state, untouched by any of
  // this), but `fsEntry` here stayed `null`, so "Détails" fell back to
  // `InfoPanel` and "Aperçu" stayed disabled even for an actual directory.

  // Same, for the Artefacts side: a genuine switch to a *different*
  // tag/notes (this ref only updates on an actual key change, see below)
  // drops the previous one's selection. Landing on `null` (Sources tab
  // shown) or returning to the same key leaves it alone.
  const prevArtifactKeyRef = useRef<string | null>(null)
  useEffect(() => {
    const prev = prevArtifactKeyRef.current
    if (artifactKey !== null && prev !== null && artifactKey !== prev) {
      setArtifactSelection(null)
      setTaggedPick(null)
    }
    prevArtifactKeyRef.current = artifactKey
  }, [artifactKey])

  // Every write of the shared `previewSource` from this panel takes a
  // ticket: an open that resolves after a newer one was issued (a slower
  // earlier click, or one landing after a switch to the other tab) is
  // dropped and its transient source released, instead of replacing the
  // preview the user is actually looking at now.
  const previewTicketRef = useRef(0)
  function showPreview(open: Promise<SourceInfo>) {
    const ticket = ++previewTicketRef.current
    open
      .then((info) => {
        if (ticket === previewTicketRef.current) void setPreviewSource(info)
        else void closeSource(info.sourceId)
      })
      .catch((e) => {
        if (ticket === previewTicketRef.current) onError(String(e))
      })
  }
  function clearPreview() {
    previewTicketRef.current++
    void setPreviewSource(null)
  }
  // `FilesystemBrowser`'s own previews (it has its own staleness guard)
  // still invalidate anything this panel had in flight.
  function handleFilePreview(info: SourceInfo | null) {
    previewTicketRef.current++
    void setPreviewSource(info)
  }

  // Restores whichever side's own last selection belongs to the mode that
  // just became visible -- both `volumeSelection` and `artifactSelection`
  // survive a trip to the other side untouched (above), but the shared
  // `previewSource` doesn't: the other mode's own selection there in the
  // meantime released it (its setter always releases the previous transient
  // source), so it's re-opened here rather than assumed still valid.
  //
  // Gated on an actual MODE change (`modeRef`: leaving Artefacts for
  // Sources, switching volumes, or the reverse) -- deliberately *not* on
  // every `fsBrowsePath` change within the *same* volume. A plain click on
  // a folder in the Sources tree only changes `fsBrowsePath`, and
  // `FilesystemBrowser` already resets and re-selects "." for that on its
  // own (`select` → `onEntrySelected` + `previewFile`, both synchronous
  // there); re-running this effect too raced two independent async
  // `setPreviewSource` writers against each other -- whichever happened to
  // resolve last won, so `previewSource` usually still ended up right but
  // `fsEntry` (this effect never touches it) could be left stale/null,
  // showing `InfoPanel` instead of `FsEntryDetails` under "Détails" even
  // though the folder itself previewed fine.
  const modeRef = useRef<string | null>(null)
  useEffect(() => {
    const mode = artifactKey !== null ? `art:${artifactKey}` : sourceId != null ? `vol:${sourceId}` : 'none'
    if (modeRef.current === mode) return
    modeRef.current = mode
    if (artifactKey !== null) {
      if (artifactSelection?.key === artifactKey) {
        showPreview(
          openFilesystemFile(
            artifactSelection.volumeSourceId,
            artifactSelection.file.path,
            artifactSelection.file.address,
          ),
        )
      } else {
        clearPreview()
      }
    } else if (sourceId != null) {
      const target =
        volumeSelection?.sourceId === sourceId && volumeSelection.dir === (fsBrowsePath ?? '/')
          ? entryPath(volumeSelection.dir, volumeSelection.entry.name)
          : null
      if (target != null) {
        showPreview(openFilesystemFile(sourceId, target, volumeSelection?.entry.address ?? null))
      }
      else clearPreview()
    } else {
      clearPreview()
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [sourceId, artifactKey])

  // Nothing selected any more under an active "Aperçu" tab -- fall back to
  // "Hexadécimal" rather than leave the tab showing stale/no content. (A
  // directory shows its entry table there, a file its viewer rendering.)
  useEffect(() => {
    if (activeView === 'preview' && fsEntry == null) setActiveView('hex')
  }, [activeView, fsEntry])

  // Same for "Données brutes", which describes a selected filesystem entry.
  useEffect(() => {
    if (activeView === 'raw' && (fsEntry == null || fsEntrySourceId == null)) setActiveView('hex')
  }, [activeView, fsEntry, fsEntrySourceId])

  // A partition's bottom half has no "Texte"/"Aperçu"/"Données brutes", and
  // "Hexadécimal" / "Métadonnées" only with bytes / a filesystem to show.
  const inPartitionMode = partition != null
  const partitionHex = partition != null && partition.info != null && partition.raw
  useEffect(() => {
    if (!inPartitionMode) return
    const ok =
      activeView === 'details' ||
      (activeView === 'hex' && partitionHex) ||
      (activeView === 'metadata' && partitionFs != null)
    if (!ok) setActiveView('details')
  }, [inPartitionMode, partitionHex, partitionFs, activeView])

  // Symmetric fallback for an added-folder node (§5.1): Hexadécimal/Texte/
  // Aperçu are all disabled there (no raw bytes, no directory-entry table --
  // see `FolderDetails`'s own doc comment), so landing on one of them (e.g.
  // from a file previewed just before) would otherwise show nothing.
  useEffect(() => {
    if (isAddedFolderMode && activeView !== 'details' && activeView !== 'metadata') {
      setActiveView('details')
    }
  }, [isAddedFolderMode, activeView])

  // A row single-clicked in `ArtifactFilesList` (§9): resolve/open its
  // volume exactly like a tree click would (`openCaseFile`), then
  // preview the file the same way `FilesystemBrowser.select` does --
  // *without* leaving the Artefacts view (unlike `onArtifactFileOpen`,
  // reserved for a double click). The directory listing is only fetched to
  // recover the entry's own filesystem metadata for "Détails"/"Aperçu";
  // the preview itself doesn't need it.
  async function handleArtifactEntrySelected(f: ArtifactFile) {
    if (!artifactKey) return
    const key = artifactKey
    const ticket = ++previewTicketRef.current
    try {
      const { volume, preview, entry } = await openCaseFile(
        queryClient,
        addedSources,
        markPersistedSourceOpened,
        f,
      )
      if (ticket !== previewTicketRef.current) {
        void closeSource(preview.sourceId)
        return
      }
      setArtifactSelection({ key, file: f, volumeSourceId: volume.sourceId, entry })
      void setPreviewSource(preview)
    } catch (e) {
      if (ticket === previewTicketRef.current) onError(String(e))
    }
  }

  // The top half's height, on the shown pane and the hidden one alike (a
  // hidden pane is taken out of the flow: `height` sizes it).
  const tableStyle =
    tableHeight != null ? { flex: `0 0 ${tableHeight}px`, height: tableHeight } : undefined

  const bottom = partition
    ? partition.info
    : (previewSource ?? (artifactView ? null : sourceInfo))
  const windowsRow =
    windowsView && windowsSelection?.table === tableOf(windowsView) ? windowsSelection.row : null
  // The row the bottom half details, and its "Aperçu": its values worth reading
  // whole (JSON, XML, long text) and the files they hold (a site's pictures).
  const detailedArtifact = windowsView ? windowsRow : (pickedArtifact ?? null)
  const { data: artifactMedia } = useQuery({
    queryKey: ['artifactPreviews', detailedArtifact?.id],
    queryFn: () => listArtifactPreviews(detailedArtifact!.id),
    enabled: detailedArtifact != null && (windowsView != null || pickedOrigin === 'artifact'),
    staleTime: Infinity,
  })
  const mediaCount = detailedArtifact ? (artifactMedia?.length ?? 0) : 0
  // "Aperçu" chosen by a click; a row with nothing to preview shows its details.
  const showMedia = artifactTab === 'preview' && mediaCount > 0
  // Only a battery's rows have that tab: told by what was clicked, not by the row once read.
  const hasBattery = BATTERY_KINDS.has(windowsView?.artifactId ?? taggedPick?.artifactKind ?? '')
  const batteryRow = hasBattery ? detailedArtifact : null
  const showBattery = artifactTab === 'battery' && batteryRow != null
  // Shows a result's origin file in the file browser (by its entry address).
  function openWindowsOrigin(row: WindowsArtifactRow) {
    if (row.originFileId == null || row.originPath == null) return
    onArtifactFileOpen({
      fileId: row.originFileId,
      sourceId: row.sourceId,
      sourceDisplayName: '',
      path: row.originPath,
      address: row.originAddress,
      sizeBytes: null,
      tags: [],
      noteCount: 0,
    })
  }
  const showBottomHalf =
    tagOrNotesView != null ||
    windowsView != null ||
    (artifactView == null && (sourceId !== null || isAddedFolderMode))
  // "Aperçu" (raw directory bytes) needs the volume the *selected entry*
  // lives on -- the active `sourceId` when browsing a volume directly, but
  // the artifact row's own (possibly different) volume in the Artefacts
  // view.
  // Through `entryPath`, not a plain join: the backend treats a ".."
  // segment as a no-op, so "/A/B/.." would show B's listing, not A's.
  const previewDirPath = fsEntry?.entry.isDir ? entryPath(fsEntry.dir, fsEntry.entry.name) : null
  const previewVolumeSourceId = tagOrNotesView
    ? (artifactSelection?.volumeSourceId ?? null)
    : sourceId

  return (
    <div className="main-panel" ref={panelRef}>
      {/* Both sides stay mounted: switching tabs only hides one (never
          unmounts it), so neither loses its state -- the browser's
          recursive view, filters, sort and scroll; the artefact list's.
          Hidden by `visibility` rather than `display: none`, which would
          reset the scroll position. */}
      {artifactView?.kind === 'empty' && (
        <div className="tab-content-empty">{t('mainPanel.chooseAnArtifact')}</div>
      )}
      {keptArtifactView?.kind === 'windows' && (
        <div
          className={'main-panel-table' + (windowsView ? '' : ' main-panel-table--hidden')}
          style={tableStyle}
          aria-hidden={windowsView ? undefined : true}
        >
          <WindowsArtifactsTable
            key={tableOf(keptArtifactView)}
            artifactId={keptArtifactView.artifactId}
            browser={keptArtifactView.browser}
            sourceId={keptArtifactView.source}
            selectedId={
              windowsSelection?.table === tableOf(keptArtifactView) ? windowsSelection.row.id : null
            }
            onSelect={(row) =>
              setWindowsSelection(row && { table: tableOf(keptArtifactView), row })
            }
            onOpen={openWindowsOrigin}
          />
        </div>
      )}
      {keptArtifactView?.kind === 'mail' && (
        <div
          className={'main-panel-mail' + (mailView ? '' : ' main-panel-table--hidden')}
          aria-hidden={mailView ? undefined : true}
        >
          <MailView scope={keptArtifactView.scope} onArtifactFileOpen={onArtifactFileOpen} />
        </div>
      )}
      {keptArtifactView?.kind === 'messenger' && (
        <div
          className={'main-panel-mail' + (messengerView ? '' : ' main-panel-table--hidden')}
          aria-hidden={messengerView ? undefined : true}
        >
          <MessengerView scope={keptArtifactView.scope} onArtifactFileOpen={onArtifactFileOpen} />
        </div>
      )}
      {keptArtifactView &&
        keptArtifactView.kind !== 'windows' &&
        keptArtifactView.kind !== 'mail' &&
        keptArtifactView.kind !== 'messenger' && (
        <div
          className={'main-panel-table' + (tagOrNotesView ? '' : ' main-panel-table--hidden')}
          style={tableStyle}
          aria-hidden={tagOrNotesView ? undefined : true}
        >
          <ArtifactFilesList
            view={keptArtifactView}
            onSelect={(f) => void handleArtifactEntrySelected(f)}
            onOpen={onArtifactFileOpen}
            onOpenItem={onTaggedItemOpen}
            onPickItem={setTaggedPick}
            onNoteClick={setNoteModalTarget}
            selectedFileId={artifactSelection?.file.fileId ?? null}
          />
        </div>
      )}
      {sourceId === null ? (
        folderNode ? (
          <div
            className={'main-panel-table' + (artifactView ? ' main-panel-table--hidden' : '')}
            style={tableStyle}
            aria-hidden={artifactView ? true : undefined}
          >
            <DirectoryBrowser
              node={folderNode}
              onFolderSelected={onFolderSelected}
              onSourceSelected={onSourceSelected}
              onError={onError}
            />
          </div>
        ) : (
          !artifactView && (
            <div className="tab-content-empty">{t('mainPanel.openAFileToStart')}</div>
          )
        )
      ) : (
        <div
          className={'main-panel-table' + (artifactView ? ' main-panel-table--hidden' : '')}
          style={tableStyle}
          aria-hidden={artifactView ? true : undefined}
        >
          <VolumeView
            key={sourceId}
            sourceId={sourceId}
            backendKind={sourceInfo?.backendKind}
            onPlainFile={sourceInfo ? () => onPlainFile(sourceInfo) : undefined}
            sourceRowId={sourceInfo?.sourceRowId ?? -1}
            path={fsBrowsePath ?? '/'}
            onNavigate={(p) => setFsBrowsePath(p)}
            onEntrySelected={(sel) => {
              setVolumeSelection(sel ? { ...sel, sourceId } : null)
              // Mirrored into the store purely so `AddedSourcesTree`'s
              // save/restore effect can persist it alongside `fsBrowsePath`
              // -- see `fsBrowseSelection`'s own doc comment.
              setFsBrowseSelection(
                sel ? { dir: sel.dir, name: sel.entry.name, address: sel.entry.address } : null,
              )
            }}
            onFilePreview={handleFilePreview}
            onPartitionSelected={(sel) =>
              setPartitionSel(sel && sourceId != null ? { parent: sourceId, ...sel } : null)
            }
            onSourceSelected={onSourceSelected}
            onError={onError}
          />
        </div>
      )}

      {showBottomHalf && (
        <>
          <div
            className="main-panel-split"
            onPointerDown={onSplitPointerDown}
            role="separator"
            aria-orientation="horizontal"
          />

          {windowsView || pickedOrigin === 'artifact' ? (
            <>
              <div className="tab-bar">
                <button
                  className={showMedia || showBattery ? '' : 'active'}
                  onClick={() => setArtifactTab('details')}
                >
                  {t('windowsArtifacts.details.tab')}
                </button>
                <button
                  className={showMedia ? 'active' : ''}
                  disabled={mediaCount === 0}
                  title={mediaCount === 0 ? t('windowsArtifacts.preview.none') : undefined}
                  onClick={() => setArtifactTab('preview')}
                >
                  {t('windowsArtifacts.preview.tab')}
                  {/* The count's room is kept while zero: nothing moves. */}
                  <span className="mail-tab-count" style={{ visibility: mediaCount > 0 ? 'visible' : 'hidden' }}>
                    {' '}
                    ({mediaCount})
                  </span>
                </button>
                {/* The last one: nothing moves where it is not. */}
                {hasBattery && (
                  <button
                    className={showBattery ? 'active' : ''}
                    disabled={!batteryRow}
                    title={batteryRow ? undefined : t('windowsArtifacts.details.select')}
                    onClick={() => setArtifactTab('battery')}
                  >
                    {t('windowsArtifacts.battery.tab')}
                  </button>
                )}
              </div>
              <div className="tab-content">
                {showBattery ? (
                  <BatteryPane row={batteryRow} />
                ) : showMedia && detailedArtifact && artifactMedia ? (
                  <ArtifactPreviewPane artifactId={detailedArtifact.id} media={artifactMedia} />
                ) : (windowsView ? windowsRow : (pickedArtifact ?? null)) ? (
                  <WindowsArtifactDetails
                    row={(windowsView ? windowsRow : pickedArtifact)!}
                    onShowInBrowser={() =>
                      openWindowsOrigin((windowsView ? windowsRow : pickedArtifact)!)
                    }
                    onShowRecording={(r) =>
                      onArtifactFileOpen({
                        fileId: r.fileId,
                        sourceId: r.sourceId,
                        sourceDisplayName: '',
                        path: r.path,
                        address: r.address,
                        sizeBytes: r.sizeBytes,
                        tags: [],
                        noteCount: 0,
                      })
                    }
                  />
                ) : (
                  <div className="tab-content-empty">{t('windowsArtifacts.details.select')}</div>
                )}
              </div>
            </>
          ) : pickedOrigin === 'messenger' ? (
            <div className="mail-bottom">
              <MessengerMessagePane detail={pickedMessenger ?? null} onFileOpen={onArtifactFileOpen} />
            </div>
          ) : pickedOrigin === 'rawHit' ? (
            <RawHitHex hit={pickedRawHit ?? null} onError={onError} />
          ) : pickedOrigin === 'textHit' ? (
            <TextMatchesPane hit={pickedTextHit ?? null} />
          ) : pickedOrigin === 'mail' ? (
            <div className="mail-bottom">
              {pickedMail ? (
                <MailMessagePane
                  key={pickedMail.id}
                  row={pickedMail}
                  info={<p className="modal-note">{taggedPick?.detail}</p>}
                  onShowFile={(r) =>
                    onArtifactFileOpen({
                      fileId: r.fileId,
                      sourceId: r.sourceId,
                      sourceDisplayName: '',
                      path: r.filePath,
                      address: r.fileAddress,
                      sizeBytes: null,
                      tags: [],
                      noteCount: 0,
                    })
                  }
                  onShowElement={(e) =>
                    onArtifactFileOpen({
                      fileId: e.fileId,
                      sourceId: e.sourceId,
                      sourceDisplayName: '',
                      path: e.path,
                      address: e.address,
                      sizeBytes: e.size,
                      tags: [],
                      noteCount: 0,
                    })
                  }
                />
              ) : (
                <div className="tab-content-empty">{t('common.loading')}</div>
              )}
            </div>
          ) : (
            <>
          <div className="tab-bar">
            <button
              className={activeView === 'hex' ? 'active' : ''}
              disabled={isAddedFolderMode || (partition != null && (partition.info == null || !partition.raw))}
              title={isAddedFolderMode ? t('mainPanel.notApplicableForFolder') : undefined}
              onClick={() => setActiveView('hex')}
            >
              {t('mainPanel.hex')}
            </button>
            <button
              className={activeView === 'text' ? 'active' : ''}
              disabled={isAddedFolderMode || partition != null}
              title={isAddedFolderMode ? t('mainPanel.notApplicableForFolder') : undefined}
              onClick={() => setActiveView('text')}
            >
              {t('mainPanel.text')}
            </button>
            <button
              className={activeView === 'details' ? 'active' : ''}
              onClick={() => setActiveView('details')}
            >
              {t('mainPanel.details')}
            </button>
            <button
              className={activeView === 'metadata' ? 'active' : ''}
              disabled={partition != null && partitionFs == null}
              onClick={() => setActiveView('metadata')}
            >
              {t('mainPanel.metadata')}
            </button>
            <button
              className={activeView === 'preview' ? 'active' : ''}
              disabled={fsEntry == null || isAddedFolderMode}
              title={
                isAddedFolderMode
                  ? t('mainPanel.notApplicableForFolder')
                  : fsEntry
                    ? undefined
                    : t('mainPanel.previewNeedsEntry')
              }
              onClick={() => setActiveView('preview')}
            >
              {t('mainPanel.preview')}
            </button>
            <button
              className={activeView === 'raw' ? 'active' : ''}
              disabled={fsEntry == null || fsEntrySourceId == null || isAddedFolderMode}
              title={isAddedFolderMode ? t('mainPanel.notApplicableForFolder') : undefined}
              onClick={() => setActiveView('raw')}
            >
              {t('mainPanel.rawData')}
            </button>
          </div>
          <div className="tab-content">
            {partition && activeView === 'details' ? (
              <PartitionDetails fields={partition.fields} fsInfo={partitionFs} />
            ) : partition && activeView === 'metadata' && partitionFs ? (
              <div className="partition-table-scroll">
                <div className="partition-table-scheme">{t('mainPanel.filesystemMetadataHeading')}</div>
                <FsProperties
                  fsInfo={partitionFs}
                  timeZone={
                    partition.info?.displayTimezone ?? currentCase?.displayTimezone ?? null
                  }
                />
              </div>
            ) : isAddedFolderMode && folderNode && (activeView === 'details' || activeView === 'metadata') ? (
              <FolderDetails node={folderNode} />
            ) : activeView === 'preview' && previewDirPath != null && previewVolumeSourceId != null ? (
              <FsRawDirPreview
                sourceId={previewVolumeSourceId}
                path={previewDirPath}
                address={fsEntry?.entry.address ?? null}
              />
            ) : activeView === 'preview' && fsEntry && !previewIsDir && previewSource ? (
              <FileViewer
                key={previewSource.sourceId}
                sourceId={previewSource.sourceId}
                name={fsEntry.entry.name}
                offline={fsEntry.entry.attributes.includes('offline')}
                volume={
                  fsEntrySourceId != null
                    ? {
                        sourceId: fsEntrySourceId,
                        path: entryPath(fsEntry.dir, fsEntry.entry.name),
                        address: fsEntry.entry.address ?? null,
                      }
                    : undefined
                }
              />
            ) : activeView === 'raw' && fsEntry && fsEntrySourceId != null ? (
              <RawDataView volumeSourceId={fsEntrySourceId} entry={fsEntry.entry} dir={fsEntry.dir} />
            ) : bottom == null ? (
              <div className="tab-content-empty">{t('mainPanel.selectAnItem')}</div>
            ) : activeView === 'hex' ? (
              <HexViewer ref={hexViewerRef} sourceId={bottom.sourceId} size={bottom.size} />
            ) : activeView === 'text' ? (
              <TextView sourceId={bottom.sourceId} />
            ) : activeView === 'details' && artifactView?.kind === 'notes' && artifactSelection ? (
              <FileNoteDetails fileId={artifactSelection.file.fileId} />
            ) : activeView === 'metadata' && fsEntry ? (
              <FsEntryMetadata entry={fsEntry.entry} sourceId={fsEntrySourceId} dir={fsEntry.dir} />
            ) : fsEntry ? (
              <FsEntryDetails entry={fsEntry.entry} dir={fsEntry.dir} sourceId={fsEntrySourceId} />
            ) : (
              <InfoPanel key={bottom?.sourceId} sourceInfo={bottom} />
            )}
          </div>
            </>
          )}
        </>
      )}

      {noteModalTarget && (
        <SourceNotesModal
          target={{ kind: 'file', id: noteModalTarget.fileId }}
          targetName={noteModalTarget.path.split('/').filter(Boolean).pop() ?? noteModalTarget.path}
          onClose={() => setNoteModalTarget(null)}
        />
      )}
    </div>
  )
}
