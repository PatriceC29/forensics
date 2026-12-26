import { useQueries, useQuery } from '@tanstack/react-query'
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  closeSource,
  copyListToClipboard,
  filesystemDirQuery,
  filesystemInfoQuery,
  filesystemRecursiveQuery,
  getFilterVocabulary,
  getSettings,
  listFileMarks,
  listHashDatabases,
  openFilesystemFile,
  resolveFileRef,
} from '../../api/tauri'
import { useTimelineStore } from '../../store/useTimelineStore'
import { useAppStore, type TreatmentKind } from '../../store/useAppStore'
import type { FileMark, FsEntry, HashDbCategory, SourceInfo } from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import { childrenCount, childrenTitle, fileIcon } from '../../utils/fsChildren'
import { FsIcon } from '../icons/FsIcon'
import {
  branchRootsOf,
  entryPath,
  isBranchEntry,
  isOrphansEntry,
  joinFsPath,
  parentFsPath,
} from '../../utils/fsPath'
import { fileTypeCategoryLabel } from '../../utils/fileType'
import { categoryLabel, HASH_DB_CATEGORIES } from '../../utils/hashDb'
import { orphansProgressText, useOrphansProgress } from '../../utils/orphansProgress'
import { useFsDate } from './useClock'
import {
  COLUMNS,
  compareValues,
  distinctValues,
  isActive,
  matches,
  type CellValue,
  type ColumnFilter,
  type ColumnId,
} from '../../utils/fsColumns'
import type { TagPickerTarget, TagTarget } from '../../utils/tags'
import {
  buildLayout,
  memoryRows,
  EXPORT_COLUMN_IDS,
  isoDate,
  loadExportSettings,
  CLIPBOARD_MAX_ROWS,
  clipboardContent,
  readAll,
  writeClipboard,
  type ExportColumnId,
  type ExportSettings,
} from '../../utils/exportList'
import { AddFileAsSourceModal } from './AddFileAsSourceModal'
import { ExportListModal } from './ExportListModal'
import { isToggleClick } from '../../utils/indexSelection'
import { ContextMenu } from './ContextMenu'
import { AddToHashDbModal } from './AddToHashDbModal'
import { rowNavigationTarget } from '../../utils/rowNavigation'
import { FsColumnFilter } from './FsColumnFilter'
import { FsThumbnailGrid } from './FsThumbnailGrid'
import { clampPic, PIC_DEFAULT, PIC_MAX, PIC_MIN } from '../../utils/thumbGrid'
import { SourceNotesModal } from './SourceNotesModal'
import { TagChips } from './TagChips'
import { TagPickerModal } from './TagPickerModal'
import { FilterSummary } from './FilterSummary'

interface FilesystemBrowserProps {
  sourceId: number
  // The volume's own case-DB row id (`SourceInfo.sourceRowId`) -- distinct
  // from `sourceId` above (a runtime handle) -- needed to resolve a
  // `file_ref` for whatever entry gets tagged/noted from the context menu.
  sourceRowId: number
  // Controlled: the directory currently shown (`"/"`, `"/DIR/SUB"`) and
  // the callback to change it. Lifted to `MainPanel`/the store rather than
  // owned locally, so a directory pick in the left tree and a double click
  // here both drive -- and are reflected by -- the very same value (§9:
  // the tree's own position tracks list navigation).
  path: string
  onNavigate: (path: string) => void
  // The row the user clicked (dir or file), with the directory it lives
  // in; drives the "Détails" (and, for a directory, "Aperçu") tab in the
  // panel's bottom half. `null` on navigation / no selection.
  onEntrySelected: (sel: { entry: FsEntry; dir: string } | null) => void
  // A file or directory the user clicked, opened transiently to feed the
  // panel's bottom half (hex / text) and the search bar; `null` clears it
  // (back to the volume). `MainPanel`/the store own the source's
  // lifecycle.
  onFilePreview: (info: SourceInfo | null) => void
  onError: (message: string) => void
}

// X-Ways-style directory browser for a recognized filesystem volume (§9).
// Lazy: one `list_filesystem_dir` call per directory opened, the FS
// re-parsed each time (cheap). Clicking a row selects it — its metadata
// shows in the bottom "Détails" tab and its bytes load into the bottom
// hex/text view, **a directory included**: read as if it were a plain
// file, its raw bytes being its own entry table (§9). Double click
// navigates into a folder; on a file it's the same preview as a single
// click. The volume root also carries X-Ways-style "virtual files for
// analysis" (layers icon, "virtuel" in the Attributs column) -- the boot
// sector (VBR), each FAT copy, and the volume's free space concatenated --
// backed by the exact same `open_file`, so they're just as
// searchable/hashable as any real file;
// the backend only ever adds them to `list_filesystem_dir("/")`, so
// they're never navigable-into (never `isDir`) and never appear anywhere
// but the root.

// A folder with more rows than this is drawn as a window over its rows
// (the ones in view plus `OVERSCAN` on each side, two spacer rows standing
// in for the rest) -- the same idea as X-Ways' virtual list. Building every
// The toolbar's two exclusion toggles: a crossed-out paperclip (no embedded
// elements) and a crossed-out folder (no folder rows), the glyph alone, the
// button's own `title` carrying the tooltip (shown on hover, stays while the
// pointer rests on it).
const NoEmbeddedIcon = () => (
  <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
    <path
      d="M10.5 4.5 5.7 9.3a1.5 1.5 0 0 0 2.1 2.1l5-5a3 3 0 0 0-4.3-4.3l-5.2 5.2a4.5 4.5 0 0 0 6.4 6.4l3.5-3.5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.3"
      strokeLinecap="round"
    />
    <path d="M2 2l12 12" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
  </svg>
)
const FilesOnlyIcon = () => (
  <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
    <path
      d="M1.5 4a1 1 0 0 1 1-1h3.3l1.4 1.6h6.3a1 1 0 0 1 1 1v6.9a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1z"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.1"
      strokeLinejoin="round"
    />
    <path d="M2 2l12 12" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
  </svg>
)
// A folder of a folder: every depth, at a glance.
const RecursiveIcon = () => (
  <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
    <path
      d="M0.5 3a1 1 0 0 1 1-1h2.6l1.1 1.3h4.8a1 1 0 0 1 1 1v4.2a1 1 0 0 1-1 1h-8.5a1 1 0 0 1-1-1z"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.1"
      strokeLinejoin="round"
    />
    <path
      d="M5.5 7.5a1 1 0 0 1 1-1h2l0.9 1h3.6a1 1 0 0 1 1 1v3.7a1 1 0 0 1-1 1h-6.5a1 1 0 0 1-1-1z"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.1"
      strokeLinejoin="round"
    />
  </svg>
)
const TableIcon = () => (
  <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
    <rect x="1.5" y="2.5" width="13" height="11" rx="1" fill="none" stroke="currentColor" strokeWidth="1.1" />
    <path d="M1.5 6.3h13M6 2.5v11M10.5 2.5v11" fill="none" stroke="currentColor" strokeWidth="1" />
  </svg>
)
const ThumbnailsIcon = () => (
  <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
    <rect x="1.3" y="1.3" width="5.6" height="5.6" rx="0.8" fill="none" stroke="currentColor" strokeWidth="1.1" />
    <rect x="9.1" y="1.3" width="5.6" height="5.6" rx="0.8" fill="none" stroke="currentColor" strokeWidth="1.1" />
    <rect x="1.3" y="9.1" width="5.6" height="5.6" rx="0.8" fill="none" stroke="currentColor" strokeWidth="1.1" />
    <rect x="9.1" y="9.1" width="5.6" height="5.6" rx="0.8" fill="none" stroke="currentColor" strokeWidth="1.1" />
  </svg>
)

// row of a real `[orphans]` (40 894 entries) as DOM is what made opening
// it crawl. Below the threshold a folder renders in full, exactly as before.
const VIRTUALIZE_ABOVE = 300
const OVERSCAN = 30
// Stands in for the rows of a windowed listing that aren't drawn
// (`VIRTUALIZE_ABOVE`), so the scrollbar keeps the size of the whole folder.
function SpacerRow({ height, columns }: { height: number; columns: number }) {
  return (
    <tr aria-hidden="true">
      <td colSpan={columns} style={{ height, padding: 0, border: 'none' }} />
    </tr>
  )
}

// Column widths set by hand, remembered for this viewer (a display
// preference: localStorage, defaults when unavailable).
const WIDTHS_KEY = 'fsBrowser.columnWidths'

function loadWidths(): Record<string, number> {
  try {
    const raw = localStorage.getItem(WIDTHS_KEY)
    return raw ? (JSON.parse(raw) as Record<string, number>) : {}
  } catch {
    return {}
  }
}

function saveWidths(widths: Record<string, number>) {
  try {
    localStorage.setItem(WIDTHS_KEY, JSON.stringify(widths))
  } catch {
    // Not kept: default widths next time.
  }
}

const MIN_COLUMN_WIDTH = 40
// The file list's export settings (`utils/exportList.ts`).
const EXPORT_KEY = 'fsBrowser.exportList'
const VIEW_KEY = 'fsBrowser.view'
const PIC_KEY = 'fsBrowser.thumbSize'

// Between a file type's category and label in its filter value.
const TYPE_KEY_SEP = '\t'


export function FilesystemBrowser({
  sourceId,
  sourceRowId,
  path,
  onNavigate,
  onEntrySelected,
  onFilePreview,
  onError,
}: FilesystemBrowserProps) {
  const { time, ...fsDate } = useFsDate(sourceId)
  const { t } = useTranslation()
  const { data: fileMarks } = useQuery({
    queryKey: ['fileMarks', sourceRowId],
    queryFn: () => listFileMarks(sourceRowId),
  })
  // Address -> marks, so each row's lookup is O(1) instead of scanning the
  // whole list per row. A pre-file-table mark without an address yet (the
  // inventory attaches it) falls back to its path.
  // An entry's own path: in its own folder (`dir`, recursive view) or the
  // listed one.
  const pathOf = (entry: FsEntry) => entryPath(entry.dir ?? path, entry.name)
  const [marksByAddress, legacyMarksByPath] = useMemo(() => {
    const byAddress = new Map<string, FileMark>()
    const byPath = new Map<string, FileMark>()
    for (const m of fileMarks ?? []) {
      if (m.address != null) byAddress.set(m.address, m)
      else if (m.path != null) byPath.set(m.path, m)
    }
    return [byAddress, byPath]
  }, [fileMarks])
  const marksFor = (entry: FsEntry) =>
    (entry.address ? marksByAddress.get(entry.address) : undefined) ??
    legacyMarksByPath.get(pathOf(entry))
  const [selected, setSelected] = useState<FsEntry | null>(null)
  // Every highlighted row (Cmd/Ctrl-click toggles one, Shift-click extends
  // a range from `anchorRef`) by `rowKey`. A plain click leaves exactly the
  // clicked row. Only `selected` (the last one clicked) drives the preview
  // and the Détails/Métadonnées tabs; the whole set is what the context
  // menu's "Marqueurs…" tags in one go.
  const [marked, setMarked] = useState<Map<string, FsEntry>>(new Map())
  const anchorRef = useRef<string | null>(null)
  // "Exporter la liste…": the entries to put in the list, in the order shown.
  const [exportEntries, setExportEntries] = useState<FsEntry[] | null>(null)
  // The file the examiner is adding as a source of its own (context menu).
  const [addAsSource, setAddAsSource] = useState<{ address: string; path: string } | null>(null)
  const [contextMenu, setContextMenu] = useState<{
    x: number
    y: number
    entries: FsEntry[]
  } | null>(null)
  const [tagTarget, setTagTarget] = useState<{ target: TagPickerTarget; name: string } | null>(null)
  // "Ajouter les hashs à une base de hashs": the selected entries' addresses.
  const [hashDbTarget, setHashDbTarget] = useState<{
    addresses: string[]
    perceptual: boolean
  } | null>(null)
  const [notesTarget, setNotesTarget] = useState<{ target: TagTarget; name: string } | null>(null)
  // Set by `AppShell.handleArtifactFileOpen` ("Aller à la source" / a
  // double click in the Artefacts table) right before landing this
  // component on `dir` -- see the auto-select effect below, which is the
  // only reader/clearer of this (a one-shot hint, not ongoing state).
  const pendingFsSelection = useAppStore((s) => s.pendingFsSelection)
  const setPendingFsSelection = useAppStore((s) => s.setPendingFsSelection)
  const resetTick = useAppStore((s) => s.browseResetTick)
  // Mirrors `selected`, updated synchronously (not through React's batched
  // state) so the auto-select effect below can read the *current* value
  // even when it runs in the very same commit as the reset effect above it
  // (a cached directory whose data is already available the instant `path`
  // changes) -- reading `selected` itself there would still see this
  // render's pre-reset closure value, one commit too early.
  const selectedRef = useRef<FsEntry | null>(null)
  // The currently selected row's own DOM node (attached only to whichever
  // `<tr>` matches `selected`) and a one-shot flag telling the effect below
  // to actually scroll it into view -- only set for a `pendingFsSelection`
  // arrival (§9, "Aller à la source"): the row a plain click already
  // selected is obviously already in view, but one selected programmatically
  // after navigating here from the Artefacts tab might be scrolled off.
  const selectedRowRef = useRef<HTMLTableRowElement | null>(null)
  const scrollToSelectionRef = useRef(false)
  // Windowing state (`VIRTUALIZE_ABOVE`): the scroll container, where it's
  // scrolled to, how tall it is, and one row's measured height.
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const [scrollTop, setScrollTop] = useState(0)
  const [viewportH, setViewportH] = useState(800)
  const [rowH, setRowH] = useState(26)
  // Monotonic id: a slower `openFilesystemFile` that resolves after the
  // user has clicked elsewhere is discarded (and its source released)
  // instead of flashing the wrong preview.
  const previewReq = useRef(0)

  // The recursive view ("explorer récursivement"): every file and folder
  // below `path`, from the case's file table, instead of `path`'s own
  // listing. Kept while browsing, like the filters.
  const [recursive, setRecursive] = useState(false)
  // In that view, without the elements files carry (a document's pictures, a
  // mailbox's attachments).
  const [noEmbedded, setNoEmbedded] = useState(false)
  // In that view, without the folder rows themselves -- only files, each
  // still shown with its full path.
  const [filesOnly, setFilesOnly] = useState(false)
  // The table or the thumbnails ("Miniatures"), remembered for this viewer.
  const [view, setViewState] = useState<'table' | 'thumbnails'>(() => {
    try {
      return localStorage.getItem(VIEW_KEY) === 'thumbnails' ? 'thumbnails' : 'table'
    } catch {
      return 'table'
    }
  })
  // Switching view keeps the selected entry in sight (the table scrolls to its
  // row, the grid to its tile) and gives the new view the keyboard.
  const focusAfterSwitch = useRef(false)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const setView = (v: 'table' | 'thumbnails') => {
    if (v !== view) {
      scrollToSelectionRef.current = true
      focusAfterSwitch.current = true
    }
    setViewState(v)
    try {
      localStorage.setItem(VIEW_KEY, v)
    } catch {
      // Not kept: the table next time.
    }
  }
  // The thumbnails' size (the picture box's side), remembered too.
  const [pic, setPicState] = useState<number>(() => {
    try {
      const raw = localStorage.getItem(PIC_KEY)
      return raw == null ? PIC_DEFAULT : clampPic(Number(raw))
    } catch {
      return PIC_DEFAULT
    }
  })
  const setPic = (v: number) => {
    const size = clampPic(v)
    setPicState(size)
    try {
      localStorage.setItem(PIC_KEY, String(size))
    } catch {
      // Not kept: the default size next time.
    }
  }
  const canRecurse = sourceRowId > 0
  const isRecursive = recursive && canRecurse
  const dirQuery = useQuery({ ...filesystemDirQuery(sourceId, path), enabled: !isRecursive })
  // `[orphans]` and `[carving]`, branches of their own: told by the root's
  // listing (the tree's, cached), never by a name a real folder may bear.
  const { data: rootListing } = useQuery(filesystemDirQuery(sourceId, '/'))
  const branchRoots = useMemo(() => branchRootsOf(rootListing), [rootListing])
  const isBranchRoot = (p: string) => branchRoots.has(p)
  const orphansEntry = rootListing?.find(isOrphansEntry)
  const orphansRoot = orphansEntry ? joinFsPath('/', orphansEntry.name) : null
  const isOrphansPath = (p: string) =>
    orphansRoot != null && (p === orphansRoot || p.startsWith(`${orphansRoot}/`))
  // "Hash 1"/"Hash 2" columns: headed by the algorithms configured right
  // now; each cell shows only a digest computed with exactly that
  // algorithm (the backend's overlay, `file_hashes`), else stays empty.
  const { data: settings } = useQuery({ queryKey: ['settings'], queryFn: getSettings })
  const recursiveQuery = useQuery({
    ...filesystemRecursiveQuery(sourceId, path, noEmbedded, filesOnly),
    enabled: isRecursive,
  })
  const listing = isRecursive ? recursiveQuery.data?.entries : dirQuery.data
  const { isLoading, error } = isRecursive ? recursiveQuery : dirQuery
  const hash1Algorithm = settings?.hash1Algorithm ?? 'SHA-1'
  const hash2Algorithm = settings?.hash2Algorithm ?? null
  // The columns shown (Hash 2 only when configured), their widths (set by
  // hand, remembered), the sort (a click on a heading) and the filters (one
  // per column, kept while browsing other folders of the volume).
  const columns = COLUMNS.filter(
    (c) => (c.id !== 'hash2' || hash2Algorithm) && (c.id !== 'path' || isRecursive),
  )
  const columnCount = columns.length
  const [widths, setWidths] = useState<Record<string, number>>(loadWidths)
  const widthOf = (id: ColumnId) =>
    widths[id] ?? COLUMNS.find((c) => c.id === id)?.defaultWidth ?? 120
  const [sort, setSort] = useState<{ id: ColumnId; desc: boolean } | null>(null)
  const [filters, setFilters] = useState<Partial<Record<ColumnId, ColumnFilter>>>({})
  const [openFilter, setOpenFilter] = useState<{
    id: ColumnId
    at: { left: number; top: number }
  } | null>(null)
  const activeFilters = Object.entries(filters).filter(
    (e): e is [ColumnId, ColumnFilter] => e[1] != null && isActive(e[1]),
  )
  // Read by the (memoized) filtering: the date formatter is a new function
  // each render.
  const timeRef = useRef(time)
  useEffect(() => {
    timeRef.current = time
  })

  // A cell's value as shown -- what sorting and filtering go by.
  function cellValue(entry: FsEntry, id: ColumnId): CellValue {
    switch (id) {
      case 'name':
        return entry.name
      case 'path':
        return entry.dir ?? path
      case 'size':
        return entry.isDir ? null : entry.logicalSize
      case 'created':
      case 'modified':
      case 'accessed': {
        const raw = entry[id]
        return raw ? timeRef.current(raw, entry.timeBasis) : null
      }
      case 'attributes':
        return entry.virtualFile ? t('filesystemBrowser.virtualFile') : entry.attributes.join(', ')
      case 'type':
        return entry.fileType?.label || null
      case 'category':
        return entry.fileType?.category ?? null
      case 'status':
        return entry.fileType?.status ?? null
      case 'hash1':
        return entry.hash1
      case 'hash2':
        return entry.hash2
      case 'hashCategory':
        return [...new Set(entry.hashCategories)]
      case 'hashSet':
        return entry.hashSets
      case 'tags':
        return marksFor(entry)?.tags.map((tag) => tag.name) ?? []
      case 'notes':
        return marksFor(entry)?.noteCount ?? 0
    }
  }

  function headerLabel(id: ColumnId): string {
    switch (id) {
      case 'name':
        return t('partitionTable.name')
      case 'path':
        return t('filesystemBrowser.folderColumn')
      case 'size':
        return t('common.size')
      case 'created':
        return t('infoPanel.created')
      case 'modified':
        return t('infoPanel.modified')
      case 'accessed':
        return t('infoPanel.accessed')
      case 'attributes':
        return t('filesystemBrowser.attributes')
      case 'type':
        return t('filesystemBrowser.fileType')
      case 'category':
        return t('filesystemBrowser.fileTypeCategoryLabel')
      case 'status':
        return t('filesystemBrowser.fileTypeStatusLabel')
      case 'hash1':
        return t('filesystemBrowser.hash1Column', { algorithm: hash1Algorithm })
      case 'hash2':
        return t('filesystemBrowser.hash2Column', { algorithm: hash2Algorithm })
      case 'hashCategory':
        return t('filesystemBrowser.hashCategory')
      case 'hashSet':
        return t('filesystemBrowser.hashSet')
      case 'tags':
        return t('filesystemBrowser.tags')
      case 'notes':
        return t('filesystemBrowser.notes')
    }
  }

  // A cell's content, every column but the name (drawn by its row).
  function cellContent(entry: FsEntry, id: ColumnId, marks: FileMark | undefined): ReactNode {
    switch (id) {
      case 'name':
        return null
      case 'path':
        return entry.dir ?? path
      case 'size':
        return entry.isDir ? '—' : formatBytes(entry.logicalSize)
      case 'created':
      case 'modified':
      case 'accessed':
        return fsDate.date(entry[id], entry.timeBasis)
      case 'attributes':
        return entry.virtualFile
          ? t('filesystemBrowser.virtualFile')
          : entry.attributes.join(', ') || '—'
      case 'type':
        return entry.fileType?.label || '—'
      case 'category':
        return entry.fileType ? fileTypeCategoryLabel(entry.fileType.category) : '—'
      case 'status':
        return entry.fileType ? (
          <span className={'fs-type-status fs-type-status--' + entry.fileType.status}>
            {t(`fileTypeStatus.${entry.fileType.status}`)}
          </span>
        ) : (
          '—'
        )
      case 'hash1':
        return entry.hash1 ?? ''
      case 'hash2':
        return entry.hash2 ?? ''
      case 'hashCategory':
        return [...new Set(entry.hashCategories)].map((c) => categoryLabel(t, c as HashDbCategory)).join(', ')
      case 'hashSet':
        return entry.hashSets.join(', ')
      case 'tags':
        return marks && marks.tags.length > 0 ? <TagChips tags={marks.tags} compact /> : '—'
      case 'notes':
        return marks && marks.noteCount > 0 ? (
          <span title={t('filesystemBrowser.noteCount', { count: marks.noteCount })}>
            <FsIcon kind="note" /> {marks.noteCount}
          </span>
        ) : (
          '—'
        )
    }
  }

  // One row's cells; `name` is the name cell's content.
  function cells(entry: FsEntry, name: ReactNode) {
    const marks = marksFor(entry)
    return columns.map(({ id }) => {
      if (id === 'name') return <td key={id}>{name}</td>
      const hash = id === 'hash1' || id === 'hash2' ? (entry[id] ?? undefined) : undefined
      return (
        <td key={id} className={hash !== undefined ? 'fs-hash' : undefined} title={hash}>
          {cellContent(entry, id, marks)}
        </td>
      )
    })
  }

  // Opens a column's filter under `button` (the heading's or the thumbnail
  // bar's), or closes it if it is the one open.
  function toggleFilterAt(button: HTMLElement, id: ColumnId) {
    const r = button.getBoundingClientRect()
    setOpenFilter(
      openFilter?.id === id
        ? null
        : {
            id,
            // Kept inside the window (popover at most 360 px wide).
            at: {
              left: Math.max(0, Math.min(r.left, window.innerWidth - 370)),
              top: r.bottom + 2,
            },
          },
    )
  }

  function cycleSort(id: ColumnId) {
    setSort((s) => (s?.id !== id ? { id, desc: false } : s.desc ? null : { id, desc: true }))
  }

  // Dragging a heading's right edge: the `<col>` and the table follow the
  // pointer directly (no re-render of every row per move); the width is
  // kept on release.
  const colRefs = useRef(new Map<ColumnId, HTMLTableColElement>())
  const tableRef = useRef<HTMLTableElement | null>(null)
  function startResize(e: React.PointerEvent, id: ColumnId) {
    e.preventDefault()
    e.stopPropagation()
    const col = colRefs.current.get(id)
    const table = tableRef.current
    if (!col || !table) return
    const startX = e.clientX
    const startW = widthOf(id)
    const startTable = table.offsetWidth
    let w = startW
    const move = (ev: PointerEvent) => {
      w = Math.max(MIN_COLUMN_WIDTH, startW + ev.clientX - startX)
      col.style.width = `${w}px`
      table.style.width = `${startTable + w - startW}px`
    }
    const up = () => {
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      setWidths((prev) => {
        const next = { ...prev, [id]: w }
        saveWidths(next)
        return next
      })
    }
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
  }

  // What a column's filter goes by: its shown value, except the type,
  // filtered as category + type (the filter is a tree of both), and the
  // attributes, each on its own.
  function filterValue(entry: FsEntry, id: ColumnId): CellValue {
    if (id === 'attributes') {
      return entry.virtualFile ? [t('filesystemBrowser.virtualFile')] : entry.attributes
    }
    if (id !== 'type') return cellValue(entry, id)
    return entry.fileType ? entry.fileType.category + TYPE_KEY_SEP + entry.fileType.label : ''
  }

  // The label of a set column's value, for its filter.
  function valueLabel(id: ColumnId, value: string): string {
    switch (id) {
      case 'category':
        return fileTypeCategoryLabel(value)
      case 'status':
        return t(`fileTypeStatus.${value}` as 'fileTypeStatus.confirmed')
      case 'hashCategory':
        return categoryLabel(t, value as HashDbCategory)
      default:
        return value
    }
  }

  // `[orphans]` (NTFS) lives in its own `[orphans]` branch of the tree,
  // and the files carving found in a `[carving]` one: neither is a row of the
  // volume root.
  // Memoized like everything derived from the rows below: a recursive view
  // is up to 720 000 rows, and recomputing them on every render (a click, a
  // column resize) froze the interface.
  const data = useMemo(
    () =>
      path === '/'
        ? listing?.filter((e) => !isBranchEntry(e))
        : listing,
    [listing, path],
  )
  const orphansProgress = useOrphansProgress(sourceId, isLoading && isOrphansPath(path))

  // What's listed: `.`/`..` on top, then the other entries filtered and
  // sorted -- folders before files, then by the sorted column.
  const rows = useMemo(() => {
    if (!data) return undefined
    const dots = data.filter((e) => e.name === '.' || e.name === '..')
    let rest = data.filter((e) => e.name !== '.' && e.name !== '..')
    if (activeFilters.length > 0) {
      rest = rest.filter((e) => activeFilters.every(([id, f]) => matches(f, filterValue(e, id))))
    }
    if (sort) {
      rest = rest
        .map((e) => ({ e, v: cellValue(e, sort.id) }))
        .sort(
          (a, b) =>
            Number(b.e.isDir) - Number(a.e.isDir) || compareValues(a.v, b.v, sort.desc),
        )
        .map(({ e }) => e)
    }
    return [...dots, ...rest]
    // `cellValue` reads `marksFor`/`timeRef`: covered by `fileMarks`/`data`.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [data, filters, sort, fileMarks, path])

  const rowCount = rows?.length ?? 0
  // The thumbnail view draws the same rows, without `.`/`..`.
  const thumbEntries = useMemo(
    () => (rows ?? []).filter((e) => e.name !== '.' && e.name !== '..'),
    [rows],
  )
  const dotCount = useMemo(
    () => data?.filter((e) => e.name === '.' || e.name === '..').length ?? 0,
    [data],
  )
  const openFilterDef = openFilter && COLUMNS.find((c) => c.id === openFilter.id)
  // The values a list filter offers beyond the folder's: the volume's
  // relevant attributes and the type catalog (asked once a filter opens),
  // the hash bases' sets, the case's tags, the fixed statuses and hash
  // categories.
  const { data: vocabulary } = useQuery({
    queryKey: ['filterVocabulary', sourceId],
    queryFn: () => getFilterVocabulary(sourceId),
    enabled: openFilter != null,
    staleTime: 30_000,
  })
  const { data: hashDbs } = useQuery({
    queryKey: ['hashDatabases'],
    queryFn: listHashDatabases,
    enabled: openFilter?.id === 'hashSet',
  })
  const allTags = useAppStore((s) => s.allTags)
  function allChoices(id: ColumnId): string[] {
    switch (id) {
      case 'attributes':
        return vocabulary?.attributes ?? []
      case 'type':
        return vocabulary?.fileTypes.map((f) => f.category + TYPE_KEY_SEP + f.label) ?? []
      case 'category':
        return [...new Set(vocabulary?.fileTypes.map((f) => f.category) ?? [])]
      case 'status':
        return ['notVerified', 'confirmed', 'identified', 'mismatch', 'unknown']
      case 'hashCategory':
        return HASH_DB_CATEGORIES
      case 'hashSet':
        return hashDbs?.bases.map((b) => b.name) ?? []
      case 'tags':
        return allTags.map((tag) => tag.name)
      default:
        return []
    }
  }
  // A set filter's choices: the values present in this folder (unfiltered),
  // with how many entries have each. A type's is grouped under its category.
  const filterOptions = useMemo(() => {
    if (!openFilterDef || !data) return []
    const filterValues =
      openFilterDef.filter === 'set' || openFilterDef.filter === 'tree'
        ? data
            .filter((e) => e.name !== '.' && e.name !== '..')
            .map((e) => filterValue(e, openFilterDef.id))
        : []
    const valueCounts = new Map<string, number>()
    for (const v of filterValues) {
      const list = Array.isArray(v) ? [...new Set(v)] : v == null || v === '' ? [] : [String(v)]
      for (const x of list.length === 0 ? [''] : list) {
        valueCounts.set(x, (valueCounts.get(x) ?? 0) + 1)
      }
    }
    // Every value the column can hold (the folder's values first, a 0 count
    // for the others), plus any already unchecked (met in another folder) so
    // it can be checked again.
    const openSetFilter = filters[openFilterDef.id]
    const filterChoices = [
      ...new Set([
        ...distinctValues(filterValues),
        ...allChoices(openFilterDef.id).sort((x, y) =>
          valueLabel(openFilterDef.id, x).localeCompare(valueLabel(openFilterDef.id, y)),
        ),
        ...(openSetFilter?.kind === 'set' ? [...openSetFilter.excluded, ...(openSetFilter.included ?? [])] : []),
      ]),
    ]
    return filterChoices.map((value) => {
      const count = valueCounts.get(value) ?? 0
      if (openFilterDef.filter === 'set' || value === '') {
        return { value, count, label: value === '' ? '' : valueLabel(openFilterDef.id, value) }
      }
      const [category, label] = value.split(TYPE_KEY_SEP)
      return {
        value,
        label,
        count,
        group: { key: category, label: fileTypeCategoryLabel(category) },
      }
    })
    // Reads `marksFor` (tags) and translations: `fileMarks`; the language
    // doesn't change under an open filter.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [data, openFilter?.id, filters, fileMarks, vocabulary, hashDbs, allTags])
  const virtual = rowCount > VIRTUALIZE_ABOVE
  // Header and `.`/`..` rows sit above the data rows; `OVERSCAN` absorbs
  // that small offset rather than measuring it.
  // A filter can shrink the list under a scroll position past its new end:
  // window from the furthest position it still allows (the stored one was
  // read before, and the scroll itself is clamped by the browser).
  const top = Math.min(scrollTop, Math.max(0, rowCount * rowH - viewportH))
  const first = virtual ? Math.max(0, Math.floor(top / rowH) - OVERSCAN) : 0
  const last = virtual
    ? Math.min(rowCount, Math.ceil((top + viewportH) / rowH) + OVERSCAN)
    : rowCount
  // ...and the stored position catches up with the browser's (no scroll
  // event when it clamps, nor while the list was too short to window).
  useLayoutEffect(() => {
    const el = scrollRef.current
    if (el) setScrollTop(el.scrollTop)
  }, [rows])
  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    setScrollTop(el.scrollTop)
    setViewportH(el.clientHeight)
    const ro = new ResizeObserver(() => setViewportH(el.clientHeight))
    ro.observe(el)
    return () => ro.disconnect()
  }, [isLoading, error, path, view])
  useEffect(() => {
    // The mean pitch over every drawn row (all `--row-h` tall, see index.css).
    // The synthesized `.`/`..` rows are left out: they sit above the top spacer,
    // so a pitch taken from them to the last row would count the spacer's whole
    // height (a window scrolled down, measured again when `rows` is rebuilt, then
    // gave a row "height" of hundreds of pixels, the window jumped to the other
    // end of the folder and measured again: the table scrolled by itself, forever).
    const drawn = scrollRef.current?.querySelectorAll(
      'tbody tr.directory-browser-row:not(.directory-browser-row--virtual)',
    )
    if (!drawn || drawn.length < 2) return
    const h =
      (drawn[drawn.length - 1].getBoundingClientRect().top - drawn[0].getBoundingClientRect().top) /
      (drawn.length - 1)
    if (h > 0 && Math.abs(h - rowH) > 0.01) setRowH(h)
  }, [rows, rowH])

  // A synthesized `.`/`..` row (below) needs the REAL `DirEntry` it
  // designates -- dates, attributes, size -- not just a placeholder. There
  // is no "stat this path directly" backend call; the only way to get a
  // directory's own `DirEntry` is to list its *parent* and find the
  // matching name in it (exactly how a real on-disk `.`/`..` record would
  // already carry that data on FAT/ext, where it's simply another row from
  // this same directory's own listing). So: `.` (== `path`) is looked up in
  // `path`'s parent; `..` (== `path`'s parent) is looked up in its own
  // parent, one level further up. `null` (not queried) at either boundary,
  // where there's no containing directory to list -- the volume root has
  // no entry of its own, and neither does its own direct parent slot.
  const parentPath = path !== '/' ? parentFsPath(path) : null
  const grandparentPath = parentPath !== null && parentPath !== '/' ? parentFsPath(parentPath) : null
  const { data: parentData } = useQuery({
    ...filesystemDirQuery(sourceId, parentPath ?? '/'),
    enabled: parentPath !== null,
  })
  const { data: grandparentData } = useQuery({
    ...filesystemDirQuery(sourceId, grandparentPath ?? '/'),
    enabled: grandparentPath !== null,
  })
  const basename = (p: string) => p.split('/').filter(Boolean).pop() ?? ''
  // Matching on name alone would be wrong twice over: a directory listing
  // can hold a *deleted* homonym of the live directory (delete `FOO`,
  // recreate it -- routine on FAT), and `find` returns whichever comes
  // first. Picking that one would show the deleted entry's dates *and*
  // hand its address to `previewFile`, opening the wrong object -- exactly
  // what "a file's identity is its address, never its name" exists to
  // prevent. Requiring a live directory narrows it to the only entry that
  // can actually be the one this row designates.
  const findDir = (list: FsEntry[] | undefined, name: string) =>
    list?.find((e) => e.isDir && !e.deleted && !e.virtualFile && e.name === name)
  // Both guarded on their own query having really run: `enabled: false`
  // stops the *fetch*, not a cache read, and the `?? '/'` fallback key is
  // the root listing's own key -- without this, at the root `parentData`
  // would quietly be the current directory's own listing.
  const realSelfEntry = parentPath !== null ? findDir(parentData, basename(path)) : undefined
  const realParentEntry =
    grandparentPath !== null && parentPath !== null
      ? findDir(grandparentData, basename(parentPath))
      : undefined

  // Entering a different directory -- however triggered: breadcrumb,
  // double click, or a left-tree pick landing a new `path` prop -- always
  // drops whatever was selected/previewed in the old one.
  useEffect(() => {
    selectedRef.current = null
    setSelected(null)
    setMarked(new Map())
    anchorRef.current = null
    onEntrySelected(null)
    previewReq.current++
    onFilePreview(null)
    // `onEntrySelected`/`onFilePreview` are stable (`useState`/store
    // setters from `MainPanel`); only a real directory change should run
    // this.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [path, resetTick])

  // A plain click on a source-tree node lands here with nothing selected
  // (the reset above) -- default to "." once the listing loads, same as
  // X-Ways landing on a directory's own entry, unless something in this
  // exact directory got selected in the meantime (a real click, or this
  // effect's own previous run for the same `path`). The root has no "."
  // entry (`.`/`..` only ever occur inside a subdirectory's own bytes), so
  // it's simply left unselected, unchanged from before.
  //
  // `pendingFsSelection` pre-empts all of that: landing here from "Aller à
  // la source" (or a double click) in the Artefacts table must select the
  // actual file, not "." -- consumed (cleared) the moment this runs for a
  // matching `dir`, whether or not the name was actually found, so it never
  // lingers to misfire against a later, unrelated visit to this directory.
  useEffect(() => {
    if (pendingFsSelection && pendingFsSelection.dir === path) {
      if (data == null) return // wait for this directory's listing
      const { name, address } = pendingFsSelection
      const target =
        address != null
          ? data.find((e) => e.address === address && e.name !== '.' && e.name !== '..')
          : data.find((e) => e.name === name)
      setPendingFsSelection(null)
      if (target) {
        scrollToSelectionRef.current = true
        select(target)
        return
      }
    }
    if (selectedRef.current != null) return
    // Landing on the volume itself (its tree node: `fsBrowsePath` null) leaves
    // the root unselected -- the volume's own details show, not the root
    // folder's; the root folder picked as such (`/`) selects its ".".
    if (path === '/' && useAppStore.getState().fsBrowsePath == null) return
    // A directory without a "." of its own (FAT's root, exFAT) selects the
    // synthesized one -- the directory's own info, not nothing.
    const dot =
      data?.find((e) => e.name === '.') ??
      (data && !isRecursive ? virtualDotEntry('.', realSelfEntry) : undefined)
    if (dot) select(dot)
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [path, data, pendingFsSelection, resetTick])

  // Fires right after the render that attaches `selectedRowRef` to the
  // newly-selected row (ref callbacks run during commit, before effects, so
  // the node is already there) -- only acts once per `pendingFsSelection`
  // arrival, per the flag above.
  useEffect(() => {
    if (!scrollToSelectionRef.current) return
    if (selectedRowRef.current) {
      selectedRowRef.current.scrollIntoView({ block: 'nearest' })
      scrollToSelectionRef.current = false
    } else if (virtual && selected && scrollRef.current && rows) {
      // Windowed and not drawn yet: bring its position into the window
      // first; the render that follows attaches the ref and the branch
      // above finishes the job.
      const i = rows.findIndex((e) => e.name === selected.name && e.address === selected.address)
      if (i >= 0) {
        scrollRef.current.scrollTop = i * rowH
        setScrollTop(i * rowH)
      }
    }
  }, [selected, scrollTop, virtual, rows, rowH, view])

  useEffect(() => {
    if (!focusAfterSwitch.current) return
    focusAfterSwitch.current = false
    rootRef.current?.querySelector<HTMLElement>('.fs-browser-scroll')?.focus({ preventScroll: true })
  }, [view])

  const segments = path.split('/').filter(Boolean)
  // A breadcrumb segment that is a *file* (we're inside a resource fork's or
  // an archive's container, entered like a folder) is drawn with a file
  // icon, so it's clear we are inside a file, not a folder. Each ancestor's
  // own listing tells -- the same listings navigation already fetched (and
  // cached forever), so this mostly reads the cache.
  const ancestorListings = useQueries({
    queries: segments.map((_, i) =>
      filesystemDirQuery(sourceId, i === 0 ? '/' : '/' + segments.slice(0, i).join('/')),
    ),
  })
  const isFileSegment = (i: number) =>
    ancestorListings[i]?.data?.some((e) => e.name === segments[i] && !e.isDir && !e.deleted) ?? false

  function previewFile(entry: FsEntry) {
    const target = pathOf(entry)
    const req = ++previewReq.current
    // A synthesized `.`/`..` row (below) has no real on-disk address -- its
    // empty string falls back to `null`, resolving by path alone (the
    // backend's `open_entry`/`find_entry` already support that for every
    // filesystem module).
    void openFilesystemFile(sourceId, target, entry.address || null)
      .then((info) => {
        if (req === previewReq.current) onFilePreview(info)
        else void closeSource(info.sourceId)
      })
      .catch((e) => {
        if (req === previewReq.current) onError(String(e))
      })
  }

  function select(entry: FsEntry, mode: 'replace' | 'toggle' | 'range' = 'replace') {
    const key = rowKey(entry)
    const anchorIdx = rows?.findIndex((e) => rowKey(e) === anchorRef.current) ?? -1
    const to = rows?.findIndex((e) => rowKey(e) === key) ?? -1
    if (mode === 'range' && anchorIdx >= 0 && to >= 0 && rows) {
      const [a, b] = anchorIdx < to ? [anchorIdx, to] : [to, anchorIdx]
      setMarked(new Map(rows.slice(a, b + 1).map((e) => [rowKey(e), e])))
    } else if (mode === 'toggle') {
      anchorRef.current = key
      const next = new Map(marked)
      if (next.delete(key)) {
        // Deselected: the preview stays on whatever was last shown.
        setMarked(next)
        return
      }
      setMarked(next.set(key, entry))
    } else {
      anchorRef.current = key
      setMarked(new Map([[key, entry]]))
    }
    selectedRef.current = entry
    setSelected(entry)
    onEntrySelected({ entry, dir: entry.dir ?? path })
    // A directory previews the same way a file does -- its raw bytes are
    // its own entry table (§9: "as if it were a plain file").
    previewFile(entry)
  }

  // A synthesized `.`/`..` row (below) has no listing of its own to draw an
  // `FsEntry` from directly -- `real` (found by the parent/grandparent
  // lookups above, `undefined` at a volume-root boundary) supplies its
  // actual dates/attributes/size when available, keeping only `name` fixed
  // to `.`/`..` rather than the real entry's own on-disk name. Falls back
  // to neutral/absent values, matching the "—" placeholders these rows show
  // when `real` can't be found (root boundary, or `read_dir`'s curated view
  // not returning some other reason).
  function rowKey(entry: FsEntry) {
    return `${entry.name}:${entry.address}`
  }

  function virtualDotEntry(name: '.' | '..', real: FsEntry | undefined): FsEntry {
    return {
      name,
      isDir: true,
      logicalSize: real?.logicalSize ?? 0,
      physicalSize: real?.physicalSize ?? 0,
      created: real?.created ?? null,
      modified: real?.modified ?? null,
      accessed: real?.accessed ?? null,
      timeBasis: real?.timeBasis ?? null,
      attributes: real?.attributes ?? [],
      nodeId: real?.nodeId ?? 0,
      clustersUsed: real?.clustersUsed ?? 0,
      deleted: real?.deleted ?? false,
      recoveryStatus: real?.recoveryStatus ?? null,
      virtualFile: false,
      // A real address, when found, makes the eventual `previewFile` open
      // this exact on-disk record instead of falling back to a plain path
      // lookup (see its own doc comment) -- more precise, same mechanism.
      address: real?.address ?? '',
      // `.`/`..` designate directories, which never hold children.
      children: null,
      // Directories never get a file type either.
      fileType: null,
      hash1: null,
      hash2: null,
      hashSets: [],
      hashCategories: [],
    }
  }

  // One synthesized `.`/`..` row. Rendered like any real row -- same
  // selection, same metadata columns, same tag/note lookup (a resolved
  // real address means tagging the directory itself shows up here too,
  // rather than this row silently disagreeing with the directory's own row
  // elsewhere) -- and told apart only by its light gray background.
  function dotRow(name: '.' | '..', real: FsEntry | undefined, onOpen?: () => void) {
    const entry = virtualDotEntry(name, real)
    return (
      <tr
        className={
          'directory-browser-row directory-browser-row--virtual' +
          (marked.has(rowKey(entry)) ? ' directory-browser-row--selected' : '')
        }
        onClick={() => select(entry)}
        onDoubleClick={onOpen}
      >
        {cells(
          entry,
          <>
            <FsIcon kind="folder" /> {name}
          </>,
        )}
      </tr>
    )
  }

  function activate(entry: FsEntry) {
    if (!entry.isDir) {
      // A file with children (a resource fork, an archive's entries) is
      // entered like a folder -- a single click has already previewed it.
      if (entry.children) onNavigate(pathOf(entry))
      else previewFile(entry)
      return
    }
    // `.` is already where we are; navigating through `..` has to land on
    // the canonical parent path -- not `${path}/..` piling up on every
    // use, which would also desync the Sources tree's own-position
    // highlight (§9: "actualiser la position dans l'arborescence").
    if (entry.name === '.') return
    if (entry.name === '..') {
      if (!isBranchRoot(path)) onNavigate(parentFsPath(path))
      return
    }
    onNavigate(pathOf(entry))
  }

  // Resolves (creating on first use) the file-table row behind a tag/note
  // action -- keyed on the entry's address, which for "."/".." is the
  // directory it designates: tagging "." marks the current directory itself
  // and tagging ".." its parent, under their own path and name.
  function resolveEntry(entry: FsEntry): Promise<number> {
    const filePath = pathOf(entry)
    return resolveFileRef(sourceRowId, {
      address: entry.address,
      name: filePath.split('/').filter(Boolean).pop() ?? '/',
      path: filePath,
      isDir: entry.isDir,
      deleted: entry.deleted,
      virtualFile: entry.virtualFile,
      nodeId: entry.nodeId,
      logicalSize: entry.logicalSize,
      created: entry.created,
      modified: entry.modified,
      accessed: entry.accessed,
    })
  }

  // A treatment on the selected entries: its usual window, without the
  // choice of sources.
  function openTreatment(kind: TreatmentKind, entries: FsEntry[]) {
    useAppStore.getState().setTreatmentDialog(kind, {
      sourceId,
      addresses: entries.map((e) => e.address),
    })
  }

  // The marked entries in the order they are shown (the selection's own order is
  // the order they were clicked in), without the `.`/`..` rows.
  function markedInDisplayOrder(): FsEntry[] {
    return (rows ?? []).filter(
      (r) => r.name !== '.' && r.name !== '..' && marked.has(rowKey(r)),
    )
  }

  // "Exporter la liste…": the columns it can hold (Hash 2 only when configured), the
  // ones it starts with (those the browser shows, and the description an icon
  // gives there), and one cell in the notation the export chose.
  const exportAvailable = EXPORT_COLUMN_IDS.filter((id) => id !== 'hash2' || hash2Algorithm)
  const exportDefaults: string[] = [
    'name',
    'description',
    ...columns.map((c) => c.id).filter((id) => id !== 'name' && id !== 'notes'),
  ]
  const exportBasis = useQuery(filesystemInfoQuery(sourceId)).data?.timeBasis ?? null

  function exportLabel(columnId: string): string {
    const id = columnId as ExportColumnId
    switch (id) {
      case 'fullPath':
      case 'description':
      case 'physicalSize':
      case 'originalName':
      case 'address':
        return t(`exportList.col.${id}`)
      default:
        return headerLabel(id)
    }
  }

  function exportCell(entry: FsEntry, id: ExportColumnId, n: ExportSettings): string {
    switch (id) {
      case 'originalName':
        return entry.originalName ?? ''
      case 'fullPath':
        return pathOf(entry)
      case 'description': {
        const kind = entry.virtualFile
          ? t('exportList.desc.virtual')
          : entry.isDir
            ? t('exportList.desc.dir')
            : t('exportList.desc.file')
        const state = [
          entry.deleted ? t('filesystemBrowser.deleted') : '',
          entry.recoveryStatus ? t(`filesystemBrowser.recoveryStatus.${entry.recoveryStatus}`) : '',
        ].filter(Boolean)
        return state.length > 0 ? `${kind}, ${state.join(', ')}` : kind
      }
      case 'size':
        return entry.isDir ? '' : n.sizes === 'bytes' ? String(entry.logicalSize) : formatBytes(entry.logicalSize)
      case 'physicalSize':
        return entry.isDir ? '' : n.sizes === 'bytes' ? String(entry.physicalSize) : formatBytes(entry.physicalSize)
      case 'created':
      case 'modified':
      case 'accessed':
        return n.dates === 'iso'
          ? isoDate(entry[id], entry.timeBasis ?? exportBasis)
          : entry[id]
            ? fsDate.text(entry[id], entry.timeBasis)
            : ''
      case 'notes':
        return String(marksFor(entry)?.noteCount ?? 0)
      case 'address':
        return entry.address
      default: {
        const v = cellValue(entry, id)
        return v == null ? '' : Array.isArray(v) ? v.join(', ') : String(v)
      }
    }
  }

  const pathDepth = (p: string) => p.split('/').filter(Boolean).length
  function exportSourceFor(entries: FsEntry[], n: ExportSettings) {
    const columnIds = n.columns as ExportColumnId[]
    return {
      layout: buildLayout({ columns: n.columns, label: exportLabel, title: path }),
      rows: memoryRows(
        entries,
        (entry, c) => exportCell(entry, columnIds[c], n),
        columnIds.length,
        (entry) => (n.indent && entry.dir ? Math.max(0, pathDepth(entry.dir) - pathDepth(path)) : 0),
      ),
    }
  }

  // Ctrl/Cmd+C: the selected entries into the clipboard with the export's own
  // settings (as X-Ways does), unless some text is selected (then it is copied).
  async function copySelectionAsList() {
    const entries = markedInDisplayOrder()
    const settings = loadExportSettings(EXPORT_KEY, exportAvailable, exportDefaults)
    if (entries.length === 0 || settings.columns.length === 0) return
    if (entries.length > CLIPBOARD_MAX_ROWS) {
      onError(t('exportList.tooLongToCopy', { max: CLIPBOARD_MAX_ROWS.toLocaleString(i18n.language) }))
      return
    }
    try {
      const { layout, rows } = exportSourceFor(entries, {
        ...settings,
        indent: settings.indent && isRecursive,
      })
      // Held rows, built at once: the write stays in the key press's turn.
      const all = await readAll(rows, settings.format)
      if (!all) {
        onError(t('exportList.tooBigToCopy'))
        return
      }
      await writeClipboard(
        clipboardContent(settings.format, { ...layout, ...all }, settings.header),
        copyListToClipboard,
      )
    } catch (e) {
      onError(String(e))
    }
  }

  // Right-clicking inside the selection acts on all of it; outside, on that
  // entry alone.
  function openContextMenu(e: React.MouseEvent, entry: FsEntry) {
    e.preventDefault()
    const inSelection = marked.has(rowKey(entry))
    if (!inSelection) select(entry)
    setContextMenu({
      x: e.clientX,
      y: e.clientY,
      entries: inSelection ? [...marked.values()] : [entry],
    })
  }

  // An entry's icon: a folder, a virtual file, or its type's.
  function entryIcon(entry: FsEntry): ReactNode {
    return entry.isDir ? (
      <FsIcon kind="folder" deleted={entry.deleted} />
    ) : entry.virtualFile ? (
      <FsIcon kind="virtual" />
    ) : (
      <FsIcon {...fileIcon(entry.children, entry.fileType?.category ?? null)} />
    )
  }

  async function showInTimeline(entries: FsEntry[]) {
    try {
      useTimelineStore.getState().setTarget({
        family: 'file',
        ids: await Promise.all(entries.map(resolveEntry)),
        name:
          entries.length === 1
            ? entries[0].name
            : t('filesystemBrowser.selectedCount', { count: entries.length }),
        sourceIds: [sourceRowId],
      })
    } catch (e) {
      onError(String(e))
    }
  }

  async function openTagOrNotes(entries: FsEntry[], kind: 'tag' | 'notes') {
    try {
      const ids = await Promise.all(entries.map(resolveEntry))
      if (kind === 'notes') {
        setNotesTarget({ target: { kind: 'file', id: ids[0] }, name: entries[0].name })
      } else if (entries.length === 1) {
        setTagTarget({ target: { kind: 'file', id: ids[0] }, name: entries[0].name })
      } else {
        setTagTarget({
          target: { kind: 'files', ids },
          name: t('filesystemBrowser.selectedCount', { count: entries.length }),
        })
      }
    } catch (e) {
      onError(String(e))
    }
  }

  return (
    <div className="filesystem-browser" ref={rootRef}>
      <div className="fs-browser-bar">
        <nav className="fs-breadcrumb" aria-label={t('filesystemBrowser.breadcrumb')}>
          {/* `[orphans]`/`[carving]` start a breadcrumb of their own. */}
          {!isBranchRoot('/' + (segments[0] ?? '')) && (
            <button type="button" onClick={() => onNavigate('/')}>
              {t('filesystemBrowser.root')}
            </button>
          )}
          {segments.map((seg, i) => (
            <button
              key={i}
              type="button"
              onClick={() => onNavigate('/' + segments.slice(0, i + 1).join('/'))}
            >
              {isFileSegment(i) && (
                <>
                  <FsIcon kind="file" />{' '}
                </>
              )}
              {seg}
            </button>
          ))}
        </nav>
        <button
          type="button"
          className={
            'fs-recursive-toggle fs-recursive-toggle--icon' +
            (isRecursive ? ' fs-recursive-toggle--on' : '')
          }
          aria-pressed={isRecursive}
          aria-label={t('filesystemBrowser.recursive')}
          disabled={!canRecurse}
          title={t(
            canRecurse ? 'filesystemBrowser.recursiveHint' : 'filesystemBrowser.recursiveNoCase',
          )}
          onClick={() => setRecursive((r) => !r)}
        >
          <RecursiveIcon />
        </button>
        <button
          type="button"
          className={
            'fs-recursive-toggle fs-recursive-toggle--icon' +
            (isRecursive && noEmbedded ? ' fs-recursive-toggle--on' : '')
          }
          aria-pressed={isRecursive && noEmbedded}
          aria-label={t('filesystemBrowser.noEmbedded')}
          disabled={!isRecursive}
          title={t(
            isRecursive ? 'filesystemBrowser.noEmbeddedHint' : 'filesystemBrowser.noEmbeddedOff',
          )}
          onClick={() => setNoEmbedded((v) => !v)}
        >
          <NoEmbeddedIcon />
        </button>
        <button
          type="button"
          className={
            'fs-recursive-toggle fs-recursive-toggle--icon' +
            (isRecursive && filesOnly ? ' fs-recursive-toggle--on' : '')
          }
          aria-pressed={isRecursive && filesOnly}
          aria-label={t('filesystemBrowser.filesOnly')}
          disabled={!isRecursive}
          title={t(
            isRecursive ? 'filesystemBrowser.filesOnlyHint' : 'filesystemBrowser.filesOnlyOff',
          )}
          onClick={() => setFilesOnly((v) => !v)}
        >
          <FilesOnlyIcon />
        </button>
        <span className="fs-toolbar-sep" aria-hidden="true" />
        <span className="fs-view-toggle" role="group" aria-label={t('filesystemBrowser.view')}>
          {(['table', 'thumbnails'] as const).map((v) => (
            <button
              key={v}
              type="button"
              className={
                'fs-recursive-toggle fs-recursive-toggle--icon' +
                (view === v ? ' fs-recursive-toggle--on' : '')
              }
              aria-pressed={view === v}
              aria-label={t(v === 'table' ? 'filesystemBrowser.viewTable' : 'filesystemBrowser.viewThumbnails')}
              title={t(v === 'table' ? 'filesystemBrowser.viewTableHint' : 'filesystemBrowser.viewThumbnailsHint')}
              onClick={() => setView(v)}
            >
              {v === 'table' ? <TableIcon /> : <ThumbnailsIcon />}
            </button>
          ))}
        </span>
      </div>
      {isRecursive && recursiveQuery.data && !recursiveQuery.data.complete && (
        <div className="fs-filter-bar">{t('filesystemBrowser.recursiveIncomplete')}</div>
      )}
      {isRecursive && recursiveQuery.data?.attributesMissing && (
        <div className="fs-filter-bar">{t('filesystemBrowser.recursiveNoAttributes')}</div>
      )}
      {isRecursive && recursiveQuery.data?.archiveAttributesMissing && (
        <div className="fs-filter-bar">
          {t('filesystemBrowser.recursiveNoArchiveAttributes')}
        </div>
      )}

      <FilterSummary
        count={activeFilters.length}
        shown={Math.max(0, rowCount - dotCount)}
        total={Math.max(0, (data?.length ?? 0) - dotCount)}
        onClear={() => setFilters({})}
      />
      {openFilter && openFilterDef && (
        <FsColumnFilter
          key={openFilter.id}
          kind={openFilterDef.filter}
          filter={filters[openFilter.id]}
          options={filterOptions}
          at={openFilter.at}
          onChange={(f) => setFilters((prev) => ({ ...prev, [openFilter.id]: f ?? undefined }))}
          onClose={() => setOpenFilter(null)}
        />
      )}

      {isLoading ? (
        <div className="partition-table-status">
          {orphansProgress ? (
            <>
              {orphansProgressText(t, orphansProgress)}
              <div className="progress-bar">
                <div
                  className="progress-bar-fill"
                  style={{
                    width: `${orphansProgress.total > 0 ? (orphansProgress.done / orphansProgress.total) * 100 : 0}%`,
                  }}
                />
              </div>
            </>
          ) : (
            t('filesystemBrowser.loading')
          )}
        </div>
      ) : error ? (
        <div className="partition-table-status partition-table-status--error">
          {t('common.error', { detail: String(error) })}
        </div>
      ) : view === 'thumbnails' ? (
        <>
          <div className="fs-thumb-bar">
            <label>
              {t('filesystemBrowser.thumbSort')}
              <select
                value={sort?.id ?? ''}
                onChange={(e) =>
                  setSort(e.target.value ? { id: e.target.value as ColumnId, desc: sort?.desc ?? false } : null)
                }
              >
                <option value="">—</option>
                {columns.map(({ id }) => (
                  <option key={id} value={id}>
                    {headerLabel(id)}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="fs-col-filter"
              disabled={!sort}
              title={t('fsFilter.sortHint')}
              onClick={() => sort && setSort({ ...sort, desc: !sort.desc })}
            >
              {sort?.desc ? '▼' : '▲'}
            </button>
            <label className="fs-thumb-size" title={t('filesystemBrowser.thumbSizeHint')}>
              {t('filesystemBrowser.thumbSize')}
              <input
                type="range"
                min={PIC_MIN}
                max={PIC_MAX}
                step={8}
                value={pic}
                onChange={(e) => setPic(Number(e.target.value))}
              />
            </label>
            <span className="fs-thumb-filters">
              {t('filesystemBrowser.thumbFilter')}
              {columns.map(({ id }) => {
                const filtered = filters[id] != null && isActive(filters[id])
                return (
                  <button
                    key={id}
                    type="button"
                    className={'fs-col-filter' + (filtered ? ' fs-col-filter--active' : '')}
                    title={filtered && filters[id]?.not ? t('fsFilter.inverted') : t('fsFilter.open')}
                    onClick={(e) => toggleFilterAt(e.currentTarget, id)}
                  >
                    {headerLabel(id)} {filtered && filters[id]?.not ? '¬▾' : '▾'}
                  </button>
                )
              })}
            </span>
          </div>
          <FsThumbnailGrid
            key={sourceId}
            sourceId={sourceId}
            sourceRowId={sourceRowId}
            pic={pic}
            entries={thumbEntries}
            pathOf={pathOf}
            keyOf={rowKey}
            marked={marked}
            selected={selected}
            onSelect={select}
            onActivate={activate}
            onContextMenu={openContextMenu}
            onSelectAll={() => setMarked(new Map(thumbEntries.map((e) => [rowKey(e), e])))}
            icon={entryIcon}
          />
        </>
      ) : (
        <div
          ref={scrollRef}
          className="partition-table-scroll fs-browser-scroll"
          onScroll={virtual ? (e) => setScrollTop(e.currentTarget.scrollTop) : undefined}
          // Focusable so Cmd/Ctrl+A works once a row has been clicked
          // (a click on a row focuses this nearest focusable ancestor).
          tabIndex={0}
          onKeyDown={(e) => {
            // Arrows / Page Up / Page Down / Home / End move the selection
            // (Shift extends it, like a Shift-click).
            const current = selected ? (rows?.findIndex((r) => rowKey(r) === rowKey(selected)) ?? -1) : -1
            const target = rowNavigationTarget(e, current, rows?.length ?? 0)
            if (target != null && rows) {
              scrollToSelectionRef.current = true
              select(rows[target], e.shiftKey ? 'range' : 'replace')
              return
            }
            // Enter opens the selected entry, as a double click does.
            if (e.key === 'Enter' && selected && (e.target as HTMLElement).tagName !== 'BUTTON') {
              e.preventDefault()
              activate(selected)
              return
            }
            if (
              e.key.toLowerCase() === 'c' &&
              isToggleClick(e) &&
              marked.size > 0 &&
              !window.getSelection()?.toString()
            ) {
              e.preventDefault()
              void copySelectionAsList()
              return
            }
            if (e.key.toLowerCase() === 'a' && isToggleClick(e) && rows) {
              e.preventDefault()
              setMarked(new Map(rows.map((entry) => [rowKey(entry), entry])))
            }
          }}
        >
          <table
            ref={tableRef}
            className="fs-browser-table"
            style={{ width: columns.reduce((sum, c) => sum + widthOf(c.id), 0) }}
          >
            <colgroup>
              {columns.map(({ id }) => (
                <col
                  key={id}
                  ref={(el) => {
                    if (el) colRefs.current.set(id, el)
                    else colRefs.current.delete(id)
                  }}
                  style={{ width: widthOf(id) }}
                />
              ))}
            </colgroup>
            <thead>
              <tr>
                {columns.map(({ id }) => {
                  const filtered = filters[id] != null && isActive(filters[id])
                  return (
                    <th
                      key={id}
                      className={
                        filtered
                          ? 'fs-col--filtered' + (filters[id]?.not ? ' fs-col--not' : '')
                          : undefined
                      }
                      aria-sort={
                        sort?.id === id ? (sort.desc ? 'descending' : 'ascending') : undefined
                      }
                    >
                      <button
                        type="button"
                        className="fs-col-sort"
                        title={t('fsFilter.sortHint')}
                        onClick={() => cycleSort(id)}
                      >
                        {headerLabel(id)}
                        {sort?.id === id && <span aria-hidden="true">{sort.desc ? ' ▼' : ' ▲'}</span>}
                      </button>
                      <button
                        type="button"
                        className={'fs-col-filter' + (filtered ? ' fs-col-filter--active' : '')}
                        title={
                          filtered && filters[id]?.not ? t('fsFilter.inverted') : t('fsFilter.open')
                        }
                        aria-label={t('fsFilter.open')}
                        onClick={(e) => toggleFilterAt(e.currentTarget, id)}
                      >
                        {filtered && filters[id]?.not ? '¬▾' : '▾'}
                      </button>
                      <span
                        className="fs-col-resize"
                        onPointerDown={(e) => startResize(e, id)}
                        onClick={(e) => e.stopPropagation()}
                      />
                    </th>
                  )
                })}
              </tr>
            </thead>
            <tbody>
              {/* `.`/`..` synthesized purely for display (§9) when this
                  filesystem doesn't record them on disk (exFAT, NTFS,
                  HFS+, APFS -- unlike FAT/ext, which already return real
                  ones here, skipped below to avoid a duplicate row). A
                  light gray row background (`--virtual`, no separate
                  "virtuel" badge -- the background alone marks it as not a
                  real on-disk entry), but otherwise a normal row: single
                  click selects it (via `virtualDotEntry`, `select`) just
                  like any real entry, and `..` also navigates on double
                  click (the same `parentFsPath` fallback a real `..` row's
                  own double click already uses in `activate` above; `.`
                  doesn't, matching `activate`'s no-op for a real `.` too).
                  `.` (the directory's own self-reference) still applies at
                  the volume root -- the root is a real directory too -- but
                  `..` is root-only excluded: it has no parent *within this
                  volume* to navigate to. */}
              {!isRecursive &&
                data &&
                !data.some((e) => e.name === '.') &&
                dotRow('.', realSelfEntry)}
              {!isRecursive &&
                path !== '/' &&
                !isBranchRoot(path) &&
                data &&
                !data.some((e) => e.name === '..') &&
                dotRow('..', realParentEntry, () => onNavigate(parentFsPath(path)))}
              {first > 0 && <SpacerRow height={first * rowH} columns={columnCount} />}
              {(rows ?? []).slice(first, last).map((entry) => {
                const isSelected = marked.has(rowKey(entry))
                const isPrimary = selected?.name === entry.name && selected?.address === entry.address
                return (
                  <tr
                    key={`${entry.name}:${entry.address}`}
                    ref={isPrimary ? selectedRowRef : undefined}
                    className={
                      'directory-browser-row' + (isSelected ? ' directory-browser-row--selected' : '')
                    }
                    // Shift-click extends the row selection, never a text one.
                    onMouseDown={(e) => {
                      if (e.shiftKey) e.preventDefault()
                    }}
                    onClick={(e) =>
                      select(entry, e.shiftKey ? 'range' : isToggleClick(e) ? 'toggle' : 'replace')
                    }
                    onDoubleClick={() => activate(entry)}
                    onContextMenu={(e) => openContextMenu(e, entry)}
                  >
                    {cells(
                      entry,
                      <>
                      {entry.children ? (
                        <button
                          type="button"
                          className="fs-children-toggle"
                          title={childrenTitle(t, entry.children)}
                          aria-label={t('filesystemBrowser.enterChildren', {
                            count: entry.children.count ?? 0,
                            context: entry.children.count == null ? 'unknown' : undefined,
                          })}
                          onClick={(e) => {
                            e.stopPropagation()
                            onNavigate(pathOf(entry))
                          }}
                          onDoubleClick={(e) => e.stopPropagation()}
                        >
                          ▸
                        </button>
                      ) : (
                        <span className="fs-children-toggle fs-children-toggle--none" />
                      )}
                      {entry.isDir ? (
                        <FsIcon kind="folder" deleted={entry.deleted} />
                      ) : entry.virtualFile ? (
                        <FsIcon kind="virtual" />
                      ) : (
                        <FsIcon {...fileIcon(entry.children, entry.fileType?.category ?? null)} />
                      )}{' '}
                      {entry.name}
                      {entry.originalName && (
                        <span className="fs-original-name" title={entry.originalName}>
                          {' '}
                          [{entry.originalName}]
                        </span>
                      )}
                      {entry.children && (
                        <span
                          className="fs-children-count"
                          title={childrenTitle(t, entry.children)}
                        >
                          {' '}
                          {childrenCount(entry.children)}
                        </span>
                      )}
                      {entry.deleted && (
                        <span className="fs-deleted-badge">{t('filesystemBrowser.deleted')}</span>
                      )}
                      {entry.recoveryStatus && (
                        <span
                          className={
                            'fs-recovery-badge fs-recovery-badge--' + entry.recoveryStatus
                          }
                        >
                          {t(`filesystemBrowser.recoveryStatus.${entry.recoveryStatus}`)}
                        </span>
                      )}
                      </>,
                    )}
                  </tr>
                )
              })}
              {last < rowCount && <SpacerRow height={(rowCount - last) * rowH} columns={columnCount} />}
              {data && data.length === 0 && (
                <tr>
                  <td colSpan={columnCount} className="partition-table-status">
                    {t('filesystemBrowser.emptyDir')}
                  </td>
                </tr>
              )}
              {data && data.length > 0 && rows?.length === dotCount && activeFilters.length > 0 && (
                <tr>
                  <td colSpan={columnCount} className="partition-table-status">
                    {t('fsFilter.noMatch')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          onClose={() => setContextMenu(null)}
          items={[
            {
              label:
                contextMenu.entries.length > 1
                  ? t('filesystemBrowser.tagEntries', { count: contextMenu.entries.length })
                  : t('filesystemBrowser.tagEntry'),
              onSelect: () => void openTagOrNotes(contextMenu.entries, 'tag'),
            },
            ...(sourceRowId > 0
              ? [{ label: t('timeline.show'), onSelect: () => void showInTimeline(contextMenu.entries) }]
              : []),
            {
              label: t('filesystemBrowser.exportList'),
              onSelect: () => {
                const inOrder = markedInDisplayOrder()
                const clicked = contextMenu.entries.filter((e) => e.name !== '.' && e.name !== '..')
                setExportEntries(inOrder.length > 0 && clicked.length > 1 ? inOrder : clicked)
              },
            },
            // Notes are a per-file thread: single selection only.
            ...(contextMenu.entries.length === 1
              ? [
                  {
                    label: t('filesystemBrowser.noteEntry'),
                    onSelect: () => void openTagOrNotes(contextMenu.entries, 'notes'),
                  },
                ]
              : []),
            // Treatments on the selection (a folder: every file below it),
            // from the case's file table -- a source of the case only.
            ...(sourceRowId > 0
              ? (
                  [
                    // Grouped as in the "Traitements" menu.
                    ['typeId', 'treatTypeId', true],
                    ['archives', 'treatArchives', false],
                    ['embedded', 'treatEmbedded', false],
                    ['thumbnails', 'treatThumbnails', false],
                    ['hashing', 'treatHashing', true],
                    ['hashCompare', 'treatHashCompare', false],
                    ['perceptual', 'treatPerceptual', false],
                    ['perceptualCompare', 'treatPerceptualCompare', false],
                    ['indexing', 'treatIndexing', true],
                    ['textSearch', 'treatTextSearch', false],
                    ['extraction', 'extract', true],
                  ] as const
                ).map(([kind, key, separator]) => ({
                  label: t(`filesystemBrowser.${key}`),
                  separator,
                  onSelect: () => openTreatment(kind, contextMenu.entries),
                }))
              : []),
            // A file of this volume as a source of its own: a virtual machine's disk, a
            // memory dump, an archive, a file nothing recognises.
            ...(sourceRowId > 0 && contextMenu.entries.length === 1 && !contextMenu.entries[0].isDir
              ? [
                  {
                    label: t('filesystemBrowser.addAsSource'),
                    separator: true,
                    onSelect: () =>
                      setAddAsSource({
                        address: contextMenu.entries[0].address,
                        path: pathOf(contextMenu.entries[0]),
                      }),
                  },
                ]
              : []),
            ...(sourceRowId > 0
              ? [
                  {
                    label: t('filesystemBrowser.addToHashDb'),
                    separator: true,
                    onSelect: () =>
                      setHashDbTarget({
                        addresses: contextMenu.entries.map((e) => e.address),
                        perceptual: false,
                      }),
                  },
                  {
                    label: t('filesystemBrowser.addToPerceptualDb'),
                    onSelect: () =>
                      setHashDbTarget({
                        addresses: contextMenu.entries.map((e) => e.address),
                        perceptual: true,
                      }),
                  },
                ]
              : []),
          ]}
        />
      )}
      {exportEntries && (
        <ExportListModal
          count={exportEntries.length}
          available={exportAvailable}
          label={exportLabel}
          source={(n) => exportSourceFor(exportEntries, n)}
          storageKey={EXPORT_KEY}
          initial={loadExportSettings(EXPORT_KEY, exportAvailable, exportDefaults)}
          notation={{ dates: true, sizes: true }}
          canIndent={isRecursive}
          onClose={() => setExportEntries(null)}
          onError={onError}
        />
      )}
      {addAsSource && (
        <AddFileAsSourceModal
          volumeSourceId={sourceId}
          address={addAsSource.address}
          path={addAsSource.path}
          onClose={() => setAddAsSource(null)}
          onError={onError}
        />
      )}
      {hashDbTarget && (
        <AddToHashDbModal
          sourceId={sourceId}
          addresses={hashDbTarget.addresses}
          perceptual={hashDbTarget.perceptual}
          onClose={() => setHashDbTarget(null)}
        />
      )}
      {tagTarget && (
        <TagPickerModal
          target={tagTarget.target}
          targetName={tagTarget.name}
          onClose={() => setTagTarget(null)}
        />
      )}
      {notesTarget && (
        <SourceNotesModal
          target={notesTarget.target}
          targetName={notesTarget.name}
          onClose={() => setNotesTarget(null)}
        />
      )}
    </div>
  )
}
