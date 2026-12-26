import { useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  findWindowsArtifactPosition,
  getWindowsArtifactCatalog,
  listMatchingArtifactIds,
  getWindowsArtifactValues,
  queryWindowsArtifacts,
} from '../../api/tauri'
import { useTimelineStore } from '../../store/useTimelineStore'
import { useAppStore } from '../../store/useAppStore'
import type {
  WindowsArtifactColumn,
  WindowsArtifactQuery,
  WindowsArtifactRow,
} from '../../types/bindings'
import { findNodeByCaseRowId, nodeDisplayName, backupRowIds } from '../../utils/addedSources'
import { isActive, type ColumnFilter, type FilterKind } from '../../utils/fsColumns'
import { OWN_WORDS, artifactText, deviceDate, wordsSaying } from '../../utils/artifactCells'
import {
  buildLayout,
  formerColumnId,
  isoDate,
  loadExportSettings,
  type ExportSettings,
} from '../../utils/exportList'
import * as indexSel from '../../utils/indexSelection'
import { ExportListModal } from './ExportListModal'
import { ContextMenu } from './ContextMenu'
import { useClock } from './useClock'
import { FsColumnFilter, type FilterOption } from './FsColumnFilter'
import { TagChips } from './TagChips'
import { TAGS_COLUMN, splitTagFilter, tagFilterOptions } from '../../utils/tagFilter'
import { TagPickerModal } from './TagPickerModal'
import { FilterSummary } from './FilterSummary'
import { Told } from '../../utils/told'

interface WindowsArtifactsTableProps {
  // A catalogue id (`prefetch`, `jump_lists`...).
  artifactId: string
  // Only this browser's rows (`web_browser`): a browser's sub-node of the tree.
  browser?: string
  // Only this source's rows: a phone backup's node of the tree.
  sourceId?: number
  // The row driving the detail view below the table.
  selectedId: number | null
  onSelect: (row: WindowsArtifactRow | null) => void
  // Enter on the selected row: shows its origin file in the file browser.
  onOpen: (row: WindowsArtifactRow) => void
}

// Rows asked of the case at a time, and the row height the window maths use
// (as the mail list's): an event log can hold millions of rows, only those in
// view (and a few around) are asked for and drawn.
const PAGE = 200
const ROW_H = 26 // = `--row-h` (index.css): rows are exactly this tall
const OVERSCAN = 20
// ponytail: a native scrollbar, so rows are listed up to a million (browsers cap
// an element's height near 33 M px; 26 px a row); a custom scrollbar (as the hex
// viewer's) beyond. The count says when the list stops short: filter or sort.
const MAX_LISTED = 1_000_000
// The search box is sent this long after the last key.
const SEARCH_DELAY_MS = 300
// A text column with this many distinct values or fewer is filtered by
// picking values (channel, level, user...) rather than by typing.
const SET_MAX = 25

// Column widths set by hand, remembered per artefact (a display preference:
// localStorage, defaults when unavailable).
const WIDTHS_KEY = 'windowsArtifacts.columnWidths'
const MIN_COLUMN_WIDTH = 40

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

const DEFAULT_WIDTH = { text: 170, date: 190, number: 100, list: 240 }
const WIDE: Record<string, number> = { origin: 280, 'row.origin': 280, clock_shift: 200, clock_correction: 200, how_set: 210 }

// One column of the table: a catalogue column or one of the provenance ones.
interface Column {
  id: string
  label: string
  kind: 'text' | 'date' | 'number' | 'list'
  // The date's basis flag, shown in the cell.
  col?: WindowsArtifactColumn
  // The cell as shown.
  text: (r: WindowsArtifactRow) => string
  // Not a column of the artefact's data: it filters (the tags to keep) but
  // does not sort (the tags on the row).
  plain?: boolean
}

const writtenBy = (r: WindowsArtifactRow, c: Column) => (c.col ? deviceDate(r.data, c.col) : null)

// One "Windows" artefact of the Artefacts tab: its rows over the case, each
// artefact with the columns of its own (the catalogue's), plus where every
// row came from. Every column sorts (header click) and filters (the ▾
// button) with the file browser's own model (`utils/fsColumns.ts`: text with
// contains / starts with / exact, numbers, date ranges, value lists, each
// invertible with NOT), the filters of all columns combined -- applied by
// the case (`case::artifact_query`, the same rules ported), which sends one
// page at a time -- the pages in view, as the file browser's window and the
// mail list's: an event log's millions of rows never cross the IPC.
export function WindowsArtifactsTable({
  artifactId,
  browser,
  sourceId,
  selectedId,
  onSelect,
  onOpen,
}: WindowsArtifactsTableProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const clock = useClock()
  const addedSources = useAppStore((s) => s.addedSources)
  const backups = useMemo(() => backupRowIds(addedSources), [addedSources])
  const { data: catalog } = useQuery({
    queryKey: ['windowsArtifactCatalog'],
    queryFn: getWindowsArtifactCatalog,
    staleTime: Infinity,
  })
  const [search, setSearch] = useState('')
  const [sentSearch, setSentSearch] = useState('')
  useEffect(() => {
    const timer = window.setTimeout(() => setSentSearch(search), SEARCH_DELAY_MS)
    return () => window.clearTimeout(timer)
  }, [search])
  const [sort, setSort] = useState<{ id: string; desc: boolean } | null>(null)
  const [filters, setFilters] = useState<Record<string, ColumnFilter | undefined>>({})
  const [openFilter, setOpenFilter] = useState<{ id: string; at: { left: number; top: number } } | null>(null)
  const allTags = useAppStore((s) => s.allTags)
  // "Étiqueter…" from a row's context menu.
  const [menu, setMenu] = useState<{
    x: number
    y: number
    row: WindowsArtifactRow
    // What the menu acts on: the selection the click was in, else that row alone.
    rows: indexSel.Ranges
  } | null>(null)
  const [tagging, setTagging] = useState<WindowsArtifactRow | null>(null)
  // "Exporter les lignes du filtre…": the query, the positions of the rows and the
  // state the list had when asked for (it is read a page at a time from the case,
  // whatever the table shows then).
  const [exporting, setExporting] = useState<{
    query: WindowsArtifactQuery
    ranges: indexSel.Ranges
    state: string
  } | null>(null)
  // The rows selected (Cmd/Ctrl-click toggles one, Shift-click extends from the anchor,
  // Cmd/Ctrl+A takes every row), by position in the list as it is ordered now: emptied
  // by a new query. The detail view follows the row last clicked (`selectedId`).
  const [sel, setSel] = useState<indexSel.Ranges>(indexSel.NONE)
  const anchor = useRef<number | null>(null)
  // "Étiqueter les lignes du filtre…": the rows the filters keep, tagged at once.
  const [taggingMany, setTaggingMany] = useState<number[] | null>(null)
  const [bulkError, setBulkError] = useState<string | null>(null)
  // Sent here by the list of what a tag marks: the row to land on.
  const pending = useAppStore((s) => s.pendingArtifactSelection)
  const setPending = useAppStore((s) => s.setPendingArtifactSelection)
  const wanted = pending?.artifactId === artifactId ? pending.id : null
  const [widths, setWidths] = useState<Record<string, number>>(loadWidths)

  const query: WindowsArtifactQuery = useMemo(() => {
    const { columns, tags } = splitTagFilter(filters, allTags)
    return {
      filters: browser
        ? [{ column: 'web_browser', kind: 'text' as const, text: browser, mode: 'exact' as const }, ...columns]
        : columns,
      search: sentSearch,
      words: OWN_WORDS[artifactId] ? wordsSaying(sentSearch, t) : [],
      sort: sort ? { column: sort.id, desc: sort.desc } : null,
      tags,
      source: sourceId ?? null,
      // A browser's node of the case: the phone backups' rows are under each
      // backup's own node, not here.
      excludeSources: browser !== undefined && sourceId === undefined ? backups : [],
    }
  }, [filters, sentSearch, sort, allTags, browser, sourceId, backups, artifactId, t])
  const [scrollTop, setScrollTop] = useState(0)
  const [viewH, setViewH] = useState(400)
  // The rows' real pitch, measured: a row is a little taller than `ROW_H` once
  // padding and borders count, and the gap grows with the index.
  const [rowH, setRowH] = useState(ROW_H)
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const queryKey = JSON.stringify(query)

  const first = Math.max(0, Math.floor(scrollTop / rowH) - OVERSCAN)
  const last = first + Math.ceil(viewH / rowH) + 2 * OVERSCAN
  const wantedPages: number[] = []
  for (let p = Math.floor(first / PAGE); p <= Math.floor(last / PAGE); p++) wantedPages.push(p)
  const pages = useQueries({
    queries: wantedPages.map((p) => ({
      queryKey: ['windowsArtifacts', artifactId, query, p],
      queryFn: () => queryWindowsArtifacts(artifactId, query, p * PAGE, PAGE),
      refetchOnMount: 'always' as const,
      // Pages scrolled past are dropped soon: a long log read to its end
      // would otherwise keep every row in memory.
      gcTime: 30_000,
    })),
  })
  const byPage = new Map<number, WindowsArtifactRow[]>()
  let answered: { matched: number; total: number; state: string } | null = null
  pages.forEach((q, i) => {
    if (!q.data) return
    byPage.set(wantedPages[i], q.data.rows)
    answered = q.data
  })
  const error = pages.find((q) => q.error)?.error
  // Changes when a page of rows arrives.
  const loaded = pages.map((q) => q.dataUpdatedAt).join()
  // The last answer, kept while the next one comes (no flash to empty).
  const lastAnswer = useRef({ matched: 0, total: 0, state: '' })
  if (answered) lastAnswer.current = answered
  const { matched, total, state } = lastAnswer.current
  const isLoading = answered == null && pages.some((q) => q.isLoading) && total === 0
  // The rows the scroll area can hold (the count says how many there are).
  const listed = Math.min(matched, MAX_LISTED)
  const rowAt = (i: number): WindowsArtifactRow | undefined =>
    byPage.get(Math.floor(i / PAGE))?.[i % PAGE]
  // The value-list filters: text columns with few distinct values.
  const { data: values } = useQuery({
    queryKey: ['windowsArtifacts', artifactId, 'values'],
    queryFn: () => getWindowsArtifactValues(artifactId, SET_MAX),
  })

  const sourceName = (rowId: number) => {
    const node = findNodeByCaseRowId(addedSources, rowId)
    return node ? nodeDisplayName(node) : String(rowId)
  }

  const columns: Column[] = useMemo(() => {
    const own = (catalog?.find((d) => d.id === artifactId)?.columns ?? []).map(
      (c): Column => ({
        id: c.id,
        label: t(`windowsArtifacts.columns.${c.id}`, c.id),
        kind: c.kind,
        col: c,
        text: (r) => artifactText(artifactId, c, r.data[c.id], t),
      }),
    )
    return [
      ...own,
      { id: 'row.user', label: t('windowsArtifacts.columns.user'), kind: 'text', text: (r) => r.user ?? '' },
      {
        id: 'row.source',
        label: t('windowsArtifacts.details.source'),
        kind: 'text',
        text: (r) => sourceName(r.sourceId),
      },
      {
        id: 'row.origin',
        label: t('windowsArtifacts.columns.originPath'),
        kind: 'text',
        text: (r) => r.originPath ?? '',
      },
      {
        id: 'row.locator',
        label: t('windowsArtifacts.columns.originLocator'),
        kind: 'text',
        text: (r) => r.originLocator ?? '',
      },
      {
        id: TAGS_COLUMN,
        label: t('windowsArtifacts.columns.tags'),
        kind: 'text',
        text: (r) => r.tags.map((x) => x.name).join(', '),
        plain: true,
      },
    ]
    // `sourceName` reads the tree: re-derived with it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [catalog, artifactId, t, addedSources])

  // Per column, the filter it offers: a value list for a text column the
  // case found few values in (with how many rows have each), else by kind.
  const meta = useMemo(() => {
    const out = new Map<string, { kind: FilterKind; options: FilterOption[] }>()
    for (const c of columns) {
      const { col } = c
      const listed = c.kind === 'text' ? values?.[c.id] : undefined
      if (c.id === TAGS_COLUMN) {
        out.set(c.id, { kind: 'set', options: tagFilterOptions(allTags) })
      } else if (listed) {
        out.set(c.id, {
          kind: 'set',
          options: listed.map(([value, count]) => ({
            value,
            label: col ? artifactText(artifactId, col, value, t) : value,
            count,
          })),
        })
      } else {
        out.set(c.id, {
          kind: c.kind === 'date' ? 'date' : c.kind === 'number' ? 'number' : 'text',
          options: [],
        })
      }
    }
    return out
  }, [columns, values, allTags, artifactId, t])

  const filterCount = query.filters.length + (query.tags.length > 0 ? 1 : 0)

  const columnIds = columns.map((c) => c.id)
  const widthOf = (c: Column) =>
    widths[`${artifactId}.${c.id}`] ??
    widths[`${artifactId}.${formerColumnId(c.id, columnIds)}`] ??
    (OWN_WORDS[artifactId] === c.id ? 300 : (WIDE[c.id] ?? DEFAULT_WIDTH[c.kind]))

  // Dragging a heading's right edge: the `<col>` and the table follow the
  // pointer directly (no re-render of every row per move); the width is
  // kept on release -- as in the file browser.
  const colRefs = useRef(new Map<string, HTMLTableColElement>())
  const tableRef = useRef<HTMLTableElement | null>(null)
  function startResize(e: React.PointerEvent, c: Column) {
    e.preventDefault()
    e.stopPropagation()
    const col = colRefs.current.get(c.id)
    const table = tableRef.current
    if (!col || !table) return
    const startX = e.clientX
    const startW = widthOf(c)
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
        const next = { ...prev, [`${artifactId}.${c.id}`]: w }
        saveWidths(next)
        return next
      })
    }
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
  }

  // A new query starts at the top.
  useEffect(() => {
    scrollRef.current?.scrollTo({ top: 0 })
    setScrollTop(0)
  }, [artifactId, queryKey])
  // Positions mean other rows once the list changes -- another query, or rows added or
  // replaced under the same one (a treatment's run): nothing is selected then.
  useEffect(() => {
    setSel(indexSel.NONE)
    anchor.current = null
  }, [artifactId, queryKey, matched, state])
  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const watch = new ResizeObserver(() => setViewH(el.clientHeight))
    watch.observe(el)
    setViewH(el.clientHeight)
    return () => watch.disconnect()
  }, [])
  useEffect(() => {
    // The mean pitch over every drawn row (loading ones too: same height).
    const rows = scrollRef.current?.querySelectorAll('tbody tr.directory-browser-row')
    if (!rows || rows.length < 2) return
    const pitch =
      (rows[rows.length - 1].getBoundingClientRect().top - rows[0].getBoundingClientRect().top) /
      (rows.length - 1)
    if (pitch > 0 && Math.abs(pitch - rowH) > 0.01) setRowH(pitch)
  }, [first, matched, rowH, loaded])

  // Keeps `index` in view and, once its row is loaded, selects it.
  const pendingIndex = useRef<number | null>(null)
  function goTo(index: number) {
    const el = scrollRef.current
    if (!el) return
    const top = Math.min(index, MAX_LISTED - 1) * rowH
    const head = el.querySelector('thead')?.clientHeight ?? 0
    if (top < el.scrollTop) el.scrollTop = top
    else if (top + rowH + head > el.scrollTop + el.clientHeight)
      el.scrollTop = top + rowH + head - el.clientHeight
    const r = rowAt(index)
    if (r) onSelect(r)
    else pendingIndex.current = index
  }
  useEffect(() => {
    if (pendingIndex.current == null) return
    const r = rowAt(pendingIndex.current)
    if (r) {
      pendingIndex.current = null
      onSelect(r)
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [loaded])
  // Landing on a row sent by the list of what a tag marks: its position in
  // the table as first shown (no filter, default order); the window goes
  // there once the whole list is counted, and the row is selected once in.
  const [landing, setLanding] = useState<{ id: number; index: number } | null>(null)
  useEffect(() => {
    if (wanted == null) return
    let cancelled = false
    void findWindowsArtifactPosition(artifactId, wanted).then((position) => {
      if (cancelled) return
      if (position == null) {
        setPending(null)
        return
      }
      setSearch('')
      setSentSearch('')
      setFilters({})
      setSort(null)
      setLanding({ id: wanted, index: position })
    })
    return () => {
      cancelled = true
    }
  }, [wanted, artifactId, setPending])
  // After the effect that sends a new query to the top (declared above).
  useEffect(() => {
    const el = scrollRef.current
    if (!landing || !el || listed <= landing.index) return
    el.scrollTop = Math.min(landing.index, MAX_LISTED - 1) * rowH
    setScrollTop(el.scrollTop)
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [landing, listed, queryKey])
  useEffect(() => {
    if (!landing) return
    for (const rows of byPage.values()) {
      const row = rows.find((r) => r.id === landing.id)
      if (row) {
        onSelect(row)
        setSel(indexSel.single(landing.index))
        anchor.current = landing.index
        setLanding(null)
        setPending(null)
        return
      }
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [landing, loaded])
  const selectedIndex = (() => {
    if (selectedId == null) return -1
    for (const [p, rows] of byPage) {
      const i = rows.findIndex((r) => r.id === selectedId)
      if (i >= 0) return p * PAGE + i
    }
    return -1
  })()

  function onKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    if ((e.target as HTMLElement).tagName === 'INPUT') return
    if (e.key === 'Enter') {
      const picked = selectedIndex >= 0 ? rowAt(selectedIndex) : undefined
      if (picked && (e.target as HTMLElement).tagName !== 'BUTTON') {
        e.preventDefault()
        onOpen(picked)
      }
      return
    }
    if (e.key.toLowerCase() === 'a' && indexSel.isToggleClick(e)) {
      e.preventDefault()
      setSel(indexSel.all(listed))
      return
    }
    const step = Math.max(1, Math.floor((viewH - rowH) / rowH))
    const move: Record<string, number> = {
      ArrowDown: selectedIndex + 1,
      ArrowUp: selectedIndex < 0 ? listed - 1 : selectedIndex - 1,
      PageDown: selectedIndex + step,
      PageUp: selectedIndex - step,
      Home: 0,
      End: listed - 1,
    }
    if (!(e.key in move) || listed === 0 || e.altKey || e.ctrlKey || e.metaKey) return
    e.preventDefault()
    const target = Math.max(0, Math.min(listed - 1, move[e.key]))
    // Shift extends the selection from its anchor, as in the file browser.
    if (e.shiftKey) {
      const from = anchor.current ?? (selectedIndex >= 0 ? selectedIndex : target)
      anchor.current = from
      setSel(indexSel.span(from, target))
    } else {
      anchor.current = target
      setSel(indexSel.single(target))
    }
    goTo(target)
  }

  // A click on row `i`: it alone; Cmd/Ctrl adds or removes it; Shift takes everything
  // from the anchor to it. The detail view follows the row clicked.
  function pick(
    i: number,
    r: WindowsArtifactRow,
    e: { metaKey: boolean; ctrlKey: boolean; shiftKey: boolean },
  ) {
    if (e.shiftKey && anchor.current != null) {
      setSel(indexSel.span(anchor.current, i))
    } else if (indexSel.isToggleClick(e)) {
      anchor.current = i
      const next = indexSel.toggle(sel, i)
      setSel(next)
      // Taken out: the detail view stays on whatever it showed.
      if (!indexSel.has(next, i)) return
    } else {
      anchor.current = i
      setSel(indexSel.single(i))
    }
    onSelect(r)
  }

  // "Exporter la sélection…" / "Exporter les lignes du filtre…": the rows of `ranges`
  // (positions in the list under `query`), in the table's order, a page at a time (the
  // dates as shown, or ISO 8601 when the export asks for it).
  const exportKey = `windowsArtifacts.exportList.${artifactId}`
  function exportSourceFor(of: NonNullable<typeof exporting>, n: ExportSettings) {
    const chosen = n.columns
      .map((id) => columns.find((c) => c.id === id))
      .filter((c): c is Column => c !== undefined)
    const cell = (r: WindowsArtifactRow, c: Column) =>
      n.dates === 'iso' && c.col?.kind === 'date'
        ? isoDate(r.data[c.id] == null ? '' : String(r.data[c.id]), c.col.local ? 'local' : 'utc')
        : clock.text(r.sourceId, writtenBy(r, c), c.text(r))
    return {
      layout: buildLayout({
        columns: chosen.map((c) => c.id),
        label: (id) => columns.find((c) => c.id === id)?.label ?? id,
        title: t(`windowsArtifacts.names.${artifactId}`, artifactId),
      }),
      rows: {
        count: indexSel.count(of.ranges),
        read: async (offset: number, limit: number) => {
          const rows = await indexSel.readRanges(of.ranges, offset, limit, async (from, n) => {
            const page = await queryWindowsArtifacts(artifactId, of.query, from, n)
            if (page.state === of.state) return page.rows
            void queryClient.invalidateQueries({ queryKey: ['windowsArtifacts', artifactId] })
            throw new Told(t('exportList.changed'))
          })
          return {
            rows: rows.map((r) => chosen.map((c) => cell(r, c))),
            depths: rows.map(() => 0),
          }
        },
      },
    }
  }

  const rowsShown: number[] = []
  const end = Math.min(listed, last + 1)
  for (let i = first; i < end; i++) rowsShown.push(i)
  const openDef = openFilter ? meta.get(openFilter.id) : undefined

  return (
    <div className="filesystem-browser windows-artifacts">
      <div className="fs-filter-bar windows-artifacts-bar">
        <strong>{t(`windowsArtifacts.names.${artifactId}`, artifactId)}</strong>
        <span
          className="windows-artifacts-count"
          title={matched > listed ? t('windowsArtifacts.listCapped', { listed }) : undefined}
        >
          {t('windowsArtifacts.rowCount', { count: matched, total })}
          {matched > listed && ` (${t('windowsArtifacts.listCappedShort', { listed })})`}
        </span>
        <input
          type="search"
          value={search}
          placeholder={t('windowsArtifacts.filter')}
          onChange={(e) => setSearch(e.target.value)}
          spellCheck={false}
        />
      </div>
      <FilterSummary
        count={filterCount}
        shown={matched}
        total={total}
        onClear={() => setFilters({})}
      />
      {openFilter && openDef && (
        <FsColumnFilter
          key={openFilter.id}
          kind={openDef.kind}
          filter={filters[openFilter.id]}
          options={openDef.options}
          noNot={openFilter.id === TAGS_COLUMN}
          at={openFilter.at}
          onChange={(f) => setFilters((prev) => ({ ...prev, [openFilter.id]: f ?? undefined }))}
          onClose={() => setOpenFilter(null)}
        />
      )}
      <div
        ref={scrollRef}
        className="partition-table-scroll"
        tabIndex={0}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        onKeyDown={onKeyDown}
      >
        {isLoading ? (
          <p className="modal-note">{t('common.loading')}</p>
        ) : error ? (
          <div className="modal-error">{t('common.error', { detail: String(error) })}</div>
        ) : (
          <table
            ref={tableRef}
            className="directory-browser-table fs-browser-table"
            style={{ width: columns.reduce((sum, c) => sum + widthOf(c), 0) }}
          >
            <colgroup>
              {columns.map((c) => (
                <col
                  key={c.id}
                  ref={(el) => {
                    if (el) colRefs.current.set(c.id, el)
                    else colRefs.current.delete(c.id)
                  }}
                  style={{ width: widthOf(c) }}
                />
              ))}
            </colgroup>
            <thead>
              <tr>
                {columns.map((c) => {
                  const f = filters[c.id]
                  const filtered = f != null && isActive(f)
                  return (
                    <th
                      key={c.id}
                      className={
                        filtered ? 'fs-col--filtered' + (f?.not ? ' fs-col--not' : '') : undefined
                      }
                      aria-sort={
                        sort?.id === c.id ? (sort.desc ? 'descending' : 'ascending') : undefined
                      }
                    >
                      {c.plain ? (
                        <span className="fs-col-sort">{c.label}</span>
                      ) : (
                      <button
                        type="button"
                        className="fs-col-sort"
                        title={t('fsFilter.sortHint')}
                        onClick={() =>
                          setSort((s) =>
                            s?.id !== c.id ? { id: c.id, desc: false } : s.desc ? null : { id: c.id, desc: true },
                          )
                        }
                      >
                        {c.label}
                        {sort?.id === c.id && <span aria-hidden="true">{sort.desc ? ' ▼' : ' ▲'}</span>}
                      </button>
                      )}
                      <button
                        type="button"
                        className={'fs-col-filter' + (filtered ? ' fs-col-filter--active' : '')}
                        title={filtered && f?.not ? t('fsFilter.inverted') : t('fsFilter.open')}
                        aria-label={t('fsFilter.open')}
                        onClick={(e) => {
                          const r = e.currentTarget.getBoundingClientRect()
                          setOpenFilter(
                            openFilter?.id === c.id
                              ? null
                              : {
                                  id: c.id,
                                  at: {
                                    left: Math.max(0, Math.min(r.left, window.innerWidth - 370)),
                                    top: r.bottom + 2,
                                  },
                                },
                          )
                        }}
                      >
                        {filtered && f?.not ? '¬▾' : '▾'}
                      </button>
                      <span
                        className="fs-col-resize"
                        onPointerDown={(e) => startResize(e, c)}
                        onClick={(e) => e.stopPropagation()}
                      />
                    </th>
                  )
                })}
              </tr>
            </thead>
            <tbody>
              {first > 0 && (
                <tr aria-hidden="true" style={{ height: first * rowH }}>
                  <td colSpan={columns.length} />
                </tr>
              )}
              {rowsShown.map((i) => {
                const r = rowAt(i)
                if (!r) {
                  return (
                    <tr
                      key={`loading-${i}`}
                      className="directory-browser-row"
                      style={{ height: ROW_H }}
                    >
                      <td colSpan={columns.length} />
                    </tr>
                  )
                }
                return (
                  <tr
                    key={r.id}
                    style={{ height: ROW_H }}
                    className={
                      'directory-browser-row' +
                      (indexSel.has(sel, i) || (sel.length === 0 && r.id === selectedId)
                        ? ' directory-browser-row--selected'
                        : '')
                    }
                    onClick={(e) => pick(i, r, e)}
                    onContextMenu={(e) => {
                      e.preventDefault()
                      // Inside the selection the menu acts on all of it; outside, on that row.
                      const inside = indexSel.has(sel, i)
                      if (!inside) pick(i, r, { metaKey: false, ctrlKey: false, shiftKey: false })
                      setMenu({
                        x: e.clientX,
                        y: e.clientY,
                        row: r,
                        rows: inside ? sel : indexSel.single(i),
                      })
                    }}
                  >
                    {columns.map((c) => {
                      // The beginning of a long value (a secret's bytes): the details hold it whole.
                      const whole = c.text(r)
                      const text = whole.length > 1000 ? `${whole.slice(0, 1000)}…` : whole
                      return (
                        <td
                          key={c.id}
                          title={text}
                          className={c.kind === 'number' ? 'windows-artifact-number' : undefined}
                        >
                          {c.id === 'tags' ? (
                            r.tags.length > 0 ? (
                              <TagChips tags={r.tags} />
                            ) : null
                          ) : (
                            clock.date(r.sourceId, writtenBy(r, c), text)
                          )}
                        </td>
                      )
                    })}
                  </tr>
                )
              })}
              {end < listed && (
                <tr aria-hidden="true" style={{ height: (listed - end) * rowH }}>
                  <td colSpan={columns.length} />
                </tr>
              )}
            </tbody>
          </table>
        )}
        {menu && (
          <ContextMenu
            x={menu.x}
            y={menu.y}
            onClose={() => setMenu(null)}
            items={[
              { label: t('windowsArtifacts.tag'), onSelect: () => setTagging(menu.row) },
              {
                label: t('timeline.show'),
                onSelect: () =>
                  useTimelineStore.getState().setTarget({
                    family: 'artifact',
                    ids: [menu.row.id],
                    name: menu.row.title ?? '',
                    sourceIds: [menu.row.sourceId],
                  }),
              },
              {
                label: t('windowsArtifacts.exportSelection', { count: indexSel.count(menu.rows) }),
                separator: true,
                onSelect: () => setExporting({ query, ranges: menu.rows, state }),
              },
              {
                label: t('windowsArtifacts.exportList'),
                onSelect: () => setExporting({ query, ranges: indexSel.all(matched), state }),
              },
              {
                label: t('windowsArtifacts.tagAll'),
                onSelect: () => {
                  setBulkError(null)
                  listMatchingArtifactIds(artifactId, query)
                    .then((ids) => (ids.length > 0 ? setTaggingMany(ids) : undefined))
                    .catch((e) => setBulkError(String(e)))
                },
              },
            ]}
          />
        )}
        {exporting && (
          <ExportListModal
            count={indexSel.count(exporting.ranges)}
            available={columns.map((c) => c.id)}
            label={(id) => columns.find((c) => c.id === id)?.label ?? id}
            source={(n) => exportSourceFor(exporting, n)}
            storageKey={exportKey}
            initial={loadExportSettings(
              exportKey,
              columns.map((c) => c.id),
              columns.map((c) => c.id),
            )}
            notation={{ dates: columns.some((c) => c.kind === 'date'), sizes: false }}
            canIndent={false}
            onClose={() => setExporting(null)}
            onError={setBulkError}
          />
        )}
        {bulkError && <div className="modal-error">{bulkError}</div>}
        {taggingMany && (
          <TagPickerModal
            target={{ kind: 'artifacts', ids: taggingMany }}
            targetName={t('windowsArtifacts.tagAllName', { count: taggingMany.length })}
            onClose={() => setTaggingMany(null)}
          />
        )}
        {tagging && (
          <TagPickerModal
            target={{ kind: 'artifacts', ids: [tagging.id] }}
            targetName={tagging.title ?? t(`windowsArtifacts.names.${tagging.kind}`, tagging.kind)}
            onClose={() => setTagging(null)}
          />
        )}
        {!isLoading && !error && total === 0 && (
          <p className="modal-note">{t('windowsArtifacts.empty')}</p>
        )}
        {!isLoading && !error && total > 0 && matched === 0 && (
          <p className="modal-note">{t('fsFilter.noMatch')}</p>
        )}
      </div>
    </div>
  )
}
