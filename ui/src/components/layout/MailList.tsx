import { useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  findMailMessagePosition,
  getMailColumnValues,
  listMatchingMailIds,
  queryMailMessages,
} from '../../api/tauri'
import { useTimelineStore } from '../../store/useTimelineStore'
import { useAppStore } from '../../store/useAppStore'
import type { MailPage, MailQuery, MailRow, MailScope } from '../../types/bindings'
import { isActive, type ColumnFilter, type FilterKind } from '../../utils/fsColumns'
import { formatBytes } from '../../utils/format'
import { buildLayout, loadExportSettings, type ExportSettings } from '../../utils/exportList'
import * as indexSel from '../../utils/indexSelection'
import { ExportListModal } from './ExportListModal'
import { ContextMenu } from './ContextMenu'
import { FsColumnFilter, type FilterOption } from './FsColumnFilter'
import { FsIcon } from '../icons/FsIcon'
import { TagChips } from './TagChips'
import { TAGS_COLUMN, splitTagFilter, tagFilterOptions } from '../../utils/tagFilter'
import { TagPickerModal } from './TagPickerModal'
import { useColumnWidths } from './useColumnWidths'
import { FilterSummary } from './FilterSummary'
import { Told } from '../../utils/told'

interface MailListProps {
  scope: MailScope
  selectedId: number | null
  onSelect: (row: MailRow) => void
  // Enter on the selected message: shows its mailbox file in the browser.
  onOpen: (row: MailRow) => void
}

// Rows asked of the case at a time, and the row height the window maths use.
const PAGE = 200
const EXPORT_KEY = 'mail.exportList'
const ROW_H = 26 // = `--row-h` (index.css): rows are exactly this tall
const OVERSCAN = 20
// The search box is sent this long after the last key.
const SEARCH_DELAY_MS = 300
// ponytail: a native scrollbar, so rows are listed up to a million (browsers cap
// an element's height near 33 M px; 26 px a row); a custom scrollbar (as the hex
// viewer's) beyond. The count says when the list stops short: filter or sort.
const MAX_LISTED = 1_000_000

type Kind = 'text' | 'date' | 'number' | 'set'
interface Column {
  id: string
  kind: Kind
  width: number
  // The tags on the row: filters (the tags to keep) but does not sort.
  plain?: boolean
}
const COLUMNS: Column[] = [
  { id: 'subject', kind: 'text', width: 340 },
  { id: 'from', kind: 'text', width: 200 },
  { id: 'to', kind: 'text', width: 200 },
  { id: 'date', kind: 'date', width: 150 },
  { id: 'attachments', kind: 'number', width: 60 },
  { id: 'status', kind: 'set', width: 120 },
  { id: 'size', kind: 'number', width: 80 },
  { id: 'state', kind: 'set', width: 90 },
  { id: 'pgp', kind: 'set', width: 90 },
  { id: 'folder', kind: 'text', width: 160 },
  { id: 'account', kind: 'text', width: 160 },
  { id: 'message_id', kind: 'text', width: 240 },
  { id: 'file', kind: 'text', width: 260 },
  { id: 'offset', kind: 'number', width: 90 },
  { id: TAGS_COLUMN, kind: 'set', width: 160, plain: true },
]

const PaperclipIcon = () => (
  <svg width="12" height="12" viewBox="0 0 16 16" aria-hidden="true">
    <path
      d="M10.5 4.5 5.7 9.3a1.5 1.5 0 0 0 2.1 2.1l5-5a3 3 0 0 0-4.3-4.3l-5.2 5.2a4.5 4.5 0 0 0 6.4 6.4l3.5-3.5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
    />
  </svg>
)

// The message list of the Mail view: one continuous, windowed table over
// every message of the scope -- no pages. Sort, filters and search (the
// file browser's model, `utils/fsColumns.ts`) and the discussions are
// applied by the case over its message table, never over the rows drawn;
// only the window's rows cross the IPC.
export function MailList({ scope, selectedId, onSelect, onOpen }: MailListProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [search, setSearch] = useState('')
  const [sentSearch, setSentSearch] = useState('')
  useEffect(() => {
    const timer = window.setTimeout(() => setSentSearch(search), SEARCH_DELAY_MS)
    return () => window.clearTimeout(timer)
  }, [search])
  const [sort, setSort] = useState<{ id: string; desc: boolean } | null>(null)
  const [filters, setFilters] = useState<Record<string, ColumnFilter | undefined>>({})
  const [openFilter, setOpenFilter] = useState<{
    id: string
    at: { left: number; top: number }
  } | null>(null)
  const [threaded, setThreaded] = useState(false)
  const [expanded, setExpanded] = useState<number[]>([])
  const allTags = useAppStore((s) => s.allTags)
  // "Étiqueter…" from a row's context menu.
  const [menu, setMenu] = useState<{
    x: number
    y: number
    row: MailRow
    // What the menu acts on: the selection the click was in, else that message alone.
    rows: indexSel.Ranges
  } | null>(null)
  const [tagging, setTagging] = useState<MailRow | null>(null)
  // "Exporter la sélection…" / "Exporter les messages du filtre…": the query, the
  // positions (in the list as it is ordered then) of the messages to export and the
  // state of that list.
  const [exporting, setExporting] = useState<{
    query: MailQuery
    ranges: indexSel.Ranges
    state: string
  } | null>(null)
  // The messages selected (Cmd/Ctrl-click toggles one, Shift-click extends from the
  // anchor, Cmd/Ctrl+A takes every one), by position in the list as it is now: emptied
  // when the list changes. The panes below follow the message last clicked.
  const [sel, setSel] = useState<indexSel.Ranges>(indexSel.NONE)
  const anchor = useRef<number | null>(null)
  // "Étiqueter les messages du filtre…": every message the filters keep, tagged at once.
  const [taggingMany, setTaggingMany] = useState<number[] | null>(null)
  const [bulkError, setBulkError] = useState<string | null>(null)
  // Sent here by the list of what a tag marks: the message to land on.
  const pendingMail = useAppStore((s) => s.pendingMailSelection)
  const setPendingMail = useAppStore((s) => s.setPendingMailSelection)
  const [scrollTop, setScrollTop] = useState(0)
  const [viewH, setViewH] = useState(400)
  // The rows' real pitch, measured: a row is a little taller than `ROW_H` once
  // padding and borders count, and the gap grows with the index.
  const [rowH, setRowH] = useState(ROW_H)
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const { widthOf, sumOf, startResize, tableRef, colRef } = useColumnWidths(
    'mail.columnWidths',
    Object.fromEntries(COLUMNS.map((c) => [c.id, c.width])),
  )

  // The columns' filters, and the tags the tags column keeps (the case takes them apart).
  const { columns: activeFilters, tags: tagIds } = useMemo(
    () => splitTagFilter(filters, allTags),
    [filters, allTags],
  )
  const filterCount = activeFilters.length + (tagIds.length > 0 ? 1 : 0)
  const query: MailQuery = useMemo(
    () => ({
      filters: activeFilters,
      search: sentSearch,
      sort: sort ? { column: sort.id, desc: sort.desc } : null,
      threaded,
      expanded,
      tags: tagIds,
    }),
    [activeFilters, sentSearch, sort, threaded, expanded, tagIds],
  )
  const scopeKey = `${scope.kind}:${scope.id}`
  const queryKey = JSON.stringify(query)
  // The query but for the discussions opened: what a new list is told by.
  const resetKey = JSON.stringify({ ...query, expanded: [] })
  // A filter or a search keeps the discussions holding a match; a sort shows
  // the messages one by one.
  const grouped = threaded && !sort

  const first = Math.max(0, Math.floor(scrollTop / rowH) - OVERSCAN)
  const last = first + Math.ceil(viewH / rowH) + 2 * OVERSCAN
  const firstPage = Math.floor(first / PAGE)
  const lastPage = Math.floor(last / PAGE)
  const wanted: number[] = []
  for (let p = firstPage; p <= lastPage; p++) wanted.push(p)
  if (!wanted.includes(0)) wanted.unshift(0)
  const pages = useQueries({
    queries: wanted.map((p) => ({
      queryKey: ['mail', 'page', scopeKey, resetKey, queryKey, p],
      queryFn: () => queryMailMessages(scope, query, p * PAGE, PAGE),
      // Opening or closing a discussion only changes the rows below it: the
      // page last read stays shown until the new one comes. A new list
      // (another folder, filter, search or sort) shows nothing stale.
      placeholderData: (
        previous: MailPage | undefined,
        previousQuery: { queryKey: readonly unknown[] } | undefined,
      ) =>
        previousQuery?.queryKey[2] === scopeKey && previousQuery.queryKey[3] === resetKey
          ? previous
          : undefined,
    })),
  })
  const byPage = new Map<number, MailRow[]>()
  let matched: number | null = null
  let total = 0
  const lastState = useRef('')
  pages.forEach((q, i) => {
    if (!q.data) return
    byPage.set(wanted[i], q.data.rows)
    matched = q.data.matched
    total = q.data.total
    lastState.current = q.data.state
  })
  const state = lastState.current
  const error = pages.find((q) => q.error)?.error
  // Changes when a page of rows arrives.
  const loaded = pages.map((q) => q.dataUpdatedAt).join()
  // The last answer, kept while the next one comes (no flash to empty).
  const lastMatched = useRef(0)
  if (matched != null) lastMatched.current = matched
  const count: number = matched ?? lastMatched.current
  // The rows the scroll area can hold (the count says how many there are).
  const listed = Math.min(count, MAX_LISTED)
  const rowAt = (i: number): MailRow | undefined => byPage.get(Math.floor(i / PAGE))?.[i % PAGE]

  // Positions mean other messages once the list changes (a filter, a search, a sort,
  // a discussion opened or closed, messages added by a run): nothing is selected then.
  useEffect(() => {
    setSel(indexSel.NONE)
    anchor.current = null
  }, [scopeKey, queryKey, count, state])

  // A new query starts at the top -- but opening or closing a discussion only
  // changes the rows below its first message: the list stays where it is.
  useEffect(() => {
    scrollRef.current?.scrollTo({ top: 0 })
    setScrollTop(0)
  }, [scopeKey, resetKey])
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
  }, [first, count, rowH, loaded])
  // Scopes change under the filters of the old one.
  useEffect(() => {
    setFilters({})
    setSearch('')
    setSort(null)
    setExpanded([])
  }, [scopeKey])

  const { data: values } = useQuery({
    queryKey: ['mail', 'values', scopeKey],
    queryFn: () => getMailColumnValues(scope),
  })
  const meta = useMemo(() => {
    const out = new Map<string, { kind: FilterKind; options: FilterOption[] }>()
    for (const c of COLUMNS) {
      if (c.id === TAGS_COLUMN) {
        out.set(c.id, { kind: 'set', options: tagFilterOptions(allTags) })
      } else if (c.kind === 'set') {
        out.set(c.id, {
          kind: 'set',
          options: (values?.[c.id] ?? []).map(([value, n]) => ({
            value,
            label: t(`mail.values.${c.id}.${value}`, value),
            count: n,
          })),
        })
      } else {
        out.set(c.id, { kind: c.kind, options: [] })
      }
    }
    return out
  }, [values, t, allTags])

  const cell = (c: Column, r: MailRow): string => {
    switch (c.id) {
      case 'subject':
        return r.subject || t('mail.noSubject')
      case 'from':
        return r.fromName ? `${r.fromName} <${r.fromAddr}>` : r.fromAddr
      case 'to':
        return r.to
      case 'date':
        return r.date ?? ''
      case 'attachments':
        return r.attachments > 0 ? String(r.attachments) : ''
      case 'status':
        return r.status.map((s) => t(`mail.values.status.${s}`, s)).join(', ')
      case 'size':
        return formatBytes(r.size)
      case 'state':
        return r.deleted ? t('mail.values.state.deleted') : ''
      case 'pgp':
        return r.pgp ? t(`mail.values.pgp.${r.pgp}`, r.pgp) : ''
      case 'folder':
        return r.folder
      case 'account':
        return r.account
      case 'message_id':
        return r.messageId
      case 'file':
        return r.filePath
      case 'tags':
        return r.tags.map((x) => x.name).join(', ')
      default:
        return String(r.offset)
    }
  }

  // "Exporter les messages du filtre…": every message the list holds under the query,
  // a page at a time; the messages of a discussion indented under its first.
  function exportSourceFor(of: NonNullable<typeof exporting>, n: ExportSettings) {
    const chosen = n.columns
      .map((id) => COLUMNS.find((c) => c.id === id))
      .filter((c): c is Column => c !== undefined)
    const text = (c: Column, r: MailRow) =>
      c.id === 'size' && n.sizes === 'bytes' ? String(r.size) : cell(c, r)
    return {
      layout: buildLayout({
        columns: chosen.map((c) => c.id),
        label: (id) => t(`mail.columns.${id}`, id),
        title: t('mail.exportTitle'),
        indentColumn: 'subject',
      }),
      rows: {
        count: indexSel.count(of.ranges),
        read: async (offset: number, limit: number) => {
          const rows = await indexSel.readRanges(of.ranges, offset, limit, async (from, k) => {
            const page = await queryMailMessages(scope, of.query, from, k)
            if (page.state === of.state) return page.rows
            void queryClient.invalidateQueries({ queryKey: ['mail'] })
            throw new Told(t('exportList.changed'))
          })
          return {
            rows: rows.map((r) => chosen.map((c) => text(c, r))),
            depths: rows.map((r) => (n.indent ? r.depth : 0)),
          }
        },
      },
    }
  }

  // Keeps `index` in view and, once its row is loaded, selects it.
  const pending = useRef<number | null>(null)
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
    else pending.current = index
  }
  useEffect(() => {
    if (pending.current == null) return
    const r = rowAt(pending.current)
    if (r) {
      pending.current = null
      onSelect(r)
    }
  })
  useEffect(() => {
    if (!pendingMail) return
    let cancelled = false
    void findMailMessagePosition(scope, pendingMail.id).then((position) => {
      if (cancelled) return
      setPendingMail(null)
      if (position == null) return
      // The position is in the plain list: discussions folded away.
      setThreaded(false)
      setFilters({})
      setSearch('')
      setSort(null)
      goTo(position)
    })
    return () => {
      cancelled = true
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingMail, scopeKey])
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
      const r = selectedIndex >= 0 ? rowAt(selectedIndex) : undefined
      if (r) {
        e.preventDefault()
        onOpen(r)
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
  // from the anchor to it. The panes follow the message clicked.
  function pick(i: number, r: MailRow, e: { metaKey: boolean; ctrlKey: boolean; shiftKey: boolean }) {
    if (e.shiftKey && anchor.current != null) {
      setSel(indexSel.span(anchor.current, i))
    } else if (indexSel.isToggleClick(e)) {
      anchor.current = i
      const next = indexSel.toggle(sel, i)
      setSel(next)
      // Taken out: the panes stay on whatever they showed.
      if (!indexSel.has(next, i)) return
    } else {
      anchor.current = i
      setSel(indexSel.single(i))
    }
    onSelect(r)
  }

  const rowsShown: number[] = []
  const end = Math.min(listed, last + 1)
  for (let i = first; i < end; i++) rowsShown.push(i)
  const openDef = openFilter ? meta.get(openFilter.id) : undefined

  return (
    <div className="filesystem-browser mail-list">
      <div className="fs-filter-bar windows-artifacts-bar">
        <span
          className="windows-artifacts-count"
          title={count > listed ? t('mail.listCapped', { listed }) : undefined}
        >
          {t('mail.messageCount', { count, total })}
          {count > listed && ` (${t('mail.listCappedShort', { listed })})`}
        </span>
        <input
          type="search"
          value={search}
          placeholder={t('mail.search')}
          title={t('mail.searchHint')}
          onChange={(e) => setSearch(e.target.value)}
          spellCheck={false}
        />
        <label title={grouped || !threaded ? undefined : t('mail.threadsNeedPlainList')}>
          <input
            type="checkbox"
            checked={threaded}
            onChange={(e) => setThreaded(e.target.checked)}
          />{' '}
          {t('mail.discussions')}
        </label>
      </div>
      <FilterSummary
        count={filterCount}
        shown={count}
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
        {error ? (
          <div className="modal-error">{t('common.error', { detail: String(error) })}</div>
        ) : (
          <table
            ref={tableRef}
            className="directory-browser-table fs-browser-table"
            style={{ width: sumOf(COLUMNS.map((c) => c.id)) }}
          >
            <colgroup>
              {COLUMNS.map((c) => (
                <col key={c.id} ref={colRef(c.id)} style={{ width: widthOf(c.id) }} />
              ))}
            </colgroup>
            <thead>
              <tr>
                {COLUMNS.map((c) => {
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
                        <span className="fs-col-sort">{t(`mail.columns.${c.id}`, c.id)}</span>
                      ) : (
                      <button
                        type="button"
                        className="fs-col-sort"
                        title={t('fsFilter.sortHint')}
                        onClick={() =>
                          setSort((s) =>
                            s?.id !== c.id
                              ? { id: c.id, desc: false }
                              : s.desc
                                ? null
                                : { id: c.id, desc: true },
                          )
                        }
                      >
                        {t(`mail.columns.${c.id}`, c.id)}
                        {sort?.id === c.id && (
                          <span aria-hidden="true">{sort.desc ? ' ▼' : ' ▲'}</span>
                        )}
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
                        onPointerDown={(e) => startResize(e, c.id)}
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
                  <td colSpan={COLUMNS.length} />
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
                      <td colSpan={COLUMNS.length} />
                    </tr>
                  )
                }
                const unread = !r.status.includes('read')
                return (
                  <tr
                    key={r.id}
                    style={{ height: ROW_H }}
                    className={
                      'directory-browser-row mail-row' +
                      (indexSel.has(sel, i) || (sel.length === 0 && r.id === selectedId)
                        ? ' directory-browser-row--selected'
                        : '') +
                      (unread ? ' mail-row--unread' : '') +
                      (r.deleted ? ' mail-row--deleted' : '')
                    }
                    onClick={(e) => pick(i, r, e)}
                    onContextMenu={(e) => {
                      e.preventDefault()
                      // Inside the selection the menu acts on all of it; outside, on that message.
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
                    {COLUMNS.map((c) => {
                      const text = cell(c, r)
                      if (c.id === 'subject') {
                        const head = grouped && r.depth === 0 && r.threadCount > 1
                        return (
                          <td key={c.id} title={text} style={{ paddingLeft: 4 + (grouped ? r.depth : 0) * 14 }}>
                            {head ? (
                              <button
                                type="button"
                                className="mail-thread-toggle"
                                aria-label={t('mail.toggleThread')}
                                onClick={(e) => {
                                  e.stopPropagation()
                                  const id = r.threadId
                                  if (id == null) return
                                  setExpanded((prev) =>
                                    prev.includes(id)
                                      ? prev.filter((x) => x !== id)
                                      : [...prev, id],
                                  )
                                }}
                              >
                                {r.threadId != null && expanded.includes(r.threadId) ? '▾' : '▸'}
                              </button>
                            ) : (
                              <span className="mail-thread-toggle" />
                            )}
                            <span
                              className="mail-pgp-mark"
                              title={r.pgp === 'encrypted' ? t('mail.values.pgp.encrypted') : undefined}
                            >
                              {r.pgp === 'encrypted' && <FsIcon kind="lock" />}
                            </span>
                            {text}
                            {head && <span className="fs-children-count"> ({r.threadCount})</span>}
                          </td>
                        )
                      }
                      if (c.id === 'tags') {
                        return (
                          <td key={c.id} title={text}>
                            {r.tags.length > 0 ? <TagChips tags={r.tags} /> : null}
                          </td>
                        )
                      }
                      return (
                        <td
                          key={c.id}
                          title={text}
                          className={c.kind === 'number' ? 'windows-artifact-number' : undefined}
                        >
                          {c.id === 'attachments' && r.attachments > 0 ? (
                            <>
                              <PaperclipIcon /> {text}
                            </>
                          ) : (
                            text
                          )}
                        </td>
                      )
                    })}
                  </tr>
                )
              })}
              {end < listed && (
                <tr aria-hidden="true" style={{ height: (listed - end) * rowH }}>
                  <td colSpan={COLUMNS.length} />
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
              { label: t('mail.tag'), onSelect: () => setTagging(menu.row) },
              {
                label: t('timeline.show'),
                onSelect: () =>
                  useTimelineStore.getState().setTarget({
                    family: 'mail',
                    ids: [menu.row.id],
                    name: menu.row.subject,
                    sourceIds: [menu.row.sourceId],
                  }),
              },
              {
                label: t('mail.tagAll'),
                onSelect: () => {
                  setBulkError(null)
                  listMatchingMailIds(scope, query)
                    .then((ids) => (ids.length > 0 ? setTaggingMany(ids) : undefined))
                    .catch((e) => setBulkError(String(e)))
                },
              },
              {
                label: t('mail.exportSelection', { count: indexSel.count(menu.rows) }),
                separator: true,
                onSelect: () => setExporting({ query, ranges: menu.rows, state }),
              },
              {
                label: t('mail.exportList'),
                onSelect: () => setExporting({ query, ranges: indexSel.all(count), state }),
              },
            ]}
          />
        )}
        {exporting && (
          <ExportListModal
            count={indexSel.count(exporting.ranges)}
            available={COLUMNS.map((c) => c.id)}
            label={(id) => t(`mail.columns.${id}`, id)}
            source={(n) => exportSourceFor(exporting, n)}
            storageKey={EXPORT_KEY}
            initial={loadExportSettings(
              EXPORT_KEY,
              COLUMNS.map((c) => c.id),
              COLUMNS.map((c) => c.id),
            )}
            notation={{ dates: false, sizes: true }}
            canIndent={exporting.query.threaded && !exporting.query.sort}
            onClose={() => setExporting(null)}
            onError={setBulkError}
          />
        )}
        {bulkError && <div className="modal-error">{bulkError}</div>}
        {taggingMany && (
          <TagPickerModal
            target={{ kind: 'mail', ids: taggingMany }}
            targetName={t('mail.tagAllName', { count: taggingMany.length })}
            onClose={() => setTaggingMany(null)}
          />
        )}
        {tagging && (
          <TagPickerModal
            target={{ kind: 'mail', ids: [tagging.id] }}
            targetName={tagging.subject || t('mail.noSubject')}
            onClose={() => setTagging(null)}
          />
        )}
        {!error && total === 0 && matched != null && (
          <p className="modal-note">{t('mail.empty')}</p>
        )}
        {!error && total > 0 && count === 0 && matched != null && (
          <p className="modal-note">{t('fsFilter.noMatch')}</p>
        )}
      </div>
    </div>
  )
}
