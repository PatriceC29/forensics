import { useQueries } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import type { WindowsArtifactQuery } from '../../types/bindings'
import { useAppStore } from '../../store/useAppStore'
import type { ColumnFilter } from '../../utils/fsColumns'
import { splitTagFilter } from '../../utils/tagFilter'
import { rowNavigationTarget } from '../../utils/rowNavigation'

// The search box is sent this long after the last key.
const SEARCH_DELAY_MS = 300

// What a search's results table asks the case for: its column filters, search
// box, sort and tags (the tags column's filter) -- the Windows artefact tables' query, applied by the case
// (`artifact_query::select_ids`).
export function useResultsQuery() {
  const [search, setSearch] = useState('')
  const [sentSearch, setSentSearch] = useState('')
  useEffect(() => {
    const timer = window.setTimeout(() => setSentSearch(search), SEARCH_DELAY_MS)
    return () => window.clearTimeout(timer)
  }, [search])
  const [sort, setSort] = useState<{ id: string; desc: boolean } | null>(null)
  const [filters, setFilters] = useState<Record<string, ColumnFilter | undefined>>({})
  const allTags = useAppStore((s) => s.allTags)

  const query: WindowsArtifactQuery = useMemo(() => {
    const { columns, tags } = splitTagFilter(filters, allTags)
    return {
      filters: columns,
      search: sentSearch,
      sort: sort ? { column: sort.id, desc: sort.desc } : null,
      tags,
    }
  }, [filters, sentSearch, sort, allTags])

  // Back to the natural order, nothing filtered (landing on a result).
  function reset() {
    setSearch('')
    setSentSearch('')
    setSort(null)
    setFilters({})
  }

  return { search, setSearch, sort, setSort, filters, setFilters, query, reset }
}

// Rows asked of the case at a time, and the window maths (as the Windows
// artefact tables): only the rows in view, and a few around, are asked for
// and drawn.
const PAGE = 200
export const ROW_H = 26 // = `--row-h` (index.css)
const OVERSCAN = 20
// ponytail: a native scrollbar, so rows are listed up to a million (browsers cap
// an element's height near 33 M px); a custom scrollbar beyond. The count says so.
export const MAX_LISTED = 1_000_000

export interface ResultsPage<R> {
  items: R[]
  matched: number
  total: number
}

// A search's results scrolled through: the pages of rows in view asked of the
// case (`fetch(offset, limit)`, under `key`), the selected row by its position
// in the whole result -- the keyboard moving over all of it, the view following
// -- and `landAt` to go to a position (a result opened from the tag view).
export function useWindowedResults<R>({
  key,
  fetch,
  enabled = true,
  refetchInterval = false,
}: {
  key: readonly unknown[]
  fetch: (offset: number, limit: number) => Promise<ResultsPage<R>>
  enabled?: boolean
  refetchInterval?: number | false
}) {
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const [scrollTop, setScrollTop] = useState(0)
  const [viewH, setViewH] = useState(400)
  const [rowH, setRowH] = useState(ROW_H)
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null)
  const keyText = JSON.stringify(key)

  // The last answer, kept while the next one comes (no flash to empty).
  const lastAnswer = useRef<{ matched: number; total: number } | null>(null)
  const first = Math.max(0, Math.floor(scrollTop / rowH) - OVERSCAN)
  const last = first + Math.ceil(viewH / rowH) + 2 * OVERSCAN
  // No page past the end, once the end is known.
  const known = lastAnswer.current ? Math.min(lastAnswer.current.matched, MAX_LISTED) : null
  const lastPage = Math.floor((known != null ? Math.max(0, Math.min(last, known - 1)) : last) / PAGE)
  const wantedPages: number[] = []
  for (let p = Math.floor(first / PAGE); p <= lastPage; p++) wantedPages.push(p)
  const pages = useQueries({
    queries: wantedPages.map((p) => ({
      queryKey: [...key, p],
      queryFn: () => fetch(p * PAGE, PAGE),
      enabled,
      refetchInterval,
      // Pages scrolled past are dropped soon.
      gcTime: 30_000,
    })),
  })
  const byPage = new Map<number, R[]>()
  let answered: { matched: number; total: number } | null = null
  pages.forEach((q, i) => {
    if (!q.data) return
    byPage.set(wantedPages[i], q.data.items)
    answered = { matched: q.data.matched, total: q.data.total }
  })
  const error = pages.find((q) => q.error)?.error ?? null
  const loaded = pages.map((q) => q.dataUpdatedAt).join()
  if (answered) lastAnswer.current = answered
  const matched = lastAnswer.current?.matched ?? 0
  const total = lastAnswer.current?.total ?? 0
  const isLoading = lastAnswer.current == null && enabled && !error
  const listed = Math.min(matched, MAX_LISTED)
  const rowAt = (i: number): R | undefined => byPage.get(Math.floor(i / PAGE))?.[i % PAGE]
  const shown: number[] = []
  for (let i = first; i < Math.min(last, listed); i++) shown.push(i)

  // A new query starts at the top, nothing selected.
  useEffect(() => {
    scrollRef.current?.scrollTo({ top: 0 })
    setScrollTop(0)
    setSelectedIndex(null)
    lastAnswer.current = null
  }, [keyText])
  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const watch = new ResizeObserver(() => setViewH(el.clientHeight))
    watch.observe(el)
    setViewH(el.clientHeight)
    return () => watch.disconnect()
  }, [])
  useEffect(() => {
    // The mean pitch over every drawn row: a row is a little taller than `ROW_H`.
    const rows = scrollRef.current?.querySelectorAll('tbody tr.directory-browser-row')
    if (!rows || rows.length < 2) return
    const pitch =
      (rows[rows.length - 1].getBoundingClientRect().top - rows[0].getBoundingClientRect().top) /
      (rows.length - 1)
    if (pitch > 0 && Math.abs(pitch - rowH) > 0.01) setRowH(pitch)
  }, [first, listed, rowH, loaded])

  // Row `index` selected and kept in view.
  function goTo(index: number) {
    const el = scrollRef.current
    setSelectedIndex(index)
    if (!el) return
    const top = Math.min(index, MAX_LISTED - 1) * rowH
    const head = el.querySelector('thead')?.clientHeight ?? 0
    if (top < el.scrollTop) el.scrollTop = top
    else if (top + rowH + head > el.scrollTop + el.clientHeight)
      el.scrollTop = top + rowH + head - el.clientHeight
  }
  // A position to go to once the list holds it (after its query settled).
  const [landing, setLanding] = useState<number | null>(null)
  useEffect(() => {
    if (landing == null || listed <= landing) return
    const el = scrollRef.current
    if (el) {
      el.scrollTop = Math.max(0, landing * rowH - el.clientHeight / 3)
      setScrollTop(el.scrollTop)
    }
    setSelectedIndex(landing)
    setLanding(null)
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [landing, listed])

  function onKeyDown(e: KeyboardEvent<HTMLElement>) {
    const target = rowNavigationTarget(e, selectedIndex ?? -1, listed)
    if (target != null) goTo(target)
  }

  return {
    scrollRef,
    onScroll: (e: { currentTarget: HTMLElement }) => setScrollTop(e.currentTarget.scrollTop),
    rowAt,
    shown,
    first,
    listed,
    matched,
    total,
    isLoading,
    error,
    rowH,
    selectedIndex,
    selected: selectedIndex != null ? rowAt(selectedIndex) : undefined,
    select: setSelectedIndex,
    goTo,
    onKeyDown,
    landAt: setLanding,
  }
}
