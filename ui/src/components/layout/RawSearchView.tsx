import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { cancelJob, findSearchHitPosition, getRawSearchHits, listRawSearches } from '../../api/tauri'
import { useTimelineStore } from '../../store/useTimelineStore'
import { useAppStore } from '../../store/useAppStore'
import type { ArtifactFile, RawHit, RawSearch } from '../../types/bindings'
import { formatBytes, formatDuration, formatRate, remainingSeconds } from '../../utils/format'
import { rawSearchLabel } from '../../utils/rawSearch'
import type { TagPickerTarget } from '../../utils/tags'
import { ContextMenu } from './ContextMenu'
import { RawHitHex } from './RawHitHex'
import { ResultsTable, type ResultColumn } from './ResultsTable'
import { TagChips } from './TagChips'
import { TAGS_COLUMN, tagFilterOptions } from '../../utils/tagFilter'
import { TagPickerModal } from './TagPickerModal'
import { useResultsQuery, useWindowedResults } from './useResultsQuery'
import { FilterSummary } from './FilterSummary'

const PLACES = ['file', 'slack', 'record', 'volume', 'outside'] as const

interface RawSearchViewProps {
  searchId: number | null
  // A hit to open the page of and select (from the tag view).
  landOn?: { hitId: number }
  // A hit's file, in the Sources tab's browser.
  onOpenFile: (f: ArtifactFile) => void
  onError: (message: string) => void
}

// What the search's note says, line by line (`skipped:`, `unreadable:`,
// `error:`), in words.
function noteLines(search: RawSearch, t: TFunction) {
  return (search.note ?? '')
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      const [key, ...rest] = line.split(':')
      const value = rest.join(':')
      if (key === 'skipped') return t('rawSearch.noteSkipped', { encodings: value })
      if (key === 'unreadable') return t('rawSearch.noteUnreadable', { size: formatBytes(Number(value)) })
      if (key === 'locked') return t('rawSearch.noteLocked', { names: value })
      return t('rawSearch.noteError', { detail: value })
    })
}

// A raw search's hits ("Recherche simple"): the table of the hits, scrolled
// through (the rows in view asked of the case) -- each with the text around it (the hit marked),
// where it is, and the file it lies in when known -- and, below, the hex
// view of the source searched, on the selected hit, marked.
export function RawSearchView({ searchId, landOn, onOpenFile, onError }: RawSearchViewProps) {
  const { t } = useTranslation()
  const allTags = useAppStore((s) => s.allTags)
  const progress = useAppStore((s) => (searchId != null ? s.rawSearchProgress[searchId] : undefined))
  // Pace of the running search: the bytes read since the first event seen,
  // over the time since (shown after a few seconds, once it means something).
  const [pace, setPace] = useState<{ rate: number; left: number | null } | null>(null)
  const firstSeen = useRef<{ job: number; at: number; done: number } | null>(null)
  useEffect(() => {
    if (!progress) {
      firstSeen.current = null
      setPace(null)
      return
    }
    const now = Date.now()
    const first = firstSeen.current
    if (!first || first.job !== progress.jobId || progress.done < first.done) {
      firstSeen.current = { job: progress.jobId, at: now, done: progress.done }
      setPace(null)
      return
    }
    const seconds = (now - first.at) / 1000
    if (seconds < 3 || progress.done <= first.done) return
    const rate = (progress.done - first.done) / seconds
    setPace({ rate, left: remainingSeconds(progress.done, progress.total, rate) })
  }, [progress])
  const [menu, setMenu] = useState<{ x: number; y: number; hit: RawHit } | null>(null)
  const [tagging, setTagging] = useState<{ target: TagPickerTarget; name: string } | null>(null)
  const panelRef = useRef<HTMLDivElement | null>(null)
  const [tableHeight, setTableHeight] = useState<number | null>(null)
  const q = useResultsQuery()

  const { data: searches } = useQuery({ queryKey: ['rawSearches'], queryFn: listRawSearches })
  const search = searches?.find((s) => s.id === searchId) ?? null
  const w = useWindowedResults<RawHit>({
    key: ['rawSearchHits', searchId, q.query],
    fetch: (offset, limit) => getRawSearchHits(searchId!, q.query, offset, limit),
    enabled: searchId != null,
    // The hits are stored as they are found: shown while the search runs.
    refetchInterval: progress ? 1_500 : false,
  })
  const { total, matched, isLoading, error } = w
  const selected = w.selected ?? null

  // A new search, or a hit to land on: its position (in the natural order,
  // nothing filtered), scrolled to and selected.
  useEffect(() => {
    q.reset()
    if (searchId == null || !landOn) return
    let cancelled = false
    findSearchHitPosition('raw', searchId, landOn.hitId)
      .then((pos) => {
        if (!cancelled && pos != null) w.landAt(pos)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [searchId, landOn])

  function openFile(hit: RawHit) {
    if (hit.volumeRowId == null || hit.filePath == null || hit.fileId == null) return
    onOpenFile({
      fileId: hit.fileId,
      sourceId: hit.volumeRowId,
      sourceDisplayName: hit.volumeName ?? '',
      path: hit.filePath,
      address: hit.fileAddress,
      sizeBytes: null,
      tags: [],
      noteCount: 0,
    })
  }

  function onSplitPointerDown(e: ReactPointerEvent) {
    e.preventDefault()
    const panel = panelRef.current
    if (!panel) return
    const target = e.currentTarget
    target.setPointerCapture(e.pointerId)
    const table = panel.querySelector<HTMLElement>(':scope > .main-panel-table')
    let height: number | null = null
    const onMove = (ev: PointerEvent) => {
      const top = panel.getBoundingClientRect().top
      height = Math.max(120, Math.min(panel.clientHeight - 140, ev.clientY - top))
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

  if (searchId == null || !search) {
    return (
      <div className="main-panel">
        <div className="tab-content-empty">{t('rawSearch.pick')}</div>
      </div>
    )
  }

  const place = (hit: RawHit) => {
    const where = t(`rawSearch.places.${hit.place}`)
    return hit.volumeName && hit.place !== 'outside' ? `${where} — ${hit.volumeName}` : where
  }
  const encodings = search.kind === 'text' ? search.encodings : ['hex']
  const columns: ResultColumn<RawHit>[] = [
    {
      id: 'context',
      label: t('rawSearch.columns.context'),
      filter: 'text',
      width: 320,
      className: 'raw-search-context',
      title: (r) => r.before + r.matched + r.after,
      cell: (r) => (
        <>
          {/* The hit stays in view: what precedes it, cut short. */}
          {r.before.length > 24 ? `…${r.before.slice(-24)}` : r.before}
          <mark>{r.matched}</mark>
          {r.after}
        </>
      ),
    },
    {
      id: 'file',
      label: t('rawSearch.columns.file'),
      filter: 'text',
      width: 160,
      title: (r) => r.fileName ?? '',
      cell: (r) => r.fileName ?? '',
    },
    {
      id: 'path',
      label: t('rawSearch.columns.path'),
      filter: 'text',
      width: 240,
      title: (r) => r.filePath ?? '',
      cell: (r) => r.filePath ?? '',
    },
    {
      id: 'place',
      label: t('rawSearch.columns.place'),
      filter: 'set',
      options: PLACES.map((p) => ({ value: p, label: t(`rawSearch.places.${p}`) })),
      width: 160,
      title: place,
      cell: place,
    },
    {
      id: 'offset',
      label: t('rawSearch.columns.offset'),
      filter: 'number',
      width: 110,
      className: 'windows-artifact-number',
      title: (r) => String(r.offset),
      cell: (r) => `0x${r.offset.toString(16).toUpperCase()}`,
    },
    {
      id: 'encoding',
      label: t('rawSearch.columns.encoding'),
      filter: 'set',
      options: encodings.map((e) => ({ value: e, label: e })),
      width: 120,
      cell: (r) => r.encodings.join(', '),
    },
    {
      id: 'source',
      label: t('rawSearch.columns.source'),
      filter: 'text',
      width: 160,
      title: (r) => r.sourceName,
      cell: (r) => r.sourceName,
    },
    {
      id: TAGS_COLUMN,
      label: t('filesystemBrowser.tags'),
      filter: 'set',
      unsorted: true,
      noNot: true,
      options: tagFilterOptions(allTags),
      width: 140,
      cell: (r) => (r.tags.length > 0 ? <TagChips tags={r.tags} /> : ''),
    },
  ]

  return (
    <div className="main-panel" ref={panelRef}>
      <div
        className="main-panel-table"
        style={tableHeight != null ? { flex: `0 0 ${tableHeight}px` } : undefined}
      >
        <div className="filesystem-browser raw-search-hits">
          <div className="fs-filter-bar windows-artifacts-bar">
            <strong>{rawSearchLabel(search)}</strong>
            <span className="windows-artifacts-count">
              {progress
                ? t('rawSearch.runningCount', {
                    pct: progress.total > 0 ? Math.floor((progress.done * 100) / progress.total) : 0,
                    // The hits found so far, not only those already stored.
                    count: Math.max(total, progress.hits),
                  }) +
                  (pace
                    ? ` · ${formatRate(pace.rate)}${
                        pace.left != null ? ` · ${t('rawSearch.remaining', { time: formatDuration(pace.left) })}` : ''
                      }`
                    : '')
                : matched === total
                  ? t('rawSearch.count', { count: total })
                  : t('windowsArtifacts.rowCount', { count: matched, total })}
              {progress && (
                <button
                  type="button"
                  className="raw-search-stop"
                  onClick={() => void cancelJob(progress.jobId).catch(() => {})}
                >
                  {t('searchTree.stop')}
                </button>
              )}
              {matched > w.listed && ` (${t('windowsArtifacts.listCappedShort', { listed: w.listed })})`}
              {search.state === 'capped' && ` — ${t('rawSearch.capped')}`}
              {search.state === 'cancelled' && ` — ${t('rawSearch.cancelledNote')}`}
            </span>
            <span className="raw-search-meta" title={search.sources}>
              {[
                search.sources,
                search.kind === 'text'
                  ? [search.encodings.join(', '), search.caseSensitive ? t('rawSearch.caseSensitiveShort') : '']
                      .filter(Boolean)
                      .join(' · ')
                  : t('rawSearch.hex'),
              ].join(' — ')}
            </span>
            <input
              type="search"
              value={q.search}
              placeholder={t('windowsArtifacts.filter')}
              onChange={(e) => q.setSearch(e.target.value)}
              spellCheck={false}
            />
          </div>
          {noteLines(search, t).map((line) => (
            <div key={line} className="fs-filter-bar raw-search-note">
              {line}
            </div>
          ))}
          <FilterSummary
            count={q.query.filters.length}
            shown={matched}
            total={total}
            onClear={() => q.setFilters({})}
          />
          <div
            ref={w.scrollRef}
            className="partition-table-scroll"
            tabIndex={0}
            onScroll={w.onScroll}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && selected) {
                e.preventDefault()
                openFile(selected)
                return
              }
              w.onKeyDown(e)
            }}
          >
            {isLoading ? (
              <p className="modal-note">{t('common.loading')}</p>
            ) : error ? (
              <div className="modal-error">{t('common.error', { detail: String(error) })}</div>
            ) : total === 0 ? (
              <p className="modal-note">{progress ? t('rawSearch.searching') : t('rawSearch.none')}</p>
            ) : (
              <>
                <ResultsTable
                  columns={columns}
                  count={w.listed}
                  first={w.first}
                  shown={w.shown}
                  rowAt={w.rowAt}
                  rowKey={(r) => r.id}
                  rowH={w.rowH}
                  selectedIndex={w.selectedIndex}
                  widthsKey="rawSearch.columnWidths"
                  sort={q.sort}
                  onSort={q.setSort}
                  filters={q.filters}
                  onFilter={(id, f) => q.setFilters((prev) => ({ ...prev, [id]: f ?? undefined }))}
                  onRowClick={(_, i) => w.select(i)}
                  onRowDoubleClick={openFile}
                  onRowContextMenu={(e, r, i) => {
                    w.select(i)
                    setMenu({ x: e.clientX, y: e.clientY, hit: r })
                  }}
                />
                {matched === 0 && <p className="modal-note">{t('fsFilter.noMatch')}</p>}
              </>
            )}
            {menu && (
              <ContextMenu
                x={menu.x}
                y={menu.y}
                onClose={() => setMenu(null)}
                items={[
                  {
                    label: t('search.tagResult'),
                    onSelect: () =>
                      setTagging({
                        target: { kind: 'rawHits', ids: [menu.hit.id] },
                        name: `${rawSearchLabel(search)} — 0x${menu.hit.offset.toString(16).toUpperCase()}`,
                      }),
                  },
                  ...(menu.hit.fileId != null
                    ? [
                        { label: t('rawSearch.openFile'), onSelect: () => openFile(menu.hit) },
                        {
                          label: t('timeline.show'),
                          onSelect: () =>
                            useTimelineStore.getState().setTarget({
                              family: 'file',
                              ids: [menu.hit.fileId!],
                              name: menu.hit.fileName ?? menu.hit.filePath ?? '',
                              sourceIds: [menu.hit.volumeRowId ?? menu.hit.sourceRowId],
                            }),
                        },
                        {
                          label: t('rawSearch.tagFile'),
                          onSelect: () =>
                            setTagging({
                              target: { kind: 'files', ids: [menu.hit.fileId!] },
                              name: menu.hit.fileName ?? menu.hit.filePath ?? '',
                            }),
                        },
                      ]
                    : []),
                ]}
              />
            )}
          </div>
        </div>
      </div>
      <div
        className="main-panel-split"
        onPointerDown={onSplitPointerDown}
        role="separator"
        aria-orientation="horizontal"
      />
      <RawHitHex hit={selected} onError={onError} />
      {tagging && (
        <TagPickerModal
          target={tagging.target}
          targetName={tagging.name}
          onClose={() => setTagging(null)}
        />
      )}
    </div>
  )
}
