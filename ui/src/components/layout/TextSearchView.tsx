import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { findSearchHitPosition, getTextSearchHits, listTextSearches } from '../../api/tauri'
import { useTimelineStore } from '../../store/useTimelineStore'
import { useAppStore } from '../../store/useAppStore'
import type { TaggedItem, TextSearchHit } from '../../types/bindings'
import type { TagPickerTarget } from '../../utils/tags'
import { ContextMenu } from './ContextMenu'
import { ResultsTable, type ResultColumn } from './ResultsTable'
import { TagChips } from './TagChips'
import { TAGS_COLUMN, tagFilterOptions } from '../../utils/tagFilter'
import { TagPickerModal } from './TagPickerModal'
import { TextMatchesPane } from './TextMatchesPane'
import { useClock } from './useClock'
import { useResultsQuery, useWindowedResults } from './useResultsQuery'
import { FilterSummary } from './FilterSummary'
import { artifactOriginLabel } from '../../utils/artifactOrigin'

interface TextSearchViewProps {
  searchId: number
  termId: number
  // An item to open the page of and select (from the tag view).
  landOn?: { hitId: number }
  // The item where it lives: a file in the Sources tab, a message or an
  // artefact on its row -- as from the tag view.
  onOpenItem: (item: TaggedItem) => void
}

// The item itself (a file, a message, an artefact), not the result.
function itemTagTarget(hit: TextSearchHit): TagPickerTarget {
  return hit.origin === 'file'
    ? { kind: 'files', ids: [hit.id] }
    : hit.origin === 'mail'
      ? { kind: 'mail', ids: [hit.id] }
      : hit.origin === 'messenger'
        ? { kind: 'messenger', ids: [hit.id] }
        : { kind: 'artifacts', ids: [hit.id] }
}

// An advanced search's term: the items it was found in, the most matches
// first, scrolled through (the rows in view asked of the case) -- each the row it stands for, as the
// tag view lists them -- and, below, the selected item's matches with the
// text around them, one after the other (◀ ▶).
export function TextSearchView({ searchId, termId, landOn, onOpenItem }: TextSearchViewProps) {
  const { t } = useTranslation()
  const allTags = useAppStore((s) => s.allTags)
  const [menu, setMenu] = useState<{ x: number; y: number; hit: TextSearchHit } | null>(null)
  const [tagging, setTagging] = useState<{ target: TagPickerTarget; name: string } | null>(null)
  const panelRef = useRef<HTMLDivElement | null>(null)
  const [tableHeight, setTableHeight] = useState<number | null>(null)
  const q = useResultsQuery()

  const { data: searches } = useQuery({ queryKey: ['textSearches'], queryFn: listTextSearches })
  const search = searches?.find((s) => s.id === searchId)
  const term = search?.terms.find((x) => x.id === termId)
  const w = useWindowedResults<TextSearchHit>({
    key: ['textSearchHits', termId, q.query],
    fetch: (offset, limit) => getTextSearchHits(termId, q.query, offset, limit),
  })
  const { total, matched, isLoading, error } = w
  const selected = w.selected ?? null

  // A new term, or a result to land on: its position (in the natural order,
  // nothing filtered), scrolled to and selected.
  useEffect(() => {
    q.reset()
    if (!landOn) return
    let cancelled = false
    findSearchHitPosition('text', termId, landOn.hitId)
      .then((pos) => {
        if (!cancelled && pos != null) w.landAt(pos)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [termId, landOn])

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

  const clock = useClock()
  const originLabel = (i: TaggedItem) =>
    i.origin === 'artifact'
      ? artifactOriginLabel(t, i.artifactKind)
      : t(`artifactFilesList.origins.${i.origin}`)
  const columns: ResultColumn<TextSearchHit>[] = [
    {
      id: 'origin',
      label: t('artifactFilesList.origin'),
      filter: 'set',
      options: (search?.kinds ?? ['file', 'mail', 'artifact', 'messenger'])
        .filter((k) => k !== 'journal' && k !== 'no_journal')
        .map((k) => ({ value: k, label: t(`artifactFilesList.origins.${k}`) })),
      width: 150,
      title: originLabel,
      cell: originLabel,
    },
    {
      id: 'name',
      label: t('textSearch.columns.name'),
      filter: 'text',
      width: 220,
      title: (r) => r.name,
      cell: (r) => r.name,
    },
    {
      id: 'detail',
      label: t('textSearch.columns.detail'),
      filter: 'text',
      width: 280,
      title: (r) => r.detail,
      cell: (r) => r.detail,
    },
    {
      id: 'source',
      label: t('textSearch.columns.source'),
      filter: 'text',
      width: 160,
      title: (r) => r.sourceDisplayName,
      cell: (r) => r.sourceDisplayName,
    },
    {
      id: 'when',
      label: t('textSearch.columns.when'),
      filter: 'date',
      width: 170,
      cell: (r) => clock.date(r.sourceId, r.origin === 'artifact' ? r.when : null, r.when ?? ''),
    },
    {
      id: 'matches',
      label: t('textSearch.columns.matches'),
      filter: 'number',
      width: 110,
      className: 'windows-artifact-number',
      cell: (r) => r.matches,
    },
    {
      id: TAGS_COLUMN,
      label: t('filesystemBrowser.tags'),
      filter: 'set',
      unsorted: true,
      noNot: true,
      options: tagFilterOptions(allTags),
      width: 140,
      cell: (r) => (r.hitTags.length > 0 ? <TagChips tags={r.hitTags} /> : ''),
    },
  ]

  return (
    <div className="main-panel" ref={panelRef}>
      <div
        className="main-panel-table"
        style={tableHeight != null ? { flex: `0 0 ${tableHeight}px` } : undefined}
      >
        <div className="filesystem-browser">
          <div className="fs-filter-bar windows-artifacts-bar">
            <strong>{term ? `« ${term.term} »` : ''}</strong>
            <span className="windows-artifacts-count">
              {term &&
                (matched === total
                  ? t('textSearch.count', { count: term.items, matches: term.matches })
                  : t('windowsArtifacts.rowCount', { count: matched, total }))}
              {matched > w.listed && ` (${t('windowsArtifacts.listCappedShort', { listed: w.listed })})`}
            </span>
            {search && (
              <span className="raw-search-meta" title={search.sources}>
                {[
                  search.sources,
                  search.kinds
                    .map((k) =>
                      k === 'journal' || k === 'no_journal'
                        ? t(`textSearch.${k}`)
                        : t(`artifactFilesList.origins.${k}`),
                    )
                    .join(', '),
                  search.usedIndex ? t('textSearch.withIndex') : t('textSearch.withoutIndex'),
                ].join(' — ')}
              </span>
            )}
            <input
              type="search"
              value={q.search}
              placeholder={t('windowsArtifacts.filter')}
              onChange={(e) => q.setSearch(e.target.value)}
              spellCheck={false}
            />
          </div>
          {search?.state === 'cancelled' && (
            <div className="fs-filter-bar raw-search-note">{t('textSearch.cancelled')}</div>
          )}
          {search?.note && (
            <div className="fs-filter-bar raw-search-note">
              {t('rawSearch.noteError', { detail: search.note })}
            </div>
          )}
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
                onOpenItem(selected)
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
              <p className="modal-note">{t('textSearch.none')}</p>
            ) : (
              <>
                <ResultsTable
                  columns={columns}
                  count={w.listed}
                  first={w.first}
                  shown={w.shown}
                  rowAt={w.rowAt}
                  rowKey={(r) => r.hitId}
                  rowH={w.rowH}
                  selectedIndex={w.selectedIndex}
                  widthsKey="textSearch.columnWidths"
                  sort={q.sort}
                  onSort={q.setSort}
                  filters={q.filters}
                  onFilter={(id, f) => q.setFilters((prev) => ({ ...prev, [id]: f ?? undefined }))}
                  onRowClick={(_, i) => w.select(i)}
                  onRowDoubleClick={onOpenItem}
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
                  { label: t('textSearch.open'), onSelect: () => onOpenItem(menu.hit) },
                  {
                    label: t('timeline.show'),
                    onSelect: () => {
                      const { origin, id, name, sourceId } = menu.hit
                      if (origin === 'rawHit' || origin === 'textHit') return
                      useTimelineStore
                        .getState()
                        .setTarget({ family: origin, ids: [id], name, sourceIds: [sourceId] })
                    },
                  },
                  {
                    label: t('search.tagResult'),
                    onSelect: () =>
                      setTagging({
                        target: { kind: 'textHits', ids: [menu.hit.hitId] },
                        name: `« ${term?.term ?? ''} » — ${menu.hit.name}`,
                      }),
                  },
                  {
                    label: t('textSearch.tag'),
                    onSelect: () =>
                      setTagging({ target: itemTagTarget(menu.hit), name: menu.hit.name }),
                  },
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
      <TextMatchesPane hit={selected} />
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
