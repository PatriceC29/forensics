import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getTimelineOdd, getTimelineOddCounts } from '../../../api/tauri'
import { useTimelineStore } from '../../../store/useTimelineStore'
import type { ArtifactFile, TimelineOdd, TimelineOddRow, TimelineRow } from '../../../types/bindings'
import { ContextMenu } from '../ContextMenu'
import { ResultsTable, type ResultColumn } from '../ResultsTable'
import { TagChips } from '../TagChips'
import { TagPickerModal } from '../TagPickerModal'
import { describedEvent } from '../../../utils/artifactCells'
import { doubtful, useClock } from '../useClock'
import { useWindowedResults } from '../useResultsQuery'
import { useTopSplit } from '../useTopSplit'
import { TimelineDetails } from './TimelineDetails'
import { eventTypeLabel, useSourceNames, type useTimeline } from './useTimeline'

const REASONS: TimelineOdd[] = ['unreadable', 'zero', 'tooOld', 'future']

// The dates no chart shows: never filled, unreadable, impossible. Listed with
// the reason, among the sources and categories ticked.
export function OddDates({
  tl,
  onOpen,
  onFileOpen,
}: {
  tl: ReturnType<typeof useTimeline>
  onOpen: (row: TimelineRow) => void
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t, i18n } = useTranslation()
  const { odd, set, sources, types } = useTimelineStore()
  const names = useSourceNames()
  const clock = useClock()
  const split = useTopSplit()
  const [menu, setMenu] = useState<{ x: number; y: number; row: TimelineRow } | null>(null)
  const [tagging, setTagging] = useState<TimelineRow | null>(null)
  const query = {
    sourceIds: sources && [...sources],
    eventTypes: types && [...types],
    users: null,
    matched: null,
    zone: null,
    start: 0,
    end: 1,
  }
  const reason = odd === 'all' ? null : odd
  const { data: counts, error } = useQuery({
    queryKey: ['timeline', 'oddCounts', tl.revision, query],
    queryFn: () => getTimelineOddCounts(query),
    enabled: tl.indexed,
    placeholderData: keepPreviousData,
  })
  const all = counts?.reduce((n, c) => n + c.count, 0) ?? 0
  const total = reason ? (counts?.find((c) => c.reason === reason)?.count ?? 0) : all
  const w = useWindowedResults<TimelineOddRow>({
    key: ['timeline', 'page', 'odd', tl.revision, query, reason, total, i18n.language],
    fetch: async (offset, limit) => ({
      items: (total === 0 ? [] : await getTimelineOdd(query, reason, offset, limit)).map((r) => ({
        ...r,
        row: describedEvent(r.row, t),
      })),
      matched: total,
      total,
    }),
    enabled: tl.indexed && counts != null,
  })
  const [current, setCurrent] = useState<TimelineOddRow | null>(null)
  const { selected } = w
  useEffect(() => {
    if (selected) setCurrent(selected)
  }, [selected])
  const number = (n: number) => n.toLocaleString(i18n.language)
  const label = (r: TimelineOdd) => t(`timeline.odd.reasons.${r}`, r)

  const columns: ResultColumn<TimelineOddRow>[] = [
    { id: 'reason', label: t('timeline.odd.reason'), filter: null, width: 270, cell: (r) => label(r.reason) },
    {
      id: 'raw',
      label: t('timeline.details.raw'),
      filter: null,
      width: 190,
      className: 'timeline-date',
      title: (r) => r.row.raw ?? '',
      cell: (r) => doubtful(r.row.raw ?? '', clock.event(r.row, null, r.row.raw)),
    },
    {
      id: 'type',
      label: t('timeline.columns.type'),
      filter: null,
      width: 240,
      cell: (r) => eventTypeLabel(r.row.key.eventType, t),
    },
    {
      id: 'title',
      label: t('timeline.columns.title'),
      filter: null,
      width: 300,
      title: (r) => [r.row.title, r.row.detail].filter(Boolean).join('\n'),
      cell: (r) =>
        r.row.gone ? <span className="timeline-gone">{t('timeline.gone')}</span> : r.row.title || r.row.path,
    },
    {
      id: 'source',
      label: t('timeline.columns.source'),
      filter: null,
      width: 160,
      cell: (r) => names.get(r.row.sourceId) ?? `#${r.row.sourceId}`,
    },
    {
      id: 'path',
      label: t('timeline.columns.path'),
      filter: null,
      width: 320,
      title: (r) => r.row.path ?? '',
      cell: (r) => r.row.path,
    },
    {
      id: 'tags',
      label: t('timeline.columns.tags'),
      filter: null,
      width: 130,
      cell: (r) => (r.row.tags.length > 0 ? <TagChips tags={r.row.tags} /> : ''),
    },
  ]
  const shown = total > 0 ? current : null

  return (
    <div className="main-panel timeline-view">
      <div className="fs-filter-bar timeline-toolbar">
        <button type="button" onClick={() => set({ odd: null })}>
          ‹ {t('timeline.odd.back')}
        </button>
        <strong>{t('timeline.odd.title')}</strong>
        <select
          aria-label={t('timeline.odd.reason')}
          value={odd ?? 'all'}
          onChange={(e) => {
            setCurrent(null)
            set({ odd: e.target.value as TimelineOdd | 'all' })
          }}
        >
          <option value="all">{t('timeline.odd.all', { count: number(all) })}</option>
          {REASONS.map((r) => (
            <option key={r} value={r}>
              {label(r)} ({number(counts?.find((c) => c.reason === r)?.count ?? 0)})
            </option>
          ))}
        </select>
        <span className="timeline-odd-note">{t('timeline.odd.note')}</span>
      </div>
      <div className="timeline-bottom" ref={split.mainRef}>
        <div
          className="timeline-list filesystem-browser"
          ref={split.topRef}
          style={split.topHeight != null ? { flex: `0 0 ${split.topHeight}px` } : undefined}
        >
          <div
            ref={w.scrollRef}
            className="partition-table-scroll"
            tabIndex={0}
            onScroll={w.onScroll}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && shown && !shown.row.gone) {
                e.preventDefault()
                onOpen(shown.row)
              } else w.onKeyDown(e)
            }}
          >
            {error || w.error ? (
              <div className="modal-error">{t('common.error', { detail: String(error ?? w.error) })}</div>
            ) : (
              <>
                <ResultsTable
                  columns={columns}
                  count={w.listed}
                  first={w.first}
                  shown={w.shown}
                  rowAt={w.rowAt}
                  rowKey={(r) => `${r.row.key.eventType}|${r.row.key.rowId}`}
                  rowH={w.rowH}
                  selectedIndex={w.selectedIndex}
                  widthsKey="timeline-odd"
                  sort={null}
                  onSort={() => {}}
                  filters={{}}
                  onFilter={() => {}}
                  onRowClick={(_, i) => w.select(i)}
                  onRowDoubleClick={(r) => !r.row.gone && onOpen(r.row)}
                  onRowContextMenu={(e, r, i) => {
                    w.select(i)
                    setMenu({ x: e.clientX, y: e.clientY, row: r.row })
                  }}
                />
                {counts && total === 0 && <p className="modal-note">{t('timeline.odd.none')}</p>}
              </>
            )}
          </div>
        </div>
        <div
          className="main-panel-split"
          onPointerDown={split.onSplitPointerDown}
          role="separator"
          aria-orientation="horizontal"
        />
        <TimelineDetails
          row={shown?.row ?? null}
          odd={shown?.reason}
          zone={null}
          sourceName={shown ? (names.get(shown.row.sourceId) ?? '') : ''}
          onOpen={onOpen}
          onPick={() => {}}
          onGoTo={() => {}}
          onTag={() => shown && setTagging(shown.row)}
          onFileOpen={onFileOpen}
        />
      </div>
      {menu && !menu.row.gone && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          onClose={() => setMenu(null)}
          items={[
            { label: t('timeline.open'), onSelect: () => onOpen(menu.row) },
            { label: t('timeline.tag'), onSelect: () => setTagging(menu.row) },
          ]}
        />
      )}
      {tagging && (
        <TagPickerModal
          target={{ kind: 'mixed', groups: [{ kind: tagging.family, ids: [tagging.key.rowId] }] }}
          targetName={tagging.title}
          onClose={() => setTagging(null)}
        />
      )}
    </div>
  )
}
