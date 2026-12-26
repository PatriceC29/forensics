import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  cancelJob,
  getTimelineChart,
  getTimelinePosition,
  startTimeline,
} from '../../../api/tauri'
import { useAppStore } from '../../../store/useAppStore'
import { useTimelineStore } from '../../../store/useTimelineStore'
import type { ArtifactFile, TimelineRow, TimelineState } from '../../../types/bindings'
import {
  clampWindow,
  clipSelection,
  eventDate,
  fromWall,
  lastOf,
  sameWindow,
  shift,
  tickState,
  toggle,
  wall,
  zoom,
  type TimeWindow,
} from '../../../utils/timeline'
import { TIMEZONE_OPTIONS, utcOffsetLabel } from '../../../utils/timezones'
import * as indexSel from '../../../utils/indexSelection'
import { rowNavigationTarget } from '../../../utils/rowNavigation'
import { ContextMenu } from '../ContextMenu'
import { ResultsTable, type ResultColumn } from '../ResultsTable'
import { TagPickerModal } from '../TagPickerModal'
import type { ItemKind, TagPickerTarget } from '../../../utils/tags'
import { TagChips } from '../TagChips'
import { doubtful, useClock } from '../useClock'
import { useWindowedResults } from '../useResultsQuery'
import { useTopSplit } from '../useTopSplit'
import { TimelineChart, type Lane } from './TimelineChart'
import { OddDates } from './OddDates'
import { TimelineDetails } from './TimelineDetails'
import { TimelineExport, type TimelineExportOf } from './TimelineExport'
import {
  CATEGORIES,
  categoryColor,
  eventPage,
  eventTypeLabel,
  useSourceNames,
  useTimeline,
  useTimelineCounts,
  useTimelineEvents,
  useTimelineFilter,
} from './useTimeline'
import { Told } from '../../../utils/told'

const UNITS = ['year', 'month', 'week', 'day', 'hour6', 'hour', 'minute15', 'minute5', 'minute', 'second10', 'second']
const LASTS = [
  ['last_day', 86_400],
  ['last_week', 7 * 86_400],
  ['last_month', 30 * 86_400],
] as const

// Rows tagged in one go at most, and read at a time.
const MAX_TAGGED = 10_000
const PAGE = 1_000
// Under this many events, the lanes show each of them.
const MAX_MARKERS = 400

const percent = (job: { done: number; total: number }) =>
  job.total > 0 ? Math.min(100, Math.floor((job.done * 100) / job.total)) : 0

// The Timeline tab: the events of the case counted over time, and listed.
export function TimelineView({
  visible,
  onOpen,
  onFileOpen,
  onError,
}: {
  visible: boolean
  // Goes to the element an event comes from, in its own view.
  onOpen: (row: TimelineRow) => void
  onFileOpen: (f: ArtifactFile) => void
  onError: (message: string) => void
}) {
  const { t, i18n } = useTranslation()
  useTimelineEvents(onError)
  const tl = useTimeline(visible)
  useTimelineFilter(tl.indexed, tl.revision, onError)
  const { state, zone, bounds, window: shown, query } = tl
  const view = useTimelineStore()
  const { set, jobs } = view
  const currentCase = useAppStore((s) => s.currentCase)
  const [room, setRoom] = useState(200)
  const split = useTopSplit()
  const lower = useTopSplit()

  const selection = useMemo(() => (shown ? clipSelection(view.selection, shown) : null), [view.selection, shown])
  const listed = selection ?? shown

  const by = view.mode === 'total' ? 'none' : view.mode === 'stacked' ? 'category' : view.laneBy
  const { data: chart, error: chartError } = useQuery({
    queryKey: ['timeline', 'chart', tl.revision, query, view.unit, by, room],
    queryFn: () => getTimelineChart(query!, view.unit === 'auto' ? null : view.unit, by, room),
    enabled: tl.ready && query != null,
    placeholderData: keepPreviousData,
  })
  const pageKey = ['timeline', 'page', tl.revision, query && { ...query, ...listed }, view.desc, i18n.language]
  const queryClient = useQueryClient()
  const w = useWindowedResults<TimelineRow>({
    key: pageKey,
    fetch: async (offset, limit) => {
      const page = await eventPage({ ...query!, ...listed! }, view.desc, offset, limit, t)
      // Updated since, a part at a time: other events at the same places. All
      // that is shown is asked again, never two states of the index in one list.
      if (page.revision !== tl.revision)
        queryClient.setQueryData<TimelineState>(['timeline', 'state'], (s) => s && { ...s, revision: page.revision })
      return { items: page.rows, matched: page.total, total: page.total }
    },
    enabled: tl.ready && query != null,
  })

  // The event looked at stays the one looked at: found again when the order,
  // the period, the filters or the index change, let go of when it is no
  // longer among them.
  const [current, setCurrent] = useState<TimelineRow | null>(null)
  const { selected, landAt } = w
  useEffect(() => {
    if (selected) setCurrent(selected)
  }, [selected])
  const pageKeyText = JSON.stringify(pageKey)
  const latest = useRef({ current, query, listed })
  latest.current = { current, query, listed }
  useEffect(() => {
    setPicked(indexSel.NONE)
    const { current, query, listed } = latest.current
    // Asked for by name (an element's date), else the one looked at.
    const { focus, set } = useTimelineStore.getState()
    const wanted = focus ?? current?.key
    if (!tl.ready || !wanted || !query || !listed) return
    let dropped = false
    getTimelinePosition({ ...query, ...listed }, view.desc, wanted)
      .then((at) => {
        if (dropped) return
        if (focus) set({ focus: null })
        if (at == null) setCurrent(null)
        else landAt(at)
      })
      .catch(() => {})
    return () => {
      dropped = true
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [pageKeyText, tl.ready, view.focus])
  const casePath = currentCase?.path
  useEffect(() => setCurrent(null), [casePath])

  // The rows of a multiple selection, by position; none: the one selected.
  const [picked, setPicked] = useState(indexSel.NONE)
  const [tagging, setTagging] = useState<{ target: TagPickerTarget; name: string } | null>(null)
  const [exporting, setExporting] = useState<TimelineExportOf | null>(null)
  const [menu, setMenu] = useState<{ x: number; y: number; row: TimelineRow } | null>(null)
  const anchor = useRef(0)
  function pick(i: number, e: { shiftKey: boolean; metaKey: boolean; ctrlKey: boolean }) {
    if (e.shiftKey && w.selectedIndex != null) setPicked(indexSel.span(anchor.current, i))
    else {
      const more = indexSel.isToggleClick(e)
      const from = picked.length > 0 || w.selectedIndex == null ? picked : indexSel.single(w.selectedIndex)
      setPicked(more ? indexSel.toggle(from, i) : indexSel.NONE)
      anchor.current = i
    }
    w.select(i)
  }

  // The elements of the rows selected, wherever they are in the list.
  async function tagSelection() {
    if (!query || !listed) return
    try {
      if (indexSel.count(picked) > MAX_TAGGED) {
        onError(t('timeline.tooMany', { max: MAX_TAGGED.toLocaleString(i18n.language) }))
        return
      }
      const rows: TimelineRow[] = []
      if (indexSel.count(picked) < 2) {
        if (current) rows.push(current)
      } else {
        for (let n = 0; n < indexSel.count(picked); n += PAGE) {
          rows.push(
            ...(await indexSel.readRanges(picked, n, PAGE, async (from, count) => {
              const page = await eventPage({ ...query, ...listed }, view.desc, from, count, t)
              // The places chosen are those of the list shown.
              if (page.revision !== tl.revision) throw new Told(t('timeline.changed'))
              return page.rows
            })),
          )
        }
      }
      // An element has several dates: it is tagged once.
      const groups = new Map<ItemKind, Set<number>>()
      for (const r of rows) {
        if (r.gone) continue
        if (!groups.has(r.family)) groups.set(r.family, new Set())
        groups.get(r.family)!.add(r.key.rowId)
      }
      const count = [...groups.values()].reduce((n, ids) => n + ids.size, 0)
      if (count === 0) return
      setTagging({
        target: { kind: 'mixed', groups: [...groups].map(([kind, ids]) => ({ kind, ids: [...ids] })) },
        name: count === 1 ? rows[0].title : t('timeline.elements', { count }),
      })
    } catch (e) {
      onError(String(e))
    }
  }

  // Few enough to be seen one by one.
  const single = view.mode === 'lanes' && chart != null && chart.total <= MAX_MARKERS
  const { data: markers } = useQuery({
    queryKey: ['timeline', 'markers', tl.revision, query, i18n.language],
    queryFn: () => eventPage(query!, false, 0, MAX_MARKERS, t),
    enabled: tl.ready && query != null && single,
  })

  const sourceNames = useSourceNames()
  const clock = useClock()
  const { all } = useTimelineCounts(tl)
  // The types of each category the case has: what a legend's entry stands for.
  const typesOf = useMemo(() => {
    const types = new Map<string, string[]>()
    for (const c of all) {
      const known = types.get(c.category) ?? []
      if (!known.includes(c.eventType)) types.set(c.category, [...known, c.eventType])
    }
    return types
  }, [all])
  const allTypes = useMemo(() => [...typesOf.values()].flat(), [typesOf])
  const categories: Lane[] = useMemo(
    () =>
      CATEGORIES.filter((c) => typesOf.has(c)).map((c) => ({
        key: c,
        label: t(`timeline.categories.${c}`),
        color: categoryColor(c),
      })),
    [typesOf, t],
  )
  const lanes: Lane[] = useMemo(() => {
    if (by !== 'source')
      return view.mode === 'stacked'
        ? categories
        : categories.filter((c) => typesOf.get(c.key)?.some((type) => !view.types || view.types.has(type)))
    return [...new Set(all.map((c) => c.sourceId))]
      .filter((id) => !view.sources || view.sources.has(id))
      .map((id) => ({ key: String(id), label: sourceNames.get(id) ?? `#${id}`, color: 'var(--accent)' }))
      .sort((a, b) => a.label.localeCompare(b.label))
  }, [by, view.mode, view.types, view.sources, categories, typesOf, all, sourceNames])
  const laneOf = useCallback(
    (r: TimelineRow) => (by === 'source' ? String(r.sourceId) : r.category),
    [by],
  )
  // A lane's group of events: their period, and that lane alone -- seen in the
  // panel, undone by « Retirer les filtres ».
  function takeLane(key: string, selection: TimeWindow) {
    if (by === 'source') set({ selection, sources: new Set([Number(key)]) })
    else
      set({
        selection,
        types: new Set((typesOf.get(key) ?? []).filter((type) => !view.types || view.types.has(type))),
      })
  }
  function goToEvent(row: TimelineRow) {
    setCurrent(row)
    set({ focus: row.key })
  }
  const filters = [
    view.sources && t('timeline.sources'),
    view.types && t('timeline.events'),
    view.users && t('timeline.users'),
    view.tags.length > 0 && t('timeline.tags'),
    view.text.trim() !== '' && t('timeline.text'),
  ].filter((f): f is string => !!f)

  const setWindow = useCallback(
    (window: TimeWindow) => {
      if (!bounds) return
      const next = clampWindow(window, bounds)
      const kept = clipSelection(useTimelineStore.getState().selection, next)
      set({
        window: sameWindow(next, bounds) ? null : next,
        // Zoomed onto it: it is the window now.
        selection: sameWindow(kept, next) ? null : kept,
      })
    },
    [bounds, set],
  )
  const select = useCallback((selection: TimeWindow | null) => set({ selection }), [set])

  if (!currentCase) return <Empty>{t('timeline.noCase')}</Empty>
  if (tl.stateError) return <Empty>{t('common.error', { detail: String(tl.stateError) })}</Empty>
  if (!state) return <Empty>{t('common.loading')}</Empty>
  if (!state.prepared || tl.revision === 0) {
    const build = jobs.build
    return (
      <Empty>
        <h2>{t('timeline.prepareTitle')}</h2>
        <p>{t('timeline.prepareText')}</p>
        {/* Prepared, and nothing in the case had a date. */}
        {state.prepared && !build && <p>{t('timeline.empty')}</p>}
        <div className="progress-bar" style={{ visibility: build ? undefined : 'hidden' }}>
          <div className="progress-bar-fill" style={{ width: `${build ? percent(build) : 0}%` }} />
        </div>
        <p className="timeline-prepare-status" style={{ visibility: build ? undefined : 'hidden' }}>
          {t('timeline.building', {
            done: (build?.done ?? 0).toLocaleString(i18n.language),
            total: (build?.total ?? 0).toLocaleString(i18n.language),
          })}
        </p>
        <div className="timeline-prepare-actions">
          <button
            type="button"
            className="modal-action-primary"
            disabled={build != null}
            onClick={() => void startTimeline().catch((e) => onError(String(e)))}
          >
            {t('timeline.prepare')}
          </button>
          <button
            type="button"
            disabled={build == null}
            onClick={() => build && void cancelJob(build.jobId).catch(() => {})}
          >
            {t('timeline.stop')}
          </button>
        </div>
      </Empty>
    )
  }

  if (view.odd) return <OddDates tl={tl} onOpen={onOpen} onFileOpen={onFileOpen} />

  function exportRows(ranges: indexSel.Ranges, selection: boolean) {
    if (query && listed)
      setExporting({ query: { ...query, ...listed }, desc: view.desc, revision: tl.revision, ranges, selection })
  }
  const number = (n: number) => n.toLocaleString(i18n.language)
  const stale = state.parts.some((p) => p.state !== 'ready')
  const offset = (ts: number) => (zone ? `UTC${utcOffsetLabel(zone, new Date(ts * 1000))}` : 'UTC')
  // The first and last seconds of a period, `said` with their offsets.
  const period = (p: TimeWindow, said = false) =>
    [p.start, p.end - 1].map((ts) => wall(ts, zone) + (said ? ` ${offset(ts)}` : '')).join(' → ')
  const blocked = !shown || !bounds
  const doubt = (r: TimelineRow) => clock.event(r, zone)
  const dateTitle = (r: TimelineRow) =>
    [
      r.key.local && r.precision !== 'day' ? t('timeline.localHint') : `${eventDate(r, zone)}${r.precision === 'day' ? '' : ` ${offset(r.utc)}`}`,
      r.fall && t(`timeline.${r.fall}Hint`),
      doubt(r),
    ]
      .filter(Boolean)
      .join('\n')

  const columns: ResultColumn<TimelineRow>[] = [
    {
      id: 'date',
      label: t('timeline.columns.date'),
      filter: null,
      sorted: true,
      width: 190,
      className: 'timeline-date',
      title: dateTitle,
      cell: (r) => doubtful(eventDate(r, zone), doubt(r) && dateTitle(r)),
    },
    {
      id: 'category',
      label: t('timeline.columns.category'),
      filter: null,
      width: 130,
      cell: (r) => t(`timeline.categories.${r.category}`, r.category),
    },
    {
      id: 'type',
      label: t('timeline.columns.type'),
      filter: null,
      width: 220,
      title: (r) => eventTypeLabel(r.key.eventType, t),
      cell: (r) => eventTypeLabel(r.key.eventType, t),
    },
    {
      id: 'title',
      label: t('timeline.columns.title'),
      filter: null,
      width: 320,
      title: (r) => [r.title, r.detail].filter(Boolean).join('\n'),
      cell: (r) =>
        r.gone ? (
          <span className="timeline-gone">{t('timeline.gone')}</span>
        ) : (
          <>
            {r.title || r.path}
            {r.detail && <span className="timeline-detail"> · {r.detail}</span>}
          </>
        ),
    },
    {
      id: 'source',
      label: t('timeline.columns.source'),
      filter: null,
      width: 160,
      title: (r) => sourceNames.get(r.sourceId) ?? '',
      cell: (r) => sourceNames.get(r.sourceId) ?? `#${r.sourceId}`,
    },
    {
      id: 'user',
      label: t('timeline.columns.user'),
      filter: null,
      width: 110,
      cell: (r) => r.user,
    },
    {
      id: 'path',
      label: t('timeline.columns.path'),
      filter: null,
      width: 320,
      title: (r) => r.path ?? '',
      cell: (r) => r.path ?? '',
    },
    {
      id: 'tags',
      label: t('timeline.columns.tags'),
      filter: null,
      width: 130,
      cell: (r) => (r.tags.length > 0 ? <TagChips tags={r.tags} /> : ''),
    },
  ]

  return (
    <div className="main-panel timeline-view">
      <div className="fs-filter-bar timeline-toolbar">
        <PeriodField
          label={t('timeline.from')}
          at={shown?.start ?? null}
          zone={zone}
          onChange={(start) => shown && start < shown.end && setWindow({ start, end: shown.end })}
        />
        <span aria-hidden="true">→</span>
        <PeriodField
          label={t('timeline.to')}
          // Its last second, as the periods are written everywhere here.
          at={shown ? shown.end - 1 : null}
          zone={zone}
          onChange={(last) => shown && last >= shown.start && setWindow({ start: shown.start, end: last + 1 })}
        />
        <span className="timeline-buttons">
          <button type="button" disabled={blocked || view.window == null} onClick={() => bounds && setWindow(bounds)}>
            {t('timeline.whole')}
          </button>
          {LASTS.map(([key, seconds]) => (
            <button
              key={key}
              type="button"
              title={t('timeline.lastHint')}
              disabled={blocked}
              onClick={() => shown && bounds && setWindow(lastOf(shown, seconds, bounds))}
            >
              {t(`timeline.${key}`)}
            </button>
          ))}
        </span>
        <span className="timeline-buttons">
          {(
            [
              ['previous', '‹', () => shift(shown!, -1, bounds!), shown?.start === bounds?.start],
              ['next', '›', () => shift(shown!, 1, bounds!), shown?.end === bounds?.end],
              ['zoomIn', '+', () => zoom(shown!, 0.5, bounds!, selection ? (selection.start + selection.end) / 2 : undefined), false],
              ['zoomOut', '−', () => zoom(shown!, 2, bounds!), view.window == null],
            ] as const
          ).map(([key, sign, go, off]) => (
            <button
              key={key}
              type="button"
              className="timeline-sign"
              title={t(`timeline.${key}`)}
              aria-label={t(`timeline.${key}`)}
              disabled={blocked || off}
              onClick={() => setWindow(go())}
            >
              {sign}
            </button>
          ))}
        </span>
        <span className="timeline-buttons" role="group" aria-label={t('timeline.mode')}>
          {(['total', 'stacked', 'lanes'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              className={'timeline-mode' + (view.mode === mode ? ' active' : '')}
              title={t(`timeline.modes.${mode}`)}
              aria-label={t(`timeline.modes.${mode}`)}
              aria-pressed={view.mode === mode}
              onClick={() => set({ mode })}
            >
              <ModeIcon mode={mode} />
            </button>
          ))}
          <select
            aria-label={t('timeline.laneBy')}
            title={t('timeline.laneBy')}
            disabled={view.mode !== 'lanes'}
            value={view.laneBy}
            onChange={(e) => set({ laneBy: e.target.value as 'category' | 'source' })}
          >
            <option value="category">{t('timeline.byCategory')}</option>
            <option value="source">{t('timeline.bySource')}</option>
          </select>
        </span>
        <label>
          {t('timeline.groupBy')}
          <select
            value={view.unit}
            title={chart?.tooFine ? t('timeline.tooFine', { unit: t(`timeline.units.${chart.unit}`, chart.unit).toLowerCase() }) : undefined}
            className={'timeline-unit' + (chart?.tooFine ? ' timeline-unit--other' : '')}
            onChange={(e) => set({ unit: e.target.value })}
          >
            <option value="auto">
              {chart ? t('timeline.units.autoIs', { unit: t(`timeline.units.${chart.unit}`, chart.unit).toLowerCase() }) : t('timeline.units.auto')}
            </option>
            {UNITS.map((u) => (
              <option key={u} value={u}>
                {t(`timeline.units.${u}`, u)}
              </option>
            ))}
          </select>
        </label>
        <label>
          {t('timeline.zone')}
          <select className="timeline-zone" value={view.zone} onChange={(e) => set({ zone: e.target.value })}>
            <option value="case">{t('timeline.zoneCase', { zone: currentCase.displayTimezone ?? 'UTC' })}</option>
            <option value="UTC">UTC</option>
            {TIMEZONE_OPTIONS.filter((o) => o.value !== 'UTC').map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </label>
        <button
          type="button"
          disabled={filters.length === 0}
          title={filters.length > 0 ? t('timeline.filtersOn', { list: filters.join(', ') }) : undefined}
          onClick={() => set({ sources: null, types: null, users: null, tags: [], text: '' })}
        >
          {t('timeline.clearFilters')}
        </button>
        <button
          type="button"
          className="timeline-sign"
          title={t(view.chartHidden ? 'timeline.showChart' : 'timeline.hideChart')}
          aria-label={t(view.chartHidden ? 'timeline.showChart' : 'timeline.hideChart')}
          aria-expanded={!view.chartHidden}
          onClick={() => set({ chartHidden: !view.chartHidden })}
        >
          {view.chartHidden ? '▸' : '▾'}
        </button>
        <button
          type="button"
          className="timeline-state"
          disabled={jobs.build != null || !stale}
          title={stale ? t('timeline.staleHint') : undefined}
          onClick={() => void startTimeline().catch((e) => onError(String(e)))}
        >
          {jobs.build
            ? t('timeline.updating', { pct: percent(jobs.build) })
            : stale
              ? t('timeline.stale')
              : t('timeline.upToDate')}
        </button>
      </div>

      <div className="timeline-main" ref={split.mainRef}>
        <div
          className="timeline-top"
          hidden={view.chartHidden}
          ref={split.topRef}
          style={split.topHeight != null ? { flex: `0 0 ${split.topHeight}px` } : undefined}
        >
          {view.mode === 'stacked' && (
            <div className="timeline-legend">
              {categories.map((c) => {
                const state = tickState(view.types, typesOf.get(c.key) ?? [])
                return (
                  <button
                    key={c.key}
                    type="button"
                    className={state === 'none' ? 'timeline-legend--off' : undefined}
                    aria-pressed={state !== 'none'}
                    title={t('timeline.legendHint')}
                    onClick={() => set({ types: toggle(allTypes, view.types, typesOf.get(c.key) ?? []) })}
                  >
                    <i style={{ background: c.color }} aria-hidden="true" />
                    {c.label}
                  </button>
                )
              })}
            </div>
          )}
          {shown && bounds ? (
            <TimelineChart
              chart={chart}
              mode={view.mode}
              lanes={lanes}
              events={single ? (markers?.rows ?? null) : null}
              laneOf={laneOf}
              onLane={takeLane}
              onPick={goToEvent}
              window={shown}
              selection={selection}
              doubts={clock.doubts.filter((d) => !view.sources || view.sources.has(d.sourceId))}
              zone={zone}
              onRoom={setRoom}
              onSelect={select}
              onZoom={setWindow}
            />
          ) : (
            <p className="modal-note">{t('timeline.empty')}</p>
          )}
        </div>
        <div
          className="main-panel-split"
          hidden={view.chartHidden}
          onPointerDown={split.onSplitPointerDown}
          role="separator"
          aria-orientation="horizontal"
        />
        <div className="timeline-bottom" ref={lower.mainRef}>
        <div
          className="timeline-list filesystem-browser"
          ref={lower.topRef}
          style={lower.topHeight != null ? { flex: `0 0 ${lower.topHeight}px` } : undefined}
        >
          <div className="fs-filter-bar windows-artifacts-bar timeline-range">
            <strong title={listed ? period(listed, true) : undefined}>{listed ? period(listed) : ''}</strong>
            <span className="timeline-count" style={{ visibility: tl.ready && !w.isLoading ? undefined : 'hidden' }}>
              {t('timeline.eventCount', { count: w.matched, shown: number(w.matched) })}
              {w.matched > w.listed && ` (${t('timeline.listCapped', { listed: number(w.listed) })})`}
            </span>
            <span className="timeline-buttons">
              <button
                type="button"
                disabled={!selection}
                title={t('timeline.zoomSelectionHint')}
                onClick={() => selection && setWindow(selection)}
              >
                {t('timeline.zoomSelection')}
              </button>
              <button type="button" disabled={!selection} onClick={() => select(null)}>
                {t('timeline.clearSelection')}
              </button>
            </span>
            <button
              type="button"
              className="timeline-search-stop"
              style={{ visibility: jobs.search ? undefined : 'hidden' }}
              title={t('timeline.stop')}
              onClick={() => jobs.search && void cancelJob(jobs.search.jobId).catch(() => {})}
            >
              {t('timeline.searching', { pct: jobs.search ? percent(jobs.search) : 0 })} ✕
            </button>
            <button
              type="button"
              disabled={!tl.ready || w.isLoading || w.matched === 0}
              title={t('timeline.export.allHint')}
              onClick={() => exportRows(indexSel.all(w.matched), false)}
            >
              {t('timeline.export.all')}
            </button>
            <input
              type="search"
              value={view.text}
              placeholder={t('timeline.search')}
              onChange={(e) => set({ text: e.target.value })}
              spellCheck={false}
            />
          </div>
          <div
            ref={w.scrollRef}
            className="partition-table-scroll"
            tabIndex={0}
            onScroll={w.onScroll}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && current && !current.gone) {
                e.preventDefault()
                onOpen(current)
                return
              }
              if (w.selectedIndex == null || !e.shiftKey) {
                w.onKeyDown(e)
                const to = rowNavigationTarget(e, w.selectedIndex ?? -1, w.listed)
                if (to != null) {
                  anchor.current = to
                  setPicked(indexSel.NONE)
                }
                return
              }
              const to = rowNavigationTarget(e, w.selectedIndex, w.listed)
              if (to != null) {
                setPicked(indexSel.span(anchor.current, to))
                w.goTo(to)
              }
            }}
          >
            {tl.ready && (chartError || w.error) ? (
              <div className="modal-error">{t('common.error', { detail: String(chartError ?? w.error) })}</div>
            ) : (
              <>
                <ResultsTable
                  columns={columns}
                  count={w.listed}
                  first={w.first}
                  shown={w.shown}
                  rowAt={w.rowAt}
                  rowKey={(r) => `${r.key.eventType}|${r.key.rowId}|${r.key.ts}|${r.key.ns}`}
                  rowH={w.rowH}
                  selectedIndex={w.selectedIndex}
                  isSelected={(i) => indexSel.has(picked, i)}
                  widthsKey="timeline"
                  sort={{ id: 'date', desc: view.desc }}
                  onSort={() => set({ desc: !view.desc })}
                  filters={{}}
                  onFilter={() => {}}
                  onRowClick={(_, i, e) => pick(i, e)}
                  onRowDoubleClick={(r) => !r.gone && onOpen(r)}
                  onRowContextMenu={(e, r, i) => {
                    if (!indexSel.has(picked, i)) {
                      setPicked(indexSel.NONE)
                      anchor.current = i
                    }
                    w.select(i)
                    setMenu({ x: e.clientX, y: e.clientY, row: r })
                  }}
                />
                {tl.ready && !w.isLoading && w.matched === 0 && (
                  <p className="modal-note">
                    {[view.sources, view.types, view.users].some((s) => s?.size === 0)
                      ? t('timeline.nothingTicked')
                      : filters.length > 0
                        ? t('timeline.noEvent', { list: filters.join(', ') })
                        : t('timeline.noActivity')}{' '}
                    {stale && t('timeline.noEventStale')}
                  </p>
                )}
              </>
            )}
            {menu && (
              <ContextMenu
                x={menu.x}
                y={menu.y}
                onClose={() => setMenu(null)}
                items={[
                  {
                    label: t('timeline.open'),
                    disabled: menu.row.gone ? t('timeline.gone') : undefined,
                    onSelect: () => onOpen(menu.row),
                  },
                  {
                    label: t('timeline.tag'),
                    // Of several rows, those still there are tagged.
                    disabled: menu.row.gone && indexSel.count(picked) < 2 ? t('timeline.gone') : undefined,
                    onSelect: () => void tagSelection(),
                  },
                  {
                    label: t('timeline.export.selection'),
                    onSelect: () => {
                      if (indexSel.count(picked) > 1) exportRows(picked, true)
                      else if (w.selectedIndex != null) exportRows(indexSel.single(w.selectedIndex), true)
                    },
                  },
                  {
                    label: t('timeline.copyDate'),
                    separator: true,
                    onSelect: () => void navigator.clipboard.writeText(eventDate(menu.row, zone)),
                  },
                  {
                    label: t('timeline.copyPath'),
                    disabled: menu.row.path ? undefined : t(menu.row.gone ? 'timeline.gone' : 'timeline.noPath'),
                    onSelect: () => void navigator.clipboard.writeText(menu.row.path ?? ''),
                  },
                ]}
              />
            )}
          </div>
        </div>
        <div
          className="main-panel-split"
          onPointerDown={lower.onSplitPointerDown}
          role="separator"
          aria-orientation="horizontal"
        />
        <TimelineDetails
          row={current}
          zone={zone}
          sourceName={current ? (sourceNames.get(current.sourceId) ?? '') : ''}
          onOpen={onOpen}
          onPick={goToEvent}
          onGoTo={(window) => {
            setWindow(window)
            if (current) set({ focus: current.key })
          }}
          onTag={() => void tagSelection()}
          onFileOpen={onFileOpen}
        />
        </div>
      </div>
      {exporting && (
        <TimelineExport of={exporting} onClose={() => setExporting(null)} onError={onError} />
      )}
      {tagging && (
        <TagPickerModal target={tagging.target} targetName={tagging.name} onClose={() => setTagging(null)} />
      )}
    </div>
  )
}

// Bars, stacked bars, lanes.
function ModeIcon({ mode }: { mode: 'total' | 'stacked' | 'lanes' }) {
  const bars =
    mode === 'lanes'
      ? [[1, 2, 8, 3], [5, 7, 10, 3], [2, 12, 6, 3]]
      : mode === 'total'
        ? [[1, 8, 3, 7], [6, 3, 3, 12], [11, 6, 3, 9]]
        : [[1, 8, 3, 3], [1, 12, 3, 3], [6, 3, 3, 5], [6, 9, 3, 6], [11, 6, 3, 3], [11, 10, 3, 5]]
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
      {bars.map(([x, y, width, height]) => (
        <rect key={`${x} ${y}`} x={x} y={y} width={width} height={height} fill="currentColor" />
      ))}
    </svg>
  )
}

function Empty({ children }: { children: React.ReactNode }) {
  return (
    <div className="main-panel">
      <div className="tab-content-empty timeline-empty">{children}</div>
    </div>
  )
}

// A bound of the period, typed in the zone shown; taken when left or on Enter
// (a date being typed passes through others).
function PeriodField({
  label,
  at,
  zone,
  onChange,
}: {
  label: string
  at: number | null
  zone: string | null
  onChange: (at: number) => void
}) {
  const shown = at == null ? '' : wall(at, zone).replace(' ', 'T')
  const [typed, setTyped] = useState(shown)
  // Before the screen is painted: the date taken does not go back for an instant.
  useLayoutEffect(() => setTyped(shown), [shown])
  const commit = () => {
    const next = typed === shown ? null : fromWall(typed, zone)
    if (next != null) onChange(next)
    // Refused, or outside what the case has: the period shown is what it says.
    setTyped(shown)
  }
  return (
    <input
      type="datetime-local"
      step={1}
      aria-label={label}
      title={label}
      disabled={at == null}
      value={typed}
      onChange={(e) => setTyped(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === 'Enter') commit()
        if (e.key === 'Escape') setTyped(shown)
      }}
    />
  )
}
