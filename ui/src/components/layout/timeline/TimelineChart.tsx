import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react'
import { useTranslation } from 'react-i18next'
import type { TimelineChart as Chart, TimelineRow } from '../../../types/bindings'
import { doubtful, useClock } from '../useClock'
import {
  barAt,
  barsWindow,
  clipSelection,
  clusters,
  eventDate,
  labelled,
  niceMax,
  tickLabel,
  wall,
  type TimeWindow,
} from '../../../utils/timeline'

export type ChartMode = 'total' | 'stacked' | 'lanes'

export interface Lane {
  // A series' key: a category, or a source's id.
  key: string
  label: string
  color: string
}

interface TimelineChartProps {
  chart: Chart | undefined
  mode: ChartMode
  // The series in their order, stacked from the bottom or one under the other.
  lanes: Lane[]
  // The window's events one by one, when they are few enough to be (lanes).
  events?: TimelineRow[] | null
  // The lane an event is in.
  laneOf?: (row: TimelineRow) => string
  window: TimeWindow
  selection: TimeWindow | null
  // An instant to point at (the event a context is of).
  mark?: number
  // When the clock that gave the dates was wrong (`useClock`).
  doubts?: TimeWindow[]
  zone: string | null
  // How many bars there is room for.
  onRoom: (bars: number) => void
  onSelect: (selection: TimeWindow | null) => void
  onZoom: (window: TimeWindow) => void
  // Several events of a lane: their period, that lane alone.
  onLane?: (key: string, window: TimeWindow) => void
  onPick?: (row: TimelineRow) => void
}

const RIGHT = 14
const TOP = 10
const BOTTOM = 24
// A bar and its gap at least, in pixels.
const PITCH = 5
const LANE = 34
const LANE_FOLDED = 14

const NO_BARS: number[] = []

// The events counted by period: all together, stacked by category, or a lane
// each. A click takes a bar, dragging a range, the handles change it; a double
// click goes into a bar. Keyboard: arrows (with Shift, a range), Enter goes
// in, Escape lets go.
export function TimelineChart({
  chart,
  mode,
  lanes,
  events,
  laneOf,
  window: shown,
  selection,
  mark,
  doubts = [],
  zone,
  onRoom,
  onSelect,
  onZoom,
  onLane,
  onPick,
}: TimelineChartProps) {
  const { t, i18n } = useTranslation()
  const clock = useClock()
  const boxRef = useRef<HTMLDivElement | null>(null)
  const [size, setSize] = useState({ width: 800, height: 180 })
  const [hover, setHover] = useState<{ bar: number; lane: string | null } | null>(null)
  const [hoverEvents, setHoverEvents] = useState<{ x: number; rows: TimelineRow[] } | null>(null)
  // The bar the keyboard is at, and where its range began.
  const [cursor, setCursor] = useState<{ at: number; from: number } | null>(null)
  // The range being dragged, in bars, before it is the selection.
  const [drag, setDrag] = useState<{ from: number; to: number } | null>(null)
  const dragging = useRef<{ from: number; to: number; lane: string | null } | null>(null)
  const [folded, setFolded] = useState<ReadonlySet<string>>(new Set())

  const left = mode === 'lanes' ? 172 : 58
  useEffect(() => {
    const el = boxRef.current
    if (!el) return
    const measure = () => {
      // Hidden (another tab): what it was drawn for stands.
      if (el.clientWidth === 0) return
      setSize({ width: el.clientWidth, height: el.clientHeight })
      // By tens, so that dragging a border does not ask at each pixel.
      const room = Math.floor((el.clientWidth - left - RIGHT) / PITCH / 10) * 10
      onRoom(Math.max(40, Math.min(250, room)))
    }
    const watch = new ResizeObserver(measure)
    watch.observe(el)
    measure()
    return () => watch.disconnect()
  }, [onRoom, left])
  useEffect(() => setCursor(null), [chart?.bounds])

  const width = Math.max(100, size.width - left - RIGHT)
  const height = Math.max(40, size.height - TOP - BOTTOM)
  const bounds = chart?.bounds ?? NO_BARS
  const bars = Math.max(0, bounds.length - 1)
  const series = useMemo(() => new Map(chart?.series.map((s) => [s.key, s.counts])), [chart])
  const totals = useMemo(
    () => Array.from({ length: bars }, (_, i) => (chart?.series ?? []).reduce((n, s) => n + s.counts[i], 0)),
    [chart, bars],
  )
  const top = niceMax(Math.max(0, ...totals))
  // Every bar has the same width: a month is one, whatever its days.
  const pitch = bars > 0 ? width / bars : width
  const x = (bar: number) => left + bar * pitch
  const y = (n: number) => TOP + height - (n / top) * height
  const instantX = (ts: number) => {
    const b = barAt(bounds, ts)
    const part = (ts - bounds[b]) / (bounds[b + 1] - bounds[b])
    return x(b + Math.max(0, Math.min(1, part)))
  }
  const number = (n: number) => n.toLocaleString(i18n.language)
  const range = (from: number, to: number) => `${wall(from, zone)} → ${wall(to - 1, zone)}`
  const count = (n: number) => t('timeline.eventCount', { count: n, shown: number(n) })

  const pointX = (e: { clientX: number }) => e.clientX - (boxRef.current?.getBoundingClientRect().left ?? 0)
  const barOf = (e: { clientX: number }) =>
    Math.max(0, Math.min(bars - 1, Math.floor((pointX(e) - left) / pitch)))
  const laneAt = (target: EventTarget) =>
    (target as Element).closest?.('[data-lane]')?.getAttribute('data-lane') ?? null

  function startDrag(e: PointerEvent, from: number, lane: string | null) {
    if (e.button !== 0 || bars === 0) return
    e.preventDefault()
    e.stopPropagation()
    boxRef.current?.focus()
    boxRef.current?.setPointerCapture(e.pointerId)
    dragging.current = { from, to: barOf(e), lane }
    setDrag(dragging.current)
  }
  // On the plot, not on the lanes' names or their scrollbar.
  const inPlot = (e: { clientX: number }) => pointX(e) >= left && pointX(e) <= left + width

  function onMove(e: PointerEvent) {
    if (bars === 0) return
    const bar = barOf(e)
    setHover(inPlot(e) ? { bar, lane: laneAt(e.target) } : null)
    if (dragging.current && dragging.current.to !== bar) {
      dragging.current = { ...dragging.current, to: bar }
      setDrag(dragging.current)
    }
  }
  function onUp() {
    const done = dragging.current
    dragging.current = null
    setDrag(null)
    if (!done) return
    const w = barsWindow(bounds, done.from, done.to, shown)
    if (done.lane != null && done.from === done.to && w && onLane) onLane(done.lane, w)
    else onSelect(w)
  }

  function onKeyDown(e: KeyboardEvent) {
    if (bars === 0 || e.target !== boxRef.current) return
    if (e.key === 'Escape' && (selection || cursor)) {
      setCursor(null)
      onSelect(null)
    } else if (e.key === 'Enter' && selection) {
      onZoom(selection)
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowRight' || e.key === 'Home' || e.key === 'End') {
      const start =
        cursor?.at ?? (selection ? barAt(bounds, selection.start) : e.key === 'ArrowLeft' ? bars : -1)
      const at =
        e.key === 'Home'
          ? 0
          : e.key === 'End'
            ? bars - 1
            : Math.max(0, Math.min(bars - 1, start + (e.key === 'ArrowLeft' ? -1 : 1)))
      const from = e.shiftKey && cursor ? cursor.from : at
      setCursor({ at, from })
      onSelect(barsWindow(bounds, from, at, shown))
    } else return
    e.preventDefault()
  }

  const picked = drag ? barsWindow(bounds, drag.from, drag.to, shown) : bars > 0 ? selection : null
  const out = (i: number) =>
    picked && (bounds[i + 1] <= picked.start || bounds[i] >= picked.end) ? ' timeline-bar--out' : ''
  const tipped = drag ? drag.to : (hover?.bar ?? cursor?.at ?? null)
  const gap = pitch >= 6 ? 2 : 1

  function histogram() {
    return (
      <svg className="timeline-plot" width={size.width} height={size.height} aria-hidden="true">
        {[0, 0.25, 0.5, 0.75, 1].map((part) => (
          <g key={part}>
            <line
              className={part === 0 ? 'timeline-axis' : 'timeline-grid'}
              x1={left}
              x2={left + width}
              y1={y(top * part)}
              y2={y(top * part)}
            />
            <text className="timeline-tick" x={left - 6} y={y(top * part) + 4} textAnchor="end">
              {Number.isInteger(top * part) ? number(top * part) : ''}
            </text>
          </g>
        ))}
        {totals.map((n, i) => {
          if (n === 0) return null
          // One event in a period of thousands is still seen.
          const h = Math.max(2, (n / top) * height)
          const bar = { x: x(i) + gap / 2, width: Math.max(1, pitch - gap) }
          const rx = Math.min(3, pitch / 4, h / 2)
          if (mode === 'total')
            return (
              <rect key={bounds[i]} className={'timeline-bar' + out(i)} {...bar} y={TOP + height - h} height={h} rx={rx} />
            )
          // Its categories one on the other, a line of the background between.
          let base = TOP + height
          return (
            <g key={bounds[i]} className={out(i).trim()}>
              {lanes.map((lane) => {
                const part = ((series.get(lane.key)?.[i] ?? 0) / n) * h
                if (part === 0) return null
                base -= part
                return (
                  <rect
                    key={lane.key}
                    {...bar}
                    y={base}
                    height={Math.max(0.5, part - (part > 3 && base > TOP + height - h + 0.5 ? 1 : 0))}
                    style={{ fill: lane.color }}
                  />
                )
              })}
            </g>
          )
        })}
      </svg>
    )
  }

  // Lanes share a scale (its square root: a lane of ten beside one of ten
  // thousand is still seen); the exact figures are in the tip.
  function laneRows() {
    // Not `Math.max(...)`: up to 2 000 lanes, one argument a bar.
    const most = lanes.reduce((n, l) => (series.get(l.key) ?? []).reduce((a, b) => Math.max(a, b), n), 1)
    let from = 0
    const rows = lanes.map((lane) => {
      const h = folded.has(lane.key) ? LANE_FOLDED : LANE
      const row = { lane, y: from, h }
      from += h
      return row
    })
    return (
      <div className="timeline-lanes" style={{ height: size.height - BOTTOM }}>
        <svg width={size.width - RIGHT + 2} height={Math.max(from, size.height - BOTTOM)} aria-hidden="true">
          {rows.map(({ lane, y: y0, h }) => {
            const counts = series.get(lane.key)
            const base = y0 + h - 3
            const tall = h - 7
            const ofLane = events && laneOf ? events.filter((r) => laneOf(r) === lane.key) : null
            return (
              <g key={lane.key} data-lane={lane.key}>
                <rect className="timeline-hit" x={left} y={y0} width={width} height={h} />
                <line className="timeline-grid" x1={0} x2={left + width} y1={y0 + h - 0.5} y2={y0 + h - 0.5} />
                {ofLane
                  ? clusters(
                      ofLane.map((row) => ({ x: instantX(row.utc), row })),
                      // The width of a counted mark, and a little.
                      24,
                    ).map((c) => {
                      const cy = y0 + h / 2
                      const r = Math.min(5, tall / 2)
                      const rows = c.items.map((i) => i.row)
                      const one = rows.length === 1
                      // A day alone has no hour: its place in the day is not told.
                      const vague = rows.every((r) => r.precision === 'day')
                      return (
                        <g
                          key={c.x}
                          className="timeline-marker"
                          onPointerDown={(e) => {
                            if (e.button !== 0) return
                            e.stopPropagation()
                            boxRef.current?.focus()
                            if (one) onPick?.(rows[0])
                            else {
                              const at = rows.map((r) => r.utc)
                              const w = { start: Math.min(...at), end: Math.max(...at) + 1 }
                              if (onLane) onLane(lane.key, w)
                              else onSelect(w)
                            }
                          }}
                          onPointerEnter={() => setHoverEvents({ x: c.x, rows })}
                          onPointerLeave={() => setHoverEvents(null)}
                        >
                          {one ? (
                            <circle
                              cx={c.x}
                              cy={cy}
                              r={r}
                              style={vague ? { fill: 'var(--bg)', stroke: lane.color } : { fill: lane.color }}
                            />
                          ) : (
                            <>
                              <rect
                                x={c.x - 11}
                                y={cy - Math.min(9, tall / 2)}
                                width={22}
                                height={Math.min(18, tall)}
                                rx={Math.min(9, tall / 2)}
                                style={{ stroke: lane.color }}
                              />
                              {h > 20 && (
                                <text x={c.x} y={cy + 4} textAnchor="middle">
                                  {rows.length > 99 ? '99+' : rows.length}
                                </text>
                              )}
                            </>
                          )}
                        </g>
                      )
                    })
                  : counts?.map((n, i) => {
                      if (n === 0) return null
                      const bh = Math.max(3, Math.sqrt(n / most) * tall)
                      return (
                        <rect
                          key={bounds[i]}
                          className={out(i).trim()}
                          x={x(i) + gap / 2}
                          y={base - bh}
                          width={Math.max(1, pitch - gap)}
                          height={bh}
                          rx={Math.min(2, pitch / 4)}
                          style={{ fill: lane.color }}
                        />
                      )
                    })}
              </g>
            )
          })}
        </svg>
        {rows.map(({ lane, y: y0, h }) => (
          <button
            key={lane.key}
            type="button"
            className="timeline-lane-name"
            style={{ top: y0, height: h, width: left - 6 }}
            title={`${lane.label} — ${t(folded.has(lane.key) ? 'timeline.unfoldLane' : 'timeline.foldLane')}`}
            aria-expanded={!folded.has(lane.key)}
            onPointerDown={(e) => e.stopPropagation()}
            onClick={() =>
              setFolded((s) => {
                const next = new Set(s)
                if (!next.delete(lane.key)) next.add(lane.key)
                return next
              })
            }
          >
            <span aria-hidden="true">{folded.has(lane.key) ? '▸' : '▾'}</span>
            <i style={{ background: lane.color }} aria-hidden="true" />
            <span className="timeline-check-name">{lane.label}</span>
          </button>
        ))}
      </div>
    )
  }

  // The bar's figures: with its categories, or the lane's under the pointer.
  function tip(bar: number) {
    const lane = mode === 'lanes' && hover?.lane != null ? lanes.find((l) => l.key === hover.lane) : undefined
    const n = lane ? (series.get(lane.key)?.[bar] ?? 0) : totals[bar]
    const parts =
      mode === 'total' || lane ? [] : lanes.filter((l) => (series.get(l.key)?.[bar] ?? 0) > 0).reverse()
    return (
      <>
        <strong>{lane ? `${lane.label} : ${count(n)}` : count(n)}</strong>
        <span>{range(bounds[bar], bounds[bar + 1])}</span>
        {doubts.some((d) => d.start < bounds[bar + 1] && d.end >= bounds[bar]) &&
          doubtful(t('clock.short'), t('clock.unknown'))}
        {parts.map((l) => (
          <span key={l.key} className="timeline-tip-part">
            <i style={{ background: l.color }} aria-hidden="true" />
            {l.label}
            <b>{number(series.get(l.key)![bar])}</b>
          </span>
        ))}
      </>
    )
  }
  const tipX = hoverEvents ? hoverEvents.x : tipped != null ? x(tipped) : 0
  const tipSide =
    tipX > size.width / 2
      ? { right: size.width - tipX + 8, top: TOP }
      : { left: tipX + (hoverEvents ? 0 : pitch) + 8, top: TOP }

  return (
    <div
      ref={boxRef}
      className="timeline-chart"
      tabIndex={0}
      role="group"
      aria-label={t('timeline.chartLabel', { count: chart?.total ?? 0 })}
      onKeyDown={onKeyDown}
      onPointerDown={(e) => inPlot(e) && startDrag(e, barOf(e), laneAt(e.target))}
      onDoubleClick={(e) => {
        if (bars === 0 || !inPlot(e)) return
        const w = barsWindow(bounds, barOf(e), barOf(e), shown)
        if (w) onZoom(w)
      }}
      onPointerMove={onMove}
      onPointerUp={onUp}
      onPointerCancel={() => {
        dragging.current = null
        setDrag(null)
      }}
      onPointerLeave={() => setHover(null)}
    >
      {mode === 'lanes' ? laneRows() : histogram()}
      <svg className="timeline-over" width={size.width} height={size.height} aria-hidden="true">
        {bars > 0 &&
          doubts.map((d, i) => {
            const seen = clipSelection({ start: d.start, end: d.end + 1 }, shown)
            if (!seen) return null
            const from = instantX(seen.start)
            const wide = Math.max(2, instantX(seen.end) - from)
            return (
              <g key={i} className="timeline-doubt">
                <rect x={from} y={0} width={wide} height={4} />
                <rect x={from} y={4} width={wide} height={TOP + height - 4} />
              </g>
            )
          })}
        {mode === 'lanes' && (
          <line className="timeline-axis" x1={left} x2={left + width} y1={TOP + height} y2={TOP + height} />
        )}
        {labelled(bounds, chart?.unit ?? '', zone, width, chart?.unit.startsWith('hour') ? 100 : 84).map((i) => (
          // The first bar can start before the window: its label is the window's.
          <text
            key={bounds[i]}
            className="timeline-tick"
            x={i === 0 ? left : Math.min(x(i) + pitch / 2, left + width - 34)}
            y={TOP + height + 16}
            textAnchor={i === 0 ? 'start' : 'middle'}
          >
            {tickLabel(Math.max(bounds[i], shown.start), chart!.unit, zone, i18n.language)}
          </text>
        ))}
        {mark != null && bars > 0 && (
          <line className="timeline-mark" x1={instantX(mark)} x2={instantX(mark)} y1={0} y2={TOP + height} />
        )}
        {picked && (
          <g>
            <rect
              className="timeline-selection"
              x={instantX(picked.start)}
              y={TOP}
              width={Math.max(2, instantX(picked.end - 1e-6) - instantX(picked.start))}
              height={height}
            />
            {(['start', 'end'] as const).map((side) => {
              const cx = side === 'start' ? instantX(picked.start) : instantX(picked.end - 1e-6)
              const other = barAt(bounds, side === 'start' ? picked.end - 1 : picked.start)
              return (
                <g key={side} className="timeline-handle" onPointerDown={(e) => startDrag(e, other, null)}>
                  <rect x={cx - 6} y={TOP} width={12} height={height} />
                  <line x1={cx} x2={cx} y1={TOP} y2={TOP + height} />
                  <circle cx={cx} cy={TOP} r={4.5} />
                </g>
              )
            })}
          </g>
        )}
      </svg>
      {hoverEvents ? (
        <div className="timeline-tip" style={tipSide}>
          {hoverEvents.rows.slice(0, 6).map((r) => (
            <span key={`${r.key.eventType}|${r.key.rowId}|${r.key.ts}`}>
              <b>{doubtful(eventDate(r, zone), clock.event(r, zone))}</b>{' '}
              {[r.title || r.path || '', r.detail ?? ''].map((s) => s.slice(0, 60)).filter(Boolean).join(' · ')}
            </span>
          ))}
          {hoverEvents.rows.length > 6 && <strong>{count(hoverEvents.rows.length)}</strong>}
        </div>
      ) : (
        tipped != null &&
        tipped < bars && (
          <div className="timeline-tip" style={tipSide}>
            {tip(tipped)}
          </div>
        )
      )}
      <span className="visually-hidden" aria-live="polite">
        {cursor && bars > cursor.at
          ? `${range(bounds[cursor.at], bounds[cursor.at + 1])} : ${number(totals[cursor.at])}`
          : ''}
      </span>
    </div>
  )
}
