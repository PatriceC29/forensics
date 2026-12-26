import { useQuery } from '@tanstack/react-query'
import {
  memo,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
} from 'react'
import { useTranslation } from 'react-i18next'
import { getBatteryChart } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { BatteryChart, ClockDoubt, WindowsArtifactRow } from '../../types/bindings'
import { ownWord } from '../../utils/artifactCells'
import {
  axis,
  coverage,
  daysAround,
  following,
  holds,
  lastAt,
  levelLines,
  momentAt,
  outside,
  phoneFolder,
  skippedHours,
  unlockedSpans,
  unseenStops,
} from '../../utils/battery'
import { asUtc, clampWindow, clipSelection, clusters, wall, zoom, type TimeWindow } from '../../utils/timeline'
import { utcOffsetLabel } from '../../utils/timezones'
import { doubtful, useClock } from './useClock'

const LEFT = 96
const RIGHT = 16
const TOP = 20
const LANE = 20
const AXIS = 38
// Two marks closer than this are drawn as one.
const MARK = 14

// The zoom and the zone chosen for a phone, found again when the tab is opened again.
const kept = new Map<string, { window: TimeWindow; utc: boolean }>()

// A phone's battery around the row chosen: its level, the charges behind it, when the phone
// was unlocked, started and stopped. The wheel and a dragged range zoom, the bar below moves.
export function BatteryPane({ row }: { row: WindowsArtifactRow }) {
  const { t } = useTranslation()
  const folder = phoneFolder(row.originPath)
  const { data, error } = useQuery({
    // Asked again with the artefacts: a treatment, a source reset.
    queryKey: ['windowsArtifacts', 'battery', row.sourceId, folder],
    queryFn: () => getBatteryChart(row.sourceId, folder),
  })
  const at = asUtc(row.occurred ?? '')
  if (error) return <div className="tab-content-empty">{String(error)}</div>
  if (!data) return <div className="tab-content-empty">{t('windowsArtifacts.battery.reading')}</div>
  if (at == null || (data.levels.length === 0 && data.charges.length === 0))
    return <div className="tab-content-empty">{t('windowsArtifacts.battery.none')}</div>
  const phone = `${row.sourceId}|${folder}`
  return <BatteryView key={phone} row={row} phone={phone} at={at} data={data} />
}

function BatteryView({
  row,
  phone,
  at,
  data,
}: {
  row: WindowsArtifactRow
  phone: string
  at: number
  data: BatteryChart
}) {
  const { t } = useTranslation()
  const clock = useClock()
  const doubts = clock.doubts.filter((d) => d.sourceId === row.sourceId)
  const caseZone = useAppStore((s) => s.currentCase?.displayTimezone ?? null)
  const [utc, setUtc] = useState(kept.get(phone)?.utc ?? false)
  const zone = utc ? null : caseZone
  const [view, setView] = useState(() => {
    const window = kept.get(phone)?.window
    return { row: row.id, window: window ? following(window, at) : daysAround(at, 1, zone) }
  })
  if (view.row !== row.id) setView({ row: row.id, window: following(view.window, at) })
  useEffect(() => {
    kept.set(phone, { window: view.window, utc })
  }, [phone, view.window, utc])

  const bounds = useMemo(() => coverage(data, at, zone), [data, at, zone])
  const shown = clampWindow(view.window, bounds)
  // From the window as it is by then: several turns of the wheel can come before it is drawn.
  const move = (to: (w: TimeWindow) => TimeWindow) =>
    setView((v) => ({ row: row.id, window: clampWindow(to(clampWindow(v.window, bounds)), bounds) }))
  const pan = (part: number) =>
    move((w) => ({ start: w.start + part * (w.end - w.start), end: w.end + part * (w.end - w.start) }))
  const days = (n: number) => () =>
    move((w) => daysAround(holds(w, at) ? at : (w.start + w.end) / 2, n, zone))
  const whole = shown.start === bounds.start && shown.end === bounds.end

  return (
    <div className="battery">
      <div className="fs-filter-bar timeline-toolbar">
        <span className="timeline-buttons">
          <button type="button" onClick={days(1)}>
            {t('timeline.last_day')}
          </button>
          <button type="button" onClick={days(7)}>
            {t('timeline.last_week')}
          </button>
          <button type="button" onClick={days(30)}>
            {t('timeline.last_month')}
          </button>
          <button type="button" disabled={whole} onClick={() => move(() => bounds)}>
            {t('timeline.whole')}
          </button>
        </span>
        <span className="timeline-buttons">
          {(
            [
              ['previous', '‹', () => pan(-1), shown.start === bounds.start],
              ['next', '›', () => pan(1), shown.end === bounds.end],
              ['zoomIn', '+', () => move((w) => zoom(w, 0.5, bounds, holds(w, at) ? at : undefined)), false],
              ['zoomOut', '−', () => move((w) => zoom(w, 2, bounds)), whole],
            ] as const
          ).map(([key, sign, go, off]) => (
            <button
              key={key}
              type="button"
              className="timeline-sign"
              title={t(`timeline.${key}`)}
              aria-label={t(`timeline.${key}`)}
              disabled={off}
              onClick={go}
            >
              {sign}
            </button>
          ))}
        </span>
        <label title={caseZone ? undefined : t('windowsArtifacts.battery.noZone')}>
          {t('timeline.zone')}
          <select
            className="timeline-zone"
            value={zone ? 'case' : 'utc'}
            disabled={!caseZone}
            onChange={(e) => setUtc(e.target.value === 'utc')}
          >
            {caseZone && <option value="case">{t('timeline.zoneCase', { zone: caseZone })}</option>}
            <option value="utc">UTC</option>
          </select>
        </label>
        <span className="battery-legend">
          <span>
            <i className="battery-key battery-key--level" aria-hidden="true" />
            {t('windowsArtifacts.battery.level')}
          </span>
          <span>
            <i className="battery-key battery-key--charge" aria-hidden="true" />
            {t('windowsArtifacts.battery.plugged')}
          </span>
          <span>
            <i className="battery-key battery-key--gap" aria-hidden="true" />
            {t('windowsArtifacts.battery.unread')}
          </span>
          {doubts.length > 0 && (
            <span>
              <i className="battery-key battery-key--doubt" aria-hidden="true" />
              {t('windowsArtifacts.battery.doubt')}
            </span>
          )}
        </span>
      </div>
      <BatteryPlot
        data={data}
        shown={shown}
        zone={zone}
        doubts={doubts}
        hint={(ts) => clock.hint(row.sourceId, ts, zone)}
        at={at}
        picked={row.kind.endsWith('.charge_periods')}
        onMove={move}
        onPan={pan}
        bounds={bounds}
      />
      <Track shown={shown} bounds={bounds} zone={zone} onMove={move} />
    </div>
  )
}

// Where the window is in the whole record; dragged, it moves.
function Track({
  shown,
  bounds,
  zone,
  onMove,
}: {
  shown: TimeWindow
  bounds: TimeWindow
  zone: string | null
  onMove: (to: (w: TimeWindow) => TimeWindow) => void
}) {
  const { t } = useTranslation()
  const ref = useRef<HTMLDivElement | null>(null)
  // Where in the thumb it was taken, in seconds.
  const grab = useRef<number | null>(null)
  const total = bounds.end - bounds.start
  const span = shown.end - shown.start
  const instant = (e: PointerEvent) => {
    const box = ref.current!.getBoundingClientRect()
    return bounds.start + ((e.clientX - box.left) / box.width) * total
  }
  const width = `max(24px, ${(span / total) * 100}%)`
  const place = total > span ? (shown.start - bounds.start) / (total - span) : 0
  return (
    <div className="battery-scroll">
      <span>{wall(bounds.start, zone).slice(0, 10)}</span>
      <div
        ref={ref}
        className="battery-track"
        role="scrollbar"
        aria-label={t('windowsArtifacts.battery.scroll')}
        aria-orientation="horizontal"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(place * 100)}
        onPointerDown={(e) => {
          if (e.button !== 0) return
          e.preventDefault()
          e.currentTarget.setPointerCapture(e.pointerId)
          const ts = instant(e)
          const onThumb = (e.target as Element).className === 'battery-thumb'
          grab.current = onThumb ? ts - shown.start : span / 2
          if (!onThumb) onMove(() => ({ start: ts - span / 2, end: ts + span / 2 }))
        }}
        onPointerMove={(e) => {
          if (grab.current == null) return
          const start = instant(e) - grab.current
          onMove(() => ({ start, end: start + span }))
        }}
        onLostPointerCapture={() => {
          grab.current = null
        }}
      >
        <div className="battery-thumb" style={{ width, left: `calc(${place} * (100% - ${width}))` }} />
      </div>
      <span>{wall(bounds.end - 1, zone).slice(0, 10)}</span>
    </div>
  )
}

interface PlotProps {
  data: BatteryChart
  shown: TimeWindow
  bounds: TimeWindow
  zone: string | null
  // When the phone's clock may have been wrong, and what is said of one of those dates.
  doubts: ClockDoubt[]
  hint: (ts: number) => string | null
  // The row chosen: its moment, and whether it is a charge.
  at: number
  picked: boolean
  onMove: (to: (w: TimeWindow) => TimeWindow) => void
  onPan: (part: number) => void
}

function BatteryPlot({ data, shown, bounds, zone, doubts, hint, at, picked, onMove, onPan }: PlotProps) {
  const { t } = useTranslation()
  const boxRef = useRef<HTMLDivElement | null>(null)
  const [size, setSize] = useState({ width: 800, height: 240 })
  // The pointer, in the plot.
  const [hover, setHover] = useState<{ x: number; y: number } | null>(null)
  const [drag, setDrag] = useState<{ from: number; to: number } | null>(null)
  useLayoutEffect(() => {
    const el = boxRef.current
    if (!el) return
    const measure = () => el.clientWidth > 0 && setSize({ width: el.clientWidth, height: el.clientHeight })
    const watch = new ResizeObserver(measure)
    watch.observe(el)
    measure()
    return () => watch.disconnect()
  }, [])

  const width = Math.max(100, size.width - LEFT - RIGHT)
  const height = Math.max(40, size.height - TOP - 2 * LANE - AXIS)
  const span = shown.end - shown.start
  const x = (ts: number) => LEFT + ((ts - shown.start) / span) * width
  const instant = (px: number) => shown.start + ((px - LEFT) / width) * span
  const pointX = (e: { clientX: number }) => {
    const px = e.clientX - (boxRef.current?.getBoundingClientRect().left ?? 0)
    return Math.max(LEFT, Math.min(LEFT + width, px))
  }

  const wheel = useRef((_: WheelEvent) => {})
  wheel.current = (e) => {
    const sideways = e.shiftKey ? e.deltaY || e.deltaX : e.deltaX
    if (Math.abs(sideways) > (e.shiftKey ? 0 : Math.abs(e.deltaY))) onPan(sideways / width)
    else if (e.deltaY !== 0) {
      const center = instant(pointX(e))
      onMove((w) => zoom(w, Math.exp(Math.max(-0.5, Math.min(0.5, e.deltaY * 0.0025))), bounds, center))
    }
  }
  useEffect(() => {
    const el = boxRef.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      wheel.current(e)
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [])

  function onKeyDown(e: KeyboardEvent) {
    if (e.key === 'ArrowLeft') onPan(-0.1)
    else if (e.key === 'ArrowRight') onPan(0.1)
    else if (e.key === 'Home') onMove((w) => ({ start: bounds.start, end: bounds.start + (w.end - w.start) }))
    else if (e.key === 'End') onMove((w) => ({ start: bounds.end - (w.end - w.start), end: bounds.end }))
    else if (e.key === '+' || e.key === '=') onMove((w) => zoom(w, 0.5, bounds))
    else if (e.key === '-') onMove((w) => zoom(w, 2, bounds))
    else if (e.key === 'Escape' && drag) setDrag(null)
    else return
    e.preventDefault()
  }

  const skipped = useMemo(() => skippedHours(data, doubts), [data, doubts])
  const tipAt = hover && Math.round(instant(hover.x))
  // Beside the pointer, on the side that has room.
  const tipPlace = hover && {
    ...(hover.x > size.width / 2 ? { right: size.width - hover.x + 12 } : { left: hover.x + 12 }),
    ...(hover.y > size.height / 2 ? { bottom: size.height - hover.y + 12 } : { top: hover.y + 12 }),
  }

  return (
    <div
      ref={boxRef}
      className="timeline-chart battery-plot"
      tabIndex={0}
      role="group"
      aria-label={t('windowsArtifacts.battery.chartLabel', {
        from: wall(shown.start, zone),
        to: wall(shown.end, zone),
      })}
      onKeyDown={onKeyDown}
      onPointerDown={(e) => {
        if (e.button !== 0) return
        e.preventDefault()
        boxRef.current?.focus()
        e.currentTarget.setPointerCapture(e.pointerId)
        setDrag({ from: pointX(e), to: pointX(e) })
      }}
      onPointerMove={(e) => {
        setHover({ x: pointX(e), y: e.clientY - (boxRef.current?.getBoundingClientRect().top ?? 0) })
        if (drag) setDrag({ ...drag, to: pointX(e) })
      }}
      onPointerUp={() => {
        if (drag && Math.abs(drag.to - drag.from) > 4) {
          const [start, end] = [drag.from, drag.to].sort((a, b) => a - b).map(instant)
          onMove(() => ({ start, end }))
        }
        setDrag(null)
      }}
      onPointerCancel={() => setDrag(null)}
      onPointerLeave={() => setHover(null)}
      onDoubleClick={(e) => {
        const center = instant(pointX(e))
        onMove((w) => zoom(w, 0.5, bounds, center))
      }}
    >
      <Drawing data={data} start={shown.start} end={shown.end} zone={zone} skipped={skipped} {...{ width, height }} picked={picked ? at : null} />
      <svg className="timeline-over" width={size.width} height={size.height} aria-hidden="true">
        {doubts.map((d, i) => {
          const seen = clipSelection({ start: d.start, end: d.end + 1 }, shown)
          return (
            seen && (
              <rect
                key={i}
                className="timeline-doubt"
                x={x(seen.start)}
                y={0}
                width={Math.max(2, x(seen.end) - x(seen.start))}
                height={4}
              />
            )
          )
        })}
        {holds(shown, at) && (
          <line className="timeline-mark" x1={x(at)} x2={x(at)} y1={0} y2={TOP + height + 2 * LANE} />
        )}
        {drag && (
          <rect
            className="timeline-selection"
            x={Math.min(drag.from, drag.to)}
            y={TOP}
            width={Math.abs(drag.to - drag.from)}
            height={height + 2 * LANE}
          />
        )}
        {hover && (
          <line className="battery-cross" x1={hover.x} x2={hover.x} y1={TOP} y2={TOP + height + 2 * LANE} />
        )}
      </svg>
      {tipAt != null && tipPlace && (
        <div className="timeline-tip" style={tipPlace}>
          <Tip
            data={data}
            at={tipAt}
            // What the pointer is on, a mark's width around it.
            near={(6 * span) / width}
            zone={zone}
            doubt={hint(tipAt)}
            skipped={skipped.find((h) => holds(h, tipAt))}
          />
        </div>
      )}
    </div>
  )
}

function Tip({
  data,
  at,
  near,
  zone,
  doubt,
  skipped,
}: {
  data: BatteryChart
  at: number
  near: number
  zone: string | null
  doubt: string | null
  skipped: TimeWindow | undefined
}) {
  const { t } = useTranslation()
  const m = momentAt(data, at)
  const unseen = unseenStops(data)
  const named = (ts: number, what: BatteryChart['power'][number][1]) => {
    const loose = data.loose.includes(ts)
    if (what === 'start' && unseen.has(ts)) return loose ? 'startUnseenLoose' : 'startUnseen'
    return what !== 'either' && loose ? (`${what}Loose` as const) : what
  }
  // The date too when it is not the pointer's.
  const time = (ts: number) => {
    const text = wall(ts, zone)
    return text.slice(0, 10) === wall(at, zone).slice(0, 10) ? text.slice(11) : text
  }
  if (skipped)
    return (
      <>
        <strong>
          {wall(skipped.start, zone)} → {wall(skipped.end, zone)}
        </strong>
        <span>{t('windowsArtifacts.battery.tipSkipped')}</span>
      </>
    )
  const power = data.power.slice(lastAt(data.power, at - near) + 1, lastAt(data.power, at + near) + 1)
  return (
    <>
      <strong>
        {doubtful(`${wall(at, zone)} UTC${zone ? utcOffsetLabel(zone, new Date(at * 1000)) : ''}`, doubt)}
      </strong>
      {m.gap ? (
        <span>
          {t(`windowsArtifacts.battery.${m.gap.off ? 'tipGap' : 'tipMissing'}`, {
            from: time(m.gap.from),
            to: time(m.gap.to),
          })}
        </span>
      ) : (
        m.level && (
          <span>
            <i className="battery-key battery-key--level" aria-hidden="true" /> <b>{m.level[1]} %</b>{' '}
            {t('windowsArtifacts.battery.tipRead', { time: time(m.level[0]) })}
          </span>
        )
      )}
      {m.charge && (
        <span>
          <i className="battery-key battery-key--charge" aria-hidden="true" />{' '}
          <b>
            {m.charge.begun ? time(m.charge.start) : '…'} → {m.charge.end == null ? '…' : time(m.charge.end)}
          </b>{' '}
          {t('windowsArtifacts.battery.tipCharge', { supply: ownWord(m.charge.supply, t) })}
        </span>
      )}
      {m.lock && (
        <span>
          <i
            className={'battery-key' + (m.lock[1] ? ' battery-key--unlocked' : ' battery-key--locked')}
            aria-hidden="true"
          />{' '}
          {t(
            m.lock[1] == null
              ? 'windowsArtifacts.battery.tipLockErased'
              : m.lock[1]
                ? 'windowsArtifacts.battery.tipUnlocked'
                : 'windowsArtifacts.battery.tipLocked',
            { time: time(m.lock[0]) },
          )}
        </span>
      )}
      {power.slice(0, 4).map(([ts, what], i) => (
        <span key={i}>
          <b>{time(ts)}</b> {t(`windowsArtifacts.battery.power.${named(ts, what)}`)}
        </span>
      ))}
      {power.length > 4 && <span>+ {power.length - 4}</span>}
    </>
  )
}

const PADLOCK = {
  open: 'M3 5.5V3.2a2 2 0 0 1 3.9-.7',
  closed: 'M3 5.5V3.5a2 2 0 0 1 4 0v2',
}

// What does not follow the pointer: drawn again only when the window, the zone or the size changes.
const Drawing = memo(function Drawing({
  data,
  start,
  end,
  zone,
  skipped,
  width,
  height,
  picked,
}: {
  data: BatteryChart
  start: number
  end: number
  zone: string | null
  skipped: TimeWindow[]
  width: number
  height: number
  // The beginning of the charge chosen.
  picked: number | null
}) {
  const { t, i18n } = useTranslation()
  const clip = useId()
  const w = { start, end }
  const x = (ts: number) => LEFT + ((ts - start) / (end - start)) * width
  const y = (percent: number) => TOP + height - (percent / 100) * height
  const base = TOP + height
  const spans = useMemo(() => outside(unlockedSpans(data), skipped), [data, skipped])
  const last = Math.max(...[data.levels, data.locks, data.power].map((l) => l[l.length - 1]?.[0] ?? 0))

  const charges = data.charges.flatMap((c) =>
    outside([{ start: c.start, end: Math.max(c.start + 1, c.end ?? c.seen ?? last) }], skipped).flatMap((part) => {
      const seen = clipSelection(part, w)
      return seen ? [{ c, x: x(seen.start), width: Math.max(1, x(seen.end) - x(seen.start)) }] : []
    }),
  )
  const lines = levelLines(data, w, skipped)
  const dense = lines.reduce((n, l) => n + l.points.length, 0) > width
  const path = (points: [number, number][]) => points.map(([ts, p], i) => `${i ? 'L' : 'M'}${x(ts).toFixed(1)} ${y(p).toFixed(1)}`).join('')
  const inside = data.levels.slice(lastAt(data.levels, start - 1) + 1, lastAt(data.levels, end) + 1)
  const low = inside.length > 1 ? inside.reduce((a, b) => (b[1] < a[1] ? b : a)) : null
  const lane = (n: number) => base + 4 + n * LANE
  const unlocked = spans
    .flatMap((s) => clipSelection({ start: s.start, end: Math.max(s.start + 1, s.end) }, w) ?? [])
    .map((s) => `M${x(s.start).toFixed(1)} ${lane(0) + 12}h${Math.max(1, x(s.end) - x(s.start)).toFixed(1)}v5H${x(s.start).toFixed(1)}z`)
  const visible = <T,>(list: readonly (readonly [number, T])[]) =>
    list.slice(lastAt(list, start - 1) + 1, lastAt(list, end) + 1)
  const locks = clusters(
    visible(data.locks).map((l) => ({ x: x(l[0]), l })),
    MARK,
  )
  const power = clusters(
    visible(data.power).map((p) => ({ x: x(p[0]), p })),
    MARK,
  )
  const ticks = axis(w, zone, width, 58)
  const label = (ts: number, style: Intl.DateTimeFormatOptions) =>
    new Intl.DateTimeFormat(i18n.language, { timeZone: zone ?? 'UTC', hourCycle: 'h23', ...style }).format(new Date(ts * 1000))
  const time: Intl.DateTimeFormatOptions = ticks.days
    ? { hour: '2-digit', minute: '2-digit', ...(ticks.step < 60 && { second: '2-digit' }) }
    : { day: 'numeric', month: 'short' }
  const date: Intl.DateTimeFormatOptions = ticks.days
    ? { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' }
    : { month: 'long', year: 'numeric' }
  // The window's own date first, unless another is about to follow.
  const dates = [
    ...(ticks.dates.length > 0 && x(ticks.dates[0]) - LEFT < 116 ? [] : [start]),
    ...ticks.dates.filter((ts, i) => i === 0 || x(ts) - x(ticks.dates[i - 1]) >= 116),
  ]

  return (
    <svg className="timeline-plot" width={LEFT + width + RIGHT} height={base + 2 * LANE + AXIS} aria-hidden="true">
      <clipPath id={clip}>
        <rect x={LEFT} y={0} width={width} height={base + 2 * LANE} />
      </clipPath>
      <g clipPath={`url(#${clip})`}>
        <path className="battery-charge" d={charges.map((c) => `M${c.x.toFixed(1)} ${TOP}h${c.width.toFixed(1)}V${base}H${c.x.toFixed(1)}z`).join('')} />
        {charges
          .filter((c) => c.c.start === picked)
          .map((c) => (
            <rect key={c.x} className="battery-charge battery-charge--picked" x={c.x} y={TOP} width={c.width} height={height} />
          ))}
      </g>
      {[0, 25, 50, 75, 100].map((p) => (
        <g key={p}>
          <line className={p === 0 ? 'timeline-axis' : 'timeline-grid'} x1={LEFT} x2={LEFT + width} y1={y(p)} y2={y(p)} />
          <text className="timeline-tick" x={LEFT - 6} y={y(p) + 4} textAnchor="end">
            {p} %
          </text>
        </g>
      ))}
      {ticks.dates.map((ts) => (
        <line key={ts} className="timeline-grid" x1={x(ts)} x2={x(ts)} y1={TOP} y2={base + 2 * LANE + 4} />
      ))}
      {charges
        .filter((c) => c.width >= 60)
        .map((c) => (
          <text key={c.x} className="timeline-tick" x={c.x + c.width / 2} y={TOP - 6} textAnchor="middle">
            {t('windowsArtifacts.battery.charging')}
          </text>
        ))}
      {skipped.map((h) => {
        const seen = clipSelection(h, w)
        if (!seen) return null
        const wide = x(seen.end) - x(seen.start)
        return (
          <g key={h.start}>
            <rect className="battery-skipped" x={x(seen.start)} y={TOP} width={wide} height={height + 2 * LANE} />
            {wide >= 90 && (
              <text className="timeline-tick" x={x(seen.start) + wide / 2} y={TOP - 6} textAnchor="middle">
                {t('windowsArtifacts.battery.skipped')}
              </text>
            )}
          </g>
        )
      })}
      <g clipPath={`url(#${clip})`}>
        <path
          className="battery-power"
          d={[...new Set(visible(data.power).map(([ts]) => Math.round(x(ts))))].map((at) => `M${at} ${TOP}V${lane(1)}`).join('')}
        />
        {lines
          .filter((l) => !l.gap)
          .map((l) => (
            <path
              key={l.points[0][0]}
              className="battery-area"
              d={`${path(l.points)}V${base}H${x(l.points[0][0]).toFixed(1)}z`}
            />
          ))}
        {lines.map((l, i) => (
          <path key={i} className={'battery-line' + (l.gap ? ' battery-line--gap' : dense ? ' battery-line--dense' : '')} d={path(l.points)} />
        ))}
        <path className="battery-unlocked" d={unlocked.join('')} />
        {locks
          .filter((c) => c.items.length === 1)
          .map(({ items: [{ x: at, l }] }) => (
            <g
              key={l[0]}
              className={'battery-lock' + (l[1] ? ' battery-lock--open' : '')}
              transform={`translate(${at - 5} ${lane(0) - 1})`}
            >
              {l[1] == null ? (
                <circle cx={5} cy={6.5} r={2} />
              ) : (
                <>
                  <path d={l[1] ? PADLOCK.open : PADLOCK.closed} />
                  <rect x={1.5} y={5.5} width={7} height={5} rx={1} />
                </>
              )}
            </g>
          ))}
        {power.map((c) => (
          <g key={c.x} className="battery-mark" transform={`translate(${c.x} ${lane(1) + 7})`}>
            {c.items.length > 1 ? (
              <>
                <rect x={-9} y={-6} width={18} height={12} rx={6} className="battery-count" />
                <text y={4} textAnchor="middle">
                  {c.items.length > 99 ? '99+' : c.items.length}
                </text>
              </>
            ) : c.items[0].p[1] === 'start' ? (
              <path d="M-4-5L5 0L-4 5z" />
            ) : c.items[0].p[1] === 'stop' ? (
              <rect x={-4} y={-4} width={8} height={8} />
            ) : (
              <path d="M0-5L5 0L0 5L-5 0z" className="battery-count" />
            )}
          </g>
        ))}
      </g>
      {low && (
        <g>
          <circle className="battery-low" cx={x(low[0])} cy={y(low[1])} r={4} />
          <text
            className="battery-low-label"
            x={x(low[0]) + (x(low[0]) > LEFT + width - 50 ? -8 : 8)}
            y={Math.min(base - 6, y(low[1]) + 4)}
            textAnchor={x(low[0]) > LEFT + width - 50 ? 'end' : 'start'}
          >
            {low[1]} %
          </text>
        </g>
      )}
      <text className="timeline-tick" x={LEFT - 6} y={lane(0) + 13} textAnchor="end">
        {t('windowsArtifacts.battery.unlocked')}
      </text>
      <text className="timeline-tick" x={LEFT - 6} y={lane(1) + 11} textAnchor="end">
        {t('windowsArtifacts.battery.onOff')}
      </text>
      {ticks.ticks.map((ts) => (
        <g key={ts}>
          <line className="timeline-axis" x1={x(ts)} x2={x(ts)} y1={base + 2 * LANE + 4} y2={base + 2 * LANE + 8} />
          <text className="timeline-tick" x={Math.min(x(ts), LEFT + width - 14)} y={base + 2 * LANE + 19} textAnchor="middle">
            {label(ts, time)}
          </text>
        </g>
      ))}
      {dates.map((ts) => (
        <text key={ts} className="battery-date" x={x(ts)} y={base + 2 * LANE + 32}>
          {label(ts, date)}
        </text>
      ))}
    </svg>
  )
})
