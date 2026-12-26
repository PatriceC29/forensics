// What a phone's battery chart draws, from the case's rows (`get_battery_chart`).
// Instants are seconds since 1970 UTC, as in `timeline.ts`.
import type { BatteryChart, ClockDoubt } from '../types/bindings'
import { asUtc, fromWall, wall, type TimeWindow } from './timeline.ts'

const DAY = 86_400

// The days around an instant, from midnight to midnight in the zone.
export function daysAround(ts: number, days: number, zone: string | null): TimeWindow {
  const midnight = (shift: number) => {
    const day = asUtc(`${wall(ts, zone).slice(0, 10)} 00:00:00`)! + shift * DAY
    return fromWall(wall(day, null), zone)!
  }
  const before = (days - 1) >> 1
  return { start: midnight(-before), end: midnight(days - before) }
}

// Where a phone's files are in its source, which may have those of others: the folder its data
// partition is in (`/data`, `/private/var`).
export function phoneFolder(path: string | null): string {
  const tops = ['/private/var/', '/data/', '/splash2/'].map((top) => path?.indexOf(top) ?? -1)
  const at = tops.filter((i) => i >= 0)
  return at.length > 0 ? path!.slice(0, Math.min(...at) + 1) : ''
}

export const holds = (w: TimeWindow, ts: number) => w.start <= ts && ts < w.end

// The window for another row: the same where that row is in it, else as wide, around it.
export function following(w: TimeWindow, ts: number): TimeWindow {
  if (holds(w, ts)) return w
  const half = Math.round((w.end - w.start) / 2)
  return { start: ts - half, end: ts - half + (w.end - w.start) }
}

// The index of the last entry at or before `ts` in a series in order, -1 when all are later.
export function lastAt(series: readonly (readonly [number, unknown])[], ts: number): number {
  let lo = 0
  let hi = series.length
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    if (series[mid][0] <= ts) lo = mid + 1
    else hi = mid
  }
  return lo - 1
}

// What the battery's own rows cover, in whole days, and the row looked at.
export function coverage(c: BatteryChart, ts: number, zone: string | null): TimeWindow {
  const all = [ts, ...c.charges.flatMap((p) => [p.start, p.end ?? p.seen ?? p.start])]
  if (c.levels.length > 0) all.push(c.levels[0][0], c.levels[c.levels.length - 1][0])
  const lo = all.reduce((a, b) => Math.min(a, b))
  const hi = all.reduce((a, b) => Math.max(a, b))
  return { start: daysAround(lo, 1, zone).start, end: daysAround(hi, 1, zone).end }
}

// When the phone was on for certain until: its last level before `ts`.
const lastSign = (c: BatteryChart, ts: number) => c.levels[lastAt(c.levels, ts)]?.[0] ?? -Infinity

// What says that the phone went off, or may have: all but a start after its stop.
const halts = (c: BatteryChart) => c.power.filter(([, what], i) => what !== 'start' || c.power[i - 1]?.[1] !== 'stop')

// The starts whose stop has no known time: nothing says it between two starts.
export const unseenStops = (c: BatteryChart): Set<number> =>
  new Set(halts(c).flatMap(([at, what]) => (what === 'start' ? [at] : [])))

// The hours a clock skipped when it was put right: they never were for the phone, nothing is
// recorded in them. (From a clock lost at start, in 1970, the leap is over years that were.)
export function skippedHours(c: BatteryChart, doubts: readonly ClockDoubt[]): TimeWindow[] {
  return doubts.flatMap(({ end: start, correction }) => {
    const end = start + (correction ?? 0)
    const empty = [c.levels, c.locks, c.power].every((s) => lastAt(s, start) === lastAt(s, end - 1))
    return end > start && empty ? [{ start, end }] : []
  })
}

// What of these periods is not in `holes`.
export function outside(spans: readonly TimeWindow[], holes: readonly TimeWindow[]): TimeWindow[] {
  return holes.reduce<readonly TimeWindow[]>(
    (all, h) =>
      all.flatMap((s) =>
        s.end <= h.start || s.start >= h.end
          ? [s]
          : [
              { start: s.start, end: h.start },
              { start: h.end, end: s.end },
            ].filter((p) => p.end > p.start),
      ),
    spans,
  ) as TimeWindow[]
}

// When the phone was unlocked: until it was locked or stopped; when it stopped unseen, until
// its last sign, never until it was started again.
export function unlockedSpans(c: BatteryChart): TimeWindow[] {
  const out: TimeWindow[] = []
  const power = halts(c)
  c.locks.forEach(([start, unlocked], i) => {
    if (!unlocked) return
    let end = c.locks[i + 1]?.[0] ?? Infinity
    const next = power[lastAt(power, start) + 1]
    if (next && next[0] <= end) end = next[1] === 'start' ? Math.max(start, lastSign(c, next[0] - 1)) : next[0]
    if (end === Infinity) end = Math.max(start, lastSign(c, Infinity))
    out.push({ start, end })
  })
  return out
}

// Whether readings are missing between two: one is written at each point gained or lost, or
// every hour. The phone was off, or its record has a hole.
const missing = ([from, was]: readonly [number, number], [to, is]: readonly [number, number]) =>
  to - from > 3900 && Math.abs(is - was) > 1

// The levels of a window, with the one before and the one after, cut where the phone went off
// in between or readings are missing (`gap`: what is not known), and where its clock
// skipped hours.
export function levelLines(
  c: BatteryChart,
  w: TimeWindow,
  skipped: readonly TimeWindow[],
): { points: [number, number][]; gap: boolean }[] {
  const from = Math.max(0, lastAt(c.levels, w.start))
  const seen = c.levels.slice(from, lastAt(c.levels, w.end) + 2)
  const out: { points: [number, number][]; gap: boolean }[] = []
  let line: [number, number][] = []
  const restarts = new Set(c.restarts)
  seen.forEach((at, i) => {
    const before = seen[i - 1]
    if (i > 0 && skipped.some((h) => before[0] <= h.start && h.end <= at[0])) {
      out.push({ points: line, gap: false })
      line = []
    } else if (i > 0 && (missing(before, at) || restarts.has(at[0]))) {
      out.push({ points: line, gap: false }, { points: [before, at], gap: true })
      line = []
    }
    line.push(at)
  })
  if (line.length > 0) out.push({ points: line, gap: false })
  return out
}

// Seconds between two labels of the axis: round times of the day, then whole days.
const ROUND = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 7200, 10_800, 21_600, 43_200, DAY, 2 * DAY, 7 * DAY, 14 * DAY, 28 * DAY]

// Where the axis is labelled, `gap` px apart at least: on times, with the days that begin
// (`days`), or on days, with the months that do.
export function axis(
  w: TimeWindow,
  zone: string | null,
  width: number,
  gap: number,
): { step: number; days: boolean; ticks: number[]; dates: number[] } {
  const least = ((w.end - w.start) * gap) / Math.max(1, width)
  const step = ROUND.find((s) => s >= least) ?? Math.ceil(least / DAY) * DAY
  const days = step < DAY
  const ticks: number[] = []
  const dates: number[] = []
  if (days) {
    // Every zone is a whole number of quarters of an hour from UTC.
    const grid = Math.min(step, 900)
    for (let ts = Math.ceil(w.start / grid) * grid; ts < w.end; ts += grid) {
      const [h, m, s] = wall(ts, zone).slice(11).split(':').map(Number)
      const ofDay = h * 3600 + m * 60 + s
      if (ofDay % step === 0) ticks.push(ts)
      if (ofDay === 0 && ts > w.start) dates.push(ts)
    }
  } else {
    for (let ts = daysAround(w.start, 1, zone).start; ts < w.end; ts = daysAround(ts, 1, zone).end) {
      if (ts < w.start) continue
      const day = wall(ts, zone).slice(0, 10)
      if ((asUtc(`${day} 00:00:00`)! / DAY) % (step / DAY) === 0) ticks.push(ts)
      if (day.endsWith('-01') && ts > w.start) dates.push(ts)
    }
  }
  return { step, days, ticks, dates }
}

// The rows whose details have the chart.
export const BATTERY_KINDS: ReadonlySet<string> = new Set([
  'ios.battery_levels',
  'ios.charge_periods',
  'android.battery_levels',
  'android.charge_periods',
])

export interface BatteryMoment {
  // The last level at that moment, and when it was read.
  level: [number, number] | null
  // When the levels before and after were read, where nothing is known between them: the phone
  // went off (`off`), or wrote none.
  gap: { from: number; to: number; off: boolean } | null
  charge: BatteryChart['charges'][number] | null
  // The lock's state and since when; `null`: erased, or the phone went off since, or may have.
  lock: [number, boolean | null] | null
}

export function momentAt(c: BatteryChart, ts: number): BatteryMoment {
  const i = lastAt(c.levels, ts)
  const level = c.levels[i] ?? null
  const after = c.levels[i + 1]
  const off = !!after && c.restarts.includes(after[0])
  const gap = level && after && (off || missing(level, after)) ? { from: level[0], to: after[0], off } : null
  const power = halts(c)
  const next = power[lastAt(power, ts) + 1]
  // Until a stop that is known, it was on.
  const on = !gap || (next?.[1] === 'stop' && next[0] < gap.to)
  let charge: BatteryMoment['charge'] = null
  for (const p of c.charges) {
    if (p.start > ts) break
    // Two at once where the clock had gone back: the last to begin. Unplugged at its end, seen
    // plugged in at that of one whose end is not known.
    if (p.end != null ? p.end > ts : (p.seen ?? Infinity) >= ts) charge = p
  }
  const lock = c.locks[lastAt(c.locks, ts)] ?? null
  return {
    level,
    gap,
    charge,
    lock: lock && on && lastAt(power, lock[0]) === lastAt(power, ts) ? lock : null,
  }
}
