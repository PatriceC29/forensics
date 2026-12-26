// The Timeline's rules that need no interface: windows, zooms, what is ticked,
// the axis. Instants are seconds since 1970 UTC; a window is `[start, end[`.

export interface TimeWindow {
  start: number
  end: number
}

// The narrowest window the chart goes to.
export const MIN_SPAN = 10
const DAY = 86_400

const formats = new Map<string, Intl.DateTimeFormat>()
function format(key: string, make: () => Intl.DateTimeFormat): Intl.DateTimeFormat {
  let f = formats.get(key)
  if (!f) {
    f = make()
    formats.set(key, f)
  }
  return f
}

// "YYYY-MM-DD HH:MM:SS" of an instant in a zone (`null`: UTC).
export function wall(ts: number, zone: string | null): string {
  const f = format(`wall ${zone}`, () =>
    // sv-SE writes dates this way.
    new Intl.DateTimeFormat('sv-SE', {
      timeZone: zone ?? 'UTC',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    }),
  )
  return f.format(new Date(ts * 1000))
}

// The instant of a naive date, read as UTC.
export function asUtc(text: string): number | null {
  const m = /^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d)(:\d\d)?$/.exec(text.trim())
  if (!m) return null
  const ms = Date.parse(`${m[1]}T${m[2]}${m[3] ?? ':00'}Z`)
  return Number.isNaN(ms) ? null : ms / 1000
}

// The instant of a time typed in a zone; one the spring change skips is taken
// an hour later, one the autumn change repeats is its first occurrence.
export function fromWall(text: string, zone: string | null): number | null {
  const naive = asUtc(text)
  if (naive == null) return null
  const offset = (ts: number) => (asUtc(wall(ts, zone)) ?? ts) - ts
  const before = naive - offset(naive - DAY)
  if (offset(before) === offset(naive - DAY)) return before
  const after = naive - offset(naive + DAY)
  return offset(after) === offset(naive + DAY) ? after : before
}

// Back inside `bounds`, its width kept as far as it fits.
export function clampWindow(w: TimeWindow, bounds: TimeWindow): TimeWindow {
  const span = Math.min(Math.max(MIN_SPAN, Math.round(w.end - w.start)), bounds.end - bounds.start)
  const start = Math.min(Math.max(Math.round(w.start), bounds.start), bounds.end - span)
  return { start, end: start + span }
}

// `factor` below 1 shows less, around `at` (the middle by default).
export function zoom(w: TimeWindow, factor: number, bounds: TimeWindow, at?: number): TimeWindow {
  const center = at ?? (w.start + w.end) / 2
  return clampWindow(
    { start: center - (center - w.start) * factor, end: center + (w.end - center) * factor },
    bounds,
  )
}

// The window before (`-1`) or after (`1`), half of it kept in view.
export function shift(w: TimeWindow, direction: -1 | 1, bounds: TimeWindow): TimeWindow {
  const step = (direction * (w.end - w.start)) / 2
  return clampWindow({ start: w.start + step, end: w.end + step }, bounds)
}

// A selection once the window changed: what is left of it, or none.
export function clipSelection(selection: TimeWindow | null, w: TimeWindow): TimeWindow | null {
  if (!selection) return null
  const start = Math.max(selection.start, w.start)
  const end = Math.min(selection.end, w.end)
  return start < end ? { start, end } : null
}

export function sameWindow(a: TimeWindow | null, b: TimeWindow | null): boolean {
  return a === b || (a != null && b != null && a.start === b.start && a.end === b.end)
}

// The last `seconds` of the window shown (24 h, 7 days...).
export function lastOf(w: TimeWindow, seconds: number, bounds: TimeWindow): TimeWindow {
  return clampWindow({ start: w.end - seconds, end: w.end }, bounds)
}

// The bar holding `ts`: `bounds` has one instant more than there are bars.
export function barAt(bounds: number[], ts: number): number {
  let lo = 0
  let hi = bounds.length - 2
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1
    if (bounds[mid] <= ts) lo = mid
    else hi = mid - 1
  }
  return Math.max(0, lo)
}

// The bars from `a` to `b` (either order), kept in the window.
export function barsWindow(bounds: number[], a: number, b: number, w: TimeWindow): TimeWindow | null {
  const lo = Math.min(a, b)
  const hi = Math.max(a, b)
  return clipSelection({ start: bounds[lo], end: bounds[hi + 1] }, w)
}

// Points in groups, their marks `gap` apart at least: what would be drawn one on
// the other is one mark, that says how many it stands for.
export function clusters<T extends { x: number }>(points: T[], gap: number): { x: number; items: T[] }[] {
  const out: { x: number; items: T[] }[] = []
  for (const p of [...points].sort((a, b) => a.x - b.x)) {
    let c = { x: p.x, items: [p] }
    // Joined, a mark moves to the middle of its group: maybe onto the one before.
    while (out.length > 0 && c.x - out[out.length - 1].x < gap) {
      const { items } = out.pop()!
      for (const item of c.items) items.push(item)
      c = { x: (items[0].x + items[items.length - 1].x) / 2, items }
    }
    out.push(c)
  }
  return out
}

// The top of the axis: 1, 2 or 5 times a power of ten at or above `max`.
export function niceMax(max: number): number {
  if (max <= 4) return 4
  const power = 10 ** Math.floor(Math.log10(max))
  for (const m of [1, 2, 4, 5, 10]) if (m * power >= max) return m * power
  return 10 * power
}

// The units under a day, in seconds.
const STEPS: Record<string, number> = {
  second: 1,
  second10: 10,
  minute: 60,
  minute5: 300,
  minute15: 900,
  hour: 3600,
  hour6: 21_600,
}
// Seconds between two labels: round times of the day, then whole days.
const ROUND = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200, DAY]

// The bars carrying a label, `gap` px apart at least, on round times.
export function labelled(
  bounds: number[],
  unit: string,
  zone: string | null,
  width: number,
  gap: number,
): number[] {
  const bars = bounds.length - 1
  if (bars < 1) return []
  const least = Math.max(1, Math.ceil(bars / Math.max(1, Math.floor(width / gap))))
  const all = Array.from({ length: bars }, (_, i) => i)
  const step = STEPS[unit]
  if (!step) return all.filter((i) => i % least === 0)
  const every =
    ROUND.find((r) => r % step === 0 && r / step >= least) ?? Math.ceil((least * step) / DAY) * DAY
  const ofDay = (ts: number) => {
    const [h, m, s] = wall(ts, zone).slice(11).split(':').map(Number)
    return h * 3600 + m * 60 + s
  }
  const round = all.filter((i) => ofDay(bounds[i]) % Math.min(every, DAY) === 0)
  if (round.length === 0) return [0]
  const days = Math.max(1, every / DAY)
  return round.filter((_, i) => i % days === 0)
}

// A bar's label under the axis.
export function tickLabel(ts: number, unit: string, zone: string | null, locale: string): string {
  const style: Intl.DateTimeFormatOptions =
    unit === 'year'
      ? { year: 'numeric' }
      : unit === 'month'
        ? { month: 'short', year: 'numeric' }
        : unit === 'day' || unit === 'week'
          ? { day: 'numeric', month: 'short', year: '2-digit' }
          : unit.startsWith('hour')
            ? { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }
            : unit.startsWith('minute')
              ? { hour: '2-digit', minute: '2-digit' }
              : { hour: '2-digit', minute: '2-digit', second: '2-digit' }
  return format(`${unit} ${zone} ${locale}`, () =>
    new Intl.DateTimeFormat(locale, { timeZone: zone ?? 'UTC', hourCycle: 'h23', ...style }),
  ).format(new Date(ts * 1000))
}

// What is ticked: `null` is everything (what comes later too), an empty set is
// nothing. `ids` ticked together when one of them was not, else unticked.
export function toggle<T>(all: readonly T[], ticked: ReadonlySet<T> | null, ids: readonly T[]): Set<T> | null {
  const next = new Set(ticked ?? all)
  const on = ids.every((id) => next.has(id))
  for (const id of ids) {
    if (on) next.delete(id)
    else next.add(id)
  }
  return all.every((id) => next.has(id)) ? null : next
}

export function tickState<T>(ticked: ReadonlySet<T> | null, ids: readonly T[]): 'all' | 'some' | 'none' {
  if (ids.length === 0) return 'none'
  if (!ticked) return 'all'
  const n = ids.filter((id) => ticked.has(id)).length
  return n === 0 ? 'none' : n === ids.length ? 'all' : 'some'
}

// What a saved chronology keeps: what is asked of the case, never an event. In
// this order, sorted: two of them compare as text.
export interface SavedConfig {
  version: 1
  // The index it was saved on.
  revision: number
  window: TimeWindow | null
  selection: TimeWindow | null
  unit: string
  zone: string
  sources: number[] | null
  types: string[] | null
  users: string[] | null
  mode: 'total' | 'stacked' | 'lanes'
  laneBy: 'category' | 'source'
  text: string
  tags: number[]
  desc: boolean
}

type Shown = Omit<SavedConfig, 'version' | 'revision' | 'sources' | 'types' | 'users'> & {
  sources: ReadonlySet<number> | null
  types: ReadonlySet<string> | null
  users: ReadonlySet<string> | null
}

export function configOf(v: Shown, revision: number): SavedConfig {
  const span = (w: TimeWindow | null) => w && { start: w.start, end: w.end }
  return {
    version: 1,
    revision,
    window: span(v.window),
    selection: span(v.selection),
    unit: v.unit,
    zone: v.zone,
    sources: v.sources && [...v.sources].sort((a, b) => a - b),
    types: v.types && [...v.types].sort(),
    users: v.users && [...v.users].sort(),
    mode: v.mode,
    laneBy: v.laneBy,
    text: v.text.trim(),
    tags: [...v.tags].sort((a, b) => a - b),
    desc: v.desc,
  }
}

// A saved configuration as what the tab shows; `null` when it can't be read
// whole: a filter left out would show more than was saved.
export function shownOf(config: string): (Shown & { revision: number }) | null {
  let c: Partial<SavedConfig>
  try {
    c = JSON.parse(config) as Partial<SavedConfig>
  } catch {
    return null
  }
  const list = (v: unknown, type: string) =>
    v === null || (Array.isArray(v) && v.every((x) => typeof x === type))
  const span = (w: unknown) =>
    w === null ||
    (typeof w === 'object' && Number.isFinite((w as TimeWindow).start) && Number.isFinite((w as TimeWindow).end))
  if (
    c?.version !== 1 ||
    !span(c.window) ||
    !span(c.selection) ||
    !list(c.sources, 'number') ||
    !list(c.types, 'string') ||
    !list(c.users, 'string') ||
    c.tags == null ||
    !list(c.tags, 'number') ||
    typeof c.text !== 'string' ||
    typeof c.unit !== 'string' ||
    typeof c.zone !== 'string' ||
    typeof c.desc !== 'boolean' ||
    !['total', 'stacked', 'lanes'].includes(c.mode ?? '') ||
    !['category', 'source'].includes(c.laneBy ?? '')
  )
    return null
  const { version: _, sources, types, users, ...rest } = c as SavedConfig
  return {
    ...rest,
    sources: sources && new Set(sources),
    types: types && new Set(types),
    users: users && new Set(users),
  }
}

export function sameConfig(shown: Shown, config: string): boolean {
  const saved = shownOf(config)
  return saved != null && JSON.stringify(configOf(shown, 0)) === JSON.stringify(configOf(saved, 0))
}

export interface TimelineCountLike {
  sourceId: number
  eventType: string
  user: string
  count: number
}

// The panel's figures: those of a source among the types and users ticked, those
// of a type among the sources and users... -- what ticking it would show.
export function facetCounts(
  counts: readonly TimelineCountLike[],
  sources: ReadonlySet<number> | null,
  types: ReadonlySet<string> | null,
  users: ReadonlySet<string> | null = null,
): {
  bySource: Map<number, number>
  byType: Map<string, number>
  byUser: Map<string, number>
  total: number
} {
  const bySource = new Map<number, number>()
  const byType = new Map<string, number>()
  const byUser = new Map<string, number>()
  let total = 0
  for (const c of counts) {
    const source = !sources || sources.has(c.sourceId)
    const type = !types || types.has(c.eventType)
    const user = !users || users.has(c.user)
    if (type && user) bySource.set(c.sourceId, (bySource.get(c.sourceId) ?? 0) + c.count)
    if (source && user) byType.set(c.eventType, (byType.get(c.eventType) ?? 0) + c.count)
    if (source && type) byUser.set(c.user, (byUser.get(c.user) ?? 0) + c.count)
    if (source && type && user) total += c.count
  }
  return { bySource, byType, byUser, total }
}

// An event's date as shown: a UTC one in the zone shown, its fraction kept as
// written; a local one untouched and said so; a day alone never given an hour.
export function eventDate(
  row: { utc: number; key: { local: boolean }; raw: string | null; precision: string | null },
  zone: string | null,
): string {
  const raw = row.raw?.replace('T', ' ') ?? null
  if (row.precision === 'day') return raw?.slice(0, 10) ?? wall(row.utc, zone).slice(0, 10)
  if (row.key.local) return `${raw ?? wall(row.utc, zone)} LT`
  const fraction = row.precision === 'fraction' ? (/\.\d+/.exec(raw ?? '')?.[0] ?? '') : ''
  const shown = wall(row.utc, zone)
  return (row.precision === 'minute' ? shown.slice(0, 16) : shown) + fraction
}
