import { useQuery } from '@tanstack/react-query'
import { filesystemInfoQuery } from '../api/tauri'
import { useAppStore } from '../store/useAppStore'
import type { TimeBasis } from '../types/bindings'
import { utcOffsetLabel } from './timezones'

// A filesystem's dates are naive "YYYY-MM-DD HH:MM:SS" strings whose meaning
// depends on the format (`FsInfo.timeBasis`), so a bare one is ambiguous:
//  - `local` (FAT, exFAT: the writer's wall clock, no zone recorded) is shown
//    as is, followed by "LT" -- there is nothing honest to convert it to;
//  - `utc` is converted to the case/source display timezone and followed by
//    "UTC+02:00" (its offset then), or shown as is followed by "UTC" when no
//    timezone is configured.
export function formatFsTimestamp(
  ts: string | null | undefined,
  basis: TimeBasis,
  timeZone: string | null,
): string {
  if (!ts) return '—'
  if (basis === 'local') return `${ts} LT`
  const at = new Date(`${ts.replace(' ', 'T')}Z`)
  if (!timeZone || Number.isNaN(at.getTime())) return `${ts} UTC`
  const key = `${timeZone}|${ts}`
  const cached = shownCache.get(key)
  if (cached !== undefined) return cached
  let format = zoneFormats.get(timeZone)
  if (!format) {
    // sv-SE renders "YYYY-MM-DD HH:MM:SS", the same shape as the raw strings.
    format = new Intl.DateTimeFormat('sv-SE', {
      timeZone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    })
    zoneFormats.set(timeZone, format)
  }
  const shown = `${format.format(at)} UTC${utcOffsetLabel(timeZone, at)}`
  // ponytail: cleared wholesale when full, an LRU if that ever shows up.
  if (shownCache.size >= MAX_SHOWN_CACHE) shownCache.clear()
  shownCache.set(key, shown)
  return shown
}

// Every row of a listing re-renders on a click: formatters are built once
// per zone, and converted dates remembered (a listing's dates repeat across
// renders).
const zoneFormats = new Map<string, Intl.DateTimeFormat>()
const shownCache = new Map<string, string>()
const MAX_SHOWN_CACHE = 200_000

// The timezone the examiner configured for what they're looking at: the
// source's own if set, else the case's.
export function useFsTimeZone(sourceId: number | null): string | null {
  const caseZone = useAppStore((s) => s.currentCase?.displayTimezone ?? null)
  const sourceZone = useAppStore((s) =>
    s.activeSourceInfo && s.activeSourceInfo.sourceId === sourceId
      ? s.activeSourceInfo.displayTimezone
      : null,
  )
  return sourceZone ?? caseZone
}

// `(ts, basis?) => string` for the dates of volume `sourceId` -- `basis`
// when an entry carries its own (an archive entry's local DOS date), else
// the volume's; the raw string until that is known (never a guessed marker).
export function useFsTime(
  sourceId: number | null,
): (ts: string | null | undefined, basis?: TimeBasis | null) => string {
  const timeZone = useFsTimeZone(sourceId)
  const { data } = useQuery({
    ...filesystemInfoQuery(sourceId ?? -1),
    enabled: sourceId != null,
  })
  return (ts, basis) => {
    const b = basis ?? data?.timeBasis
    return b ? formatFsTimestamp(ts, b, timeZone) : (ts ?? '—')
  }
}

// `(date, basis) => string` for the dates of a file of the case (`file_ref`'s
// `created`/`modified`/`accessed` and their `timeBasis`), in the case's display
// timezone: a bare string is ambiguous, so its basis is always said.
export function useCaseDate(): (
  ts: string | null | undefined,
  basis: string | null | undefined,
) => string {
  const zone = useAppStore((s) => s.currentCase?.displayTimezone ?? null)
  return (ts, basis) => (ts ? formatFsTimestamp(ts, basis === 'local' ? 'local' : 'utc', zone) : '')
}
