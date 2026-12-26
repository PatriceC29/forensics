// §6.6: the app's own timestamp-conversion logic, independent of the
// examiner's OS timezone setting -- an explicit IANA zone name, chosen and
// stored in the app (case default, overridable per source), rather than
// whatever `Date.toLocaleString()` defaults to when no `timeZone` is given
// (the browser engine's own current setting). `Intl.supportedValuesOf`
// enumerates the web engine's bundled ICU data, not the OS's own timezone
// database, so this list itself doesn't depend on host OS settings either.
export const IANA_TIMEZONES: string[] = Intl.supportedValuesOf('timeZone')

// "GMT+01:00"/bare "GMT" (zero offset) from `Intl`'s own `longOffset` form,
// trimmed to the "+01:00"/"+00:00" the timezone pickers show next to each
// zone name -- otherwise picking the right one means already knowing which
// IANA name maps to which offset.
// Building an `Intl.DateTimeFormat` is costly (a file listing formats
// thousands of dates per render): one per zone, reused.
const offsetFormats = new Map<string, Intl.DateTimeFormat>()

export function utcOffsetLabel(timeZone: string, at: Date): string {
  let format = offsetFormats.get(timeZone)
  if (!format) {
    format = new Intl.DateTimeFormat('en', { timeZone, timeZoneName: 'longOffset' })
    offsetFormats.set(timeZone, format)
  }
  const raw =
    format
      .formatToParts(at)
      .find((p) => p.type === 'timeZoneName')?.value ?? 'GMT'
  return raw === 'GMT' ? '+00:00' : raw.replace('GMT', '')
}

// Precomputed once at module load, not per render -- every timezone
// <select> in the app (Réglages, Nouveau cas, InfoPanel) shows this same
// "IANA name (UTC offset)" label. The offset reflects today's date, so DST
// can make it drift by an hour until the next reload -- fine for a "which
// zone is this" hint; actual timestamp conversion always goes through
// `formatTimestamp`, which resolves the real offset for the moment being
// displayed, not this precomputed one.
export const TIMEZONE_OPTIONS: { value: string; label: string }[] = IANA_TIMEZONES.map((tz) => ({
  value: tz,
  label: `${tz} (${utcOffsetLabel(tz, new Date())})`,
}))

// `timeZone: null` falls back to the engine's own default (unchanged
// behavior for a case/source with no timezone configured yet).
export function formatTimestamp(
  ms: number | null,
  locale: string,
  timeZone: string | null,
): string {
  if (ms === null) return '—'
  return new Date(ms).toLocaleString(locale, timeZone ? { timeZone } : undefined)
}
