import i18n from '../i18n'

export function formatBytes(size: number): string {
  // Not a component -- calls the shared i18next instance directly rather
  // than useTranslation(). The unit *system* changes by language (o/Ko/...
  // vs B/KB/...), not just the word, so this is a translated array lookup,
  // not a suffix appended after the fact.
  const units = i18n.t('format.units', { returnObjects: true }) as string[]
  let value = size
  let unitIndex = 0
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024
    unitIndex += 1
  }
  const digits = value.toFixed(unitIndex === 0 ? 0 : 2).replace('.', i18n.t('format.decimal'))
  return `${digits} ${units[unitIndex]}`
}

export function formatRate(bytesPerSecond: number): string {
  return `${formatBytes(bytesPerSecond)}/s`
}

// A duration in seconds as "35 s", "4 min 12 s" or "1 h 05 min" (rounded: a
// remaining-time estimate never claims the second).
export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return `${s} s`
  const m = Math.floor(s / 60)
  if (s < 3600) return `${m} min ${String(s % 60).padStart(2, '0')} s`
  const h = Math.floor(m / 60)
  if (h < 100) return `${h} h ${String(m % 60).padStart(2, '0')} min`
  return `${h} h`
}

// Time left at the average pace so far, once a pace is known and the work
// isn't done.
export function remainingSeconds(done: number, total: number, speedBps: number): number | null {
  if (speedBps <= 0 || done <= 0 || done >= total) return null
  return (total - done) / speedBps
}
