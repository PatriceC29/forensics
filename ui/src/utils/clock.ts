import type { ClockDoubt } from '../types/bindings'

// What the device's clock was worth when it said `at` (seconds); `null`: nothing
// against it.
export function doubtAt(
  doubts: readonly ClockDoubt[],
  sourceId: number,
  at: number,
): {
  // What to add to that date; `null`: not known.
  correction: number | null
  // The clock said it when it was right too: the date can be of either time.
  twice: boolean
} | null {
  const found = doubts.filter((d) => d.sourceId === sourceId && d.start <= at && at <= d.end)
  if (found.length === 0) return null
  const { correction } = found[0]
  return {
    correction: found.every((d) => d.correction === correction) ? correction : null,
    twice: found.some((d) => d.twice != null && at <= d.twice),
  }
}

// « 5 j 21 h 24 min 32 s », whatever the sign.
export function spanText(seconds: number, day: string): string {
  const s = Math.abs(seconds)
  const parts: [number, string][] = [
    [Math.floor(s / 86_400), day],
    [Math.floor(s / 3600) % 24, 'h'],
    [Math.floor(s / 60) % 60, 'min'],
    [s % 60, 's'],
  ]
  const said = parts.filter(([n]) => n > 0).map(([n, unit]) => `${n} ${unit}`)
  return said.join(' ') || '0 s'
}
