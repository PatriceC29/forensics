// A selection of rows of a paged table, by their position in the table as it is
// ordered now: sorted, disjoint intervals `[start, end)`. A table of a million rows
// whose every row is selected (Ctrl/Cmd+A) is one interval, never a million entries;
// the rows themselves are not loaded (only the pages in view are), so what is kept is
// where they are. A new query (filter, search, sort) empties it: the positions mean
// other rows then.

export type Ranges = ReadonlyArray<readonly [number, number]>

export const NONE: Ranges = []

export const single = (i: number): Ranges => [[i, i + 1]]

// From `a` to `b` included, whichever comes first.
export const span = (a: number, b: number): Ranges => [[Math.min(a, b), Math.max(a, b) + 1]]

export const all = (n: number): Ranges => (n > 0 ? [[0, n]] : NONE)

export const has = (r: Ranges, i: number): boolean => r.some(([a, b]) => i >= a && i < b)

export const count = (r: Ranges): number => r.reduce((sum, [a, b]) => sum + (b - a), 0)

// Adds `i` if it is not selected, takes it out if it is.
export function toggle(r: Ranges, i: number): Ranges {
  const out: [number, number][] = []
  let present = false
  for (const [a, b] of r) {
    if (i >= a && i < b) {
      present = true
      if (a < i) out.push([a, i])
      if (i + 1 < b) out.push([i + 1, b])
    } else out.push([a, b])
  }
  if (!present) out.push([i, i + 1])
  return normalize(out)
}

// Sorted, and the intervals that touch merged.
function normalize(r: [number, number][]): Ranges {
  const sorted = [...r].sort((x, y) => x[0] - y[0])
  const out: [number, number][] = []
  for (const [a, b] of sorted) {
    const last = out[out.length - 1]
    if (last && a <= last[1]) last[1] = Math.max(last[1], b)
    else out.push([a, b])
  }
  return out
}

// The rows of a selection, read `limit` at a time from the `offset`-th selected row on
// (the table's order): `fetch(from, n)` reads `n` rows of the table from position
// `from`. Each call asks for one run of consecutive positions at most per interval.
export async function readRanges<T>(
  r: Ranges,
  offset: number,
  limit: number,
  fetch: (from: number, n: number) => Promise<T[]>,
): Promise<T[]> {
  const out: T[] = []
  let skipped = 0
  for (const [a, b] of r) {
    if (out.length >= limit) break
    if (offset >= skipped + (b - a)) {
      skipped += b - a
      continue
    }
    const from = a + Math.max(0, offset - skipped)
    const rows = await fetch(from, Math.min(b - from, limit - out.length))
    out.push(...rows)
    skipped += b - a
  }
  return out
}

// Cmd on macOS, Ctrl elsewhere: the platform's own "add to the selection" modifier
// (Ctrl-click is a right click on a Mac).
export function isToggleClick(e: { metaKey: boolean; ctrlKey: boolean }): boolean {
  return /Mac/i.test(navigator.platform) ? e.metaKey : e.ctrlKey
}
