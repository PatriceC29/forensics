// The thumbnail view's arithmetic: how many tiles fit a row, which tile an
// arrow key leads to, which rows are in sight. Pure, checked by `npm test`.

// The picture box's side, in pixels, the examiner can set (miniatures are
// made at 256).
export const PIC_MIN = 64
export const PIC_MAX = 256
export const PIC_DEFAULT = 102

// A tile around a picture box of `pic` pixels: padding, border, and two lines
// of name under it (the same figures as `.fs-thumb` in index.css).
export function tileSize(pic: number): { w: number; h: number } {
  return { w: pic + 46, h: pic + 48 }
}

// The side kept in range (a stored value may be anything).
export function clampPic(pic: number): number {
  return Number.isFinite(pic) ? Math.min(PIC_MAX, Math.max(PIC_MIN, Math.round(pic))) : PIC_DEFAULT
}

// Tiles per row for a scroll area `width` pixels wide (at least one).
export function columnsFor(width: number, tileW: number): number {
  return Math.max(1, Math.floor(width / tileW))
}

// The tile an arrow key moves to from `current` (-1: none), among `count`
// tiles laid out `cols` to a row, `pageRows` rows to a page; `null` when the
// key is not a move. Left/Right one tile, Up/Down one row, PageUp/PageDown
// one page, Home/End the ends.
export function gridTarget(
  key: string,
  current: number,
  count: number,
  cols: number,
  pageRows: number,
): number | null {
  if (count === 0) return null
  const last = count - 1
  const clamp = (i: number) => Math.min(last, Math.max(0, i))
  if (key === 'Home') return 0
  if (key === 'End') return last
  const step: Record<string, number> = {
    ArrowLeft: -1,
    ArrowRight: 1,
    ArrowUp: -cols,
    ArrowDown: cols,
    PageUp: -cols * pageRows,
    PageDown: cols * pageRows,
  }
  const delta = step[key]
  if (delta === undefined) return null
  if (current < 0) return delta > 0 ? 0 : last
  return clamp(current + delta)
}

// The rows (from, to excluded) to draw for a scroll position, `margin` rows
// more on each side.
export function visibleRows(
  scrollTop: number,
  viewportH: number,
  rowCount: number,
  tileH: number,
  margin = 1,
): [number, number] {
  const first = Math.min(rowCount, Math.max(0, Math.floor(scrollTop / tileH) - margin))
  const last = Math.min(rowCount, Math.ceil((scrollTop + viewportH) / tileH) + margin)
  return [first, Math.max(first, last)]
}
