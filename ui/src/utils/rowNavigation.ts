import type { KeyboardEvent } from 'react'

// Keyboard moves through a table's rows: Up/Down one row, PageUp/PageDown
// one page (the rows the scroll area shows), Home/End the first/last.
// Returns the row index to select, or `null` when the key isn't one of
// these (nothing is prevented then). `current` is the selected row's index
// (-1 = none: Down/PageDown start at the first row, Up/PageUp at the
// last); `e.currentTarget` is the scrolling element holding the table.
export function rowNavigationTarget(
  e: KeyboardEvent<HTMLElement>,
  current: number,
  count: number,
): number | null {
  if (count === 0 || e.altKey || e.ctrlKey || e.metaKey) return null
  const tag = (e.target as HTMLElement).tagName
  if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') return null
  let direction = 0
  let step = 1
  switch (e.key) {
    case 'ArrowDown':
      direction = 1
      break
    case 'ArrowUp':
      direction = -1
      break
    case 'PageDown':
    case 'PageUp': {
      direction = e.key === 'PageDown' ? 1 : -1
      const box = e.currentTarget
      const row = box.querySelector<HTMLElement>('tr.directory-browser-row')
      const head = box.querySelector<HTMLElement>('thead')
      const rowHeight = row?.offsetHeight || 26
      step = Math.max(1, Math.floor((box.clientHeight - (head?.offsetHeight ?? 0)) / rowHeight))
      break
    }
    case 'Home':
      e.preventDefault()
      return 0
    case 'End':
      e.preventDefault()
      return count - 1
    default:
      return null
  }
  e.preventDefault()
  if (current < 0) return direction > 0 ? 0 : count - 1
  return Math.min(count - 1, Math.max(0, current + direction * step))
}
