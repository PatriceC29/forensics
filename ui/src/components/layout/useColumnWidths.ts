import { useRef, useState, type PointerEvent } from 'react'

const MIN_COLUMN_WIDTH = 40

function load(key: string): Record<string, number> {
  try {
    const raw = localStorage.getItem(key)
    return raw ? (JSON.parse(raw) as Record<string, number>) : {}
  } catch {
    return {}
  }
}

function save(key: string, widths: Record<string, number>) {
  try {
    localStorage.setItem(key, JSON.stringify(widths))
  } catch {
    // Not kept: default widths next time.
  }
}

// Columns whose width the user sets by dragging a heading's right edge, as in
// the file browser: the `<col>` and the table follow the pointer directly (no
// re-render of every row per move) and the width is kept on release -- a
// display preference, in the browser under `storageKey`.
export function useColumnWidths(storageKey: string, defaults: Record<string, number>) {
  const [widths, setWidths] = useState<Record<string, number>>(() => load(storageKey))
  const cols = useRef(new Map<string, HTMLTableColElement>())
  const table = useRef<HTMLTableElement | null>(null)
  const widthOf = (id: string) => widths[id] ?? defaults[id] ?? 120
  const sumOf = (ids: string[]) => ids.reduce((sum, id) => sum + widthOf(id), 0)

  function startResize(e: PointerEvent, id: string) {
    e.preventDefault()
    e.stopPropagation()
    const col = cols.current.get(id)
    const tbl = table.current
    if (!col || !tbl) return
    const startX = e.clientX
    const startW = widthOf(id)
    const startTable = tbl.offsetWidth
    let w = startW
    const move = (ev: globalThis.PointerEvent) => {
      w = Math.max(MIN_COLUMN_WIDTH, startW + ev.clientX - startX)
      col.style.width = `${w}px`
      tbl.style.width = `${startTable + w - startW}px`
    }
    const up = () => {
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      setWidths((prev) => {
        const next = { ...prev, [id]: w }
        save(storageKey, next)
        return next
      })
    }
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
  }

  return {
    widthOf,
    sumOf,
    startResize,
    tableRef: table,
    colRef: (id: string) => (el: HTMLTableColElement | null) => {
      if (el) cols.current.set(id, el)
      else cols.current.delete(id)
    },
  }
}
