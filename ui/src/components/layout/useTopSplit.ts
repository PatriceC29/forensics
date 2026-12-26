import { useRef, useState, type PointerEvent } from 'react'

// A draggable split between a top pane (a list) and a bottom one (the item's
// details), as in the file browser: only the top pane's style changes while
// dragging (no render per pointer move), the height is committed on release.
// `topHeight` null: the default one. `mainRef` is the element holding both,
// `topRef` the top pane.
export function useTopSplit() {
  const mainRef = useRef<HTMLDivElement | null>(null)
  const topRef = useRef<HTMLDivElement | null>(null)
  const [topHeight, setTopHeight] = useState<number | null>(null)
  function onSplitPointerDown(e: PointerEvent) {
    e.preventDefault()
    const main = mainRef.current
    const top = topRef.current
    if (!main || !top) return
    const handle = e.currentTarget
    handle.setPointerCapture(e.pointerId)
    let height: number | null = null
    const onMove = (ev: globalThis.PointerEvent) => {
      const max = main.clientHeight - 140
      height = Math.max(120, Math.min(max, ev.clientY - main.getBoundingClientRect().top))
      top.style.flex = `0 0 ${height}px`
    }
    const onUp = (ev: globalThis.PointerEvent) => {
      if (height != null) setTopHeight(height)
      handle.releasePointerCapture(ev.pointerId)
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerup', onUp)
    }
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup', onUp)
  }
  return { mainRef, topRef, topHeight, onSplitPointerDown }
}
