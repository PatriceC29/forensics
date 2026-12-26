import {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useLayoutEffect,
  useRef,
  useState,
} from 'react'
import { useAppStore, type HighlightRange } from '../../store/useAppStore'
import { HexHeaderRow } from './HexHeaderRow'
import type { HexEncoding } from '../../utils/hexEncodings'
import { BYTES_PER_ROW, HexRow } from './HexRow'
import { useHexRows } from './useHexRows'

const ROW_HEIGHT = 22
const OVERSCAN_ROWS = 4
const WHEEL_ROWS_PER_TICK = 3
const MIN_THUMB_PX = 18
const ARROW_SIZE = 14
const TRACK_CLICK_BYTES = 512
const TRACK_CLICK_ROWS = TRACK_CLICK_BYTES / BYTES_PER_ROW

export interface HexViewerHandle {
  scrollToOffset: (offset: number) => void
}

interface HexViewerProps {
  sourceId: number
  size: number
  // Given (even `null`): a viewer of its own -- this range marked, opened on
  // it, and neither reading nor writing the app's shared position and mark
  // (a search hit's view must not move or mark the Sources tab's).
  highlight?: HighlightRange | null
  // Read through the source's decrypted view (a wholly encrypted BitLocker
  // image or disk).
  decrypted?: boolean
}

/// Hex/ASCII view over a source of arbitrary size (spec §29 criterion
/// 4/11 — browsing without a proportional memory cost). Only rows
/// scrolled into view are mounted, and both scrollbars are entirely
/// custom rather than native `overflow: auto` elements.
///
/// A native (vertical) scrollbar was tried first and discarded:
/// `element.scrollTop` only has integer-pixel precision, and browsers cap
/// a single element's height well under 2^27px (Chromium/WebView2:
/// ~33,554,428px) — so any source bigger than that many rows' worth of
/// pixels needs its scrollable range *compressed* into a smaller
/// container. At the compression ratio a multi-GB device needs, a single
/// screen pixel can stand for hundreds or thousands of real rows, and
/// re-deriving "which row is at the top" from a rounded `scrollTop` on
/// every render silently discards exactly the precision that landing on a
/// specific search match or offset depends on.
///
/// The horizontal axis doesn't have that precision problem (row content
/// width is small and fixed regardless of source size), but a first
/// attempt using native `overflow-x: auto` + real `scrollLeft` reliably
/// crashed the webview on drag — some interaction between the imperative
/// `scrollLeft` writes this needed and React's render cycle. Since
/// position never needs to be read back from the DOM either way, both
/// axes are just plain state here, driven by wheel/keyboard/drag input
/// directly: nothing on either axis is ever routed through a native
/// scroll property.
export const HexViewer = forwardRef<HexViewerHandle, HexViewerProps>(
  function HexViewer({ sourceId, size, highlight, decrypted = false }, ref) {
    const containerRef = useRef<HTMLDivElement>(null)
    const contentInnerRef = useRef<HTMLDivElement>(null)
    const trackRef = useRef<HTMLDivElement>(null)
    const hTrackRef = useRef<HTMLDivElement>(null)
    const rowCount = Math.max(1, Math.ceil(size / BYTES_PER_ROW))

    // The text column's encoding, kept from one source to the next.
    const [encoding, setEncodingRaw] = useState<HexEncoding>(() => {
      try {
        return (localStorage.getItem('hexEncoding') as HexEncoding | null) ?? 'ascii'
      } catch {
        return 'ascii'
      }
    })
    const setEncoding = (next: HexEncoding) => {
      setEncodingRaw(next)
      try {
        localStorage.setItem('hexEncoding', next)
      } catch {
        // Not kept; still applied.
      }
      // The keyboard keeps moving the view, not the list.
      containerRef.current?.focus()
    }
    const detached = highlight !== undefined
    const sharedHighlight = useAppStore((s) => s.highlightRange)
    const highlightRange = detached ? highlight : sharedHighlight
    const setViewOffset = useAppStore((s) => s.setViewOffset)
    // Read once at mount only — this is the *initial* position, not a
    // value HexViewer should keep re-syncing to (it is the writer of
    // viewOffset, not a reader of external changes to it).
    const initialViewOffsetRef = useRef(
      detached ? (highlight?.offset ?? 0) : useAppStore.getState().viewOffset,
    )

    const [viewportHeight, setViewportHeight] = useState(0)
    const visibleRows = Math.max(1, Math.floor(viewportHeight / ROW_HEIGHT))
    const maxTopRow = Math.max(0, rowCount - visibleRows)

    // Content width (how wide one row naturally is) vs. the viewport's
    // width — measured, not scrolled: nothing here reads from a native
    // `scrollLeft`/`scrollWidth` while interacting, only at mount/resize.
    const [contentWidth, setContentWidth] = useState(0)
    const [viewportWidth, setViewportWidth] = useState(0)
    const maxScrollLeft = Math.max(0, contentWidth - viewportWidth)

    const [topRow, setTopRowRaw] = useState(() =>
      Math.floor(initialViewOffsetRef.current / BYTES_PER_ROW),
    )
    const clampTopRow = (row: number) =>
      Math.max(0, Math.min(maxTopRow, Math.round(row)))
    const setTopRow = (row: number) => setTopRowRaw(clampTopRow(row))

    // Selecting a different file/source must land the hex view back at
    // 0x0 -- this component is never remounted on a `sourceId` change (no
    // `key` at the call site), so `topRow` would otherwise keep showing
    // whatever position the *previous* file was scrolled to.
    const prevSourceIdRef = useRef(sourceId)
    useEffect(() => {
      if (prevSourceIdRef.current !== sourceId) {
        prevSourceIdRef.current = sourceId
        setTopRowRaw(0)
      }
    }, [sourceId])

    const [scrollLeft, setScrollLeftRaw] = useState(0)
    const setScrollLeft = (left: number) =>
      setScrollLeftRaw(Math.max(0, Math.min(maxScrollLeft, left)))

    useLayoutEffect(() => {
      const el = containerRef.current
      if (!el) return
      const measureViewport = () => {
        setViewportHeight(el.clientHeight)
        setViewportWidth(el.clientWidth)
      }
      measureViewport()
      const ro = new ResizeObserver(measureViewport)
      ro.observe(el)
      return () => ro.disconnect()
    }, [])

    // The row content's natural width changes the moment a row goes from
    // its narrow "loading" placeholder (just the offset column — see
    // `HexRow`) to the fully populated 32-byte-wide row, which happens
    // asynchronously (an IPC round trip) well after mount — and a
    // `ResizeObserver` on the inner row-stack element doesn't catch that,
    // since that element's own box is sized by its (unconstrained) parent,
    // not by children that merely overflow it. Re-measuring after every
    // render is the simple, reliable alternative: it's cheap, and
    // converges immediately (`setContentWidth` is a no-op re-render once
    // the value stops changing).
    //
    // The deps-less form is the point, so the "infinite chain of updates"
    // warning is a false positive here: React bails out of re-rendering
    // when a `useState` setter is given the value it already holds, which
    // is what terminates the chain after at most one extra pass.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
    useLayoutEffect(() => {
      const inner = contentInnerRef.current
      if (!inner) return
      setContentWidth(inner.scrollWidth)
    })

    useImperativeHandle(ref, () => ({
      scrollToOffset: (offset: number) => {
        const row = Math.floor(offset / BYTES_PER_ROW)
        setTopRow(row - Math.floor(visibleRows / 2))
      },
    }))

    function onWheel(e: React.WheelEvent) {
      if (e.deltaX !== 0) {
        e.preventDefault()
        setScrollLeft(scrollLeft + e.deltaX)
      }
      if (e.deltaY !== 0) {
        e.preventDefault()
        const ticks = e.deltaY / 100 || (e.deltaY > 0 ? 1 : -1)
        setTopRow(topRow + ticks * WHEEL_ROWS_PER_TICK)
      }
    }

    function onKeyDown(e: React.KeyboardEvent) {
      switch (e.key) {
        case 'ArrowDown':
          setTopRow(topRow + 1)
          break
        case 'ArrowUp':
          setTopRow(topRow - 1)
          break
        case 'PageDown':
          setTopRow(topRow + visibleRows)
          break
        case 'PageUp':
          setTopRow(topRow - visibleRows)
          break
        case 'Home':
          setTopRow(0)
          break
        case 'End':
          setTopRow(maxTopRow)
          break
        default:
          return
      }
      e.preventDefault()
    }

    // Vertical thumb geometry: proportional to how much of the source is
    // visible at once, floored at a size that stays grabbable — at
    // typical multi-GB compression ratios `visibleRows / rowCount` is
    // astronomically small, so the thumb sits at MIN_THUMB_PX almost
    // always, same as any other tool's scrollbar over a source this size.
    const trackHeight = Math.max(0, viewportHeight - 2 * ARROW_SIZE)
    const thumbHeight =
      trackHeight <= 0
        ? MIN_THUMB_PX
        : Math.max(
            MIN_THUMB_PX,
            Math.min(trackHeight, (visibleRows / rowCount) * trackHeight),
          )
    const thumbTravel = Math.max(0, trackHeight - thumbHeight)
    const thumbTop = maxTopRow <= 0 ? 0 : (topRow / maxTopRow) * thumbTravel

    function onThumbPointerDown(e: React.PointerEvent) {
      e.preventDefault()
      e.stopPropagation()
      const startY = e.clientY
      const startTopRow = topRow
      const target = e.currentTarget
      target.setPointerCapture(e.pointerId)

      function onMove(ev: PointerEvent) {
        if (thumbTravel <= 0) return
        const deltaPx = ev.clientY - startY
        const deltaRows = (deltaPx / thumbTravel) * maxTopRow
        setTopRow(startTopRow + deltaRows)
      }
      function onUp(ev: PointerEvent) {
        target.releasePointerCapture(ev.pointerId)
        window.removeEventListener('pointermove', onMove)
        window.removeEventListener('pointerup', onUp)
      }
      window.addEventListener('pointermove', onMove)
      window.addEventListener('pointerup', onUp)
    }

    // Clicking the track (not the thumb itself) pages by a fixed 512
    // bytes toward the click, like a classic OS scrollbar's page up/down —
    // not a direct jump to the clicked position.
    function onTrackPointerDown(e: React.PointerEvent) {
      if (e.target !== trackRef.current) return
      const rect = trackRef.current.getBoundingClientRect()
      const clickY = e.clientY - rect.top
      if (clickY < thumbTop) {
        setTopRow(topRow - TRACK_CLICK_ROWS)
      } else if (clickY > thumbTop + thumbHeight) {
        setTopRow(topRow + TRACK_CLICK_ROWS)
      }
    }

    // Horizontal thumb geometry — same shape as the vertical one above.
    const hThumbWidth =
      viewportWidth <= 0 || contentWidth <= 0
        ? MIN_THUMB_PX
        : Math.max(
            MIN_THUMB_PX,
            Math.min(viewportWidth, (viewportWidth / contentWidth) * viewportWidth),
          )
    const hThumbTravel = Math.max(0, viewportWidth - hThumbWidth)
    const hThumbLeft =
      maxScrollLeft <= 0 ? 0 : (scrollLeft / maxScrollLeft) * hThumbTravel

    function leftFromTrackX(x: number) {
      if (hThumbTravel <= 0) return 0
      const clampedX = Math.max(0, Math.min(hThumbTravel, x - hThumbWidth / 2))
      return (clampedX / hThumbTravel) * maxScrollLeft
    }

    function onHThumbPointerDown(e: React.PointerEvent) {
      e.preventDefault()
      e.stopPropagation()
      const startX = e.clientX
      const startLeft = scrollLeft
      const target = e.currentTarget
      target.setPointerCapture(e.pointerId)

      function onMove(ev: PointerEvent) {
        if (hThumbTravel <= 0) return
        const deltaPx = ev.clientX - startX
        const deltaScroll = (deltaPx / hThumbTravel) * maxScrollLeft
        setScrollLeft(startLeft + deltaScroll)
      }
      function onUp(ev: PointerEvent) {
        target.releasePointerCapture(ev.pointerId)
        window.removeEventListener('pointermove', onMove)
        window.removeEventListener('pointerup', onUp)
      }
      window.addEventListener('pointermove', onMove)
      window.addEventListener('pointerup', onUp)
    }

    function onHTrackPointerDown(e: React.PointerEvent) {
      if (e.target !== hTrackRef.current) return
      const rect = hTrackRef.current.getBoundingClientRect()
      setScrollLeft(leftFromTrackX(e.clientX - rect.left))
    }

    const firstRow = Math.max(0, topRow - OVERSCAN_ROWS)
    const lastRow = Math.min(
      rowCount - 1,
      topRow + visibleRows - 1 + OVERSCAN_ROWS,
    )

    const rows: number[] = []
    for (let r = firstRow; r <= lastRow; r++) rows.push(r)

    const rowOffsets = rows.map((r) => r * BYTES_PER_ROW)
    const { bytesFor, errorFor, isErrorRegionStart } = useHexRows(sourceId, rowOffsets, decrypted)

    const windowStart = topRow * BYTES_PER_ROW
    useEffect(() => {
      if (!detached) setViewOffset(windowStart)
    }, [windowStart, setViewOffset, detached])

    return (
      <div className="hex-viewer">
        <HexHeaderRow scrollLeft={scrollLeft} encoding={encoding} onEncoding={setEncoding} />
        <div
          className="hex-viewer-content"
          ref={containerRef}
          tabIndex={0}
          onWheel={onWheel}
          onKeyDown={onKeyDown}
        >
          <div
            ref={contentInnerRef}
            style={{
              position: 'relative',
              transform: `translate(${-scrollLeft}px, ${(firstRow - topRow) * ROW_HEIGHT}px)`,
            }}
          >
            {rows.map((row) => {
              const rowOffset = row * BYTES_PER_ROW
              const rowBytes = bytesFor(rowOffset, BYTES_PER_ROW)
              // X-Ways-style sector separator: a light rule every 512 bytes
              // to break the hex block into visually scannable chunks.
              const isSectorBoundary = rowOffset % 512 === 0 && rowOffset !== 0
              return (
                <div key={row} className="hex-row-wrapper" style={{ height: ROW_HEIGHT }}>
                  <HexRow
                    offset={rowOffset}
                    bytes={rowBytes}
                    highlightRange={highlightRange}
                    isSectorBoundary={isSectorBoundary}
                    encoding={encoding}
                    error={rowBytes ? null : errorFor(rowOffset)}
                    errorIsRegionStart={isErrorRegionStart(rowOffset)}
                  />
                </div>
              )
            })}
          </div>
        </div>
        <div className="hex-scrollbar-v">
          <button
            type="button"
            className="hex-scrollbar-arrow"
            onClick={() => setTopRow(topRow - 1)}
          >
            ▲
          </button>
          <div
            className="hex-scrollbar-track"
            ref={trackRef}
            onPointerDown={onTrackPointerDown}
          >
            <div
              className="hex-scrollbar-thumb"
              style={{ height: thumbHeight, top: thumbTop }}
              onPointerDown={onThumbPointerDown}
            />
          </div>
          <button
            type="button"
            className="hex-scrollbar-arrow"
            onClick={() => setTopRow(topRow + 1)}
          >
            ▼
          </button>
        </div>
        <div
          className="hex-scrollbar-h-track"
          ref={hTrackRef}
          onPointerDown={onHTrackPointerDown}
        >
          <div
            className="hex-scrollbar-h-thumb"
            style={{ width: hThumbWidth, left: hThumbLeft }}
            onPointerDown={onHThumbPointerDown}
          />
        </div>
        <div className="hex-scrollbar-corner" />
      </div>
    )
  },
)
