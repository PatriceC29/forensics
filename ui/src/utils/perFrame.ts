/**
 * Wraps `fn` so it runs at most once per animation frame, with the latest
 * arguments it was called with (earlier ones in the same frame are dropped)
 * -- for progress events: a backlog that piled up while the UI thread was
 * busy arrives in one burst, and a store update per event overflowed
 * React's nested-update limit ("Maximum update depth exceeded", 2026-09-30).
 * `cancel()` drops a pending call (use it when the final "done" event
 * lands, so a stale progress value can't follow it).
 */
export function perFrame<A extends unknown[]>(fn: (...args: A) => void) {
  let frame: number | null = null
  let latest: A | null = null
  const call = (...args: A) => {
    latest = args
    frame ??= requestAnimationFrame(() => {
      frame = null
      const a = latest
      latest = null
      if (a) fn(...a)
    })
  }
  call.cancel = () => {
    if (frame !== null) cancelAnimationFrame(frame)
    frame = null
    latest = null
  }
  return call
}
