import { useQueries } from '@tanstack/react-query'
import { readWindow } from '../../api/tauri'

// Page-aligned so nearby rows reuse the same cached page instead of firing
// an IPC call per row; TanStack Query's own cache (bounded by gcTime below)
// acts as the small LRU the design calls for.
const PAGE_SIZE = 4096

function pageStart(offset: number) {
  return Math.floor(offset / PAGE_SIZE) * PAGE_SIZE
}

// One query per *page containing a visible row*, not one query for the
// contiguous span from the first to the last visible row. Those are the
// same set of pages when rows are consecutive (the common case, below
// HexViewer's MAX_VIRTUAL_ROWS sampling threshold), but diverge sharply
// once rows are sampled: two rows next to each other on screen can then be
// megabytes apart in the real source, and a single contiguous window sized
// to cover that whole span would blow past the backend's MAX_WINDOW_BYTES
// clamp and silently come back short.
export function useHexRows(sourceId: number, rowOffsets: number[], decrypted = false) {
  const pageStarts = Array.from(new Set(rowOffsets.map(pageStart)))

  const results = useQueries({
    queries: pageStarts.map((start) => ({
      queryKey: ['readWindow', sourceId, start, PAGE_SIZE, decrypted],
      queryFn: () => readWindow(sourceId, start, PAGE_SIZE, decrypted),
      staleTime: Infinity,
      gcTime: 5 * 60 * 1000,
      // A read failure here (e.g. permission denied on a device the OS
      // itself refuses raw access to, even as root) won't resolve itself
      // by retrying -- and retrying would also delay the error from
      // reaching `errorFor` below, leaving the row looking like it's
      // merely still loading instead of permanently unreadable.
      retry: false,
    })),
  })

  const pages = new Map<number, number[]>()
  const errors = new Map<number, string>()
  pageStarts.forEach((start, i) => {
    const result = results[i]
    if (result.data) pages.set(start, result.data)
    else if (result.error) {
      errors.set(start, result.error instanceof Error ? result.error.message : String(result.error))
    }
  })

  // Returns whatever's actually available, which can be *shorter* than
  // `length` -- a read stops at EOF rather than erroring, so the page for
  // a source (or trailing page of any source) smaller than `PAGE_SIZE`
  // comes back truncated. `HexRow` already renders a short array correctly
  // (blank cells past the end), so the only real "not ready yet" case is
  // no data at all (`!data`, still loading) or an offset past what the
  // page actually returned (`relStart >= data.length`) -- requiring the
  // *full* `length` here, as this used to, misread "fewer bytes because
  // we hit EOF" as "still loading" and left the row stuck on its loading
  // placeholder forever whenever a row (or a whole small file) was
  // shorter than one full row.
  function bytesFor(offset: number, length: number): number[] | null {
    const start = pageStart(offset)
    const data = pages.get(start)
    if (!data) return null
    const relStart = offset - start
    if (relStart < 0 || relStart >= data.length) return null
    return data.slice(relStart, relStart + length)
  }

  // Distinguishes "still loading" (`bytesFor` returns null, no error yet)
  // from "permanently unreadable" (spec §21: an unreadable region must be
  // shown as such, never mistaken for a still-pending read or silently
  // treated as end-of-file).
  function errorFor(offset: number): string | null {
    return errors.get(pageStart(offset)) ?? null
  }

  // Up to 128 rows (4096 / 32 bytes) share one failed page/one error --
  // callers use this to print the message once per unreadable region
  // instead of on every one of those rows.
  function isErrorRegionStart(offset: number): boolean {
    return offset === pageStart(offset)
  }

  return { bytesFor, errorFor, isErrorRegionStart }
}
