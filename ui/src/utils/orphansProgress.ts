import { useEffect, useState } from 'react'
import i18n from '../i18n'
import { onOrphansProgress } from '../api/tauri'
import { perFrame } from './perFrame'

// "Lecture des éléments supprimés/orphelins… 45 % (1 234 / 2 740)".
export function orphansProgressText(
  t: (key: 'filesystemBrowser.loadingOrphans', o: Record<string, unknown>) => string,
  p: { done: number; total: number },
): string {
  return t('filesystemBrowser.loadingOrphans', {
    percent: p.total > 0 ? Math.min(100, Math.round((p.done / p.total) * 100)) : 0,
    done: p.done.toLocaleString(i18n.language),
    total: p.total.toLocaleString(i18n.language),
  })
}

// While a listing of `[orphans]` (or a folder under it) is loading, the
// backend may be scanning the whole volume for it (cold cache,
// `warm_orphans_cache`) -- its `orphans://progress` events, for `sourceId`,
// while `active`. `null` until the first event (a warm cache sends none).
export function useOrphansProgress(sourceId: number, active: boolean) {
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null)
  useEffect(() => {
    if (!active) {
      setProgress(null)
      return
    }
    const apply = perFrame((done: number, total: number) => setProgress({ done, total }))
    const unlisten = onOrphansProgress((p) => {
      if (p.sourceId === sourceId) apply(p.done, p.total)
    })
    return () => {
      apply.cancel()
      void unlisten.then((f) => f())
    }
  }, [sourceId, active])
  return progress
}
