import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getCaseStatus, getMemoryUsage, onOrphansEnded, onOrphansProgress } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import { findNodeBySourceId, nodeDisplayName } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { perFrame } from '../../utils/perFrame'

// How often the memory is read, and the case's figures (they cost a few
// queries on a big case, and a treatment's end asks for them anyway).
const MEMORY_EVERY_MS = 3_000
const CASE_EVERY_MS = 20_000

// The bar at the window's foot: what the case holds (sources, the bytes of
// evidence, files, the case's own file), whether the content index is up to
// date -- a click on it opens "Indexer le contenu" when it is not -- the work
// running in the background with no window of its own (a volume's scan of its
// deleted and orphan entries), and the memory the application uses.
export function StatusBar() {
  const { t, i18n } = useTranslation()
  const currentCase = useAppStore((s) => s.currentCase)
  const sourceCount = useAppStore((s) => s.addedSources.length)
  const unavailable = useAppStore((s) => s.unavailableRowIds)
  const { data: memory } = useQuery({
    queryKey: ['memoryUsage'],
    queryFn: getMemoryUsage,
    refetchInterval: MEMORY_EVERY_MS,
  })
  const { data: status } = useQuery({
    // A source added or removed asks again at once.
    queryKey: ['caseStatus', currentCase?.path, sourceCount],
    queryFn: getCaseStatus,
    enabled: currentCase != null,
    refetchInterval: CASE_EVERY_MS,
    staleTime: CASE_EVERY_MS / 2,
  })

  // The volumes being scanned for their deleted and orphan entries (records
  // examined of the total), by source: from the first `orphans://progress`
  // (a scan read from the disk cache sends none: nothing to show) to
  // `orphans://ended`.
  const [scans, setScans] = useState<Map<number, { done: number; total: number }>>(new Map())
  const latest = useRef(new Map<number, { done: number; total: number }>())
  useEffect(() => {
    const show = perFrame(() => setScans(new Map(latest.current)))
    const progress = onOrphansProgress((p) => {
      latest.current.set(p.sourceId, { done: p.done, total: p.total })
      show()
    })
    const ended = onOrphansEnded((p) => {
      if (latest.current.delete(p.sourceId)) show()
    })
    return () => {
      show.cancel()
      void progress.then((f) => f())
      void ended.then((f) => f())
    }
  }, [])
  const addedSources = useAppStore((s) => s.addedSources)
  const scanNames = [...scans.keys()].map((id) => {
    const node = findNodeBySourceId(addedSources, id)
    return node ? nodeDisplayName(node) : `#${id}`
  })
  const percentOf = (p: { done: number; total: number }) =>
    p.total > 0 ? Math.min(100, Math.round((p.done / p.total) * 100)) : 0
  const firstScan = scans.values().next().value
  const scanTip = [...scans.entries()]
    .map(([, p], i) =>
      t('statusBar.orphansTipLine', {
        name: scanNames[i],
        percent: percentOf(p),
        done: p.done.toLocaleString(i18n.language),
        total: p.total.toLocaleString(i18n.language),
      }),
    )
    .join('\n')

  const stale = status?.stale ?? []
  const indexText = !status
    ? null
    : stale.length === 0
      ? status.documents === 0
        ? t('statusBar.indexEmpty')
        : t('statusBar.indexUpToDate', {
            count: status.documents,
            formatted: status.documents.toLocaleString(i18n.language),
          })
      : status.documents === 0
        ? t('statusBar.indexNone', { count: stale.length })
        : t('statusBar.indexStale', { count: stale.length })
  const indexTip = stale
    .map((s) => `${s.source} : ${s.kinds.map((k) => t(`statusBar.kinds.${k}`)).join(', ')}`)
    .join('\n')

  return (
    <footer className="status-bar">
      {currentCase && status ? (
        <>
          <span className="status-bar-cell status-bar-cell--evidence" title={t('statusBar.evidenceTip')}>
            {t('statusBar.evidence', {
              count: status.sources,
              size: formatBytes(status.evidenceBytes),
            })}
          </span>
          <span className="status-bar-cell status-bar-cell--files">
            {t('statusBar.files', {
              count: status.files,
              formatted: status.files.toLocaleString(i18n.language),
            })}
          </span>
          <span className="status-bar-cell status-bar-cell--case" title={t('statusBar.caseTip')}>
            {t('statusBar.caseFile', { size: formatBytes(status.caseBytes) })}
          </span>
        </>
      ) : (
        <span>{t('statusBar.noCase')}</span>
      )}
      {firstScan && (
        <span
          className="status-bar-cell status-bar-cell--background"
          title={`${scanTip}\n${t('statusBar.orphansTip')}`}
        >
          {t('statusBar.orphans', {
            name: scanNames[0],
            percent: percentOf(firstScan),
          })}
          {scans.size > 1 && ` ${t('statusBar.orphansMore', { count: scans.size - 1 })}`}
        </span>
      )}
      <span className="status-bar-spacer" />
      {currentCase &&
        indexText &&
        (stale.length > 0 ? (
          <button
            type="button"
            className="status-bar-cell status-bar-index status-bar-index--stale"
            title={`${indexTip}\n${t('statusBar.indexClick')}`}
            onClick={() =>
              // The sources behind are ticked: "Lancer" brings the index up to date.
              useAppStore.getState().setTreatmentDialog(
                'indexing',
                null,
                stale.map((s) => s.sourceId).filter((id) => !unavailable.has(id)),
              )
            }
          >
            {indexText}
          </button>
        ) : (
          <span className="status-bar-cell status-bar-index">{indexText}</span>
        ))}
      {memory != null && (
        <span className="status-bar-cell status-bar-cell--memory" title={t('statusBar.memoryTip')}>
          {t('statusBar.memory', { size: formatBytes(memory) })}
        </span>
      )}
    </footer>
  )
}
