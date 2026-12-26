import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import { cancelJob, onCarvingDone, onCarvingProgress, startCarving } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { CarvingDone, CarvingProgress, SourceInfo } from '../../types/bindings'
import {
  ensureSourceOpen,
  findNodeByCaseRowId,
  nodeDisplayName,
} from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import type { CarvingRun } from './CarvingModal'
import { Told } from '../../utils/told'

interface CarvingProgressModalProps {
  run: CarvingRun
  // A volume is done: it now mounts as what was found.
  onVolumeDone: (info: SourceInfo) => void
  onClose: () => void
}

// The carving of the chosen volumes, one after the other, with the number of
// files recovered counting up as they are found. Starts when it opens.
export function CarvingProgressModal({ run, onVolumeDone, onClose }: CarvingProgressModalProps) {
  const { t } = useTranslation()
  const [progress, setProgress] = useState<CarvingProgress | null>(null)
  const [volume, setVolume] = useState({ index: 0, name: '' })
  // Files of the volumes already finished.
  const [before, setBefore] = useState(0)
  const [finished, setFinished] = useState(false)
  const [cancelled, setCancelled] = useState(false)
  const [notes, setNotes] = useState<string[]>([])
  const [volumes, setVolumes] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const jobId = useRef<number | null>(null)
  const stop = useRef(false)
  // The effect runs twice in development: the run starts once.
  const started = useRef(false)
  // An event of a job comes before `startCarving` returns its id: kept until known.
  const pending = useRef<Array<() => void>>([])
  const whenDone = useRef<((d: CarvingDone) => void) | null>(null)

  useEffect(() => {
    const unlisten: Array<() => void> = []
    let alive = true
    const mine = (id: number, go: () => void) => {
      if (jobId.current === null) pending.current.push(() => id === jobId.current && go())
      else if (id === jobId.current) go()
    }
    const keep = (u: () => void) => (alive ? unlisten.push(u) : u())
    void onCarvingProgress((p) => mine(p.jobId, () => setProgress(p))).then(keep)
    void onCarvingDone((d) => mine(d.jobId, () => whenDone.current?.(d))).then(keep)
    if (!started.current) {
      started.current = true
      void go()
    }
    return () => {
      alive = false
      unlisten.forEach((u) => u())
    }
    // Once: the run is what the window was opened for.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function carve(info: SourceInfo): Promise<CarvingDone> {
    jobId.current = null
    pending.current = []
    setProgress(null)
    const done = new Promise<CarvingDone>((resolve) => {
      whenDone.current = resolve
    })
    const id = await startCarving(info.sourceId, run.types)
    jobId.current = id
    pending.current.splice(0).forEach((f) => f())
    return done
  }

  async function go() {
    let files = 0
    let ended = 0
    const extra: string[] = []
    try {
      for (const [i, rowId] of run.rowIds.entries()) {
        if (stop.current) break
        // Read each time: opening one volume may have opened its disk.
        const { addedSources, recordPersistedSourceOpened } = useAppStore.getState()
        const node = findNodeByCaseRowId(addedSources, rowId)
        if (!node) continue
        const name = nodeDisplayName(node)
        setVolume({ index: i + 1, name })
        let info: SourceInfo
        try {
          // Opened, never activated: the browser stays on its own volume.
          if (node.kind === 'persisted')
            info = await ensureSourceOpen(node, addedSources, recordPersistedSourceOpened)
          else if (node.sourceInfo) info = node.sourceInfo
          else throw new Told(t('treatmentSources.openFirst'))
        } catch (e) {
          throw new Told(`${name} : ${String(e)}`)
        }
        const d = await carve(info)
        if (d.error) throw new Told(`${name} : ${d.error}`)
        if (d.cancelled) {
          setCancelled(true)
          break
        }
        files += d.files
        ended += 1
        setBefore(files)
        if (d.truncated) extra.push(t('carving.truncated'))
        if (d.unreadable > 0)
          extra.push(t('carving.unreadable', { size: formatBytes(d.unreadable) }))
        onVolumeDone(info)
      }
      setVolumes(ended)
      setNotes([...new Set(extra)])
    } catch (e) {
      setError(String(e))
    } finally {
      jobId.current = null
      setFinished(true)
    }
  }

  function cancel() {
    stop.current = true
    if (jobId.current !== null) void cancelJob(jobId.current)
  }

  const found = before + (progress?.phase === 'validating' ? progress.found : 0)
  const fraction = progress && progress.total > 0 ? progress.done / progress.total : null
  const percent = Math.round((fraction ?? 0) * 100)
  return (
    <div className="modal-backdrop">
      <div
        className="modal modal--fit-height"
        data-size-key="CarvingProgressModal"
        role="alertdialog"
        aria-modal="true"
      >
        <h3>{t('carving.progressTitle')}</h3>
        {!finished && (
          <>
            <div className="progress-bar">
              <div
                className={
                  'progress-bar-fill' + (fraction == null ? ' progress-bar-fill--indeterminate' : '')
                }
                style={fraction == null ? undefined : { width: `${percent}%` }}
              />
            </div>
            <p>
              {progress == null
                ? t('common.starting')
                : progress.phase === 'searching'
                  ? t('carving.searching', { percent })
                  : t('carving.checking', { percent })}
            </p>
          </>
        )}
        <p className="carving-count">
          {t('carving.recovered')} <strong>{found.toLocaleString(i18n.language)}</strong>
        </p>
        <p className="modal-note">
          {!finished && run.rowIds.length > 1
            ? t('carving.volumeOf', {
                index: volume.index,
                count: run.rowIds.length,
                name: volume.name,
              })
            : !finished
              ? volume.name
              : ''}
        </p>
        {finished && !error && (
          <p>
            {cancelled
              ? t('carving.cancelledAt', { volumes })
              : found === 0
                ? t('carving.none')
                : t('carving.doneMany', { count: found, volumes })}
          </p>
        )}
        {finished &&
          notes.map((n) => (
            <p key={n} className="modal-note">
              {n}
            </p>
          ))}
        {error && <p className="error-text">{t('common.error', { detail: error })}</p>}
        <div className="modal-actions">
          {!finished ? (
            <button type="button" onClick={cancel}>
              {t('common.cancel')}
            </button>
          ) : (
            <button type="button" onClick={onClose}>
              {t('common.close')}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
