import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  cancelJob,
  onPartitionScanDone,
  onPartitionScanFound,
  onPartitionScanProgress,
  startPartitionScan,
} from '../../api/tauri'
import type { FoundVolume, PartitionRow } from '../../types/bindings'
import { formatBytes } from '../../utils/format'

interface PartitionRecoveryModalProps {
  sourceId: number
  imageName: string
  // The partitions ticked, to add under the image.
  onAdd: (rows: PartitionRow[]) => Promise<void>
  onClose: () => void
}

type Phase = 'idle' | 'running' | 'done'

// "Retrouver les partitions…": for a disk whose table is missing or damaged.
// A quick search (the usual places, then volume after volume) or a deep one
// (every sector of the image); what is found is a proposal -- nothing is
// recorded until the ticked partitions are added.
export function PartitionRecoveryModal({
  sourceId,
  imageName,
  onAdd,
  onClose,
}: PartitionRecoveryModalProps) {
  const { t } = useTranslation()
  const [phase, setPhase] = useState<Phase>('idle')
  const [deep, setDeep] = useState(false)
  const [progress, setProgress] = useState<number | null>(null)
  const [live, setLive] = useState<FoundVolume[]>([])
  const [rows, setRows] = useState<PartitionRow[]>([])
  const [ticked, setTicked] = useState<Set<number>>(new Set())
  const [error, setError] = useState<string | null>(null)
  const [cancelled, setCancelled] = useState(false)
  const [adding, setAdding] = useState(false)
  const jobId = useRef<number | null>(null)
  // The events of a job are told by its id; one that comes before
  // `startPartitionScan` returns is kept until the id is known.
  const pending = useRef<Array<() => void>>([])

  useEffect(() => {
    const unlisten: Array<() => void> = []
    let alive = true
    const mine = (id: number, run: () => void) => {
      if (jobId.current === null) pending.current.push(() => id === jobId.current && run())
      else if (id === jobId.current) run()
    }
    const keep = (u: () => void) => (alive ? unlisten.push(u) : u())
    void onPartitionScanProgress((p) =>
      mine(p.jobId, () => setProgress(p.total > 0 ? p.done / p.total : null)),
    ).then(keep)
    void onPartitionScanFound((f) => mine(f.jobId, () => setLive((l) => [...l, f.volume]))).then(
      keep,
    )
    void onPartitionScanDone((d) =>
      mine(d.jobId, () => {
        setRows(d.rows)
        setTicked(new Set(d.rows.map((r) => r.start)))
        setCancelled(d.cancelled)
        setError(d.error)
        setPhase('done')
      }),
    ).then(keep)
    return () => {
      alive = false
      unlisten.forEach((u) => u())
    }
  }, [])

  async function start() {
    setPhase('running')
    setError(null)
    setCancelled(false)
    setProgress(null)
    jobId.current = null
    pending.current = []
    // The quick search finds its volumes at the end, in one go; the deep one
    // sends them as it goes: start from an empty list either way.
    setLive([])
    setRows([])
    try {
      const id = await startPartitionScan(sourceId, deep)
      jobId.current = id
      pending.current.splice(0).forEach((run) => run())
    } catch (e) {
      setError(String(e))
      setPhase('idle')
    }
  }

  async function add() {
    setAdding(true)
    try {
      await onAdd(rows.filter((r) => ticked.has(r.start)))
      onClose()
    } catch (e) {
      setError(String(e))
      setAdding(false)
    }
  }

  const running = phase === 'running'
  const shown =
    phase === 'done'
      ? rows.map((r) => ({
          start: r.start,
          size: r.size as number | null,
          filesystem: r.detectedFilesystem,
          label: r.volumeLabel,
          backup: live.some((v) => v.start === r.start && v.by === 'backupBoot'),
        }))
      : live.map((v) => ({
          start: v.start,
          size: v.size,
          filesystem: v.filesystem as string | null,
          label: v.label,
          backup: v.by === 'backupBoot',
        }))

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="PartitionRecoveryModal" role="dialog" aria-modal="true">
        <h3>{t('partitionRecovery.title')}</h3>
        <p>{t('partitionRecovery.intro', { name: imageName })}</p>
        <fieldset className="partition-recovery-modes" disabled={running}>
          <label>
            <input type="radio" checked={!deep} onChange={() => setDeep(false)} />
            {t('partitionRecovery.quick')}
          </label>
          <label>
            <input type="radio" checked={deep} onChange={() => setDeep(true)} />
            {t('partitionRecovery.deep')}
          </label>
        </fieldset>
        <div className="partition-recovery-status" aria-live="polite">
          <div className="progress-bar" style={{ visibility: running ? 'visible' : 'hidden' }}>
            <div
              className={
                'progress-bar-fill' + (progress == null ? ' progress-bar-fill--indeterminate' : '')
              }
              style={progress == null ? undefined : { width: `${Math.round(progress * 100)}%` }}
            />
          </div>
          <span>
            {running && t('partitionRecovery.running', { count: live.length })}
            {phase === 'done' &&
              !error &&
              (rows.length === 0
                ? t('partitionRecovery.none')
                : t('partitionRecovery.found', { count: rows.length })) +
                (cancelled ? ` ${t('partitionRecovery.cancelled')}` : '')}
            {error && t('common.error', { detail: error })}
          </span>
        </div>
        <div className="partition-table-scroll partition-recovery-list">
          <table>
            <thead>
              <tr>
                <th />
                <th>{t('partitionTable.start')}</th>
                <th>{t('common.size')}</th>
                <th>{t('infoPanel.filesystem')}</th>
                <th>{t('partitionRecovery.label')}</th>
                <th>{t('partitionRecovery.foundBy')}</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.start}>
                  <td>
                    <input
                      type="checkbox"
                      disabled={phase !== 'done'}
                      checked={ticked.has(r.start)}
                      onChange={(e) => {
                        const next = new Set(ticked)
                        if (e.target.checked) next.add(r.start)
                        else next.delete(r.start)
                        setTicked(next)
                      }}
                    />
                  </td>
                  <td>{r.start.toLocaleString(i18n.language)}</td>
                  <td>{r.size == null ? '—' : formatBytes(r.size)}</td>
                  <td>{r.filesystem ?? '—'}</td>
                  <td>{r.label ?? '—'}</td>
                  <td>
                    {r.backup ? t('partitionRecovery.byBackup') : t('partitionRecovery.byStart')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="modal-actions">
          {running ? (
            <button
              type="button"
              onClick={() => jobId.current !== null && void cancelJob(jobId.current)}
            >
              {t('common.cancel')}
            </button>
          ) : (
            <button type="button" onClick={onClose} disabled={adding}>
              {t('partitionRecovery.close')}
            </button>
          )}
          <button type="button" onClick={() => void start()} disabled={running || adding}>
            {t('partitionRecovery.search')}
          </button>
          <button
            type="button"
            className="modal-action-primary"
            onClick={() => void add()}
            disabled={phase !== 'done' || ticked.size === 0 || adding}
          >
            {t('partitionRecovery.add')}
          </button>
        </div>
      </div>
    </div>
  )
}
