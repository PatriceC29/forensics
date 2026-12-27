import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { cancelCaseCompaction, compactCase, onCaseCompactionProgress } from '../../api/tauri'
import type { CaseRoom, CompactedCase, CompactionProgress } from '../../types/bindings'
import { formatBytes } from '../../utils/format'

type Phase =
  | { kind: 'proposed' }
  | { kind: 'running'; startedAt: number; progress: CompactionProgress | null; stopping: boolean }
  | { kind: 'done'; result: CompactedCase }
  | { kind: 'failed'; error: string }

// "Compacter le cas": what it gives back and needs, then the compaction itself
// (a copy beside the case, checked, put in its place), with its progress and a
// way to stop it. The case is not open while it runs: `beforeCompact` closes
// it, and `onFinished` -- called however the window ends -- opens it.
export function CompactCaseModal({
  path,
  room,
  skipLabel,
  beforeCompact,
  onFinished,
}: {
  path: string
  room: CaseRoom
  // The button that leaves without compacting ("Ouvrir sans compacter", "Annuler").
  skipLabel: string
  beforeCompact?: () => Promise<void>
  onFinished: () => void
}) {
  const { t, i18n } = useTranslation()
  const [phase, setPhase] = useState<Phase>({ kind: 'proposed' })
  const [now, setNow] = useState(() => Date.now())
  const running = phase.kind === 'running'
  // What "Arrêter" does. Nothing is compacted yet while the case is being closed: asked
  // then, the compaction does not start (it forgets, as it starts, what was asked before).
  const stop = useRef(() => {})

  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => setNow(Date.now()), 250)
    const unlisten = onCaseCompactionProgress((progress) =>
      setPhase((p) => (p.kind === 'running' ? { ...p, progress } : p)),
    )
    return () => {
      clearInterval(timer)
      void unlisten.then((f) => f())
    }
  }, [running])

  async function handleCompact() {
    let stopped = false
    stop.current = () => {
      stopped = true
    }
    setPhase({ kind: 'running', startedAt: Date.now(), progress: null, stopping: false })
    try {
      await beforeCompact?.()
      if (stopped) throw new Error('stopped')
      stop.current = () => void cancelCaseCompaction()
      setPhase({ kind: 'done', result: await compactCase(path) })
    } catch (e) {
      setPhase((p) => ({
        kind: 'failed',
        error:
          p.kind === 'running' && p.stopping
            ? t('compactCase.stopped')
            : t('compactCase.failed', { detail: String(e) }),
      }))
    }
  }

  const share = room.fileBytes > 0 ? Math.round((room.freeBytes / room.fileBytes) * 100) : 0
  // What removed sources left goes before the copy: how large that one is, is not known.
  const erases = room.removedRows > 0
  const noRoom = !erases && room.diskFreeBytes != null && room.diskFreeBytes < room.neededBytes
  const progress = phase.kind === 'running' ? phase.progress : null
  const percent =
    progress && progress.total > 0
      ? Math.min(100, Math.round((progress.done / progress.total) * 100))
      : null
  let status = ' '
  if (phase.kind === 'running') {
    const stage = phase.stopping
      ? 'stopping'
      : (progress?.stage ?? (beforeCompact ? 'closing' : 'checkpoint'))
    const figure = (n = 0) =>
      stage === 'erase' ? n.toLocaleString(i18n.language) : formatBytes(n)
    status = t(`compactCase.stage.${stage}`, {
      done: figure(progress?.done),
      total: figure(progress?.total),
    })
  } else if (phase.kind === 'done') {
    status = t('compactCase.done', {
      before: formatBytes(phase.result.beforeBytes),
      after: formatBytes(phase.result.afterBytes),
    })
  }

  return (
    <div className="modal-backdrop modal-backdrop--top">
      <div className="modal" data-size-key="CompactCaseModal" role="dialog" aria-modal="true">
        <h3>{t('compactCase.heading')}</h3>
        <p className="modal-note">
          {t(erases ? 'compactCase.removed' : 'compactCase.explanation', {
            rows: room.removedRows.toLocaleString(i18n.language),
            free: formatBytes(room.freeBytes),
            file: formatBytes(room.fileBytes),
            share,
          })}
        </p>
        <p className="modal-note">
          {t(erases ? 'compactCase.needsLess' : 'compactCase.needs', {
            needed: formatBytes(room.neededBytes),
            disk:
              room.diskFreeBytes == null ? t('compactCase.unknown') : formatBytes(room.diskFreeBytes),
          })}
        </p>
        {phase.kind === 'failed' && (
          <div className="modal-error">{phase.error}</div>
        )}

        {/* Always drawn, hidden until the compaction starts: nothing moves. */}
        <div
          className="modal-note"
          role="status"
          style={{ visibility: phase.kind === 'running' || phase.kind === 'done' ? 'visible' : 'hidden' }}
        >
          <div className="progress-bar">
            <div
              className={
                'progress-bar-fill' +
                (phase.kind === 'running' && percent == null ? ' progress-bar-fill--indeterminate' : '')
              }
              style={{ width: phase.kind === 'done' ? '100%' : percent == null ? undefined : `${percent}%` }}
            />
          </div>
          <div className="activity-detail">
            <span className="activity-detail-text">{status}</span>
            <span className="activity-time">
              {phase.kind === 'running'
                ? t('activity.elapsed', {
                    seconds: Math.max(0, Math.floor((now - phase.startedAt) / 1000)),
                  })
                : ' '}
            </span>
          </div>
        </div>

        <div className="modal-actions">
          {phase.kind === 'running' ? (
            <button
              type="button"
              disabled={phase.stopping}
              onClick={() => {
                setPhase({ ...phase, stopping: true })
                stop.current()
              }}
            >
              {t('compactCase.stop')}
            </button>
          ) : (
            <button type="button" onClick={onFinished}>
              {phase.kind === 'proposed' ? skipLabel : t('compactCase.continue')}
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleCompact()}
            disabled={phase.kind !== 'proposed' || noRoom}
            title={noRoom ? t('compactCase.noRoom') : undefined}
          >
            {t('compactCase.compact')}
          </button>
        </div>
      </div>
    </div>
  )
}
