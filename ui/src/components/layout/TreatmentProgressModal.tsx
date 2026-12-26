import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import type { TreatmentJobState } from '../../store/useAppStore'
import { formatBytes, formatDuration } from '../../utils/format'

interface TreatmentProgressModalProps {
  job: TreatmentJobState
  onCancel: () => void
  onClose: () => void
}

// A "Traitements" job's progress -- same blocking modal shape as
// `InventoryProgressModal`, always determinate (every file is known upfront
// from the file table). Weighed by bytes for a treatment reading whole files
// (hashing), by files otherwise; "source x / y" when several were selected.
export function TreatmentProgressModal({ job, onCancel, onClose }: TreatmentProgressModalProps) {
  const { t } = useTranslation()
  // The treatments that read whole files weigh them by size; type identification's
  // "bytes" are its per-file weights (1 each), not bytes. The inclusions weigh the
  // archives and documents they read by size (and the other files 1).
  const byBytes =
    (job.kind === 'hashing' ||
      job.kind === 'extraction' ||
      job.kind === 'indexing' ||
      job.kind === 'textSearch' ||
      job.kind === 'archives' ||
      job.kind === 'embedded') &&
    job.bytesTotal > 0
  // Past the files: what the run reads of the case's own rows (artefacts,
  // messages), or writes to close. A line of its own, with no path; the bar
  // follows it when it is counted.
  const after = job.current.find((f) => f.path === '')
  const files = job.current.filter((f) => f.path !== '')
  const [done, total] = after
    ? [after.phaseDone, after.phaseTotal]
    : byBytes ? [job.bytesDone, job.bytesTotal] : [job.filesDone, job.filesTotal]
  // Before the first progress event nothing is known yet: an indeterminate bar,
  // not "0 / 0 (100 %)" on a full one.
  const starting = !job.finished && !after && total === 0
  const uncounted = starting || (!!after && total === 0)
  const percent = total > 0 ? Math.min(100, Math.floor((done / total) * 100)) : 100
  const heading = t(`treatmentProgress.${job.kind}Heading`)
  // How long the startup has lasted (the window opens as the job starts).
  const [elapsed, setElapsed] = useState(0)
  useEffect(() => {
    if (!starting) return
    const begun = Date.now()
    const tick = setInterval(() => setElapsed((Date.now() - begun) / 1000), 1000)
    return () => clearInterval(tick)
  }, [starting])
  const phase = job.phase
  return (
    <div className="modal-backdrop">
      <div className="modal modal--fit-height" data-size-key="TreatmentProgressModal" role="alertdialog" aria-modal="true">
        <h3>{heading}</h3>
        {!job.finished && (
          <>
            <div className="progress-bar">
              <div
                className={
                  'progress-bar-fill' + (uncounted ? ' progress-bar-fill--indeterminate' : '')
                }
                style={uncounted ? undefined : { width: `${percent}%` }}
              />
            </div>
            <p className={starting ? 'treatment-phase' : undefined}>
              {starting
                ? phase
                  ? t(`treatmentProgress.phase.${phase.phase}`, {
                      count: phase.files ?? 0,
                      n: (phase.files ?? 0).toLocaleString(i18n.language),
                    })
                  : t('common.starting')
                : after
                ? t(`treatmentProgress.filePhase.${after.phase || 'closing'}`, {
                    defaultValue: after.phase,
                  }) +
                  (total > 0
                    ? ` — ${done.toLocaleString(i18n.language)} / ${total.toLocaleString(i18n.language)} (${percent} %)`
                    : '…') +
                  ` · ${formatDuration(after.elapsedMs / 1000)}`
                : t('treatmentProgress.files', {
                    done: job.filesDone.toLocaleString(i18n.language),
                    total: job.filesTotal.toLocaleString(i18n.language),
                    percent,
                  })}
              {byBytes &&
                !starting &&
                !after &&
                ` — ${t('treatmentProgress.bytes', {
                  done: formatBytes(job.bytesDone),
                  total: formatBytes(job.bytesTotal),
                })}`}
            </p>
            {starting && (
              <p className="modal-note treatment-startup-time">
                {[
                  phase && phase.sourceCount > 1
                    ? t('treatmentProgress.source', {
                        index: phase.sourceIndex + 1,
                        count: phase.sourceCount,
                      })
                    : null,
                  formatDuration(elapsed),
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </p>
            )}
            {job.kind === 'textSearch' && (
              <p className="modal-note treatment-hits">
                {t('treatmentProgress.hits', {
                  count: job.hits ?? 0,
                  n: (job.hits ?? 0).toLocaleString(i18n.language),
                })}
              </p>
            )}
            {files.length > 0 && (
              <ul className="treatment-current-files">
                {files.map((f) => {
                  // What is known of the file: its bytes, the elements found in
                  // it (an archive's entries), else only that it runs.
                  const known = [
                    f.total > 0 &&
                      t('treatmentProgress.fileProgress', {
                        total: formatBytes(f.total),
                        percent: Math.floor((f.done / f.total) * 100),
                      }),
                    f.items > 0 &&
                      t('treatmentProgress.items', {
                        count: f.items,
                        n: f.items.toLocaleString(i18n.language),
                      }),
                  ].filter(Boolean)
                  // What it is doing in the file, when the treatment says.
                  const phase = f.phase
                    ? t(`treatmentProgress.filePhase.${f.phase}`, { defaultValue: f.phase }) +
                      (f.phaseTotal > 0
                        ? ` (${Math.min(f.phaseDone + 1, f.phaseTotal).toLocaleString(i18n.language)} / ${f.phaseTotal.toLocaleString(i18n.language)})`
                        : '')
                    : null
                  return (
                    <li key={f.path}>
                      {/* Cut at its start (the file's name stays); the marks keep
                          the path's slashes in place in a right-to-left box. */}
                      <span className="treatment-current-path" title={f.path}>
                        {`\u200e${f.path}\u200e`}
                      </span>
                      <span className="treatment-current-detail">
                        {known.length > 0 ? known.join(' · ') : t('treatmentProgress.fileRunning')}
                      </span>
                      <span className="treatment-current-time">
                        {formatDuration(f.elapsedMs / 1000)}
                      </span>
                      {phase && <span className="treatment-current-phase">{phase}</span>}
                    </li>
                  )
                })}
              </ul>
            )}
            {job.sourceCount > 1 && (
              <p className="modal-note">
                {t('treatmentProgress.source', {
                  index: job.sourceIndex + 1,
                  count: job.sourceCount,
                })}
              </p>
            )}
          </>
        )}
        {job.finished && (
          <p>
            {job.cancelled
              ? t('treatmentProgress.cancelled', { done: job.filesDone.toLocaleString(i18n.language) })
              : t('treatmentProgress.done', { done: job.filesDone.toLocaleString(i18n.language) })}
          </p>
        )}
        {job.finished && job.kind === 'textSearch' && job.hits != null && (
          <p className="modal-note">
            {t('treatmentProgress.hits', { count: job.hits, n: job.hits.toLocaleString(i18n.language) })}
          </p>
        )}
        {job.finished && job.added != null && (
          <p className="modal-note">
            {t('treatmentProgress.added', { count: job.added, formatted: job.added.toLocaleString(i18n.language) })}
          </p>
        )}
        {job.finished && (job.skippedBySize ?? 0) > 0 && (
          <p className="modal-note">
            {t('treatmentProgress.skippedBySize', {
              count: job.skippedBySize,
              formatted: (job.skippedBySize ?? 0).toLocaleString(i18n.language),
            })}
          </p>
        )}
        {job.finished && (job.incomplete ?? 0) > 0 && (
          <p className="modal-note">
            {t('treatmentProgress.incomplete', {
              count: job.incomplete,
              formatted: (job.incomplete ?? 0).toLocaleString(i18n.language),
            })}
          </p>
        )}
        {job.finished && job.output && (
          <p className="modal-note treatment-output">
            {t('treatmentProgress.report', { path: job.output })}
          </p>
        )}
        {job.error && <p className="error-text">{t('common.error', { detail: job.error })}</p>}
        <div className="modal-actions">
          {!job.finished ? (
            <button type="button" onClick={onCancel}>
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
