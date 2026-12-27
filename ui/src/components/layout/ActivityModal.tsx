import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAppStore } from '../../store/useAppStore'

// An operation shows only once it has lasted this long: a quick one never
// flashes a window up and down.
const SHOW_AFTER_MS = 400
// How often the window is drawn again while an operation runs.
const TICK_MS = 250

// What the application is doing that takes a while and has no window of its
// own -- adding a source, opening a case, opening a source of the tree
// (`withActivity`): the operation, what it is on now, how far when that is
// known, and for how long. Never nothing: on a slow disk the first reading of
// an image can last a minute.
export function ActivityModal() {
  const { t, i18n } = useTranslation()
  const activities = useAppStore((s) => s.activities)
  const [now, setNow] = useState(() => Date.now())
  // Drawn again four times a second while an operation runs: it is shown once
  // it is due, and the time each has lasted moves (a single timeout for the
  // delay left the clock at 0 s -- nothing ticked after it).
  const running = activities.length > 0
  useEffect(() => {
    if (!running) return
    setNow(Date.now())
    const timer = setInterval(() => setNow(Date.now()), TICK_MS)
    return () => clearInterval(timer)
  }, [running])

  if (!activities.some((a) => now - a.startedAt >= SHOW_AFTER_MS)) return null
  return (
    <div className="modal-backdrop modal-backdrop--top">
      <div
        className="modal modal--fit-height"
        data-size-key="ActivityModal"
        role="alertdialog"
        aria-modal="true"
        aria-busy="true"
      >
        <h3>{t('activity.heading')}</h3>
        {activities.map((a) => {
          const percent =
            a.step && a.step.total > 0
              ? Math.min(100, Math.round((a.step.done / a.step.total) * 100))
              : null
          return (
            <div key={a.id} className="activity-row">
              <div className="activity-title">
                <span className="activity-title-text">{a.title}</span>
                <span className="activity-time">
                  {t('activity.elapsed', { seconds: Math.max(0, Math.floor((now - a.startedAt) / 1000)) })}
                </span>
              </div>
              <div className="progress-bar">
                <div
                  className={
                    'progress-bar-fill' + (percent == null ? ' progress-bar-fill--indeterminate' : '')
                  }
                  style={percent == null ? undefined : { width: `${percent}%` }}
                />
              </div>
              <div className="activity-detail">
                {a.step && (
                  <span className="activity-step">
                    {t('activity.step', {
                      done: a.step.done.toLocaleString(i18n.language),
                      total: a.step.total.toLocaleString(i18n.language),
                    })}
                  </span>
                )}
                <span className="activity-detail-text" title={a.detail ?? undefined}>
                  {a.detail ?? '\u00a0'}
                </span>
              </div>
            </div>
          )
        })}
        <p className="modal-note">{t('activity.note')}</p>
      </div>
    </div>
  )
}
