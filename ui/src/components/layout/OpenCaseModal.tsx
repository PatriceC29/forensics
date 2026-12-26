import { useQuery } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  CASE_LOCKED_PREFIX,
  forceUnlockCase,
  getCaseRoom,
  getCaseVersions,
  listRecentCases,
  openCase,
  pickFile,
} from '../../api/tauri'
import type { CaseRoom, CaseSummary } from '../../types/bindings'
import { CompactCaseModal } from './CompactCaseModal'

interface OpenCaseModalProps {
  onClose: () => void
  onOpened: (summary: CaseSummary) => void
}

export function OpenCaseModal({ onClose, onOpened }: OpenCaseModalProps) {
  const { t } = useTranslation()
  const { data: recentCases, isLoading } = useQuery({
    queryKey: ['recentCases'],
    queryFn: listRecentCases,
  })
  const [isOpening, setIsOpening] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The path `error` came from -- needed by "Réessayer"/"Forcer le
  // déverrouillage" below to retry the same case, not tracked otherwise
  // since a plain open attempt never needs to remember its own path.
  const [lockedPath, setLockedPath] = useState<string | null>(null)

  // A case in an older format is updated as it opens, for good (no older
  // build reads it afterwards): announced first, and shown while it runs.
  const [upgrade, setUpgrade] = useState<{
    path: string
    found: number
    current: number
    running: boolean
  } | null>(null)

  // A case with much space left unused is offered its compaction before it
  // opens -- once per case and window, whatever the answer.
  const [compaction, setCompaction] = useState<{ path: string; room: CaseRoom } | null>(null)
  const compactionOffered = useRef(new Set<string>())

  async function handleOpen(path: string, confirmedUpgrade = false) {
    setError(null)
    setLockedPath(null)
    setIsOpening(true)
    try {
      if (!compactionOffered.current.has(path)) {
        compactionOffered.current.add(path)
        const room = await getCaseRoom(path).catch(() => null)
        if (room?.proposed) {
          setCompaction({ path, room })
          setIsOpening(false)
          return
        }
      }
      const versions = await getCaseVersions(path).catch(() => null)
      const older = versions != null && versions.found > 0 && versions.found < versions.current
      if (older && !confirmedUpgrade) {
        setUpgrade({ path, found: versions.found, current: versions.current, running: false })
        setIsOpening(false)
        return
      }
      setUpgrade(older ? { path, found: versions.found, current: versions.current, running: true } : null)
      const summary = await openCase(path)
      onOpened(summary)
    } catch (e) {
      setUpgrade(null)
      const message = String(e)
      if (message.startsWith(CASE_LOCKED_PREFIX)) {
        setError(message.slice(CASE_LOCKED_PREFIX.length))
        setLockedPath(path)
      } else {
        setError(message)
      }
    } finally {
      setIsOpening(false)
    }
  }

  async function handleForceUnlock() {
    if (!lockedPath) return
    setIsOpening(true)
    try {
      await forceUnlockCase(lockedPath)
      await handleOpen(lockedPath)
    } catch (e) {
      setError(String(e))
      setIsOpening(false)
    }
  }

  async function handleBrowse() {
    const path = await pickFile()
    if (path) void handleOpen(path)
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="OpenCaseModal" role="dialog" aria-modal="true">
        <h3>{t('openCaseModal.heading')}</h3>

        {isLoading && <div className="partition-table-status">{t('common.loading')}</div>}

        {!isLoading && recentCases && recentCases.length > 0 && (
          <>
            <p className="modal-note">{t('openCaseModal.recentCases')}</p>
            <ul className="recent-cases-list">
              {recentCases.map((path) => (
                <li key={path}>
                  <button
                    type="button"
                    onClick={() => void handleOpen(path)}
                    disabled={isOpening}
                  >
                    {path}
                  </button>
                </li>
              ))}
            </ul>
          </>
        )}

        {!isLoading && (!recentCases || recentCases.length === 0) && (
          <p className="modal-note">{t('openCaseModal.noRecentCases')}</p>
        )}

        {compaction && (
          <CompactCaseModal
            path={compaction.path}
            room={compaction.room}
            skipLabel={t('openCaseModal.skipCompaction')}
            onFinished={() => {
              setCompaction(null)
              void handleOpen(compaction.path)
            }}
          />
        )}
        {upgrade && (
          <div className="modal-note">
            <p>
              {t(upgrade.running ? 'openCaseModal.upgrading' : 'openCaseModal.upgradeNeeded', {
                found: upgrade.found,
                current: upgrade.current,
              })}
            </p>
            <div className="modal-actions">
              <button
                type="button"
                onClick={() => void handleOpen(upgrade.path, true)}
                disabled={isOpening || upgrade.running}
              >
                {t('openCaseModal.upgradeAndOpen')}
              </button>
              <button
                type="button"
                onClick={() => setUpgrade(null)}
                disabled={isOpening || upgrade.running}
              >
                {t('common.cancel')}
              </button>
            </div>
          </div>
        )}
        {error && lockedPath && (
          <div className="modal-error">
            <p>{t('openCaseModal.lockedError', { detail: error })}</p>
            <p className="modal-note">{t('openCaseModal.lockedNote')}</p>
            <div className="modal-actions">
              <button type="button" onClick={() => void handleOpen(lockedPath)} disabled={isOpening}>
                {t('common.retry')}
              </button>
              <button
                type="button"
                className="modal-action-danger"
                onClick={() => void handleForceUnlock()}
                disabled={isOpening}
                title={t('openCaseModal.forceUnlockWarning')}
              >
                {t('openCaseModal.forceUnlock')}
              </button>
            </div>
          </div>
        )}
        {error && !lockedPath && (
          <div className="modal-error">{t('common.error', { detail: error })}</div>
        )}

        {/* Always there, hidden when nothing is being opened: the buttons below
            never move. */}
        <div
          className="modal-note"
          role="status"
          style={{ visibility: isOpening ? 'visible' : 'hidden' }}
        >
          <div className="progress-bar">
            <div className="progress-bar-fill progress-bar-fill--indeterminate" />
          </div>
          {t('openCaseModal.opening')}
        </div>

        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={isOpening}>
            {t('common.cancel')}
          </button>
          <button type="button" onClick={() => void handleBrowse()} disabled={isOpening}>
            {t('common.browse')}
          </button>
        </div>
      </div>
    </div>
  )
}
