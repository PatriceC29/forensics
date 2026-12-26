import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { onAff4Verified, onHashProgress, verifyAff4Hashes } from '../../api/tauri'
import type { Aff4HashCheck } from '../../types/bindings'
import { useJob } from '../../utils/useJob'

// An AFF4 image records the hashes of its streams: checks them against the
// bytes (a long read of the whole image, with progress), in "Propriétés".
export function Aff4Verification({ sourceId }: { sourceId: number }) {
  const { t } = useTranslation()
  const [checks, setChecks] = useState<Aff4HashCheck[] | null>(null)
  const { running, percent, error, start } = useJob(onHashProgress, onAff4Verified)

  function verify() {
    setChecks(null)
    void start(
      () => verifyAff4Hashes(sourceId),
      (done) => setChecks(done.checks),
    )
  }

  return (
    <div className="hash-section">
      <h4>{t('aff4Verification.heading')}</h4>
      <p className="modal-note">{t('aff4Verification.note')}</p>
      <button type="button" onClick={verify} disabled={running}>
        {running ? t('aff4Verification.running') : t('aff4Verification.verify')}
      </button>
      {running && percent !== null && <span className="hash-progress">{percent} %</span>}
      {checks !== null && checks.length === 0 && (
        <p className="modal-note">{t('aff4Verification.nothing')}</p>
      )}
      {checks !== null && checks.length > 0 && (
        <ul className="hash-results">
          {checks.map((c) => (
            <li key={`${c.urn}-${c.algorithm}`}>
              <strong>{c.algorithm}</strong>:{' '}
              {c.matches ? t('aff4Verification.match') : t('aff4Verification.mismatch')}
              <br />
              <code>{c.recorded}</code>
              {!c.matches && (
                <>
                  <br />
                  <code>{c.computed}</code>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
    </div>
  )
}
