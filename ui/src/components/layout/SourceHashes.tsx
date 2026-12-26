import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  computeHash,
  listSourceHashes,
  onHashDone,
  onHashProgress,
} from '../../api/tauri'
import type { SourceInfo } from '../../types/bindings'
import { formatTimestamp } from '../../utils/timezones'
import { useAppStore } from '../../store/useAppStore'
import { useJob } from '../../utils/useJob'
import { Aff4Verification } from './Aff4Verification'

interface SourceHashesProps {
  sourceInfo: SourceInfo
}

// An APFS volume/local snapshot has no linear byte range of its own to hash
// -- its own `DataSource::read_at` deliberately always errors (see
// `datasource::BackendKind::ApfsVolume`'s own doc comment); content is only
// reachable through the mounted filesystem, never as one contiguous
// sequence of bytes the way a partition or a real image is. Computing a
// hash for one of these used to just silently do nothing forever (caught
// live, 2026-09-27: "impossible de calculer les hashs du volume Données")
// rather than explaining why -- the partition/container this volume sits
// in can still be hashed directly, from its own "Propriétés".
const NO_LINEAR_RANGE_BACKENDS = new Set(['apfs_volume', 'apfs_snapshot'])

// Hashes of a source, in "Propriétés". The backend persists every result in
// the case (superseding the previous value of the same algorithm), so what
// shows here survives a reopen; "Recalculer" simply computes again.
export function SourceHashes({ sourceInfo }: SourceHashesProps) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const currentCase = useAppStore((s) => s.currentCase)
  const effectiveTimezone = sourceInfo.displayTimezone ?? currentCase?.displayTimezone ?? null
  const queryKey = ['sourceHashes', sourceInfo.sourceRowId]
  const { data: stored } = useQuery({
    queryKey,
    queryFn: () => listSourceHashes(sourceInfo.sourceRowId),
  })
  const [useMd5, setUseMd5] = useState(true)
  const [useSha1, setUseSha1] = useState(true)
  const algorithms = [...(useMd5 ? ['MD5'] : []), ...(useSha1 ? ['SHA-1'] : [])]
  const canHash = !NO_LINEAR_RANGE_BACKENDS.has(sourceInfo.backendKind)

  // A hash still running when the modal closes is cancelled (`useJob`).
  const { running: isHashing, percent, error, start } = useJob(onHashProgress, onHashDone)

  function handleCompute() {
    void start(
      () => computeHash(sourceInfo.sourceId, algorithms),
      // The backend has already stored the results in the case.
      () => void queryClient.invalidateQueries({ queryKey }),
    )
  }

  return (
    <>
    <div className="hash-section">
      <h4>{t('sourceHashes.heading')}</h4>
      {stored && stored.length > 0 ? (
        <ul className="hash-results">
          {stored.map((h) => (
            <li key={h.algorithm}>
              <strong>{h.algorithm}</strong>: <code>{h.digestHex}</code>{' '}
              <span className="hash-date">
                ({formatTimestamp(Date.parse(h.computedOn), i18n.language, effectiveTimezone)})
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="modal-note">{t('sourceHashes.none')}</p>
      )}
      {canHash ? (
        <>
          <div className="hash-algo-choice">
            <label>
              <input
                type="checkbox"
                checked={useMd5}
                disabled={isHashing}
                onChange={(e) => setUseMd5(e.target.checked)}
              />
              MD5
            </label>
            <label>
              <input
                type="checkbox"
                checked={useSha1}
                disabled={isHashing}
                onChange={(e) => setUseSha1(e.target.checked)}
              />
              SHA-1
            </label>
          </div>
          <button
            type="button"
            onClick={handleCompute}
            disabled={isHashing || algorithms.length === 0}
          >
            {isHashing
              ? t('sourceHashes.computing')
              : stored && stored.length > 0
                ? t('sourceHashes.recompute')
                : t('sourceHashes.compute')}
          </button>
          {isHashing && percent !== null && <span className="hash-progress">{percent} %</span>}
        </>
      ) : (
        <p className="modal-note">{t('sourceHashes.noLinearRange')}</p>
      )}
      {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
    </div>
    {sourceInfo.backendKind === 'aff4_image' && <Aff4Verification sourceId={sourceInfo.sourceId} />}
    </>
  )
}
