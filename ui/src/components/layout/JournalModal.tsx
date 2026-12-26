import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { readJournal } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'

interface JournalModalProps {
  onClose: () => void
}

// Read-only view over the §20 journal (crates/forensics-core/src/log.rs) —
// no case/dossier grouping yet (see docs/architecture.md), just the flat
// event stream, newest first.
export function JournalModal({ onClose }: JournalModalProps) {
  const { t, i18n } = useTranslation()
  const currentCase = useAppStore((s) => s.currentCase)
  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ['journal'],
    queryFn: readJournal,
  })
  // Journal entries have no per-source concept (§6.6's override is
  // per-source, not per-event) -- the case's own timezone, or the engine's
  // default if the case has none either.
  const timeZone = currentCase?.displayTimezone ?? null

  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide modal--grow" data-size-key="JournalModal" role="dialog" aria-modal="true">
        <h3>{t('journalModal.heading')}</h3>

        {isLoading && <div className="partition-table-status">{t('journalModal.loading')}</div>}
        {error && (
          <div className="partition-table-status partition-table-status--error">
            {t('common.error', { detail: String(error) })}
          </div>
        )}
        {data && data.length === 0 && (
          <div className="partition-table-status">{t('journalModal.empty')}</div>
        )}
        {data && data.length > 0 && (
          <div className="journal-table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t('journalModal.timestamp')}</th>
                  <th>{t('journalModal.level')}</th>
                  <th>{t('journalModal.event')}</th>
                  <th>{t('journalModal.details')}</th>
                </tr>
              </thead>
              <tbody>
                {data.map((entry, i) => (
                  <tr key={i} className={entry.level === 'ERROR' ? 'journal-row--error' : ''}>
                    <td>
                      {new Date(entry.timestamp).toLocaleString(
                        i18n.language,
                        timeZone ? { timeZone } : undefined,
                      )}
                    </td>
                    <td>{entry.level}</td>
                    <td>{entry.event}</td>
                    <td className="journal-details-cell">{entry.details || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="modal-actions">
          <button type="button" onClick={() => void refetch()} disabled={isFetching}>
            {t('common.refresh')}
          </button>
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
        </div>
      </div>
    </div>
  )
}
