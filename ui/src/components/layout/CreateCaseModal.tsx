import { useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { createCase, getSettings } from '../../api/tauri'
import type { CaseSummary } from '../../types/bindings'
import { CASE_FIELDS } from '../../utils/caseFields'
import { TIMEZONE_OPTIONS } from '../../utils/timezones'

interface CreateCaseModalProps {
  onClose: () => void
  onCreated: (summary: CaseSummary) => void
}

export function CreateCaseModal({ onClose, onCreated }: CreateCaseModalProps) {
  const { t } = useTranslation()
  const { data: settings, isLoading } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  })
  const [reference, setReference] = useState('')
  const [fields, setFields] = useState<Record<string, string>>({})
  const [timezone, setTimezone] = useState<string | null>(null)
  const [isCreating, setIsCreating] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!settings) return
    // Ignore a stale default for a non-defaultable field (case number,
    // description) saved before SettingsModal stopped offering them.
    const defaultableKeys = new Set(CASE_FIELDS.filter((f) => f.defaultable).map((f) => f.key))
    setFields(
      Object.fromEntries(
        Object.entries(settings.caseFieldDefaults).filter(([key]) => defaultableKeys.has(key)),
      ),
    )
    setTimezone(settings.defaultTimezone)
  }, [settings])

  async function handleCreate() {
    setError(null)
    setIsCreating(true)
    try {
      const summary = await createCase(reference.trim(), fields, timezone)
      onCreated(summary)
    } catch (e) {
      setError(String(e))
    } finally {
      setIsCreating(false)
    }
  }

  const casesFolder = settings?.casesFolder
  const canCreate = reference.trim().length > 0 && !!casesFolder && !isCreating

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="CreateCaseModal" role="dialog" aria-modal="true">
        <h3>{t('createCaseModal.heading')}</h3>

        {isLoading && <div className="partition-table-status">{t('common.loading')}</div>}

        {!isLoading && !casesFolder && (
          <div className="modal-warning">{t('createCaseModal.noCasesFolder')}</div>
        )}

        {!isLoading && casesFolder && (
          <>
            <div className="settings-row">
              <label htmlFor="case-reference">{t('createCaseModal.referenceLabel')}</label>
              <input
                id="case-reference"
                type="text"
                value={reference}
                onChange={(e) => setReference(e.target.value)}
                autoFocus
              />
            </div>

            {CASE_FIELDS.map(({ key, labelKey }) => (
              <div className="settings-row" key={key}>
                <label htmlFor={`case-field-${key}`}>{t(labelKey)}</label>
                <input
                  id={`case-field-${key}`}
                  type="text"
                  value={fields[key] ?? ''}
                  onChange={(e) => setFields((f) => ({ ...f, [key]: e.target.value }))}
                />
              </div>
            ))}

            <div className="settings-row">
              <label htmlFor="case-timezone">{t('createCaseModal.timezoneLabel')}</label>
              <select
                id="case-timezone"
                value={timezone ?? ''}
                onChange={(e) => setTimezone(e.target.value || null)}
              >
                <option value="">{t('settingsModal.noDefaultTimezone')}</option>
                {TIMEZONE_OPTIONS.map(({ value, label }) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </div>

            <p className="modal-note">{t('createCaseModal.willBeCreatedIn', { folder: casesFolder })}</p>
          </>
        )}

        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}

        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={isCreating}>
            {t('common.cancel')}
          </button>
          <button type="button" onClick={() => void handleCreate()} disabled={!canCreate}>
            {t('createCaseModal.create')}
          </button>
        </div>
      </div>
    </div>
  )
}
