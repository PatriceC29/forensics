import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { addHashEntry } from '../../api/tauri'
import type { HashDb } from '../../types/bindings'
import { hexLength, isDigest } from '../../utils/hashDb'

interface HashEntryModalProps {
  base: HashDb
  onClose: (changed: boolean) => void
}

// "Ajouter une empreinte…": one field per algorithm of the base, each
// checked (hex, exact length) as it's typed; a value already in the base is
// refused. Stays open after an addition, for the next one.
export function HashEntryModal({ base, onClose }: HashEntryModalProps) {
  const { t } = useTranslation()
  const [values, setValues] = useState<string[]>(base.algorithms.map(() => ''))
  const [isSaving, setIsSaving] = useState(false)
  const [added, setAdded] = useState(0)
  const [message, setMessage] = useState<{ error: boolean; text: string } | null>(null)

  const valid = base.algorithms.map((a, i) => isDigest(a, values[i]))
  const canAdd = valid.every(Boolean) && !isSaving

  async function handleAdd() {
    setIsSaving(true)
    setMessage(null)
    try {
      const isNew = await addHashEntry(base.id, values)
      if (isNew) {
        setAdded((n) => n + 1)
        setValues(base.algorithms.map(() => ''))
        setMessage({ error: false, text: t('hashDb.entryAdded') })
      } else {
        setMessage({ error: true, text: t('hashDb.entryDuplicate') })
      }
    } catch (e) {
      setMessage({ error: true, text: t('common.error', { detail: String(e) }) })
    } finally {
      setIsSaving(false)
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" data-size-key="HashEntryModal" role="dialog" aria-modal="true">
        <h3>{t('hashDb.addEntryHeading', { name: base.name })}</h3>
        {base.algorithms.map((a, i) => (
          <div className="settings-row" key={a}>
            <label htmlFor={`hashdb-entry-${i}`}>{a}</label>
            <input
              id={`hashdb-entry-${i}`}
              type="text"
              className="hashdb-digest-input"
              spellCheck={false}
              autoFocus={i === 0}
              value={values[i]}
              aria-invalid={values[i] !== '' && !valid[i]}
              placeholder={t('hashDb.hexDigits', { count: hexLength(a) ?? 0 })}
              onChange={(e) => {
                const v = e.target.value
                setValues((prev) => prev.map((old, k) => (k === i ? v : old)))
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && canAdd) void handleAdd()
              }}
            />
          </div>
        ))}
        {message && (
          <p className={message.error ? 'modal-error' : 'modal-note'}>{message.text}</p>
        )}
        <div className="modal-actions">
          <button type="button" onClick={() => onClose(added > 0)} disabled={isSaving}>
            {t('common.close')}
          </button>
          <button type="button" disabled={!canAdd} onClick={() => void handleAdd()}>
            {t('hashDb.addConfirm')}
          </button>
        </div>
      </div>
    </div>
  )
}
