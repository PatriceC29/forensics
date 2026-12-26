import { useState } from 'react'
import { useTranslation } from 'react-i18next'

interface ConfirmDeleteModalProps {
  heading: string
  message: string
  // What else goes with it, when anything does (§6.5: a deletion that
  // cascades must say so before it's confirmed).
  warning?: string
  // Named items going with it, shown as a list under `warning`.
  items?: string[]
  confirmLabel: string
  onCancel: () => void
  onConfirm: () => Promise<void>
}

// Removing a source or a host from the case must warn before confirming,
// since it cascades to everything derived from it (a whole subtree, every
// source of a host, and later any treatment results attached to them).
export function ConfirmDeleteModal({
  heading,
  message,
  warning,
  items,
  confirmLabel,
  onCancel,
  onConfirm,
}: ConfirmDeleteModalProps) {
  const { t } = useTranslation()
  const [isDeleting, setIsDeleting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleConfirm() {
    setIsDeleting(true)
    setError(null)
    try {
      await onConfirm()
    } catch (e) {
      setError(String(e))
      setIsDeleting(false)
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="ConfirmDeleteModal" role="dialog" aria-modal="true">
        <h3>{heading}</h3>
        <p>{message}</p>
        {warning && <p className="modal-note">{warning}</p>}
        {items && items.length > 0 && (
          <ul className="confirm-delete-items partition-table-scroll">
            {items.map((item, i) => (
              <li key={i}>{item}</li>
            ))}
          </ul>
        )}
        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
        <div className="modal-actions">
          <button type="button" onClick={onCancel} disabled={isDeleting}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            className="modal-action-danger"
            onClick={() => void handleConfirm()}
            disabled={isDeleting}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
