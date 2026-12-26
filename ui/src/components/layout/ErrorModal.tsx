import { useTranslation } from 'react-i18next'

interface ErrorModalProps {
  message: string
  onClose: () => void
}

// A blocking modal for the app-wide error state (`AppShell`'s `error`),
// replacing the old inline banner (`.app-error`) that stayed on screen
// until the *next* error overwrote it, with nothing to dismiss it in the
// meantime -- confusing once a genuinely stale message lingered well past
// the moment it stopped being relevant. A single OK button, unlike
// `ConfirmDeleteModal`'s confirm/cancel pair, since there is no
// action to confirm here, only an acknowledgement.
export function ErrorModal({ message, onClose }: ErrorModalProps) {
  const { t } = useTranslation()
  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="ErrorModal" role="alertdialog" aria-modal="true">
        <h3>{t('errorModal.heading')}</h3>
        <p className="modal-error">{message}</p>
        <div className="modal-actions">
          <button type="button" onClick={onClose} autoFocus>
            {t('common.ok')}
          </button>
        </div>
      </div>
    </div>
  )
}
