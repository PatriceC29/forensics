import { useTranslation } from 'react-i18next'

interface FolderProgressModalProps {
  found: number
  onCancel: () => void
}

// Purely presentational -- `AppShell.handleAddFolder` owns the actual
// `onFolderProgress`/`onFolderDone` listeners (registered before `addFolder`
// starts the job, the same race `InfoPanel.handleComputeHash` already
// guards against: a small folder can finish before a listener mounted
// inside this component's own `useEffect` would ever attach). No
// percentage, only a running count -- the total number of entries in a
// folder is only known once the walk finishes.
export function FolderProgressModal({ found, onCancel }: FolderProgressModalProps) {
  const { t } = useTranslation()
  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="FolderProgressModal" role="alertdialog" aria-modal="true">
        <h3>{t('folderProgressModal.heading')}</h3>
        <p>{t('folderProgressModal.count', { count: found })}</p>
        <div className="modal-actions">
          <button type="button" onClick={onCancel}>
            {t('common.cancel')}
          </button>
        </div>
      </div>
    </div>
  )
}
