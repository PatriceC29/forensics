import { useRef } from 'react'
import { useTranslation } from 'react-i18next'
import type { ArtifactFile, MessengerMessage } from '../../types/bindings'
import { toArtifactFile } from '../../utils/messengerScope'
import { useCaseFile } from '../../utils/openCaseFile'
import { useDismissable } from '../../utils/useDismissable'
import { FileViewer } from './FileViewer'

interface AttachmentModalProps {
  // A message whose file is there.
  message: MessengerMessage
  onClose: () => void
  onShowInBrowser: (f: ArtifactFile) => void
}

// A message's attachment, shown over the conversation instead of leaving it:
// the file viewer on the file where it is, and the way to its place in the
// File Browser. Rendered beside the bubbles, never in one: a right-click here
// would open the bubble's menu.
export function AttachmentModal({ message, onClose, onShowInBrowser }: AttachmentModalProps) {
  const { t } = useTranslation()
  const ref = useRef<HTMLDivElement | null>(null)
  useDismissable(ref, onClose)
  const file = toArtifactFile(message.file!)
  const { opened, error } = useCaseFile(file.sourceId, file.path, file.address)
  const name = file.path.split('/').filter(Boolean).pop() ?? file.path
  return (
    <div className="modal-backdrop">
      <div
        ref={ref}
        className="modal modal--grow modal--viewer"
        data-size-key="AttachmentModal"
        role="dialog"
        aria-modal="true"
      >
        <h3>{(message.kind === 'document' && message.attTitle) || name}</h3>
        <p className="modal-note info-path">{file.path}</p>
        <div className="modal-viewer">
          {error ? (
            <div className="modal-error">{t('common.error', { detail: String(error) })}</div>
          ) : opened ? (
            <FileViewer
              sourceId={opened.preview.sourceId}
              name={name}
              offline={opened.entry?.entry.attributes.includes('offline') ?? false}
              volume={{ sourceId: opened.volume.sourceId, path: file.path, address: file.address }}
              player
            />
          ) : (
            <div className="tab-content-empty">{t('common.loading')}</div>
          )}
        </div>
        <div className="modal-actions">
          <button
            type="button"
            onClick={() => {
              onClose()
              onShowInBrowser(file)
            }}
          >
            {t('messenger.showInBrowser')}
          </button>
          <button type="button" onClick={onClose} autoFocus>
            {t('common.close')}
          </button>
        </div>
      </div>
    </div>
  )
}
