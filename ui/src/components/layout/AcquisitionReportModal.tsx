import { useTranslation } from 'react-i18next'

interface AcquisitionReportModalProps {
  reportText: string
  hasOpenCase: boolean
  isAdding: boolean
  onClose: () => void
  onAddToCase: () => void
}

// Shown once an acquisition (§19) finishes — the generated text report,
// already written to disk (beside the image, `<image>.txt` or `<image> (n).txt`), read-only
// here. If a case happens to be open, offers to add the freshly-created
// image as a source of it -- never automatic (explicit user decision).
// Reuses `PartitionTable`'s own always-visible-scrollbar CSS pattern
// (`.partition-table-scroll`) for the report text rather than a new one.
export function AcquisitionReportModal({
  reportText,
  hasOpenCase,
  isAdding,
  onClose,
  onAddToCase,
}: AcquisitionReportModalProps) {
  const { t } = useTranslation()
  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" data-size-key="AcquisitionReportModal" role="dialog" aria-modal="true">
        <h3>{t('acquisitionReportModal.heading')}</h3>
        <div className="report-text-scroll">
          <pre className="report-text">{reportText}</pre>
        </div>
        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={isAdding}>
            {t('common.close')}
          </button>
          {hasOpenCase && (
            <button type="button" onClick={onAddToCase} disabled={isAdding}>
              {t('acquisitionReportModal.addToCase')}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
