import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { filesystemInfoQuery, fsUsagePeriodQuery } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { SourceInfo, StoredUsagePeriod } from '../../types/bindings'
import { bitlockerRows } from '../../utils/bitlocker'
import { fsPropertyRows, usagePeriodCopyLines } from '../../utils/fsProperties'
import { BitLockerRows } from './BitLockerRows'
import { FsProperties } from './FsProperties'
import { FsUsagePeriod } from './FsUsagePeriod'
import { SourceHashes } from './SourceHashes'

interface FsPropertiesModalProps {
  sourceInfo: SourceInfo
  onClose: () => void
}

// "Propriétés…" (right-click on a source in the tree, §8) -- used to be
// a tab kept always visible in the main panel regardless of what's
// selected there, which never earned its place since it only ever depends
// on the *source*, not the selection. A right-click on the source it's
// actually about is the more relevant place for it.
export function FsPropertiesModal({ sourceInfo, onClose }: FsPropertiesModalProps) {
  const { t, i18n } = useTranslation()
  const { data: fsInfo, isLoading } = useQuery(filesystemInfoQuery(sourceInfo.sourceId))
  const currentCase = useAppStore((s) => s.currentCase)
  const timeZone = sourceInfo.displayTimezone ?? currentCase?.displayTimezone ?? null
  // The usage period on file (its inventory's walk or an earlier scan),
  // replaced by a scan run from here. Lifted out of `FsUsagePeriod` so
  // "Copier" below uses the same value the dialog shows.
  const { data: storedPeriod } = useQuery({
    ...fsUsagePeriodQuery(sourceInfo.sourceRowId),
    enabled: sourceInfo.sourceRowId > 0,
  })
  const [scanned, setScanned] = useState<StoredUsagePeriod | null>(null)
  const usagePeriod = scanned ?? storedPeriod ?? null
  const [copied, setCopied] = useState(false)

  async function handleCopy() {
    const lines = [t('fsPropertiesModal.heading', { name: sourceInfo.displayName })]
    if (sourceInfo.volumeFileOrigin) {
      lines.push(`${t('infoPanel.volumeFileOrigin')}: ${sourceInfo.volumeFileOrigin}`)
    }
    if (fsInfo) {
      lines.push(
        '',
        ...fsPropertyRows(fsInfo, t, i18n.language, timeZone).map(
          (row) => `${row.label}: ${row.value}`,
        ),
      )
    }
    if (fsInfo && (usagePeriod || fsInfo.created)) {
      lines.push(
        '',
        ...usagePeriodCopyLines(
          usagePeriod,
          fsInfo.created,
          t,
          { basis: fsInfo.timeBasis, timeZone },
          i18n.language,
        ),
      )
    }
    if (sourceInfo.bitlockerInfo) {
      lines.push(
        '',
        t('fsPropertiesModal.bitlockerHeading'),
        ...bitlockerRows(sourceInfo.bitlockerInfo, t, i18n.language).map(
          (row) => `${row.label}: ${row.value}`,
        ),
      )
    }
    await navigator.clipboard.writeText(lines.join('\n'))
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" data-size-key="FsPropertiesModal" role="dialog" aria-modal="true">
        <h3>{t('fsPropertiesModal.heading', { name: sourceInfo.displayName })}</h3>
        {sourceInfo.volumeFileOrigin && (
          <dl className="info-grid">
            <dt>{t('infoPanel.volumeFileOrigin')}</dt>
            <dd className="info-path">{sourceInfo.volumeFileOrigin}</dd>
          </dl>
        )}
        {isLoading ? (
          <p className="modal-note">{t('common.loading')}</p>
        ) : fsInfo ? (
          <>
            <FsProperties fsInfo={fsInfo} timeZone={timeZone} />
            <FsUsagePeriod
              sourceId={sourceInfo.sourceId}
              stored={usagePeriod}
              created={fsInfo.created}
              time={{ basis: fsInfo.timeBasis, timeZone }}
              onScanned={setScanned}
            />
          </>
        ) : (
          <p className="modal-note">{t('filesystemBrowser.notAFilesystem')}</p>
        )}
        {sourceInfo.bitlockerInfo && (
          <>
            <h4 className="modal-subheading">{t('fsPropertiesModal.bitlockerHeading')}</h4>
            <dl className="info-grid">
              <BitLockerRows info={sourceInfo.bitlockerInfo} />
            </dl>
          </>
        )}
        <SourceHashes sourceInfo={sourceInfo} />
        <div className="modal-actions">
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
          {(fsInfo || sourceInfo.bitlockerInfo || sourceInfo.volumeFileOrigin) && (
            <button type="button" onClick={() => void handleCopy()}>
              {copied ? t('fsPropertiesModal.copied') : t('fsPropertiesModal.copy')}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
