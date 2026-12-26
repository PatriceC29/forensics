import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { setSourceTimezone } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { SourceInfo } from '../../types/bindings'
import { findNodeBySourceId } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { formatTimestamp, TIMEZONE_OPTIONS } from '../../utils/timezones'
import { NO_TAGS } from '../../utils/tags'
import { BitLockerRows } from './BitLockerRows'
import { SourceNotesModal } from './SourceNotesModal'
import { TagChips } from './TagChips'
import { TagPickerModal } from './TagPickerModal'

interface InfoPanelProps {
  sourceInfo: SourceInfo | null
}

export function InfoPanel({ sourceInfo }: InfoPanelProps) {
  const { t, i18n } = useTranslation()
  const currentCase = useAppStore((s) => s.currentCase)
  const updateActiveSourceTimezone = useAppStore((s) => s.updateActiveSourceTimezone)
  const [isSavingTimezone, setIsSavingTimezone] = useState(false)
  const effectiveTimezone = sourceInfo?.displayTimezone ?? currentCase?.displayTimezone ?? null

  async function handleTimezoneChange(value: string) {
    if (!sourceInfo) return
    const timezone = value || null
    setIsSavingTimezone(true)
    try {
      await setSourceTimezone(sourceInfo.sourceId, timezone)
      updateActiveSourceTimezone(timezone)
    } finally {
      setIsSavingTimezone(false)
    }
  }
  const addedSources = useAppStore((s) => s.addedSources)
  const node = sourceInfo ? findNodeBySourceId(addedSources, sourceInfo.sourceId) : null
  const device = node?.kind === 'device' ? node.device : null

  const tags = useAppStore((s) =>
    sourceInfo ? (s.sourceTags[sourceInfo.sourceRowId] ?? NO_TAGS) : NO_TAGS,
  )
  const [showTagPicker, setShowTagPicker] = useState(false)
  const [showNotes, setShowNotes] = useState(false)

  if (!sourceInfo) {
    return <div className="info-panel info-panel--empty">{t('infoPanel.noSourceOpen')}</div>
  }

  return (
    <div className="info-panel">
      <div className="info-panel-header">
        <h2>{sourceInfo.displayName}</h2>
        {sourceInfo.readonlyVerified && (
          <span className="badge badge--readonly">{t('infoPanel.readOnly')}</span>
        )}
        {sourceInfo.locked && (
          <span className="badge badge--locked">{t('infoPanel.bitlockerLocked')}</span>
        )}
      </div>
      <dl className="info-grid">
        <dt>{t('infoPanel.type')}</dt>
        <dd>{sourceInfo.backendKind}</dd>
        <dt>{t('common.size')}</dt>
        <dd>
          {formatBytes(sourceInfo.size)} (
          {t('infoPanel.bytesCount', { count: sourceInfo.size.toLocaleString(i18n.language) })})
        </dd>
        <dt>{t('infoPanel.path')}</dt>
        <dd className="info-path">{sourceInfo.originPath ?? '—'}</dd>
        {sourceInfo.volumeFileOrigin && (
          <>
            <dt>{t('infoPanel.volumeFileOrigin')}</dt>
            <dd className="info-path">{sourceInfo.volumeFileOrigin}</dd>
          </>
        )}
        <dt>{t('infoPanel.created')}</dt>
        <dd>{formatTimestamp(sourceInfo.created, i18n.language, effectiveTimezone)}</dd>
        <dt>{t('infoPanel.modified')}</dt>
        <dd>{formatTimestamp(sourceInfo.modified, i18n.language, effectiveTimezone)}</dd>
        <dt>{t('infoPanel.accessed')}</dt>
        <dd>{formatTimestamp(sourceInfo.accessed, i18n.language, effectiveTimezone)}</dd>
        <dt>{t('infoPanel.timezone')}</dt>
        <dd>
          <select
            value={sourceInfo.displayTimezone ?? ''}
            disabled={isSavingTimezone}
            onChange={(e) => void handleTimezoneChange(e.target.value)}
          >
            <option value="">
              {t('infoPanel.inheritCaseTimezone', {
                timezone: currentCase?.displayTimezone ?? t('settingsModal.noDefaultTimezone'),
              })}
            </option>
            {TIMEZONE_OPTIONS.map(({ value, label }) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </dd>
        {device?.kind === 'physical' && (
          <>
            <dt>{t('infoPanel.vendor')}</dt>
            <dd>{device.vendor ?? '—'}</dd>
            <dt>{t('common.model')}</dt>
            <dd>{device.model ?? '—'}</dd>
            <dt>{t('infoPanel.serial')}</dt>
            <dd>{device.serial ?? '—'}</dd>
          </>
        )}
        {device?.filesystemName && (
          <>
            <dt>{t('infoPanel.filesystem')}</dt>
            <dd>{device.filesystemName}</dd>
            <dt>{t('infoPanel.usedSpace')}</dt>
            <dd>{device.usedBytes !== null ? formatBytes(device.usedBytes) : '—'}</dd>
            <dt>{t('infoPanel.freeSpace')}</dt>
            <dd>{device.freeBytes !== null ? formatBytes(device.freeBytes) : '—'}</dd>
          </>
        )}
        {sourceInfo.bitlockerInfo && <BitLockerRows info={sourceInfo.bitlockerInfo} />}
      </dl>

      {currentCase && sourceInfo.backendKind !== 'fs_file' && (
        <div className="source-tags-section">
          <div className="source-tags-row">
            {tags.length > 0 ? (
              <TagChips tags={tags} />
            ) : (
              <span className="modal-note">{t('infoPanel.noTags')}</span>
            )}
            <button type="button" className="link-button" onClick={() => setShowTagPicker(true)}>
              {t('infoPanel.editTags')}
            </button>
          </div>
          <button type="button" className="link-button" onClick={() => setShowNotes(true)}>
            {t('infoPanel.notes')}
          </button>
        </div>
      )}

      {showTagPicker && (
        <TagPickerModal
          target={{ kind: 'source', id: sourceInfo.sourceRowId }}
          targetName={sourceInfo.displayName}
          onClose={() => setShowTagPicker(false)}
        />
      )}
      {showNotes && (
        <SourceNotesModal
          target={{ kind: 'source', id: sourceInfo.sourceRowId }}
          targetName={sourceInfo.displayName}
          onClose={() => setShowNotes(false)}
        />
      )}
    </div>
  )
}
