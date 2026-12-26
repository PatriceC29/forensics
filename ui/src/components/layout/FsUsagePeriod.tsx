import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { scanFsUsagePeriod } from '../../api/tauri'
import type { FsCreated, StoredUsagePeriod, UsageExtremum } from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import {
  fsCreatedText,
  type FsTimeContext,
  usagePeriodBounds,
  usagePeriodComputedText,
  usagePeriodFarFutureText,
  usagePeriodRangeText,
} from '../../utils/fsProperties'
import { formatFsTimestamp } from '../../utils/fsTime'

interface FsUsagePeriodProps {
  sourceId: number
  // The period on file -- from the inventory's own walk or an earlier scan --
  // else a fresh scan's result. Lifted to `FsPropertiesModal` so its
  // "Copier" button (§8, point 6) uses the very same value.
  stored: StoredUsagePeriod | null
  onScanned: (stored: StoredUsagePeriod) => void
  // The filesystem's own creation date, when its format records one -- read
  // at mount time with the rest of `FsInfo`, so unlike the scan below it
  // costs nothing and is always shown.
  created: FsCreated | null
  // How this volume's dates are marked/converted (`LT`, `UTC`, `UTC+02:00`).
  time: FsTimeContext
}

// §8 "Propriétés FS", points 5a/5b/5c: the volume's likely usage window --
// deliberately *not* fetched automatically alongside `FsInfo` the way the
// rest of this modal is. `scanFsUsagePeriod` is a real recursive walk of
// the whole tree (unlike that BPB-only geometry), so its cost scales with
// what's actually on the volume -- an explicit button here, not an effect
// on mount, leaves that cost to the user's own judgment.
export function FsUsagePeriod({ sourceId, stored, onScanned, created, time }: FsUsagePeriodProps) {
  const { t, i18n } = useTranslation()
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleScan() {
    setScanning(true)
    setError(null)
    try {
      onScanned(await scanFsUsagePeriod(sourceId))
    } catch (e) {
      setError(String(e))
    } finally {
      setScanning(false)
    }
  }

  function row(
    labelKey: 'fsProperties.usagePeriodOldestCreated' | 'fsProperties.usagePeriodNewestModified',
    extremum: UsageExtremum | null,
  ) {
    return (
      <tr>
        <td>{t(labelKey)}</td>
        <td>{extremum?.path ?? '—'}</td>
        <td>{formatFsTimestamp(extremum?.timestamp, time.basis, time.timeZone)}</td>
        <td>{extremum && !extremum.isDir ? formatBytes(extremum.sizeBytes) : '—'}</td>
      </tr>
    )
  }

  const period = stored?.period ?? null
  const bounds = period ? usagePeriodBounds(period, created, time.basis) : null
  const farFuture = period ? usagePeriodFarFutureText(period, t, time) : null

  return (
    <div className="fs-usage-period">
      <h4>{t('fsProperties.usagePeriodHeading')}</h4>
      {created && (
        <dl className="info-grid fs-properties">
          <dt>{t('fsProperties.usagePeriodFsCreated')}</dt>
          <dd>{fsCreatedText(created, time)}</dd>
        </dl>
      )}
      <div className="settings-row">
        <button type="button" onClick={() => void handleScan()} disabled={scanning}>
          {scanning
            ? t('fsProperties.usagePeriodScanning')
            : stored
              ? t('fsProperties.usagePeriodRescan')
              : t('fsProperties.usagePeriodScan')}
        </button>
      </div>
      {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
      {stored && period && (
        <>
          <p className="modal-note">
            {usagePeriodComputedText(stored, t, i18n.language, time.timeZone)}
          </p>
          <div className="journal-table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t('fsProperties.usagePeriodKind')}</th>
                  <th>{t('infoPanel.path')}</th>
                  <th>{t('fsProperties.usagePeriodDate')}</th>
                  <th>{t('common.size')}</th>
                </tr>
              </thead>
              <tbody>
                {row('fsProperties.usagePeriodOldestCreated', period.oldestCreated)}
                {row('fsProperties.usagePeriodNewestModified', period.newestModified)}
              </tbody>
            </table>
          </div>
          {bounds && (
            <p className="modal-note">
              {usagePeriodRangeText(bounds, time, t)}
            </p>
          )}
          {farFuture && <p className="modal-note">{farFuture}</p>}
        </>
      )}
    </div>
  )
}
