import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { listDevicesQuery, pickFile, pickFolder, relocateSource } from '../../api/tauri'
import type { CaseSourceSummary, RelocationIncompatibility } from '../../types/bindings'
import type { RelocationKind } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'

interface RelocateSourceModalProps {
  source: CaseSourceSummary
  kind: RelocationKind
  // Found missing at case open (vs. chosen from the tree's menu): offers
  // "Ignorer" -- the source then stays unavailable -- instead of "Annuler".
  missing: boolean
  // Other missing sources waiting after this one ("Tout ignorer").
  remaining: number
  onRelocated: (sources: CaseSourceSummary[]) => void
  onSkip: () => void
  onSkipAll: () => void
}

// One source to point at its new location (§6.4): a picker suited to its
// kind (file, image file, folder, or an attached device), then the
// backend's compatibility checks (`case::relocation`) -- a refused
// location changes nothing, and says why.
export function RelocateSourceModal({
  source,
  kind,
  missing,
  remaining,
  onRelocated,
  onSkip,
  onSkipAll,
}: RelocateSourceModalProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [deviceId, setDeviceId] = useState('')
  // Always a fresh list: the very point is usually a disk just plugged in.
  const devices = useQuery({
    ...listDevicesQuery,
    enabled: kind === 'device',
    refetchOnMount: 'always',
  })
  // Same kind of device as the one recorded (a volume for a volume).
  const candidates = (devices.data ?? []).filter(
    (d) => source.deviceKind == null || d.kind === source.deviceKind,
  )
  const lastLocation = source.originPath ?? source.deviceId ?? '—'

  async function relocate(location: { path: string } | { deviceId: string }) {
    setBusy(true)
    setError(null)
    try {
      const outcome = await relocateSource(source.id, location)
      if (outcome.status === 'relocated') onRelocated(outcome.sources)
      else setError(incompatibilityText(t, outcome.incompatibility))
    } catch (e) {
      setError(t('common.error', { detail: String(e) }))
    } finally {
      setBusy(false)
    }
  }

  async function pick() {
    const path = await (kind === 'folder' ? pickFolder() : pickFile())
    if (path) await relocate({ path })
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="RelocateSourceModal" role="dialog" aria-modal="true">
        <h3>{missing ? t('relocation.missingHeading') : t('relocation.relocateHeading')}</h3>
        <p>
          {missing
            ? t('relocation.missingIntro', { name: source.displayName })
            : t('relocation.relocateIntro', { name: source.displayName })}
        </p>
        <dl className="modal-info-grid">
          <dt>{t('relocation.kindLabel')}</dt>
          <dd>{t(`relocation.kind.${kind}`)}</dd>
          <dt>{t('relocation.lastLocation')}</dt>
          <dd>{lastLocation}</dd>
          {source.sizeBytes != null && (
            <>
              <dt>{t('common.size')}</dt>
              <dd>{formatBytes(source.sizeBytes)}</dd>
            </>
          )}
        </dl>

        {kind === 'device' ? (
          <div className="settings-row">
            <label htmlFor="relocate-device">{t('relocation.deviceLabel')}</label>
            <select
              id="relocate-device"
              value={deviceId}
              onChange={(e) => setDeviceId(e.target.value)}
              disabled={busy}
            >
              <option value="">
                {devices.isLoading ? t('common.loading') : t('relocation.choosePlaceholder')}
              </option>
              {candidates.map((d) => (
                <option key={d.deviceId} value={d.deviceId}>
                  {d.displayName} — {d.deviceId} — {formatBytes(d.sizeBytes)}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => void devices.refetch()}
              disabled={busy || devices.isFetching}
            >
              {t('common.refresh')}
            </button>
            <button
              type="button"
              onClick={() => void relocate({ deviceId })}
              disabled={busy || deviceId === ''}
            >
              {t('relocation.useDevice')}
            </button>
          </div>
        ) : (
          <div className="settings-row">
            <button type="button" onClick={() => void pick()} disabled={busy}>
              {t(`relocation.pick.${kind}`)}
            </button>
          </div>
        )}

        {error && <div className="modal-error">{error}</div>}
        {missing && <p className="modal-note">{t('relocation.skipNote')}</p>}

        <div className="modal-actions">
          {missing && remaining > 0 && (
            <button type="button" onClick={onSkipAll} disabled={busy}>
              {t('relocation.skipAll', { count: remaining + 1 })}
            </button>
          )}
          <button type="button" onClick={onSkip} disabled={busy}>
            {missing ? t('relocation.skip') : t('common.cancel')}
          </button>
        </div>
      </div>
    </div>
  )
}

const FORMAT_NAMES: Record<string, string> = {
  e01_image: 'E01',
  raw_image: 'RAW/DD',
  dmg_image: 'DMG',
  vhd_image: 'VHD',
  vhdx_image: 'VHDX',
  vmdk_image: 'VMDK',
  vdi_image: 'VDI',
  qcow2_image: 'QCOW2',
  aff4_image: 'AFF4',
}

function incompatibilityText(
  t: TFunction,
  i: RelocationIncompatibility,
): string {
  switch (i.reason) {
    case 'sizeMismatch':
      return t('relocation.incompatible.sizeMismatch', {
        expected: formatBytes(i.expected),
        found: formatBytes(i.found),
      })
    case 'imageTooSmall':
      return t('relocation.incompatible.imageTooSmall', {
        needed: formatBytes(i.needed),
        found: formatBytes(i.found),
      })
    case 'formatMismatch':
      // No `found`: the file didn't open as an image at all.
      return i.found === ''
        ? t('relocation.incompatible.notAnImage', {
            expected: FORMAT_NAMES[i.expected] ?? i.expected,
          })
        : t('relocation.incompatible.formatMismatch', {
            expected: FORMAT_NAMES[i.expected] ?? i.expected,
            found: FORMAT_NAMES[i.found] ?? i.found,
          })
    case 'deviceKindMismatch':
      return t('relocation.incompatible.deviceKindMismatch', {
        expected: deviceKindName(t, i.expected),
        found: deviceKindName(t, i.found),
      })
    default:
      return t(`relocation.incompatible.${i.reason}`)
  }
}

function deviceKindName(t: TFunction, kind: string): string {
  if (kind === 'physical') return t('relocation.deviceKind.physical')
  if (kind === 'logical') return t('relocation.deviceKind.logical')
  return kind
}
