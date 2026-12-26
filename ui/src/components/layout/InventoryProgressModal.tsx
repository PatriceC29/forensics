import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import type { InventoryPhase } from '../../types/bindings'

interface InventoryProgressModalProps {
  phase: InventoryPhase
  step: number
  steps: number
  found: number
  // Records examined of `total` for a step of known size (the orphan scan,
  // or a tree walk on a filesystem that records its entry count: HFS+, APFS,
  // ext); both null for a tree walk whose size isn't known ahead.
  processed: number | null
  total: number | null
  onCancel: () => void
  canCancel: boolean
}

// Blocking, like X-Ways' own volume snapshot progress dialog -- an explicit
// choice over the inline "Inventaire : N éléments…" counter already shown
// in the volume header (§9), which stays as-is. Shown for the volume's
// initial inventory as well as a forced "Recharger" rerun -- both go through
// the same `inventories` store slice `AppShell`'s own listener effect
// maintains. One step at a time (read the volume's own structures when the
// filesystem has a whole-volume scan, then the tree walk, then deleted/orphaned files),
// each with its own heading; a step of known size (the orphan scan) gets a
// real bar, an unsized tree walk an indeterminate one next to its running count.
// `canCancel` is false for the brief window between starting the job and
// getting its id back from `startVolumeInventory`.
export function InventoryProgressModal({
  phase,
  step,
  steps,
  found,
  processed,
  total,
  onCancel,
  canCancel,
}: InventoryProgressModalProps) {
  const { t } = useTranslation()
  const percent =
    processed != null && total != null && total > 0
      ? Math.min(100, Math.round((processed / total) * 100))
      : null
  return (
    <div className="modal-backdrop">
      <div className="modal modal--fit-height" data-size-key="InventoryProgressModal" role="alertdialog" aria-modal="true">
        <h3>{t('inventoryProgressModal.heading')}</h3>
        <p>
          {t('inventoryProgressModal.step', {
            current: step,
            total: steps,
            name: t(`inventoryProgressModal.phase.${phase}`),
          })}
        </p>
        <div className="progress-bar">
          <div
            className={
              'progress-bar-fill' + (percent == null ? ' progress-bar-fill--indeterminate' : '')
            }
            style={percent == null ? undefined : { width: `${percent}%` }}
          />
        </div>
        <p>
          {percent != null
            ? t('inventoryProgressModal.scanned', {
                processed: processed?.toLocaleString(i18n.language),
                total: total?.toLocaleString(i18n.language),
                percent,
              })
            : null}
          {percent != null ? ' · ' : null}
          {found === 0 && percent == null
            ? t('common.starting')
            : t('inventoryProgressModal.count', { count: found })}
        </p>
        <div className="modal-actions">
          <button type="button" onClick={onCancel} disabled={!canCancel}>
            {t('common.cancel')}
          </button>
        </div>
      </div>
    </div>
  )
}
