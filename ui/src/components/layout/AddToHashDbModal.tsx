import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { addFileHashesToBase, getSettings, listHashDatabases } from '../../api/tauri'
import type { AddFileHashesReport } from '../../types/bindings'
import { categoryLabel } from '../../utils/hashDb'
import { HashDatabaseFormModal } from './HashDatabaseFormModal'

interface AddToHashDbModalProps {
  // The volume open as `sourceId`, and the entries selected in it (a
  // folder: every file below it).
  sourceId: number
  addresses: string[]
  // The perceptual hashes of the pictures go into a perceptual base; the
  // digests into a base of digests -- each its own entry of the menu.
  perceptual?: boolean
  onClose: () => void
}

// Browser context menu > "Ajouter les hashs à une base de hashs": the
// digests the case already has of the selected files go into a base
// chosen here, or created on the spot. A file without a digest of every
// algorithm of the base is left out and counted in the report.
export function AddToHashDbModal({
  sourceId,
  addresses,
  perceptual = false,
  onClose,
}: AddToHashDbModalProps) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const { data: hashDbs, isLoading } = useQuery({
    queryKey: ['hashDatabases'],
    queryFn: listHashDatabases,
    refetchOnMount: 'always',
  })
  const { data: settings } = useQuery({ queryKey: ['settings'], queryFn: getSettings })
  const [chosen, setChosen] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const [busy, setBusy] = useState(false)
  const [report, setReport] = useState<AddFileHashesReport | null>(null)
  const [error, setError] = useState<string | null>(null)
  const bases = (hashDbs?.bases ?? []).filter((b) => b.perceptual === perceptual)
  const base = bases.find((b) => b.id === chosen)
  const n = (v: number) => v.toLocaleString(i18n.language)

  async function add() {
    if (!base) return
    setBusy(true)
    setError(null)
    try {
      setReport(await addFileHashesToBase(sourceId, addresses, base.id))
      void queryClient.invalidateQueries({ queryKey: ['hashDatabases'] })
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="modal-backdrop">
      <div
        className="modal modal--wide modal--grow"
        data-size-key="AddToHashDbModal"
        role="dialog"
        aria-modal="true"
      >
        <h3>{t(perceptual ? 'addToHashDb.perceptualHeading' : 'addToHashDb.heading')}</h3>
        <p className="modal-note">
          {t(perceptual ? 'addToHashDb.perceptualNote' : 'addToHashDb.note', {
            count: addresses.length,
          })}
        </p>
        {isLoading ? (
          <p>{t('common.loading')}</p>
        ) : bases.length === 0 ? (
          <p className="modal-note">
            {t(perceptual ? 'addToHashDb.perceptualNone' : 'addToHashDb.none')}
          </p>
        ) : (
          <div className="partition-table-scroll hashdb-table-scroll">
            <table className="source-selection-table">
              <thead>
                <tr>
                  <th className="source-selection-check" />
                  <th>{t('hashDb.name')}</th>
                  <th>{t('hashDb.algorithms')}</th>
                  <th>{t('hashDb.category')}</th>
                  <th>{t('hashDb.counts')}</th>
                </tr>
              </thead>
              <tbody>
                {bases.map((b) => {
                  const inUse = b.importing || b.comparing
                  return (
                    <tr
                      key={b.id}
                      className={inUse ? 'treatment-base-unusable' : undefined}
                      title={
                        b.importing
                          ? t('hashDb.importing')
                          : b.comparing
                            ? t('hashDb.comparing')
                            : undefined
                      }
                    >
                      <td className="source-selection-check">
                        <input
                          type="radio"
                          name="add-to-hashdb"
                          disabled={inUse || busy}
                          checked={chosen === b.id}
                          onChange={() => {
                            setChosen(b.id)
                            setReport(null)
                          }}
                        />
                      </td>
                      <td>{b.name}</td>
                      <td>{b.algorithms.join(' + ')}</td>
                      <td>{categoryLabel(t, b.category)}</td>
                      <td className="hashdb-counts">{n(b.entries)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        <div>
          <button type="button" onClick={() => setCreating(true)} disabled={busy}>
            {t('addToHashDb.create')}
          </button>
        </div>
        {report && (
          <p className="modal-note">
            {t('addToHashDb.report', {
              files: n(report.files),
              added: n(report.added),
              duplicates: n(report.duplicates),
            })}
            {report.withoutDigest > 0 &&
              ' ' +
                t(base?.perceptual ? 'addToHashDb.withoutHash' : 'addToHashDb.withoutDigest', {
                  count: report.withoutDigest,
                  formatted: n(report.withoutDigest),
                  algorithms: base?.algorithms.join(' + ') ?? '',
                })}
            {report.lowQuality > 0 &&
              ' ' +
                t('addToHashDb.lowQuality', {
                  count: report.lowQuality,
                  formatted: n(report.lowQuality),
                })}
          </p>
        )}
        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={busy}>
            {report ? t('common.close') : t('common.cancel')}
          </button>
          <button type="button" onClick={() => void add()} disabled={!base || busy}>
            {busy ? t('addToHashDb.adding') : t('addToHashDb.add')}
          </button>
        </div>
      </div>
      {creating && (
        <HashDatabaseFormModal
          base={null}
          perceptual={perceptual}
          initialAlgorithms={
            perceptual || !settings
              ? undefined
              : [settings.hash1Algorithm, ...(settings.hash2Algorithm ? [settings.hash2Algorithm] : [])]
          }
          onClose={(changed, created) => {
            setCreating(false)
            if (changed) void queryClient.invalidateQueries({ queryKey: ['hashDatabases'] })
            if (created) {
              setChosen(created.id)
              setReport(null)
            }
          }}
        />
      )}
    </div>
  )
}
