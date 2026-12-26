import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { createHashDatabase, listHashAlgorithms, updateHashDatabase } from '../../api/tauri'
import type { HashDb, HashDbCategory } from '../../types/bindings'
import { categoryLabel, HASH_DB_CATEGORIES } from '../../utils/hashDb'
import { isPerceptual, PERCEPTUAL_ALGORITHMS } from '../../utils/perceptual'

interface HashDatabaseFormModalProps {
  // `null`: a new base. Otherwise its name and category are edited -- its
  // algorithms are fixed, its digests are of them.
  base: HashDb | null
  // `created`: the new base, when one was.
  onClose: (changed: boolean, created?: HashDb) => void
  // A new base's algorithms to start from (else SHA-1 alone).
  initialAlgorithms?: string[]
  // A base of perceptual hashes (one algorithm of `utils/perceptual.ts`,
  // PDQ to start from) rather than of digests.
  perceptual?: boolean
}

export function HashDatabaseFormModal({
  base,
  onClose,
  initialAlgorithms,
  perceptual = false,
}: HashDatabaseFormModalProps) {
  const { t } = useTranslation()
  const [algorithms, setAlgorithms] = useState<string[]>([])
  const [name, setName] = useState(base?.name ?? '')
  const [category, setCategory] = useState<HashDbCategory>(base?.category ?? 'notable')
  const [algo1, setAlgo1] = useState(
    base?.algorithms[0] ?? initialAlgorithms?.[0] ?? (perceptual ? 'PDQ' : 'SHA-1'),
  )
  const [algo2, setAlgo2] = useState(base?.algorithms[1] ?? initialAlgorithms?.[1] ?? '')
  const [isSaving, setIsSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    void listHashAlgorithms().then(setAlgorithms)
  }, [])

  // A perceptual hash is used alone (a distance means nothing against another
  // algorithm): no second one.
  const alone = perceptual || isPerceptual(algo1)
  const sameTwice = !alone && algo2 !== '' && algo2 === algo1
  const canSave = name.trim().length > 0 && !sameTwice && !isSaving

  async function handleSave() {
    setIsSaving(true)
    setError(null)
    try {
      if (base) {
        await updateHashDatabase(base.id, name, category)
        onClose(true)
      } else {
        onClose(
          true,
          await createHashDatabase(name, algo2 && !alone ? [algo1, algo2] : [algo1], category),
        )
      }
    } catch (e) {
      setError(String(e))
      setIsSaving(false)
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="HashDatabaseFormModal" role="dialog" aria-modal="true">
        <h3>{base ? t('hashDb.editHeading') : t('hashDb.createHeading')}</h3>
        <div className="settings-row">
          <label htmlFor="hashdb-name">{t('hashDb.name')}</label>
          <input
            id="hashdb-name"
            type="text"
            value={name}
            autoFocus
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="settings-row">
          <label htmlFor="hashdb-category">{t('hashDb.category')}</label>
          <select
            id="hashdb-category"
            value={category}
            onChange={(e) => setCategory(e.target.value as HashDbCategory)}
          >
            {HASH_DB_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {categoryLabel(t, c)}
              </option>
            ))}
          </select>
        </div>
        <div className="settings-row">
          <label htmlFor="hashdb-algo1">{t('hashDb.algorithm1')}</label>
          <select
            id="hashdb-algo1"
            value={algo1}
            disabled={base != null}
            onChange={(e) => setAlgo1(e.target.value)}
          >
            {(perceptual ? [...PERCEPTUAL_ALGORITHMS] : algorithms).map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
        </div>
        <div className="settings-row" hidden={perceptual}>
          <label htmlFor="hashdb-algo2">{t('hashDb.algorithm2')}</label>
          <select
            id="hashdb-algo2"
            value={alone ? '' : algo2}
            disabled={base != null || alone}
            title={alone ? t('hashDb.perceptualAlone') : undefined}
            onChange={(e) => setAlgo2(e.target.value)}
          >
            <option value="">{t('hashDb.noSecondAlgorithm')}</option>
            {algorithms.map((a) => (
              <option key={a} value={a} disabled={a === algo1}>
                {a}
              </option>
            ))}
          </select>
        </div>
        {base && <p className="modal-note">{t('hashDb.algorithmsFixed')}</p>}
        {sameTwice && <p className="modal-error">{t('hashDb.sameAlgorithmTwice')}</p>}
        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
        <div className="modal-actions">
          <button type="button" onClick={() => onClose(false)} disabled={isSaving}>
            {t('common.cancel')}
          </button>
          <button type="button" disabled={!canSave} onClick={() => void handleSave()}>
            {base ? t('common.save') : t('hashDb.createConfirm')}
          </button>
        </div>
      </div>
    </div>
  )
}
