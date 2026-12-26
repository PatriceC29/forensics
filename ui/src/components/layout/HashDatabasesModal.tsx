import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  deleteHashDatabases,
  exportHashDatabases,
  listHashDatabases,
  onHashDbConversion,
  pickFolder,
} from '../../api/tauri'
import type { HashDb, HashDbConversion } from '../../types/bindings'
import { categoryLabel } from '../../utils/hashDb'
import { ConfirmDeleteModal } from './ConfirmDeleteModal'
import { HashDatabaseFormModal } from './HashDatabaseFormModal'
import { HashEntryModal } from './HashEntryModal'
import { HashImportModal } from './HashImportModal'

interface HashDatabasesModalProps {
  // The perceptual bases ("Bases d'empreintes perceptuelles") rather than the
  // bases of digests: the same window and actions, each kind of base its own.
  perceptual?: boolean
  onClose: () => void
}

type Dialog =
  | { kind: 'create' }
  | { kind: 'edit'; base: HashDb }
  | { kind: 'import'; base: HashDb }
  | { kind: 'add'; base: HashDb }
  | { kind: 'delete'; bases: HashDb[] }

// "Bases de hashs…" (Outils): the application's hash databases -- not a
// case's, so usable with or without one open. Selection by checkbox: one
// base for edit / import / add, any number for export / delete.
export function HashDatabasesModal({ perceptual = false, onClose }: HashDatabasesModalProps) {
  const { t, i18n } = useTranslation()
  const [bases, setBases] = useState<HashDb[]>([])
  // First-format bases being converted in the background.
  const [conversions, setConversions] = useState<HashDbConversion[]>([])
  const [folder, setFolder] = useState('')
  const [isLoading, setIsLoading] = useState(true)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [dialog, setDialog] = useState<Dialog | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const reload = useCallback(async () => {
    try {
      const list = await listHashDatabases()
      const mine = list.bases.filter((b) => b.perceptual === perceptual)
      setBases(mine)
      setFolder(list.folder)
      // First-format bases are all of digests.
      setConversions(perceptual ? [] : list.conversions)
      // Drop a selection whose base is gone.
      setSelected((prev) => new Set([...prev].filter((id) => mine.some((b) => b.id === id))))
    } catch (e) {
      setError(String(e))
    } finally {
      setIsLoading(false)
    }
  }, [perceptual])

  useEffect(() => {
    void reload()
  }, [reload])

  // A conversion's progress; when one ends, the converted base is listed.
  useEffect(() => {
    const unlisten = onHashDbConversion((c) => {
      if (c.finished) {
        if (c.error) setError(t('hashDb.conversionFailed', { name: c.name, detail: c.error }))
        void reload()
      } else {
        setConversions((prev) => prev.map((p) => (p.name === c.name ? c : p)))
      }
    })
    return () => {
      void unlisten.then((f) => f())
    }
  }, [reload, t])

  const chosen = bases.filter((b) => selected.has(b.id))
  const single = chosen.length === 1 ? chosen[0] : null
  const busy = chosen.some((b) => b.importing || b.comparing)
  const number = (n: number) => n.toLocaleString(i18n.language)

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  async function handleExport() {
    const target = await pickFolder()
    if (!target) return
    setError(null)
    try {
      const files = await exportHashDatabases(
        chosen.map((b) => b.id),
        target,
      )
      setNotice(t('hashDb.exported', { count: files.length, files: files.join('\n') }))
    } catch (e) {
      setError(String(e))
    }
  }

  function closeDialog(changed: boolean) {
    setDialog(null)
    if (changed) void reload()
  }

  if (dialog?.kind === 'delete') {
    return (
      <ConfirmDeleteModal
        heading={t('hashDb.deleteHeading', { count: dialog.bases.length })}
        message={t('hashDb.deleteMessage', { count: dialog.bases.length })}
        warning={t('hashDb.deleteWarning')}
        items={dialog.bases.map((b) => b.name)}
        confirmLabel={t('hashDb.delete')}
        onCancel={() => setDialog(null)}
        onConfirm={async () => {
          await deleteHashDatabases(dialog.bases.map((b) => b.id))
          closeDialog(true)
        }}
      />
    )
  }

  return (
    <>
      <div className="modal-backdrop">
        <div
          className="modal modal--xwide modal--grow"
          data-size-key={perceptual ? 'PerceptualDatabasesModal' : 'HashDatabasesModal'}
          role="dialog"
          aria-modal="true"
        >
          <h3>{t(perceptual ? 'hashDb.perceptualHeading' : 'hashDb.heading')}</h3>
          {perceptual && <p className="modal-note">{t('hashDb.perceptualNote')}</p>}
          {isLoading ? (
            <p className="modal-note">{t('common.loading')}</p>
          ) : bases.length === 0 && conversions.length === 0 ? (
            <p className="modal-note">{t(perceptual ? 'hashDb.perceptualNone' : 'hashDb.none')}</p>
          ) : (
            <div className="partition-table-scroll hashdb-table-scroll">
              <table className="source-selection-table">
                <thead>
                  <tr>
                    <th className="source-selection-check">
                      <input
                        type="checkbox"
                        aria-label={t('hashDb.selectAll')}
                        checked={selected.size === bases.length}
                        onChange={(e) =>
                          setSelected(e.target.checked ? new Set(bases.map((b) => b.id)) : new Set())
                        }
                      />
                    </th>
                    <th>{t('hashDb.name')}</th>
                    <th>{t('hashDb.algorithms')}</th>
                    <th>{t('hashDb.category')}</th>
                    <th>{t('hashDb.counts')}</th>
                  </tr>
                </thead>
                <tbody>
                  {bases.map((b) => (
                    <tr key={b.id} onClick={() => toggle(b.id)}>
                      <td className="source-selection-check">
                        <input
                          type="checkbox"
                          checked={selected.has(b.id)}
                          onChange={() => toggle(b.id)}
                          onClick={(e) => e.stopPropagation()}
                        />
                      </td>
                      <td>
                        {b.name}
                        {(b.importing || b.comparing) && (
                          <span className="hashdb-importing">
                            {' '}
                            {b.importing ? t('hashDb.importing') : t('hashDb.comparing')}
                          </span>
                        )}
                      </td>
                      <td>{b.algorithms.join(' + ')}</td>
                      <td>{categoryLabel(t, b.category)}</td>
                      <td className="hashdb-counts">
                        {b.algorithms
                          .map((a, i) => `${a} : ${number(b.counts[i] ?? 0)}`)
                          .join(' · ')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {conversions.map((c) => (
            <div key={c.name} className="hashdb-conversion">
              <p className="modal-note">
                {t('hashDb.converting', {
                  name: c.name,
                  done: number(c.done),
                  total: number(c.total),
                })}
              </p>
              <div className="progress-bar">
                <div
                  className="progress-bar-fill"
                  style={{ width: `${c.total > 0 ? (c.done / c.total) * 100 : 0}%` }}
                />
              </div>
            </div>
          ))}
          <p className="modal-note hashdb-folder">{t('hashDb.folder', { folder })}</p>
          {notice && <p className="modal-note hashdb-notice">{notice}</p>}
          {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
          <div className="hashdb-actions">
            <button type="button" onClick={() => setDialog({ kind: 'create' })}>
              {t('hashDb.create')}
            </button>
            <button
              type="button"
              disabled={!single || busy}
              onClick={() => single && setDialog({ kind: 'edit', base: single })}
            >
              {t('hashDb.edit')}
            </button>
            <button
              type="button"
              disabled={!single || busy}
              onClick={() => single && setDialog({ kind: 'import', base: single })}
            >
              {t('hashDb.import')}
            </button>
            <button
              type="button"
              disabled={!single || busy}
              onClick={() => single && setDialog({ kind: 'add', base: single })}
            >
              {t('hashDb.addEntry')}
            </button>
            <button type="button" disabled={chosen.length === 0} onClick={() => void handleExport()}>
              {t('hashDb.export')}
            </button>
            <button
              type="button"
              disabled={chosen.length === 0 || busy}
              onClick={() => setDialog({ kind: 'delete', bases: chosen })}
            >
              {t('hashDb.delete')}
            </button>
          </div>
          <div className="modal-actions">
            <button type="button" onClick={onClose}>
              {t('common.close')}
            </button>
          </div>
        </div>
      </div>
      {(dialog?.kind === 'create' || dialog?.kind === 'edit') && (
        <HashDatabaseFormModal
          base={dialog.kind === 'edit' ? dialog.base : null}
          perceptual={perceptual}
          onClose={closeDialog}
        />
      )}
      {dialog?.kind === 'import' && <HashImportModal base={dialog.base} onClose={closeDialog} />}
      {dialog?.kind === 'add' && <HashEntryModal base={dialog.base} onClose={closeDialog} />}
    </>
  )
}
