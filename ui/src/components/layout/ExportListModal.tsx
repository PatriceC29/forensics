import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  appendExportList,
  beginExportList,
  copyListToClipboard,
  finishExportList,
  openExportedList,
  pickListDestination,
} from '../../api/tauri'
import {
  CLIPBOARD_MAX_ROWS,
  EXPORT_FORMATS,
  EXPORT_PAGE,
  clipboardContent,
  readAll,
  saveExportSettings,
  writeClipboard,
  writeExport,
  type ExportLayout,
  type ExportRows,
  type ExportSettings,
} from '../../utils/exportList'

interface ExportListModalProps {
  count: number
  // The columns this list can hold, in order, and how each is named.
  available: readonly string[]
  label: (id: string) => string
  // The layout and the rows for `settings` (each cell in the notation chosen there).
  source: (settings: ExportSettings) => { layout: ExportLayout; rows: ExportRows }
  // Where this table's own settings are kept.
  storageKey: string
  initial: ExportSettings
  // Which choices apply to this table's cells (the others are disabled).
  notation: { dates: boolean; sizes: boolean }
  // Indenting children needs the recursive view (rows sorted by path).
  canIndent: boolean
  // What these rows are (a period, filters...), when the count does not say it.
  note?: string
  onClose: () => void
  onError: (message: string) => void
}

// "Exporter la liste…" (the file browser's context menu, an artefact table's): the
// rows as a table in a file (`EXPORT_FORMATS`), or in the clipboard, with the columns
// and the notation chosen here -- its own settings, kept between uses, apart from
// what the table shows (a spreadsheet may not like what is pleasant to read). A file
// is written a page of rows at a time, with its progress, and can be interrupted.
export function ExportListModal({
  count,
  available,
  label,
  source,
  storageKey,
  initial,
  notation,
  canIndent,
  note,
  onClose,
  onError,
}: ExportListModalProps) {
  const { t } = useTranslation()
  const [settings, setSettings] = useState<ExportSettings>(initial)
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState<string | null>(null)
  // The files "Enregistrer…" just wrote: told in a window of their own, which offers
  // to open them (what is opened is what was written, whatever the format now).
  const [saved, setSaved] = useState<string[] | null>(null)
  const cancel = useRef(false)
  const set = (patch: Partial<ExportSettings>) => {
    const next = { ...settings, ...patch }
    setSettings(next)
    saveExportSettings(storageKey, next)
    setStatus(null)
  }
  const noColumns = settings.columns.length === 0
  const indent = settings.indent && canIndent
  const tooLong = count > CLIPBOARD_MAX_ROWS
  const current = () => source({ ...settings, indent })

  async function save() {
    setBusy(true)
    cancel.current = false
    setStatus(t('exportList.saving'))
    try {
      const dest = await pickListDestination(settings.format)
      if (!dest) {
        setStatus(null)
        return
      }
      // A click on "Interrompre" while the dialog was open stops nothing yet to stop.
      cancel.current = false
      const { layout, rows } = current()
      const { files, interrupted, error } = await writeExport({
        format: settings.format,
        layout,
        rows,
        header: settings.header,
        splitRows: settings.splitRows,
        sink: {
          begin: (index, parts) => beginExportList(dest, index, parts),
          append: appendExportList,
          finish: (handle, written) => finishExportList(handle, written, settings.format),
        },
        progress: (done) =>
          setStatus(t('exportList.progress', { done: done.toLocaleString(i18n.language), total: rows.count.toLocaleString(i18n.language) })),
        cancelled: () => cancel.current,
      })
      let failed = error
      if (layout.manifest && settings.format !== 'json') {
        try {
          const [handle, path] = await beginExportList(`${files[0]}.manifest.json`, 0, 1)
          const told = { ...layout.manifest, files: [...files], complete: !interrupted }
          files.push(path)
          await appendExportList(handle, JSON.stringify(told, null, 1) + '\n').finally(() =>
            finishExportList(handle, 0, 'manifest'),
          )
        } catch (e) {
          failed ??= e
        }
      }
      if (failed !== undefined) {
        setStatus(t('exportList.incomplete', { detail: String(failed), files: files.join('\n') }))
      } else if (interrupted) setStatus(t('exportList.interrupted', { files: files.join('\n') }))
      else {
        setStatus(null)
        setSaved(files)
      }
    } catch (e) {
      // Told here, where the examiner is looking (not under the table behind).
      setStatus(t('common.error', { detail: String(e) }))
    } finally {
      setBusy(false)
    }
  }

  // What "Copier" puts in the clipboard, built beforehand (see `writeClipboard`: the
  // write must be made in the click's own turn, with the content ready): again each
  // time what it depends on changes, a moment after the last change.
  const [prepared, setPrepared] = useState<{
    clip: { text: string; html: string | null }
    rows: number
  } | null>(null)
  // The rows weigh more than a clipboard takes: known once they are read.
  const [tooBig, setTooBig] = useState(false)
  const preparedFor = JSON.stringify([
    settings.format,
    settings.columns,
    settings.dates,
    settings.sizes,
    settings.header,
    indent,
  ])
  useEffect(() => {
    setPrepared(null)
    setTooBig(false)
    if (noColumns || tooLong) return
    // Only what costs nothing is built beforehand (held rows, or one page): a long
    // table is read when "Copier" is clicked, not each time a box is ticked.
    if (!current().rows.all && count > EXPORT_PAGE) return
    let stale = false
    const timer = window.setTimeout(() => {
      void (async () => {
        try {
          const { layout, rows } = current()
          const all = await readAll(rows, settings.format, () => stale)
          if (stale) return
          if (!all) {
            setTooBig(true)
            return
          }
          setPrepared({
            clip: clipboardContent(settings.format, { ...layout, ...all }, settings.header),
            rows: all.rows.length,
          })
        } catch (e) {
          if (!stale) setStatus(t('common.error', { detail: String(e) }))
        }
      })()
    }, 300)
    return () => {
      stale = true
      window.clearTimeout(timer)
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [preparedFor, noColumns, tooLong])

  async function copy() {
    setBusy(true)
    setStatus(t('exportList.copying'))
    try {
      // Ready: written in the click's turn (the web view's own ways need it, should
      // the native write fail). A long table: read now, then written natively.
      let ready = prepared
      if (!ready) {
        const { layout, rows } = current()
        const all = await readAll(rows, settings.format)
        if (!all) {
          setTooBig(true)
          setStatus(t('exportList.tooBigToCopy'))
          return
        }
        ready = {
          clip: clipboardContent(settings.format, { ...layout, ...all }, settings.header),
          rows: all.rows.length,
        }
      }
      const how = await writeClipboard(ready.clip, copyListToClipboard)
      setStatus(
        t(ready.clip.html !== null && how === 'text' ? 'exportList.copiedTextOnly' : 'exportList.copied', {
          count: ready.rows,
        }),
      )
    } catch (e) {
      setStatus(t('common.error', { detail: String(e) }))
    } finally {
      setBusy(false)
    }
  }

  // Cheap to prepare, and not ready yet.
  const preparing = !prepared && !tooBig && (current().rows.all !== undefined || count <= EXPORT_PAGE)

  const noColumnsTitle = noColumns ? t('exportList.noColumns') : undefined

  return (
    <>
      {saved && <SavedListModal files={saved} onClose={() => setSaved(null)} onError={onError} />}
      <div className="modal-backdrop">
        <div className="modal modal--wide" role="dialog" aria-modal="true">
          <h3>{t('exportList.heading', { count })}</h3>
          {note && <p className="modal-note">{note}</p>}
          <div className="export-list-grid">
            <fieldset className="export-list-group" disabled={busy}>
              <legend>{t('exportList.format')}</legend>
              {EXPORT_FORMATS.map((f) => (
                <label key={f} className="export-list-line">
                  <input
                    type="radio"
                    name="export-list-format"
                    checked={settings.format === f}
                    onChange={() => set({ format: f })}
                  />
                  {t(`exportList.formats.${f}`)}
                </label>
              ))}
            </fieldset>
            <fieldset className="export-list-group" disabled={busy}>
              <legend>{t('exportList.notation')}</legend>
              <label
                className="export-list-line"
                title={notation.dates ? undefined : t('exportList.notApplicable')}
              >
                {t('exportList.dates')}
                <select
                  value={settings.dates}
                  disabled={!notation.dates}
                  onChange={(e) => set({ dates: e.target.value === 'iso' ? 'iso' : 'shown' })}
                >
                  <option value="shown">{t('exportList.datesShown')}</option>
                  <option value="iso">{t('exportList.datesIso')}</option>
                </select>
              </label>
              <label
                className="export-list-line"
                title={notation.sizes ? undefined : t('exportList.notApplicable')}
              >
                {t('exportList.sizes')}
                <select
                  value={settings.sizes}
                  disabled={!notation.sizes}
                  onChange={(e) => set({ sizes: e.target.value === 'bytes' ? 'bytes' : 'shown' })}
                >
                  <option value="shown">{t('exportList.sizesShown')}</option>
                  <option value="bytes">{t('exportList.sizesBytes')}</option>
                </select>
              </label>
            </fieldset>
          </div>
          <fieldset className="export-list-group" disabled={busy}>
            <legend>
              {t('exportList.columns')}{' '}
              <button type="button" className="link-button" onClick={() => set({ columns: [...available] })}>
                {t('exportList.all')}
              </button>{' '}
              <button type="button" className="link-button" onClick={() => set({ columns: [] })}>
                {t('exportList.none')}
              </button>
            </legend>
            <div className="export-list-columns">
              {available.map((id) => (
                <label key={id} className="export-list-line">
                  <input
                    type="checkbox"
                    checked={settings.columns.includes(id)}
                    onChange={(e) =>
                      set({
                        columns: available.filter((c) =>
                          c === id ? e.target.checked : settings.columns.includes(c),
                        ),
                      })
                    }
                  />
                  {label(id)}
                </label>
              ))}
            </div>
          </fieldset>
          <fieldset className="export-list-group" disabled={busy}>
            <label className="export-list-line">
              <input
                type="checkbox"
                checked={settings.header}
                onChange={(e) => set({ header: e.target.checked })}
              />
              {t('exportList.header')}
            </label>
            <label
              className="export-list-line"
              title={canIndent ? undefined : t('exportList.indentNeedsRecursive')}
            >
              <input
                type="checkbox"
                checked={indent}
                disabled={!canIndent}
                onChange={(e) => set({ indent: e.target.checked })}
              />
              {t('exportList.indent')}
            </label>
            <label className="export-list-line" title={t('exportList.splitHint')}>
              {t('exportList.split')}
              <input
                type="number"
                min={0}
                step={1000}
                value={settings.splitRows}
                onChange={(e) => set({ splitRows: Math.max(0, Math.floor(Number(e.target.value) || 0)) })}
              />
            </label>
          </fieldset>
          <p className="modal-note export-list-status" aria-live="polite">
            {status ?? ' '}
          </p>
          <div className="modal-actions">
            {/* While a file is being written this stops it (what is written stays). */}
            <button type="button" onClick={busy ? () => (cancel.current = true) : onClose}>
              {busy ? t('exportList.interrupt') : t('common.close')}
            </button>
            <button
              type="button"
              onClick={() => void copy()}
              disabled={busy || noColumns || tooLong || tooBig || preparing}
              title={
                noColumns
                  ? noColumnsTitle
                  : tooLong
                    ? t('exportList.tooLongToCopy', { max: CLIPBOARD_MAX_ROWS.toLocaleString(i18n.language) })
                    : tooBig
                      ? t('exportList.tooBigToCopy')
                      : preparing
                        ? t('exportList.preparing')
                        : undefined
              }
            >
              {t('exportList.copy')}
            </button>
            <button
              type="button"
              onClick={() => void save()}
              disabled={busy || noColumns}
              title={noColumnsTitle}
            >
              {t('exportList.save')}
            </button>
          </div>
        </div>
      </div>
    </>
  )
}

// Shown once the list is written: where it went, and the offer to open it -- the file,
// or their folder when the list was split into several.
function SavedListModal({
  files,
  onClose,
  onError,
}: {
  files: string[]
  onClose: () => void
  onError: (message: string) => void
}) {
  const { t } = useTranslation()
  async function open() {
    try {
      await openExportedList(files.length === 1 ? files[0] : files[0].replace(/[\\/][^\\/]*$/, ''))
      onClose()
    } catch (e) {
      onError(String(e))
    }
  }
  return (
    <div className="modal-backdrop modal-backdrop--top">
      <div className="modal" role="dialog" aria-modal="true">
        <h3>{t('exportList.savedHeading')}</h3>
        <p className="modal-note export-list-saved">
          {t('exportList.saved', { count: files.length, files: files.join('\n') })}
        </p>
        <div className="modal-actions">
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
          <button type="button" onClick={() => void open()} autoFocus>
            {files.length > 1 ? t('exportList.openFolder') : t('exportList.open')}
          </button>
        </div>
      </div>
    </div>
  )
}
