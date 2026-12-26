import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  analyzeHashCsv,
  cancelJob,
  onHashImportDone,
  onHashImportProgress,
  pickFile,
  startHashImport,
} from '../../api/tauri'
import type {
  CsvAnalysis,
  HashDb,
  HashDbImportDonePayload,
  HashImportReport,
} from '../../types/bindings'
import { isDigest } from '../../utils/hashDb'

interface HashImportModalProps {
  base: HashDb
  onClose: (changed: boolean) => void
}

type Step =
  | { kind: 'mapping'; path: string; analysis: CsvAnalysis }
  | { kind: 'running'; jobId: number | null; done: number; total: number }
  | { kind: 'report'; report: HashImportReport }

const DELIMITER_LABEL: Record<string, string> = { ',': ',', ';': ';', '\t': '⇥', '|': '|' }

// "Importer…" for one base: the file is read for its columns first, each
// algorithm of the base associated with the column guessed (by header name,
// else by the length of its values) -- for the user to check and correct --
// then imported in the background, with a report at the end.
export function HashImportModal({ base, onClose }: HashImportModalProps) {
  const { t, i18n } = useTranslation()
  const [step, setStep] = useState<Step | null>(null)
  const [columns, setColumns] = useState<(number | null)[]>([])
  const [hasHeader, setHasHeader] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const jobRef = useRef<number | null>(null)
  // A small file's import can end before `startHashImport` has returned
  // its job id: its end is kept here until the id is known.
  const earlyDone = useRef<HashDbImportDonePayload[]>([])
  const number = (n: number) => n.toLocaleString(i18n.language)

  async function choose() {
    setError(null)
    const path = await pickFile()
    if (!path) {
      if (!step) onClose(false)
      return
    }
    try {
      const analysis = await analyzeHashCsv(base.id, path)
      setColumns(analysis.mapping)
      setHasHeader(analysis.hasHeader)
      setStep({ kind: 'mapping', path, analysis })
    } catch (e) {
      setError(String(e))
    }
  }

  // Straight to the file picker on opening.
  useEffect(() => {
    void choose()
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Events of this import only; subscribed before it starts, so no early
  // event is missed.
  useEffect(() => {
    const unProgress = onHashImportProgress((p) => {
      if (p.jobId !== jobRef.current) return
      setStep((s) => (s?.kind === 'running' ? { ...s, done: p.done, total: p.total } : s))
    })
    const unDone = onHashImportDone((p) => {
      if (jobRef.current == null) earlyDone.current.push(p)
      else if (p.jobId === jobRef.current) finish(p)
    })
    return () => {
      void unProgress.then((f) => f())
      void unDone.then((f) => f())
    }
  }, [])

  function finish(p: HashDbImportDonePayload) {
    jobRef.current = null
    if (p.report) setStep({ kind: 'report', report: p.report })
    else {
      setError(p.error ?? '')
      setStep(null)
    }
  }

  async function start(path: string, delimiter: string) {
    setError(null)
    setStep({ kind: 'running', jobId: null, done: 0, total: 0 })
    try {
      const jobId = await startHashImport(base.id, path, {
        delimiter,
        hasHeader,
        columns: columns as number[],
      })
      jobRef.current = jobId
      setStep((s) => (s?.kind === 'running' ? { ...s, jobId } : s))
      const early = earlyDone.current.find((p) => p.jobId === jobId)
      earlyDone.current = []
      if (early) finish(early)
    } catch (e) {
      setError(String(e))
      setStep(null)
    }
  }

  const ready = columns.length === base.algorithms.length && columns.every((c) => c != null)
  const distinct = new Set(columns).size === columns.length

  function columnLabel(analysis: CsvAnalysis, index: number): string {
    const col = analysis.columns[index]
    const name = hasHeader && col.header ? col.header : t('hashDb.columnN', { n: index + 1 })
    return col.samples[0] ? `${name} — ${col.samples[0].slice(0, 24)}` : name
  }

  return (
    <div className="modal-backdrop">
      <div className="modal modal--xwide" data-size-key="HashImportModal" role="dialog" aria-modal="true">
        <h3>{t('hashDb.importHeading', { name: base.name })}</h3>

        {step?.kind === 'mapping' && (
          <>
            <p className="modal-note hashdb-file">{step.path}</p>
            <p className="modal-note">
              {t('hashDb.delimiterDetected', {
                delimiter: DELIMITER_LABEL[step.analysis.delimiter] ?? step.analysis.delimiter,
              })}
            </p>
            <label className="treatment-free-space">
              <input
                type="checkbox"
                checked={hasHeader}
                onChange={(e) => setHasHeader(e.target.checked)}
              />{' '}
              {t('hashDb.hasHeader')}
            </label>
            <p className="modal-note">{t('hashDb.mappingIntro')}</p>
            {base.algorithms.map((a, k) => (
              <div className="settings-row" key={a}>
                <label htmlFor={`hashdb-col-${k}`}>{a}</label>
                <select
                  id={`hashdb-col-${k}`}
                  value={columns[k] ?? ''}
                  onChange={(e) => {
                    const v = e.target.value === '' ? null : Number(e.target.value)
                    setColumns((prev) => prev.map((old, i) => (i === k ? v : old)))
                  }}
                >
                  <option value="">{t('hashDb.chooseColumn')}</option>
                  {step.analysis.columns.map((c) => (
                    <option key={c.index} value={c.index}>
                      {columnLabel(step.analysis, c.index)}
                    </option>
                  ))}
                </select>
              </div>
            ))}
            <div className="partition-table-scroll hashdb-table-scroll">
              <table className="source-selection-table hashdb-preview">
                <thead>
                  <tr>
                    {step.analysis.columns.map((c) => {
                      const k = columns.indexOf(c.index)
                      return (
                        <th key={c.index}>
                          {k >= 0 ? `→ ${base.algorithms[k]}` : columnLabel(step.analysis, c.index).split(' — ')[0]}
                        </th>
                      )
                    })}
                  </tr>
                </thead>
                <tbody>
                  {Array.from({ length: Math.min(5, step.analysis.columns[0]?.samples.length ?? 0) }).map(
                    (_, row) => (
                      <tr key={row}>
                        {step.analysis.columns.map((c) => {
                          const k = columns.indexOf(c.index)
                          const v = c.samples[row] ?? ''
                          const bad = k >= 0 && !isDigest(base.algorithms[k], v)
                          return (
                            <td key={c.index} className={bad ? 'hashdb-cell-bad' : undefined}>
                              {v}
                            </td>
                          )
                        })}
                      </tr>
                    ),
                  )}
                </tbody>
              </table>
            </div>
            {!distinct && <p className="modal-error">{t('hashDb.sameColumnTwice')}</p>}
            {base.algorithms.length === 2 && (
              <p className="modal-note">{t('hashDb.bothRequired')}</p>
            )}
          </>
        )}

        {step?.kind === 'running' && (
          <>
            <p className="modal-note">
              {step.total > 0 && step.done >= step.total
                ? t('hashDb.finishing')
                : t('hashDb.importing')}
            </p>
            <div className="progress-bar">
              <div
                className="progress-bar-fill"
                style={{ width: `${step.total > 0 ? (step.done / step.total) * 100 : 0}%` }}
              />
            </div>
          </>
        )}

        {step?.kind === 'report' && (
          <dl className="info-grid">
            <dt>{t('hashDb.reportLines')}</dt>
            <dd>{number(step.report.lines)}</dd>
            <dt>{t('hashDb.reportImported')}</dt>
            <dd>{number(step.report.imported)}</dd>
            <dt>{t('hashDb.reportDuplicates')}</dt>
            <dd>{number(step.report.duplicates)}</dd>
            <dt>{t('hashDb.reportRejected')}</dt>
            <dd>{number(step.report.rejected)}</dd>
            {step.report.cancelled && (
              <>
                <dt />
                <dd>{t('hashDb.reportCancelled')}</dd>
              </>
            )}
          </dl>
        )}

        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}

        <div className="modal-actions">
          {step?.kind === 'running' ? (
            <button
              type="button"
              disabled={step.jobId == null}
              onClick={() => step.jobId != null && void cancelJob(step.jobId)}
            >
              {t('common.cancel')}
            </button>
          ) : (
            <button type="button" onClick={() => onClose(step?.kind === 'report')}>
              {step?.kind === 'report' ? t('common.close') : t('common.cancel')}
            </button>
          )}
          {step?.kind !== 'running' && step?.kind !== 'report' && (
            <button type="button" onClick={() => void choose()}>
              {t('hashDb.chooseFile')}
            </button>
          )}
          {step?.kind === 'mapping' && (
            <button
              type="button"
              disabled={!ready || !distinct}
              onClick={() => void start(step.path, step.analysis.delimiter)}
            >
              {t('hashDb.importConfirm')}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
