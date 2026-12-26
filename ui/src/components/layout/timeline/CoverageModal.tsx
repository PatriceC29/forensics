import { useTranslation } from 'react-i18next'
import type { TimelineState } from '../../../types/bindings'
import { useSourceNames } from './useTimeline'

const FAMILIES = ['file', 'artifact', 'mail', 'messenger'] as const
const RANK = { missing: 0, stale: 1, ready: 2 }

// What the Timeline has of each source: an empty period says nothing by itself
// when a source was never gone through, or is behind the case.
export function CoverageModal({ state, onClose }: { state: TimelineState; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const names = useSourceNames()
  const number = (n: number) => n.toLocaleString(i18n.language)
  const sources = [...names].map(([id, name]) => ({ id, name, parts: state.parts.filter((p) => p.sourceId === id) }))
  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" data-size-key="TimelineCoverageModal" role="dialog" aria-modal="true">
        <h3>{t('timeline.coverage.title')}</h3>
        <p className="modal-note">{t('timeline.coverage.note')}</p>
        <div className="partition-table-scroll timeline-coverage">
          <table>
            <thead>
              <tr>
                <th>{t('timeline.columns.source')}</th>
                {FAMILIES.map((f) => (
                  <th key={f}>{t(`timeline.coverage.families.${f}`)}</th>
                ))}
                <th>{t('timeline.odd.title')}</th>
                <th>{t('timeline.coverage.undated')}</th>
                <th>{t('timeline.coverage.state')}</th>
              </tr>
            </thead>
            <tbody>
              {sources.map(({ id, name, parts }) => {
                const worst = [...parts].sort((a, b) => RANK[a.state] - RANK[b.state])[0]?.state
                const sum = (of: (p: (typeof parts)[number]) => number) =>
                  parts.length === 0 ? '—' : number(parts.reduce((n, p) => n + of(p), 0))
                return (
                  <tr key={id}>
                    <td title={name}>{name}</td>
                    {FAMILIES.map((f) => {
                      const part = parts.find((p) => p.family === f)
                      return (
                        <td key={f} className="timeline-number">
                          {part ? (part.state === 'missing' ? '?' : number(part.events)) : '—'}
                        </td>
                      )
                    })}
                    <td className="timeline-number">{sum((p) => p.odd)}</td>
                    <td className="timeline-number">{sum((p) => p.undated)}</td>
                    <td>{t(`timeline.coverage.states.${worst ?? 'none'}`)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        <div className="modal-actions">
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
        </div>
      </div>
    </div>
  )
}
