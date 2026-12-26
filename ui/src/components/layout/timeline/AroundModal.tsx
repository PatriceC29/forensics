import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getTimelineDates } from '../../../api/tauri'
import type { TimelineElementDate } from '../../../types/bindings'
import { useTimelineStore, type TimelineTarget } from '../../../store/useTimelineStore'
import { wall } from '../../../utils/timeline'
import { eventTypeLabel, useTimelineState, useTimelineZone } from './useTimeline'

const SPANS = [60, 300, 1800, 3600, 86_400]

// « Afficher dans la Timeline » on an element of another tab: around which of
// its dates, how far, over which sources.
export function AroundModal({ target }: { target: TimelineTarget }) {
  const { t, i18n } = useTranslation()
  const { setTarget, show, replace, setAsk } = useTimelineStore()
  const zone = useTimelineZone()
  const { data: state } = useTimelineState(true)
  const { data, error } = useQuery({
    queryKey: ['timeline', 'dates', target.family, target.ids, zone],
    queryFn: () => getTimelineDates(target.family, target.ids, zone),
  })
  const [chosen, setChosen] = useState<string | null>(null)
  const [span, setSpan] = useState(1800)
  const [custom, setCustom] = useState<string | null>(null)
  const [own, setOwn] = useState(false)
  const date = data?.dates.find((d) => d.eventType === chosen) ?? data?.dates[0]
  const minutes = custom == null ? span / 60 : Number(custom.replace(',', '.'))
  const valid = Number.isFinite(minutes) && minutes > 0 && minutes <= 366 * 1440
  const prepared = state?.prepared && state.revision > 0
  const none = data != null && data.dates.length === 0

  // `keep`: then asks its name, to save it.
  function go(keep = false) {
    if (!prepared) return show({})
    if (!date || !valid) return
    const side = Math.round(minutes * 60)
    replace(() => {
      open(date, side)
      if (keep) setAsk({ kind: 'name', view: null })
    })
  }
  function open(date: TimelineElementDate, side: number) {
    show({
      saved: null,
      window: { start: date.first - side, end: date.last + side + 1 },
      selection: null,
      sources: own ? new Set(target.sourceIds) : null,
      types: null,
      users: null,
      tags: [],
      text: '',
      focus: date.key,
      desc: false,
    })
  }

  return (
    <div className="modal-backdrop">
      <form
        className="modal timeline-around"
        data-size-key="AroundModal"
        role="dialog"
        aria-modal="true"
        onSubmit={(e) => {
          e.preventDefault()
          go()
        }}
      >
        <h3>{t('timeline.around.title')}</h3>
        <p className="modal-note">{target.name}</p>
        {error ? (
          <div className="modal-error">{t('common.error', { detail: String(error) })}</div>
        ) : !data ? (
          <p className="modal-note">{t('common.loading')}</p>
        ) : none ? (
          <p>{data.odd > 0 ? t('timeline.around.noneOdd', { count: data.odd }) : t('timeline.around.none')}</p>
        ) : (
          <>
            <fieldset>
              <legend>{t('timeline.around.which')}</legend>
              {data.dates.map((d) => (
                <label key={d.eventType}>
                  <input
                    type="radio"
                    name="date"
                    checked={d === date}
                    onChange={() => setChosen(d.eventType)}
                  />
                  <span>{eventTypeLabel(d.eventType, t)}</span>
                  <span className="timeline-date">
                    {d.count === 1
                      ? wall(d.first, zone)
                      : t('timeline.around.several', {
                          count: d.count,
                          first: wall(d.first, zone),
                          last: wall(d.last, zone),
                        })}
                  </span>
                </label>
              ))}
            </fieldset>
            <fieldset>
              <legend>{t('timeline.around.span')}</legend>
              <div className="timeline-buttons">
                {SPANS.map((s) => (
                  <button
                    key={s}
                    type="button"
                    className={custom == null && span === s ? 'active' : ''}
                    onClick={() => {
                      setSpan(s)
                      setCustom(null)
                    }}
                  >
                    {t(`timeline.around.spans.${s}`, '')}
                  </button>
                ))}
                <button
                  type="button"
                  className={custom != null ? 'active' : ''}
                  onClick={() => setCustom(String(span / 60))}
                >
                  {t('timeline.around.spans.custom')}
                </button>
                <input
                  type="text"
                  inputMode="decimal"
                  disabled={custom == null}
                  aria-label={t('timeline.around.minutes')}
                  value={custom ?? (span / 60).toLocaleString(i18n.language)}
                  onChange={(e) => setCustom(e.target.value)}
                />
                <span>{t('timeline.around.minutes')}</span>
              </div>
            </fieldset>
            <fieldset>
              <legend>{t('timeline.around.scope')}</legend>
              <label>
                <input type="radio" name="scope" checked={!own} onChange={() => setOwn(false)} />
                {t('timeline.around.allSources')}
              </label>
              <label>
                <input
                  type="radio"
                  name="scope"
                  disabled={target.sourceIds.length === 0}
                  checked={own}
                  onChange={() => setOwn(true)}
                />
                {t('timeline.around.itsSources', { count: Math.max(1, target.sourceIds.length) })}
              </label>
            </fieldset>
            <p className="modal-note">
              {prepared === false ? t('timeline.around.notPrepared') : t('timeline.around.note')}
            </p>
          </>
        )}
        <div className="modal-actions">
          <button type="button" onClick={() => setTarget(null)}>
            {t('common.cancel')}
          </button>
          {none && data.odd > 0 && (
            <button type="button" onClick={() => show({ odd: 'all' })}>
              {t('timeline.odd.title')}
            </button>
          )}
          <button
            type="button"
            disabled={!date || !prepared || !valid}
            title={t('timeline.around.createHint')}
            onClick={() => go(true)}
          >
            {t('timeline.around.create')}
          </button>
          <button
            type="submit"
            className="modal-action-primary"
            disabled={!data || none || state == null || (prepared && !valid)}
          >
            {t(prepared === false ? 'timeline.around.openTab' : 'timeline.around.show')}
          </button>
        </div>
      </form>
    </div>
  )
}
