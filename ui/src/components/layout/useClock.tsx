import { useQuery } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { getClockDoubts, getMessengerSummaries } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { ClockDoubt, TimeBasis, TimelineRow } from '../../types/bindings'
import { findNodeBySourceId, nodeRowId } from '../../utils/addedSources'
import { doubtAt, spanText } from '../../utils/clock'
import { useFsTime, useFsTimeZone } from '../../utils/fsTime'
import { asUtc, wall } from '../../utils/timeline'
import { utcOffsetLabel } from '../../utils/timezones'

const NONE: ClockDoubt[] = []

// A date that may be wrong (`why`): in its own colour, with a sign (index.css),
// the reason under the pointer -- and written below it where there is room.
export const doubtful = (shown: string, why: string | null, written = false): ReactNode =>
  why ? (
    <>
      <span className="clock-doubt" title={why}>
        {shown}
      </span>
      {written && <span className="clock-reason">{why}</span>}
    </>
  ) : (
    shown
  )

// The dates written while the clock of their device was wrong, as its own log
// tells (« Changements d'horloge »). `sourceId` is the case's; `at` an instant,
// or a date of the evidence in UTC; `zone` the one dates are shown in. Only for
// what the device dated: the hour of a message received is its sender's or the
// server's, and right.
export function useClock() {
  const { t } = useTranslation()
  const { data: doubts = NONE } = useQuery({
    // Asked again with the artefacts: a treatment, a source reset.
    queryKey: ['windowsArtifacts', 'clockDoubts'],
    queryFn: getClockDoubts,
    enabled: useAppStore((s) => s.currentCase != null),
  })
  function hint(sourceId: number | null, at: number | string | null | undefined, zone: string | null = null) {
    if (doubts.length === 0 || sourceId == null || at == null) return null
    const ts = typeof at === 'number' ? at : asUtc(at.slice(0, 19))
    const doubt = ts == null ? null : doubtAt(doubts, sourceId, ts)
    if (ts == null || !doubt) return null
    if (doubt.correction == null) return t('clock.unknown')
    const real = ts + doubt.correction
    const by = doubt.correction < 0 ? 'fast' : 'slow'
    return t(`clock.${doubt.twice ? (`${by}Twice` as const) : by}`, {
      by: spanText(doubt.correction, t('clock.day')),
      date: `${wall(real, zone)} UTC${zone ? utcOffsetLabel(zone, new Date(real * 1000)) : ''}`,
    })
  }
  type At = number | string | null | undefined
  return {
    doubts,
    hint,
    // An event of the Timeline (`at`: one of the dates listed apart): not a local time
    // (its instant is a guess), nor a day alone (it has no hour a clock could have missed).
    event: (r: TimelineRow, zone: string | null, at: At = r.utc) =>
      hint(r.sourceId, r.elsewhere || r.key.local || r.precision === 'day' ? null : at, zone),
    date: (sourceId: number | null, at: At, shown: string, zone?: string | null, written?: boolean) =>
      doubtful(shown, hint(sourceId, at, zone), written),
    // In an export, which has no colour.
    text: (sourceId: number | null, at: At, shown: string) =>
      hint(sourceId, at) ? `${shown} (${t('clock.short')})` : shown,
  }
}

// The source of a messenger's account, for the rows that don't name theirs.
export function useAccountSource(account: number): number | null {
  const { data } = useQuery({ queryKey: ['messenger', 'summaries'], queryFn: getMessengerSummaries })
  return data?.find((s) => s.accountId === account)?.sourceId ?? null
}

// `useFsTime`, the dates that may be wrong marked, with the reason `written` in a
// file's details. A local time (an archive's) is of another clock: nothing is
// said of it.
export function useFsDate(sourceId: number | null, written = false) {
  const time = useFsTime(sourceId)
  const zone = useFsTimeZone(sourceId)
  const clock = useClock()
  const rowId = useAppStore((s) => {
    const node = sourceId == null ? null : findNodeBySourceId(s.addedSources, sourceId)
    return node && nodeRowId(node)
  })
  type Args = [ts: string | null | undefined, basis?: TimeBasis | null]
  const at = (...[ts, basis]: Args) => (basis === 'local' ? null : ts)
  return {
    time,
    date: (...a: Args) => clock.date(rowId, at(...a), time(...a), zone, written),
    text: (...a: Args) => clock.text(rowId, at(...a), time(...a)),
  }
}
