import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import type { TFunction } from 'i18next'
import { useEffect, useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import {
  cancelJob,
  getTimelineBounds,
  getTimelineCounts,
  getTimelinePage,
  getTimelineState,
  onTimelineDone,
  onTimelineProgress,
  prepareTimelineFilter,
} from '../../../api/tauri'
import { useAppStore } from '../../../store/useAppStore'
import { useTimelineStore } from '../../../store/useTimelineStore'
import type { TimelinePage, TimelineQuery } from '../../../types/bindings'
import { nodeDisplayName, nodeRowId, type AddedSourceNode } from '../../../utils/addedSources'
import { OWN_WORDS, describedEvent, wordsSaying } from '../../../utils/artifactCells'
import { clampWindow, type TimeWindow } from '../../../utils/timeline'

// How long after the last key the text is searched.
const SEARCH_DELAY_MS = 400

// In the order of the catalogue (`catalog::Category`), which the panel keeps.
export const CATEGORIES = [
  'files',
  'system',
  'mail',
  'messaging',
  'calls',
  'web',
  'apps',
  'usb',
  'location',
  'other',
] as const

// Stable, whatever is shown: a colour is a category's, never a rank's.
export const categoryColor = (category: string) => `var(--tl-${category})`

// `prefetch.last_run` -> « Fichiers Prefetch — Dernière exécution ».
export function eventTypeLabel(type: string, t: TFunction): string {
  const own = t(`timeline.types.${type}`, '')
  if (own) return own
  const at = type.lastIndexOf('.')
  const [kind, column] = [type.slice(0, at), type.slice(at + 1)]
  return `${t(`windowsArtifacts.names.${kind}`, kind)} — ${t(`windowsArtifacts.columns.${column}`, column)}`
}

// `getTimelinePage`, this application's own words in the interface's language (what
// asks for it has the language in its key).
export async function eventPage(
  query: TimelineQuery,
  desc: boolean,
  offset: number,
  limit: number,
  t: TFunction,
): Promise<TimelinePage> {
  const page = await getTimelinePage(query, desc, offset, limit)
  return { ...page, rows: page.rows.map((r) => describedEvent(r, t)) }
}

// The case's sources, by id.
export function useSourceNames(): Map<number, string> {
  const addedSources = useAppStore((s) => s.addedSources)
  return useMemo(() => {
    const names = new Map<number, string>()
    const walk = (nodes: AddedSourceNode[]) => {
      for (const node of nodes) {
        const id = nodeRowId(node)
        if (id != null) names.set(id, nodeDisplayName(node))
        walk(node.children)
      }
    }
    walk(addedSources)
    return names
  }, [addedSources])
}

// The zone the axis and the dates are in; `null`: UTC.
export function useTimelineZone(): string | null {
  const chosen = useTimelineStore((s) => s.zone)
  const ofCase = useAppStore((s) => s.currentCase?.displayTimezone ?? null)
  return chosen === 'case' ? ofCase : chosen === 'UTC' ? null : chosen
}

export function useTimelineState(enabled: boolean) {
  return useQuery({
    queryKey: ['timeline', 'state'],
    queryFn: getTimelineState,
    enabled: useAppStore((s) => s.currentCase != null) && enabled,
    placeholderData: keepPreviousData,
  })
}

// What every question of the tab shares: the index's revision (an answer of
// another one is not kept), the period of the case, the window, the filters.
export function useTimeline(enabled: boolean) {
  const { data: state, error: stateError } = useTimelineState(enabled)
  const zone = useTimelineZone()
  const view = useTimelineStore()
  const revision = state?.revision ?? 0
  const ready = enabled && state?.prepared === true && revision > 0
  const matched = useMatched(revision)

  const every: TimelineQuery = useMemo(
    () => ({
      sourceIds: null,
      eventTypes: null,
      users: null,
      matched: null,
      zone,
      start: -1e12,
      end: 1e12,
    }),
    [zone],
  )
  const { data: found } = useQuery({
    queryKey: ['timeline', 'bounds', revision, zone],
    queryFn: () => getTimelineBounds(every),
    enabled: ready,
    placeholderData: keepPreviousData,
  })
  const bounds: TimeWindow | null = useMemo(
    () => (found ? { start: found[0], end: Math.max(found[1], found[0] + 10) } : null),
    [found],
  )
  const window = useMemo(
    () => (bounds ? (view.window ? clampWindow(view.window, bounds) : bounds) : null),
    [bounds, view.window],
  )
  const query: TimelineQuery | null = useMemo(
    () =>
      window && {
        sourceIds: view.sources && [...view.sources],
        eventTypes: view.types && [...view.types],
        users: view.users && [...view.users],
        matched: matched.name,
        zone,
        start: window.start,
        end: window.end,
      },
    [window, view.sources, view.types, view.users, matched.name, zone],
  )
  return { state, stateError, revision, zone, bounds, window, query, indexed: ready, ready: ready && matched.ready }
}

// What the filter on the text and the tags stands for: asked again when either
// or the index changes (`useTimelineFilter`).
function filterKey(s: { text: string; tags: number[]; marks: number }, revision: number): string | null {
  const text = s.text.trim()
  return text === '' && s.tags.length === 0 ? null : JSON.stringify([text, s.tags, s.tags.length > 0 ? s.marks : 0, revision])
}

function useMatched(revision: number) {
  const key = useTimelineStore((s) => filterKey(s, revision))
  const answer = useTimelineStore((s) => s.matched)
  const done = useTimelineStore((s) => s.jobs.search == null)
  if (key == null) return { name: null, ready: true }
  return { name: answer?.name ?? null, ready: answer?.key === key && done }
}

// Finds the rows the text and the tags leave. Used once, by the tab's view.
export function useTimelineFilter(enabled: boolean, revision: number, onError: (e: string) => void) {
  const key = useTimelineStore((s) => filterKey(s, revision))
  const { t } = useTranslation()
  useEffect(() => {
    if (!enabled || key == null) return
    let dropped = false
    let job: number | null = null
    const { text, tags } = useTimelineStore.getState()
    const timer = window.setTimeout(() => {
      prepareTimelineFilter(text.trim(), Object.keys(OWN_WORDS), wordsSaying(text, t), tags)
        .then(({ name, jobId }) => {
          if (dropped) {
            if (jobId != null) void cancelJob(jobId).catch(() => {})
            return
          }
          job = jobId
          const { set, setJob } = useTimelineStore.getState()
          if (jobId != null && !finished.has(jobId))
            setJob('search', { jobId, phase: 'search', done: 0, total: 0 })
          set({ matched: { key, name } })
        })
        .catch((e) => !dropped && onError(String(e)))
    }, SEARCH_DELAY_MS)
    return () => {
      dropped = true
      window.clearTimeout(timer)
      // Another text: what this one looks for is no longer wanted.
      if (job != null) {
        if (useTimelineStore.getState().jobs.search?.jobId === job)
          useTimelineStore.getState().setJob('search', null)
        void cancelJob(job).catch(() => {})
      }
    }
  }, [enabled, key, onError, t])
}

// Searches that ended before their id was known here.
const finished = new Set<number>()

// The figures of the panel: what each source and type has in the window, and
// every source and type of the case (what "all" is made of).
export function useTimelineCounts(tl: ReturnType<typeof useTimeline>) {
  const all = useQuery({
    queryKey: ['timeline', 'counts', tl.revision, tl.zone, 'all'],
    queryFn: () =>
      getTimelineCounts({ ...tl.query!, sourceIds: null, eventTypes: null, users: null, matched: null, start: -1e12, end: 1e12 }),
    enabled: tl.ready && tl.query != null,
    placeholderData: keepPreviousData,
  })
  const shown = tl.query && { ...tl.query, sourceIds: null, eventTypes: null, users: null }
  const now = useQuery({
    queryKey: ['timeline', 'counts', tl.revision, shown],
    queryFn: () => getTimelineCounts(shown!),
    enabled: tl.ready && shown != null,
    placeholderData: keepPreviousData,
  })
  return { all: all.data ?? [], now: now.data ?? null }
}

// The build and the search running, wherever they were started from; every
// answer is asked again once the index changed.
export function useTimelineEvents(onError: (message: string) => void) {
  const queryClient = useQueryClient()
  const casePath = useAppStore((s) => s.currentCase?.path ?? null)
  useEffect(() => {
    useTimelineStore.getState().reset()
    queryClient.removeQueries({ queryKey: ['timeline'] })
  }, [casePath, queryClient])
  // A tag put, removed or deleted anywhere (`reloadTags`). A deleted one stays in
  // the filter, which then finds nothing: taken out, it would show everything.
  const allTags = useAppStore((s) => s.allTags)
  useEffect(() => {
    const { marks, set } = useTimelineStore.getState()
    set({ marks: marks + 1 })
    void queryClient.invalidateQueries({ queryKey: ['timeline', 'page'] })
  }, [allTags, queryClient])
  useEffect(() => {
    const progress = onTimelineProgress((p) => {
      const { jobs, setJob } = useTimelineStore.getState()
      if (p.phase === 'build' || jobs.search?.jobId === p.jobId) setJob(p.phase, p)
    })
    const end = onTimelineDone((p) => {
      const { jobs, setJob } = useTimelineStore.getState()
      if (p.phase === 'search') finished.add(p.jobId)
      if (p.phase === 'build' || jobs[p.phase]?.jobId === p.jobId) setJob(p.phase, null)
      if (p.phase === 'build') void queryClient.invalidateQueries({ queryKey: ['timeline'] })
      // Stopped by hand: the filter goes with it.
      if (p.phase === 'search' && p.cancelled && jobs.search?.jobId === p.jobId)
        useTimelineStore.getState().set({ text: '', tags: [], matched: null })
      if (p.error) onError(p.error)
    })
    return () => {
      void progress.then((f) => f())
      void end.then((f) => f())
    }
  }, [queryClient, onError])
}
