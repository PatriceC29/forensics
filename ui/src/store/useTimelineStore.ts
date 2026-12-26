import { create } from 'zustand'
import type { TimelineEventKey, TimelineOdd, TimelineRow, TimelineSavedView } from '../types/bindings'
import { sameConfig, type TimeWindow } from '../utils/timeline'

// What the Timeline tab shows, apart from the case's own data: kept while other
// tabs are looked at, forgotten with the case (`reset`).
interface TimelineView {
  // `null`: the whole period of the case.
  window: TimeWindow | null
  selection: TimeWindow | null
  // `auto`, or one of the units of `zones::UNITS`.
  unit: string
  // An IANA zone, `UTC`, or `case`: the case's own.
  zone: string
  // `null`: all of them; empty: none.
  sources: ReadonlySet<number> | null
  types: ReadonlySet<string> | null
  users: ReadonlySet<string> | null
  mode: 'total' | 'stacked' | 'lanes'
  laneBy: 'category' | 'source'
  chartHidden: boolean
  // An event to go to once the list has it.
  focus: TimelineEventKey | null
  text: string
  tags: number[]
  desc: boolean
  // Counts the changes of tags in the case.
  marks: number
  // The last answer to a filter on the text and tags, and what it was asked.
  matched: { key: string; name: string } | null
  // The dates listed apart, in place of the events: of a reason, or all.
  odd: TimelineOdd | 'all' | null
  // The saved chronology shown, as it was saved.
  saved: TimelineSavedView | null
}

const EMPTY: TimelineView = {
  window: null,
  selection: null,
  unit: 'auto',
  zone: 'case',
  sources: null,
  types: null,
  users: null,
  mode: 'total',
  laneBy: 'category',
  chartHidden: false,
  focus: null,
  text: '',
  tags: [],
  desc: false,
  marks: 0,
  matched: null,
  odd: null,
  saved: null,
}

// What a saved chronology's dialogs ask.
export type TimelineAsk =
  // A name: for a new one, or (`view`) another one for it.
  | { kind: 'name'; view: TimelineSavedView | null }
  | { kind: 'delete'; view: TimelineSavedView }
  // The one shown was changed: keep that before `go`?
  | { kind: 'unsaved'; view: TimelineSavedView; go: () => void }

export interface TimelineJob {
  jobId: number
  phase: 'build' | 'search'
  done: number
  total: number
}

// What « Afficher dans la Timeline » was asked on.
export interface TimelineTarget {
  family: TimelineRow['family']
  ids: number[]
  name: string
  sourceIds: number[]
}

interface TimelineStore extends TimelineView {
  // The dialog asking around which of its dates, and how far.
  target: TimelineTarget | null
  setTarget: (target: TimelineTarget | null) => void
  ask: TimelineAsk | null
  setAsk: (ask: TimelineAsk | null) => void
  // Does it at once, or asks first when it would lose changes to a saved one.
  replace: (go: () => void) => void
  // Goes up when the tab is to be shown, from another one.
  asked: number
  // Shows the tab, on these.
  show: (view: Partial<TimelineView>) => void
  // The build and the text search running.
  jobs: Partial<Record<TimelineJob['phase'], TimelineJob>>
  set: (view: Partial<TimelineView>) => void
  setJob: (phase: TimelineJob['phase'], job: TimelineJob | null) => void
  // Everything shown again, the display's own settings kept.
  showAll: () => void
  reset: () => void
}

export const useTimelineStore = create<TimelineStore>((set, get) => ({
  ...EMPTY,
  jobs: {},
  target: null,
  setTarget: (target) => set({ target }),
  ask: null,
  setAsk: (ask) => set({ ask }),
  replace: (go) => {
    const s = get()
    if (isModified(s) && s.saved) set({ ask: { kind: 'unsaved', view: s.saved, go } })
    else go()
  },
  asked: 0,
  show: (view) => set((s) => ({ odd: null, ...view, target: null, asked: s.asked + 1 })),
  set: (view) => set(view),
  setJob: (phase, job) => set((s) => ({ jobs: { ...s.jobs, [phase]: job ?? undefined } })),
  showAll: () =>
    set({
      window: null,
      selection: null,
      sources: null,
      types: null,
      users: null,
      text: '',
      tags: [],
      odd: null,
      saved: null,
    }),
  reset: () => set({ ...EMPTY, jobs: {}, target: null, ask: null }),
}))

export const isModified = (s: TimelineView): boolean => s.saved != null && !sameConfig(s, s.saved.config)
