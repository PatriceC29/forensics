import type { TFunction } from 'i18next'
import type { TimelineRow, WindowsArtifactColumn } from '../types/bindings'
import { spanText } from './clock.ts'

// A cell's text: a list joined, a date marked with its basis (an artefact's
// dates are naive strings: UTC unless the column says the machine's local
// time -- nothing honest to convert a local one to).
export function cellText(col: WindowsArtifactColumn, value: unknown): string {
  if (value == null) return ''
  if (Array.isArray(value)) return value.join(' ; ')
  const text = String(value)
  if (col.kind === 'date' && text !== '') return `${text} ${col.local ? 'LT' : 'UTC'}`
  return text
}

// The artefacts one of whose columns holds words of this application (the title
// repeats them): stored in English, shown in the interface's language. Never the
// words of the evidence.
export const OWN_WORDS: Record<string, string> = {
  'ios.unlocks': 'state',
  'ios.lock_events': 'event',
  'ios.charge_periods': 'power_supply',
  'android.battery_levels': 'power_supply',
  'android.charge_periods': 'power_supply',
  'ios.knowledgec': 'state',
  'macos.knowledgec': 'state',
  'ios.clock_changes': 'event',
  'macos.clock_changes': 'event',
  'android.clock_changes': 'event',
}

const vocabularies = new WeakMap<TFunction, Record<string, string>>()
function vocabulary(t: TFunction): Record<string, string> {
  let words = vocabularies.get(t)
  if (!words) {
    words = t('windowsArtifacts.values', { returnObjects: true }) as Record<string, string>
    vocabularies.set(t, words)
  }
  return words
}

export const ownWord = (word: string, t: TFunction) =>
  Object.hasOwn(vocabulary(t), word) ? vocabulary(t)[word] : word

// By how much a clock moved: « +5 j 21 h 24 min 32 s ».
const signedSpan = (seconds: number, t: TFunction) =>
  `${seconds < 0 ? '−' : '+'}${spanText(seconds, t('clock.day'))}`

// `cellText`, this application's own words and durations in the interface's language.
export function artifactText(kind: string, col: WindowsArtifactColumn, value: unknown, t: TFunction): string {
  if ((OWN_WORDS[kind] === col.id || col.id === 'dated_by' || col.id === 'how_set') && typeof value === 'string')
    return ownWord(value, t)
  if (/^clock_(shift|correction|moved)$/.test(col.id) && typeof value === 'number') return signedSpan(value, t)
  return cellText(col, value)
}

// The date a column holds, when the device's clock gave it (`useClock`): in UTC, a local
// time has no instant; and not a message received, which has its sender's.
export function deviceDate(data: Record<string, unknown>, col: WindowsArtifactColumn): string | null {
  if (col.kind !== 'date' || col.local || data[col.id] == null) return null
  if (data.direction === 'received' && (col.id === 'timestamp' || col.id === 'mail_time')) return null
  return String(data[col.id])
}

// The title of an artefact's row: KnowledgeC's is the evidence's own.
export function artifactTitle(kind: string, title: string, t: TFunction): string {
  return OWN_WORDS[kind] && !kind.endsWith('.knowledgec') ? ownWord(title, t) : title
}

// The own words `text` is found in as they are shown, for the case to look for.
export function wordsSaying(text: string, t: TFunction): string[] {
  const fold = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
  const wanted = fold(text.trim())
  if (wanted === '') return []
  return Object.entries(vocabulary(t))
    .filter(([, shown]) => fold(shown).includes(wanted))
    .map(([word]) => word)
}

// An event of the Timeline, its words as the interface says them: a state that
// begins, ends or is noted, a clock moved by so much.
export function describedEvent(row: TimelineRow, t: TFunction): TimelineRow {
  const dot = row.key.eventType.lastIndexOf('.')
  const kind = row.key.eventType.slice(0, dot)
  if (row.family !== 'artifact' || !OWN_WORDS[kind]) return row
  const title = artifactTitle(kind, row.title, t)
  // The levels a charge went from and to are nobody's words.
  if (row.detail == null || kind.endsWith('.charge_periods')) return { ...row, title }
  if (kind.endsWith('.clock_changes')) return { ...row, title, detail: signedSpan(Number(row.detail), t) }
  const state = ownWord(row.detail, t)
  const column = row.key.eventType.slice(dot + 1)
  const detail =
    column === 'end' ? t('clock.stateEnds', { state }) : column === 'recorded' ? t('clock.stateNoted', { state }) : state
  return { ...row, title, detail }
}
