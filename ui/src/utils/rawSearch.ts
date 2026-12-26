import type { RawSearch } from '../types/bindings'

// What a raw search is called: the text quoted, or the bytes.
export function rawSearchLabel(s: Pick<RawSearch, 'kind' | 'query'>): string {
  return s.kind === 'hex' ? s.query.toUpperCase() : `« ${s.query} »`
}

// The searches grouped by what they look for (same kind and same text, case
// aside), in the order their first one appears: the list is the latest
// first, so a group stands where its newest search is.
export function groupRawSearches(list: RawSearch[]): RawSearch[][] {
  const groups = new Map<string, RawSearch[]>()
  for (const s of list) {
    const key = `${s.kind}:${s.query.toLowerCase()}`
    const group = groups.get(key)
    if (group) group.push(s)
    else groups.set(key, [s])
  }
  return [...groups.values()]
}
