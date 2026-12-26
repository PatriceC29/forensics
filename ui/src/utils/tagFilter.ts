import type { Tag } from '../types/bindings'
import { isActive, type ColumnFilter } from './fsColumns.ts'

// The "Étiquettes" column of a table of derived rows (Windows artefacts, mail,
// search results) filters like any value list: the tags unticked are hidden.
// The case takes tags as the ones to keep (a row carrying any of them), so
// the column's filter is split off the others before the query is built.
export const TAGS_COLUMN = 'tags'

export function tagFilterOptions(allTags: Tag[]): { value: string; label: string }[] {
  return allTags.map((tag) => ({ value: String(tag.id), label: tag.name }))
}

// The ids of the tags to keep; none = no filter. Every tag unticked keeps
// nothing: `-1` is no tag's id (an empty list would mean "no filter").
export function tagIdsOfFilter(filter: ColumnFilter | undefined, allTags: Tag[]): number[] {
  if (filter == null || filter.kind !== 'set' || !isActive(filter)) return []
  const shown = (tag: Tag) =>
    filter.included ? filter.included.includes(String(tag.id)) : !filter.excluded.includes(String(tag.id))
  const kept = allTags.filter(shown).map((tag) => tag.id)
  return kept.length > 0 ? kept : [-1]
}

// The query's two halves: the other columns' filters, and the tags to keep.
export function splitTagFilter(filters: Record<string, ColumnFilter | undefined>, allTags: Tag[]) {
  const columns = Object.entries(filters)
    .filter((e): e is [string, ColumnFilter] => e[0] !== TAGS_COLUMN && e[1] != null && isActive(e[1]))
    .map(([column, f]) => ({ column, ...f }))
  return { columns, tags: tagIdsOfFilter(filters[TAGS_COLUMN], allTags) }
}
