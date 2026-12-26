// The file browser's columns: which exist, how wide by default, how each
// sorts and filters. Pure: the browser supplies each cell's value
// (`CellValue`, what's shown), this module only compares and matches.

export type ColumnId =
  | 'name'
  | 'path'
  | 'size'
  | 'created'
  | 'modified'
  | 'accessed'
  | 'attributes'
  | 'type'
  | 'category'
  | 'status'
  | 'hash1'
  | 'hash2'
  | 'hashCategory'
  | 'hashSet'
  | 'tags'
  | 'notes'

// The kind of filter a column offers. `tree` is a `set` filter whose values
// are grouped (file types under their category).
export type FilterKind = 'text' | 'size' | 'number' | 'date' | 'set' | 'tree' | 'notes'

// How a text filter compares: contained in the value (the default), at its
// start, or the whole value. `*` / `?` wildcards work in each.
export type TextMode = 'contains' | 'starts' | 'exact'

// With several terms (one per line): any of them (OR, the default) or all.
export type TextCombine = 'any' | 'all'

export interface ColumnDef {
  id: ColumnId
  filter: FilterKind
  defaultWidth: number
}

// In display order. Hash 2 is left out by the browser when unset.
export const COLUMNS: ColumnDef[] = [
  { id: 'name', filter: 'text', defaultWidth: 280 },
  // The entry's folder: the recursive view only.
  { id: 'path', filter: 'text', defaultWidth: 260 },
  { id: 'size', filter: 'size', defaultWidth: 90 },
  { id: 'created', filter: 'date', defaultWidth: 175 },
  { id: 'modified', filter: 'date', defaultWidth: 175 },
  { id: 'accessed', filter: 'date', defaultWidth: 175 },
  { id: 'attributes', filter: 'set', defaultWidth: 140 },
  { id: 'type', filter: 'tree', defaultWidth: 170 },
  { id: 'category', filter: 'set', defaultWidth: 120 },
  { id: 'status', filter: 'set', defaultWidth: 120 },
  { id: 'hash1', filter: 'text', defaultWidth: 290 },
  { id: 'hash2', filter: 'text', defaultWidth: 290 },
  { id: 'hashCategory', filter: 'set', defaultWidth: 130 },
  { id: 'hashSet', filter: 'set', defaultWidth: 160 },
  { id: 'tags', filter: 'set', defaultWidth: 110 },
  { id: 'notes', filter: 'notes', defaultWidth: 70 },
]

// A cell's value for sorting and filtering: text, a number (size, notes),
// a list (several values: hash sets, tags), or nothing (empty cell).
export type CellValue = string | number | string[] | null

// `not` inverts the filter: what it would keep is hidden and the rest
// shown (X-Ways' "NOT").
export type ColumnFilter = (
  | { kind: 'text'; text: string; mode?: TextMode; combine?: TextCombine }
  // A plain number (an event id, a count); `null` = no bound, min = max
  // is "equal to".
  | { kind: 'number'; min: number | null; max: number | null }
  // Bytes; `null` = no bound.
  | { kind: 'size'; min: number | null; max: number | null }
  // `YYYY-MM-DD` or `YYYY-MM-DD HH:MM`; empty = no bound.
  | { kind: 'date'; from: string; to: string }
  // Values hidden (`''` stands for an empty cell) -- an exclusion, so a
  // value first met in another folder still shows. With `included`, the
  // opposite: only those values show (what "uncheck all, then check one"
  // asks for: a value first met in the recursive view must not show).
  | { kind: 'set'; excluded: string[]; included?: string[] }
  | { kind: 'notes'; has: boolean }
) & { not?: boolean }

// Whether a filter actually restricts anything.
export function isActive(f: ColumnFilter): boolean {
  switch (f.kind) {
    case 'text':
      return f.text.trim() !== ''
    case 'size':
    case 'number':
      return f.min != null || f.max != null
    case 'date':
      return f.from !== '' || f.to !== ''
    case 'set':
      return f.included !== undefined || f.excluded.length > 0
    case 'notes':
      return true
  }
}

// `text` matching `pattern`, case-insensitive: one term per line, any of them
// (all, with `all`) having to match. A term is a regular expression when it
// starts with `re:`; otherwise with `*` / `?` wildcards the whole text must
// match, without, the term only has to be contained.
export function textMatches(
  pattern: string,
  text: string,
  mode: TextMode = 'contains',
  combine: TextCombine = 'any',
): boolean {
  const { tests, all } = compileTerms(pattern, mode, combine)
  if (tests.length === 0) return true
  const t = text.toLowerCase()
  return all ? tests.every((f) => f(t, text)) : tests.some((f) => f(t, text))
}

type TermTest = (lower: string, original: string) => boolean

// The last pattern compiled: a table filters thousands of rows with one.
let lastTerms: { key: string; tests: TermTest[]; all: boolean } | null = null

function compileTerms(pattern: string, mode: TextMode, combine: TextCombine) {
  const key = `${combine}\0${mode}\0${pattern}`
  if (lastTerms?.key === key) return lastTerms
  const tests = pattern
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== '')
    .map((line): TermTest => {
      if (line.startsWith('re:')) {
        try {
          const re = new RegExp(line.slice(3).trim(), 'i')
          return (_l, original) => re.test(original)
        } catch {
          return () => false // an expression that does not compile matches nothing
        }
      }
      const p = line.toLowerCase()
      if (!/[*?]/.test(p) && mode === 'contains') return (lower) => lower.includes(p)
      const body = p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')
      const re = new RegExp(mode === 'starts' ? `^${body}` : `^${body}$`)
      return (lower) => re.test(lower)
    })
  lastTerms = { key, tests, all: combine === 'all' }
  return lastTerms
}

// The bound of a date filter as comparable text: `YYYY-MM-DD HH:MM:SS`,
// the start (`from`) or the end (`to`) of what was typed.
function dateBound(value: string, end: boolean): string {
  const v = value.trim().replace('T', ' ')
  if (v.length === 10) return v + (end ? ' 23:59:59' : ' 00:00:00')
  if (v.length === 16) return v + (end ? ':59' : ':00')
  return v
}

// Whether `value` passes `filter`. A date value is the shown date
// (`YYYY-MM-DD HH:MM:SS...`), compared as text -- the same form as typed.
export function matches(filter: ColumnFilter, value: CellValue): boolean {
  return matchesPlain(filter, value) !== (filter.not === true)
}

function matchesPlain(filter: ColumnFilter, value: CellValue): boolean {
  switch (filter.kind) {
    case 'text':
      return textMatches(
        filter.text,
        Array.isArray(value) ? value.join(' ') : String(value ?? ''),
        filter.mode,
        filter.combine,
      )
    case 'size':
    case 'number': {
      if (typeof value !== 'number') return filter.min == null && filter.max == null
      return (
        (filter.min == null || value >= filter.min) && (filter.max == null || value <= filter.max)
      )
    }
    case 'date': {
      if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}/.test(value)) {
        return filter.from === '' && filter.to === ''
      }
      const shown = value.slice(0, 19)
      return (
        (filter.from === '' || shown >= dateBound(filter.from, false)) &&
        (filter.to === '' || shown <= dateBound(filter.to, true))
      )
    }
    case 'set': {
      const values = Array.isArray(value) ? value : value == null || value === '' ? [] : [String(value)]
      const kept = filter.included
      if (kept) return values.length === 0 ? kept.includes('') : values.some((v) => kept.includes(v))
      if (values.length === 0) return !filter.excluded.includes('')
      // Excluding a value hides every row that has it, alongside others or not:
      // an OR among the excluded values.
      return !values.some((v) => filter.excluded.includes(v))
    }
    case 'notes':
      return filter.has ? typeof value === 'number' && value > 0 : !(typeof value === 'number' && value > 0)
  }
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })

// Orders two cell values, ascending or `desc`ending; an empty cell always
// sorts last either way.
export function compareValues(a: CellValue, b: CellValue, desc = false): number {
  const empty = (v: CellValue) => v == null || v === '' || (Array.isArray(v) && v.length === 0)
  if (empty(a) || empty(b)) return empty(a) === empty(b) ? 0 : empty(a) ? 1 : -1
  const text = (v: CellValue) => (Array.isArray(v) ? v.join(' ; ') : String(v))
  const c =
    typeof a === 'number' && typeof b === 'number' ? a - b : collator.compare(text(a), text(b))
  return desc ? -c : c
}

// The distinct values of a set column over `values` (each cell's), for the
// filter's checkboxes; `''` (empty) first when present.
export function distinctValues(values: CellValue[]): string[] {
  const seen = new Set<string>()
  let empty = false
  for (const v of values) {
    const list = Array.isArray(v) ? v : v == null || v === '' ? [] : [String(v)]
    if (list.length === 0) empty = true
    for (const x of list) seen.add(x)
  }
  const sorted = [...seen].sort((a, b) => collator.compare(a, b))
  return empty ? ['', ...sorted] : sorted
}
