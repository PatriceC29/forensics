// "Exporter la liste…" of the file browser and of the artefact tables: a table of text
// cells written as TSV, CSV, HTML, XML or JSON. Pure -- the table supplies each cell already in
// the notation the examiner chose; this escapes, indents, splits and cuts the text
// into a start, chunks of rows and an end, so that a list of millions of rows is
// written a chunk at a time and never held whole.

export const EXPORT_FORMATS = ['tsv', 'csv', 'html', 'xml', 'json'] as const
export type ExportFormat = (typeof EXPORT_FORMATS)[number]

// What does not change over a list: the columns and the title.
export interface ExportLayout {
  // Shown in the first line / the HTML header (translated).
  headers: string[]
  // The XML element of each column (stable, never translated).
  ids: string[]
  // Which column holds the name, to indent (-1: none).
  nameColumn: number
  title: string
  // What the list was made with (its period, its filters...): inside a JSON file,
  // beside the others (`<file>.manifest.json`).
  manifest?: Record<string, unknown>
}

// A run of rows, already in text.
export interface ExportChunk {
  rows: string[][]
  // Depth of each row (children below their parent, sorted by path); 0 for none.
  depths: number[]
}

export interface ExportTable extends ExportLayout, ExportChunk {}

// Where the rows come from: all in memory (the file browser's selection) or asked of
// the case a page at a time (an artefact table's rows).
export interface ExportRows {
  count: number
  read(offset: number, limit: number): Promise<ExportChunk>
  // Every row at once, when they are held (the browser's selection): no wait.
  all?(): ExportChunk
}

// What a spreadsheet opens as UTF-8.
const BOM = '﻿'

// A name read from evidence may hold a lone surrogate (not valid UTF-16): it goes to
// a file as U+FFFD, never as a broken string.
export function wellFormed(s: string): string {
  // Nearly every cell has no surrogate at all: nothing to rebuild.
  if (!/[\uD800-\uDFFF]/.test(s)) return s
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1)
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += s[i] + s[i + 1]
        i++
      } else out += '\uFFFD'
    } else if (c >= 0xdc00 && c <= 0xdfff) out += '\uFFFD'
    else out += s[i]
  }
  return out
}

// A cell a spreadsheet would run as a formula is given an apostrophe: a name read from
// evidence is never a command (JSON keeps it as it is).
function inert(s: string): string {
  const formula = /^[=+\-@\t\r]/.test(s) && !/^[+-]?\d+([.,]\d+)?$/.test(s)
  return (formula ? "'" : '') + wellFormed(s)
}

const quoted = (s: string) => '"' + s.replace(/"/g, '""') + '"'

// Always quoted.
const csvCell = (s: string) => quoted(inert(s))

// Quoted only where a spreadsheet needs it: a text of several lines, or with a tab, stays
// whole in its cell; everything else is bare text.
function tsvCell(s: string, indent = ''): string {
  const cell = indent + inert(s)
  return /[\t\r\n]|^"/.test(cell) ? quoted(cell) : cell
}

function htmlEscape(s: string): string {
  return wellFormed(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

// XML 1.0 refuses most control characters: dropped.
const xmlForbidden = (c: number) =>
  (c < 0x20 && c !== 9 && c !== 10 && c !== 13) || c === 0xfffe || c === 0xffff

function xmlEscape(s: string): string {
  const escaped = htmlEscape(s)
  // Nearly every cell has none: scanned, rebuilt only when one is found.
  let i = 0
  while (i < escaped.length && !xmlForbidden(escaped.charCodeAt(i))) i++
  if (i === escaped.length) return escaped
  let out = escaped.slice(0, i)
  for (; i < escaped.length; i++) {
    if (!xmlForbidden(escaped.charCodeAt(i))) out += escaped[i]
  }
  return out
}

const INDENT = '    '

// The table's look. **Inline for the clipboard** -- what a page keeps when it is pasted
// into a mail or a document (a `<style>` is not), as for a table copied from a web
// page --, **a style sheet for a file**: repeated in every cell it tripled a long list.
const CELL_STYLE = 'border:1px solid #bbb;padding:2px 6px;text-align:left;vertical-align:top'
const FILE_STYLE =
  'body{font:13px sans-serif}table{border-collapse:collapse}' +
  `td,th{${CELL_STYLE}}th{background:#eee}`

function htmlTableStart(t: ExportLayout, header: boolean, inline: boolean): string {
  const th = inline ? `<th style="${CELL_STYLE};background:#eee">` : '<th>'
  const head = header
    ? `<thead><tr>${t.headers.map((h) => th + htmlEscape(h) + '</th>').join('')}</tr></thead>\n`
    : ''
  return `<table${inline ? ' style="border-collapse:collapse"' : ''}>\n${head}<tbody>\n`
}

function htmlRows(t: ExportLayout, c: ExportChunk, inline: boolean): string {
  return c.rows
    .map((row, r) => {
      const cells = row.map((value, i) => {
        const pad = i === t.nameColumn && c.depths[r] > 0 ? `padding-left:${c.depths[r] * 1.5}em` : ''
        const style = inline ? CELL_STYLE + (pad ? ';' + pad : '') : pad
        return `<td${style ? ` style="${style}"` : ''}>${htmlEscape(value)}</td>`
      })
      return `<tr>${cells.join('')}</tr>\n`
    })
    .join('')
}

const HTML_TABLE_END = '</tbody></table>'

// The start of a file: a byte order mark and the header line (TSV), the page up to
// the table's body (HTML), the root element (XML).
export function exportStart(format: ExportFormat, t: ExportLayout, header: boolean): string {
  if (format === 'tsv') return BOM + (header ? t.headers.map((h) => tsvCell(h)).join('\t') + '\r\n' : '')
  if (format === 'csv') return BOM + (header ? t.headers.map(csvCell).join(',') + '\r\n' : '')
  if (format === 'json') {
    const columns = Object.fromEntries(t.ids.map((id, i) => [id, t.headers[i]]))
    const top = { title: t.title, ...(t.manifest && { manifest: t.manifest }), columns }
    return JSON.stringify(top, null, 1).slice(0, -2) + ',\n "rows": ['
  }
  if (format === 'html') {
    return (
      '<!DOCTYPE html>\n<html><head><meta charset="utf-8"><title>' +
      htmlEscape(t.title) +
      `</title>\n<style>${FILE_STYLE}</style></head>\n<body>\n` +
      htmlTableStart(t, header, false)
    )
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n<list title="${xmlEscape(t.title)}">\n`
}

// A run of rows; `first`: the first of its file.
export function exportRows(format: ExportFormat, t: ExportLayout, c: ExportChunk, first = true): string {
  if (format === 'csv') return c.rows.map((row) => row.map(csvCell).join(',') + '\r\n').join('')
  if (format === 'json') {
    return c.rows
      .map((row, r) => {
        const item = Object.fromEntries(row.map((cell, i) => [t.ids[i], cell]))
        return (first && r === 0 ? '\n' : ',\n') + JSON.stringify(item)
      })
      .join('')
  }
  if (format === 'tsv') {
    return c.rows
      .map(
        (row, r) =>
          row
            .map((cell, i) => tsvCell(cell, i === t.nameColumn ? INDENT.repeat(c.depths[r]) : ''))
            .join('\t') + '\r\n',
      )
      .join('')
  }
  if (format === 'html') return htmlRows(t, c, false)
  return c.rows
    .map((row, r) => {
      const fields = row.map((cell, i) => `<${t.ids[i]}>${xmlEscape(cell)}</${t.ids[i]}>`).join('')
      return `  <item${c.depths[r] > 0 ? ` depth="${c.depths[r]}"` : ''}>${fields}</item>\n`
    })
    .join('')
}

export function exportEnd(format: ExportFormat): string {
  if (format === 'tsv' || format === 'csv') return ''
  // Not there: the file was cut short.
  if (format === 'json') return '\n],\n "complete": true\n}\n'
  if (format === 'html') return HTML_TABLE_END + '\n</body></html>\n'
  return '</list>\n'
}

// The file contents of a table held whole: one text, or one per `splitRows` rows (0:
// never split; the header line comes again in each part).
export function renderExport(
  format: ExportFormat,
  t: ExportTable,
  options: { header: boolean; splitRows: number },
): string[] {
  const size = options.splitRows > 0 ? options.splitRows : Math.max(t.rows.length, 1)
  const parts: string[] = []
  for (let at = 0; at < Math.max(t.rows.length, 1); at += size) {
    const chunk = { rows: t.rows.slice(at, at + size), depths: t.depths.slice(at, at + size) }
    parts.push(
      exportStart(format, t, options.header) + exportRows(format, t, chunk) + exportEnd(format),
    )
  }
  return parts
}

// What the clipboard gets: the text (a tab-delimited table for a HTML export too, as a
// table copied from a web page gives), and for HTML the rendered table itself --
// pasted as a table, not as its code.
export function clipboardContent(
  format: ExportFormat,
  t: ExportTable,
  header: boolean,
): { text: string; html: string | null } {
  const noBom = (s: string) => s.replace(/^﻿/, '')
  const text =
    format === 'xml' || format === 'json' || format === 'csv'
      ? noBom(exportStart(format, t, header) + exportRows(format, t, t) + exportEnd(format))
      : noBom(exportStart('tsv', t, header) + exportRows('tsv', t, t))
  return {
    text,
    html:
      format === 'html'
        ? htmlTableStart(t, header, true) + htmlRows(t, t, true) + HTML_TABLE_END
        : null,
  }
}

// Copies through the `copy` event, as a table selected in a page and copied by hand: a
// hidden field is selected so that the copy happens, and the event is given the HTML
// and the text itself. Needs no permission of the clipboard API, only the click's turn.
function copyThroughEvent(c: { text: string; html: string | null }): boolean {
  const before = document.activeElement as HTMLElement | null
  const holder = document.createElement('textarea')
  holder.value = ' '
  holder.setAttribute('aria-hidden', 'true')
  holder.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0'
  document.body.appendChild(holder)
  holder.focus()
  holder.select()
  let given = false
  const onCopy = (e: ClipboardEvent) => {
    if (!e.clipboardData) return
    e.clipboardData.setData('text/plain', c.text)
    if (c.html !== null) e.clipboardData.setData('text/html', c.html)
    e.preventDefault()
    given = true
  }
  document.addEventListener('copy', onCopy, { once: true })
  let ok = false
  try {
    ok = document.execCommand('copy')
  } catch {
    // Refused: the clipboard API below.
  }
  document.removeEventListener('copy', onCopy)
  holder.remove()
  before?.focus()
  return ok && given
}

// Puts a list in the clipboard: the rendered table and its text together when there is
// HTML. **Called in the turn of the click, with the content already built** (a web
// view lets a page write the clipboard only then; the window prepares the content
// beforehand). The way a copy by hand goes first (the `copy` event), then the
// clipboard API; "text" says that only the text could be put there.
export async function writeClipboard(
  c: { text: string; html: string | null },
  // The application's own, native write (`copy_list_to_clipboard`): tried first --
  // the web view's clipboard refused or dropped the rendered table.
  native?: (text: string, html: string | null) => Promise<void>,
): Promise<'rich' | 'text'> {
  if (native) {
    try {
      await native(c.text, c.html)
      return c.html === null ? 'text' : 'rich'
    } catch {
      // The web view's own ways below.
    }
  }
  if (copyThroughEvent(c)) return c.html === null ? 'text' : 'rich'
  if (c.html !== null && typeof ClipboardItem !== 'undefined') {
    try {
      await navigator.clipboard.write([
        new ClipboardItem({
          'text/html': new Blob([c.html], { type: 'text/html' }),
          'text/plain': new Blob([c.text], { type: 'text/plain' }),
        }),
      ])
      return 'rich'
    } catch {
      // The text below.
    }
  }
  await navigator.clipboard.writeText(c.text)
  return 'text'
}

// An ISO 8601 date from a naive "YYYY-MM-DD HH:MM:SS": UTC says `Z`, a writer's
// local time stays without a zone (it has none to give) -- never a guessed one.
export function isoDate(ts: string | null | undefined, basis: 'utc' | 'local' | null | undefined): string {
  if (!ts) return ''
  const iso = ts.replace(' ', 'T')
  return basis === 'utc' && !iso.endsWith('Z') ? iso + 'Z' : iso
}

// Every column the file browser's list can hold: the browser's own, and some that
// exist only here (an export has no icon: `description` says what the item is and its
// state).
export const EXPORT_COLUMN_IDS = [
  'name',
  'originalName',
  'fullPath',
  'path',
  'description',
  'size',
  'physicalSize',
  'created',
  'modified',
  'accessed',
  'attributes',
  'type',
  'category',
  'status',
  'hash1',
  'hash2',
  'hashCategory',
  'hashSet',
  'tags',
  'notes',
  'address',
] as const
export type ExportColumnId = (typeof EXPORT_COLUMN_IDS)[number]

export interface ExportSettings {
  format: ExportFormat
  // Column ids, in the list's order.
  columns: string[]
  // Dates as the table shows them (with their basis), or ISO 8601.
  dates: 'shown' | 'iso'
  // Sizes as the table shows them, or in bytes (what a spreadsheet sums).
  sizes: 'shown' | 'bytes'
  header: boolean
  indent: boolean
  // Rows per file; 0: one file.
  splitRows: number
}

// The name a column common to every artefact (`row.source`) was remembered under before
// its prefix: `source`, unless the artefact has a column of its own of that name.
export function formerColumnId(id: string, available: readonly string[]): string {
  const former = id.startsWith('row.') ? id.slice(4) : id
  return available.includes(former) ? id : former
}

// The export's own settings, remembered for this viewer under `key` (a display
// preference: localStorage, the defaults when unavailable). Columns no longer
// available are dropped, the order is the list's own.
export function loadExportSettings(
  key: string,
  available: readonly string[],
  defaults: readonly string[],
): ExportSettings {
  let saved: Partial<ExportSettings> = {}
  try {
    saved = JSON.parse(localStorage.getItem(key) ?? '{}') as Partial<ExportSettings>
  } catch {
    // The defaults.
  }
  const wanted = Array.isArray(saved.columns) ? saved.columns : defaults
  return {
    format: EXPORT_FORMATS.find((f) => f === saved.format) ?? 'tsv',
    columns: available.filter((c) => wanted.includes(c) || wanted.includes(formerColumnId(c, available))),
    dates: saved.dates === 'iso' ? 'iso' : 'shown',
    sizes: saved.sizes === 'bytes' ? 'bytes' : 'shown',
    header: saved.header !== false,
    indent: saved.indent !== false,
    splitRows:
      typeof saved.splitRows === 'number' && saved.splitRows >= 0
        ? Math.floor(saved.splitRows)
        : 0,
  }
}

export function saveExportSettings(key: string, s: ExportSettings) {
  try {
    localStorage.setItem(key, JSON.stringify(s))
  } catch {
    // Not kept: the defaults next time.
  }
}

export function buildLayout(args: {
  columns: readonly string[]
  label: (id: string) => string
  title: string
  // The column whose cells are indented by depth (the name, by default).
  indentColumn?: string
  manifest?: Record<string, unknown>
}): ExportLayout {
  return {
    manifest: args.manifest,
    headers: args.columns.map(args.label),
    ids: [...args.columns],
    nameColumn: args.columns.indexOf(args.indentColumn ?? 'name'),
    title: args.title,
  }
}

// Rows held in memory, as a source of rows.
export function memoryRows<T>(
  entries: T[],
  cell: (entry: T, columnIndex: number) => string,
  columns: number,
  depth: (entry: T) => number,
): ExportRows {
  const chunk = (from: number, to: number): ExportChunk => {
    const part = entries.slice(from, to)
    return {
      rows: part.map((e) => Array.from({ length: columns }, (_, c) => cell(e, c))),
      depths: part.map(depth),
    }
  }
  return {
    count: entries.length,
    read: async (offset, limit) => chunk(offset, offset + limit),
    all: () => chunk(0, entries.length),
  }
}

// How many rows a clipboard is given (a list of hundreds of thousands is for a file).
export const CLIPBOARD_MAX_ROWS = 100_000

// ... nor how many characters, its markup counted: a few thousand long messages weigh
// more than a hundred thousand names, and the web view holds it all several times.
export const CLIPBOARD_MAX_CHARS = 64_000_000

// What `rows` weigh in the clipboard.
export function clipboardWeight(format: ExportFormat, rows: string[][]): number {
  const markup = format === 'html' ? CELL_STYLE.length + 24 : 1
  let n = 0
  for (const row of rows) for (const cell of row) n += cell.length + markup
  return n
}

// Rows asked of a source (and sent to the file) at a time.
export const EXPORT_PAGE = 1000

// What `writeExport` reports as it goes.
export interface ExportSink {
  // A file is opened (its index from 0, the number of files): its handle and path.
  begin(index: number, parts: number): Promise<[number, string]>
  append(handle: number, text: string): Promise<void>
  // Closes the file (`rows` it holds).
  finish(handle: number, rows: number): Promise<unknown>
}

// Writes `rows` as one file, or as files of `splitRows` rows, a page at a time.
// `progress(done)` after each page; `cancelled()` is asked between pages: the file
// being written is then closed as it stands and the paths so far are returned with
// `interrupted` -- as when something fails once a file is there (`error`): what is on
// the disk is always told.
export async function writeExport(args: {
  format: ExportFormat
  layout: ExportLayout
  rows: ExportRows
  header: boolean
  splitRows: number
  sink: ExportSink
  progress: (done: number) => void
  cancelled: () => boolean
}): Promise<{ files: string[]; interrupted: boolean; error?: unknown }> {
  const { format, layout, rows, sink } = args
  const per = args.splitRows > 0 ? args.splitRows : Math.max(rows.count, 1)
  const parts = Math.max(1, Math.ceil(rows.count / per))
  const files: string[] = []
  let done = 0
  for (let p = 0; p < parts; p++) {
    const from = p * per
    const to = Math.min(rows.count, from + per)
    let open: number | null = null
    let written = 0
    try {
      const [handle, path] = await sink.begin(p, parts)
      open = handle
      files.push(path)
      let interrupted = false
      await sink.append(handle, exportStart(format, layout, args.header))
      for (let at = from; at < to; at += EXPORT_PAGE) {
        if (args.cancelled()) {
          interrupted = true
          break
        }
        const chunk = await rows.read(at, Math.min(EXPORT_PAGE, to - at))
        await sink.append(handle, exportRows(format, layout, chunk, written === 0))
        written += chunk.rows.length
        done += chunk.rows.length
        args.progress(done)
      }
      if (!interrupted) await sink.append(handle, exportEnd(format))
      open = null
      await sink.finish(handle, written)
      if (interrupted) return { files, interrupted }
    } catch (error) {
      if (open !== null) await sink.finish(open, written).catch(() => {})
      if (files.length === 0) throw error
      return { files, interrupted: true, error }
    }
  }
  return { files, interrupted: false }
}

// Every row of a source, held whole for the clipboard; `null` when they are too much for
// it (`CLIPBOARD_MAX_CHARS`; `CLIPBOARD_MAX_ROWS` is asked before).
export async function readAll(
  rows: ExportRows,
  format: ExportFormat,
  cancelled: () => boolean = () => false,
): Promise<ExportChunk | null> {
  if (rows.all) {
    const held = rows.all()
    return clipboardWeight(format, held.rows) > CLIPBOARD_MAX_CHARS ? null : held
  }
  const all: ExportChunk = { rows: [], depths: [] }
  let weight = 0
  for (let at = 0; at < rows.count && !cancelled(); at += EXPORT_PAGE) {
    const chunk = await rows.read(at, Math.min(EXPORT_PAGE, rows.count - at))
    weight += clipboardWeight(format, chunk.rows)
    if (weight > CLIPBOARD_MAX_CHARS) return null
    all.rows.push(...chunk.rows)
    all.depths.push(...chunk.depths)
  }
  return all
}
