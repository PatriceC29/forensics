// How the hex view's text column reads a row of bytes: one cell per byte, as
// the bytes are laid out. A character that spans several bytes (UTF-8,
// UTF-16) sits in the cell of its first byte, the others stay blank; a byte
// that is no printable character (control, invalid, cut by the row's edge)
// is a dot.
export type HexEncoding = 'ascii' | 'windows-1252' | 'cp437' | 'macintosh' | 'utf-8' | 'utf-16le' | 'utf-16be'

export const HEX_ENCODINGS: HexEncoding[] = [
  'ascii',
  'windows-1252',
  'cp437',
  'macintosh',
  'utf-8',
  'utf-16le',
  'utf-16be',
]

// Code page 437 (the DOS one) from byte 0x80; WHATWG doesn't list it.
const CP437_HIGH =
  'ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐' +
  '└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■ '

const isPrintable = (code: number) => code >= 0x20 && !(code >= 0x7f && code <= 0x9f) && code !== 0xfffd

const tables = new Map<string, string[]>()

// The 256 cells of a single-byte encoding.
function table(encoding: HexEncoding): string[] {
  let t = tables.get(encoding)
  if (t) return t
  const decoder = encoding === 'ascii' || encoding === 'cp437' ? null : new TextDecoder(encoding)
  t = Array.from({ length: 256 }, (_, b) => {
    if (b < 0x20 || b === 0x7f) return '.'
    if (b < 0x7f) return String.fromCharCode(b)
    if (encoding === 'ascii') return '.'
    if (encoding === 'cp437') return CP437_HIGH[b - 0x80]
    const ch = decoder!.decode(new Uint8Array([b]))
    return ch.length > 0 && isPrintable(ch.codePointAt(0)!) ? ch : '.'
  })
  tables.set(encoding, t)
  return t
}

const utf8 = new TextDecoder('utf-8', { fatal: true })

function utf8Row(bytes: readonly number[], cells: string[]) {
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]
    if (b < 0x80) {
      cells[i] = b >= 0x20 && b !== 0x7f ? String.fromCharCode(b) : '.'
      continue
    }
    const len = b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : b >= 0xc2 ? 2 : 0
    if (len === 0 || i + len > bytes.length) {
      cells[i] = '.'
      continue
    }
    let ch: string | null = null
    try {
      ch = utf8.decode(new Uint8Array(bytes.slice(i, i + len)))
    } catch {
      // Not a valid sequence: the byte alone is a dot.
    }
    if (ch === null || [...ch].length !== 1 || !isPrintable(ch.codePointAt(0)!)) {
      cells[i] = '.'
      continue
    }
    cells[i] = ch
    for (let k = 1; k < len; k++) cells[i + k] = ' '
    i += len - 1
  }
}

function utf16Row(bytes: readonly number[], cells: string[], little: boolean) {
  // Rows start at a multiple of 32, so pairs are aligned with the row.
  const unit = (i: number) => (little ? bytes[i] | (bytes[i + 1] << 8) : (bytes[i] << 8) | bytes[i + 1])
  for (let i = 0; i < bytes.length; i += 2) {
    if (i + 1 >= bytes.length) {
      cells[i] = '.'
      break
    }
    const u = unit(i)
    if (u >= 0xd800 && u < 0xdc00 && i + 3 < bytes.length) {
      const low = unit(i + 2)
      if (low >= 0xdc00 && low < 0xe000) {
        cells[i] = String.fromCodePoint(0x10000 + ((u - 0xd800) << 10) + (low - 0xdc00))
        cells[i + 1] = cells[i + 2] = cells[i + 3] = ' '
        i += 2
        continue
      }
    }
    const surrogate = u >= 0xd800 && u < 0xe000
    cells[i] = !surrogate && isPrintable(u) && u < 0xfffe ? String.fromCharCode(u) : '.'
    cells[i + 1] = ' '
  }
}

// `width` cells for the row's `bytes` (fewer at the end of the source).
export function decodeRow(bytes: readonly number[], encoding: HexEncoding, width: number): string[] {
  const cells: string[] = Array.from({ length: width }, () => ' ')
  if (encoding === 'utf-8') utf8Row(bytes, cells)
  else if (encoding === 'utf-16le' || encoding === 'utf-16be') utf16Row(bytes, cells, encoding === 'utf-16le')
  else {
    const t = table(encoding)
    for (let i = 0; i < bytes.length; i++) cells[i] = t[bytes[i]]
  }
  return cells
}
