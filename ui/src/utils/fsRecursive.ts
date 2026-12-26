// Decodes the recursive view's compact answer (`RecursiveListingDto`) into
// `FsEntry`s that stay small: a whole system volume is 720 000 rows, and a
// plain object per row with every field (and a full folder path each) made
// the web view run out of memory. Each row is a `RecursiveEntry` holding
// only its own values; what rows share (names, dates, folder paths, types,
// attribute and hash-match sets) lives once in `Tables`, read through
// getters, and a folder's path is built the first time it's asked for.

import type {
  FileTypeDto,
  FsChildInfo,
  FsEntry,
  RecursiveListing,
  RecursiveListingDto,
  RecursiveRow,
  TimeBasis,
} from '../types/bindings'

const NO_STRINGS: string[] = []

class Tables {
  private dirs: [number, string][]
  private paths: (string | undefined)[]
  readonly attributes: string[][]
  readonly matchSets: [string[], string[]][]
  constructor(dirs: [number, string][], attributes: string[][], matchSets: [string[], string[]][]) {
    this.dirs = dirs
    this.attributes = attributes
    this.matchSets = matchSets
    this.paths = new Array(dirs.length)
    this.paths[0] = '/'
  }

  // Iterative: a folder's ancestors come before it, but are found from it.
  dirPath(index: number): string {
    const known = this.paths[index]
    if (known !== undefined) return known
    const chain: number[] = []
    let i = index
    while (this.paths[i] === undefined) {
      chain.push(i)
      i = this.dirs[i][0]
    }
    for (let k = chain.length - 1; k >= 0; k--) {
      const d = chain[k]
      const parent = this.paths[this.dirs[d][0]] as string
      this.paths[d] = (parent === '/' ? '/' : parent + '/') + this.dirs[d][1]
    }
    return this.paths[index] as string
  }
}

class RecursiveEntry implements FsEntry {
  private t: Tables
  private f: number
  private d: number
  private a: number | null
  private m: number | null
  readonly name: string
  readonly logicalSize: number
  readonly created: string | null
  readonly modified: string | null
  readonly accessed: string | null
  readonly address: string
  readonly nodeId: number
  readonly fileType: FileTypeDto | null
  readonly hash1: string | null
  readonly hash2: string | null
  readonly originalName?: string

  constructor(t: Tables, s: string[], types: FileTypeDto[], r: RecursiveRow) {
    this.t = t
    this.f = r[2]
    this.d = r[1]
    this.a = r[10]
    this.m = r[13]
    this.name = s[r[0]]
    this.logicalSize = r[3]
    this.created = r[4] == null ? null : s[r[4]]
    this.modified = r[5] == null ? null : s[r[5]]
    this.accessed = r[6] == null ? null : s[r[6]]
    this.address = r[7]
    this.nodeId = r[8]
    this.fileType = r[9] == null ? null : types[r[9]]
    this.hash1 = r[11]
    this.hash2 = r[12]
    if (r[14] != null) this.originalName = s[r[14]]
  }
  get isDir() {
    return (this.f & 1) !== 0
  }
  get deleted() {
    return (this.f & 2) !== 0
  }
  get virtualFile() {
    return (this.f & 4) !== 0
  }
  get timeBasis(): TimeBasis | null {
    return this.f & 8 ? 'local' : this.f & 16 ? 'utc' : null
  }
  get attributes() {
    return this.a == null ? NO_STRINGS : this.t.attributes[this.a]
  }
  get hashSets() {
    return this.m == null ? NO_STRINGS : this.t.matchSets[this.m][0]
  }
  get hashCategories() {
    return this.m == null ? NO_STRINGS : this.t.matchSets[this.m][1]
  }
  get dir() {
    return this.t.dirPath(this.d)
  }
  get physicalSize() {
    return 0
  }
  get clustersUsed() {
    return 0
  }
  get recoveryStatus(): 'intact' | 'overwritten' | null {
    return null
  }
  get children(): FsChildInfo | null {
    return null
  }
}

export function decodeRecursiveListing(raw: RecursiveListingDto): RecursiveListing {
  const tables = new Tables(
    raw.dirs,
    raw.attributeSets.map((a) => (a === '' ? [] : a.split(', '))),
    raw.matchSets,
  )
  const s = raw.strings
  let attributesMissing = false
  let archiveAttributesMissing = false
  const entries: FsEntry[] = new Array(raw.rows.length)
  for (let i = 0; i < raw.rows.length; i++) {
    const r = raw.rows[i]
    // Only the inclusion treatment writes an archive's contents (`!` in
    // the address -- a fork or stream there is rewritten by the inventory).
    if (r[10] == null) {
      if (r[7].includes('!')) archiveAttributesMissing = true
      else attributesMissing = true
    }
    entries[i] = new RecursiveEntry(tables, s, raw.types, r)
  }
  return { entries, complete: raw.complete, attributesMissing, archiveAttributesMissing }
}
