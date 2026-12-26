// "Ignorer les fichiers de plus de N Mo/Go" in the treatments that read whole
// files (hashing, archive and embedded inclusion): what the examiner set last
// time is kept per treatment, in this browser only (a convenience, never case
// data).
export type SizeUnit = 'MB' | 'GB'

export interface SizeLimit {
  on: boolean
  value: number
  unit: SizeUnit
}

export const NO_LIMIT: SizeLimit = { on: false, value: 1, unit: 'GB' }

const UNIT_BYTES: Record<SizeUnit, number> = { MB: 1024 ** 2, GB: 1024 ** 3 }

// The limit in bytes, or `null` for none (off, or a value that is no size).
export function limitBytes(limit: SizeLimit): number | null {
  if (!limit.on || !Number.isFinite(limit.value) || limit.value <= 0) return null
  return Math.floor(limit.value * UNIT_BYTES[limit.unit])
}

const key = (kind: string) => `treatment.sizeLimit.${kind}`

// `fallback`: what a window that was never set starts with (Réglages' default).
export function loadSizeLimit(kind: string, fallback: SizeLimit = NO_LIMIT): SizeLimit {
  try {
    const raw = JSON.parse(localStorage.getItem(key(kind)) ?? 'null')
    if (
      raw &&
      typeof raw.on === 'boolean' &&
      typeof raw.value === 'number' &&
      (raw.unit === 'MB' || raw.unit === 'GB')
    ) {
      return { on: raw.on, value: raw.value, unit: raw.unit }
    }
  } catch {
    // Nothing kept, or storage unavailable: the default.
  }
  return fallback
}

export function saveSizeLimit(kind: string, limit: SizeLimit): void {
  try {
    localStorage.setItem(key(kind), JSON.stringify(limit))
  } catch {
    // Not kept; still applied to this run.
  }
}

// Whether the window of `kind` was ever set (else it starts from Réglages' default).
export function hasStoredSizeLimit(kind: string): boolean {
  try {
    return localStorage.getItem(key(kind)) !== null
  } catch {
    return false
  }
}
