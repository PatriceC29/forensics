// "Empreintes perceptuelles": the algorithms (`forensics_core::perceptual`),
// what a window sets for each of the two treatments, and what the examiner set
// last time (kept in this browser only: a convenience, never case data).

export const PERCEPTUAL_ALGORITHMS = ['PDQ', 'pHash', 'dHash', 'aHash'] as const
export type PerceptualAlgorithm = (typeof PERCEPTUAL_ALGORITHMS)[number]

export function isPerceptual(algorithm: string): boolean {
  return (PERCEPTUAL_ALGORITHMS as readonly string[]).includes(algorithm)
}

// Bits of each algorithm's hash.
export function perceptualBits(algorithm: string): number {
  return algorithm === 'PDQ' ? 256 : 64
}

// The distance up to which two pictures are called alike: PDQ's own
// recommendation (31 of 256), a tenth of the bits for the others.
export function defaultThreshold(algorithm: string): number {
  return algorithm === 'PDQ' ? 31 : 10
}

// Frames of a recording a hash is made from.
export const FRAME_CHOICES = [1, 3, 5, 9] as const

export interface PerceptualParams {
  algorithms: string[]
  images: boolean
  videos: boolean
  frames: number
  orientations: boolean
  minSide: number
}

export const DEFAULT_PARAMS: PerceptualParams = {
  algorithms: ['PDQ'],
  images: true,
  videos: true,
  frames: 3,
  orientations: false,
  minSide: 64,
}

export interface CompareParams {
  // Bits that may differ, per algorithm.
  thresholds: Record<string, number>
  minQuality: number
}

// PDQ's own cut-off for a hash worth matching on.
export const DEFAULT_MIN_QUALITY = 50

export const DEFAULT_COMPARE: CompareParams = { thresholds: {}, minQuality: DEFAULT_MIN_QUALITY }

// A threshold held to what the algorithm's hash can differ by.
export function clampThreshold(algorithm: string, value: number): number {
  const v = Number.isFinite(value) ? Math.round(value) : defaultThreshold(algorithm)
  return Math.min(Math.max(v, 0), perceptualBits(algorithm))
}

export function clampQuality(value: number): number {
  return Math.min(Math.max(Number.isFinite(value) ? Math.round(value) : 0, 0), 100)
}

export function clampMinSide(value: number): number {
  return Math.min(Math.max(Number.isFinite(value) ? Math.round(value) : 0, 0), 4096)
}

// What was kept, made valid: unknown algorithms dropped, numbers held to range.
export function normalizeParams(raw: unknown): PerceptualParams {
  const r = (raw && typeof raw === 'object' ? raw : {}) as Partial<PerceptualParams>
  const algorithms = Array.isArray(r.algorithms)
    ? PERCEPTUAL_ALGORITHMS.filter((a) => r.algorithms?.includes(a))
    : DEFAULT_PARAMS.algorithms
  return {
    algorithms: [...algorithms],
    images: typeof r.images === 'boolean' ? r.images : DEFAULT_PARAMS.images,
    videos: typeof r.videos === 'boolean' ? r.videos : DEFAULT_PARAMS.videos,
    frames: (FRAME_CHOICES as readonly number[]).includes(r.frames as number)
      ? (r.frames as number)
      : DEFAULT_PARAMS.frames,
    orientations:
      typeof r.orientations === 'boolean' ? r.orientations : DEFAULT_PARAMS.orientations,
    minSide:
      typeof r.minSide === 'number' ? clampMinSide(r.minSide) : DEFAULT_PARAMS.minSide,
  }
}

const KEY = 'treatment.perceptual'
const COMPARE_KEY = 'treatment.perceptualCompare'

export function loadParams(): PerceptualParams {
  try {
    return normalizeParams(JSON.parse(localStorage.getItem(KEY) ?? 'null'))
  } catch {
    return DEFAULT_PARAMS
  }
}

export function saveParams(params: PerceptualParams): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(params))
  } catch {
    // Not kept; still applied to this run.
  }
}

export function loadCompare(): CompareParams {
  try {
    const raw = JSON.parse(localStorage.getItem(COMPARE_KEY) ?? 'null')
    const thresholds: Record<string, number> = {}
    for (const a of PERCEPTUAL_ALGORITHMS) {
      const v = raw?.thresholds?.[a]
      if (typeof v === 'number') thresholds[a] = clampThreshold(a, v)
    }
    return {
      thresholds,
      minQuality:
        typeof raw?.minQuality === 'number' ? clampQuality(raw.minQuality) : DEFAULT_MIN_QUALITY,
    }
  } catch {
    return DEFAULT_COMPARE
  }
}

export function saveCompare(params: CompareParams): void {
  try {
    localStorage.setItem(COMPARE_KEY, JSON.stringify(params))
  } catch {
    // Not kept; still applied to this run.
  }
}

// The thresholds to send for `algorithms`: the examiner's, else the default.
export function thresholdsFor(
  algorithms: string[],
  params: CompareParams,
): Record<string, number> {
  return Object.fromEntries(
    algorithms.map((a) => [a, params.thresholds[a] ?? defaultThreshold(a)]),
  )
}
