import type { TFunction } from 'i18next'
import type { HashDbCategory } from '../types/bindings'

// Hex length of each algorithm's digest (`forensics_core::hash` names) --
// for checking a value as it's typed; the backend checks again.
const HEX_LENGTH: Record<string, number> = {
  'CRC-32': 8,
  MD5: 32,
  'SHA-1': 40,
  'SHA-256': 64,
  'SHA-512': 128,
  ed2k: 32,
  BLAKE2: 128,
  BLAKE3: 64,
  // Perceptual hashes (`utils/perceptual.ts`): 256 and 64 bits.
  PDQ: 64,
  pHash: 16,
  dHash: 16,
  aHash: 16,
}

export function hexLength(algorithm: string): number | undefined {
  return HEX_LENGTH[algorithm]
}

// Whether `value` is a digest of `algorithm`: hex of its exact length.
export function isDigest(algorithm: string, value: string): boolean {
  const v = value.trim()
  return v.length === HEX_LENGTH[algorithm] && /^[0-9a-fA-F]+$/.test(v)
}

export const HASH_DB_CATEGORIES: HashDbCategory[] = ['notable', 'irrelevant', 'uncategorized']

export function categoryLabel(t: TFunction, category: HashDbCategory): string {
  switch (category) {
    case 'notable':
      return t('hashDb.categoryNotable')
    case 'irrelevant':
      return t('hashDb.categoryIrrelevant')
    default:
      return t('hashDb.categoryUncategorized')
  }
}
