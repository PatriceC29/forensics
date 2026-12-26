// A time-based (version 1) UUID says when it was made and by which machine: a GPT
// partition's identifier made by FreeBSD (a PlayStation 4's disk) holds the date
// the disk was initialised and the console's network address.
export interface UuidV1 {
  // UTC, `YYYY-MM-DD HH:MM:SS.ffffff`.
  created: string
  // `AA:BB:CC:DD:EE:FF`.
  node: string
  // The node is a random number, not a network card's address (its multicast bit).
  randomNode: boolean
}

// 100 ns intervals between 1582-10-15 (the UUID epoch) and 1970-01-01.
const EPOCH_OFFSET = 0x01b21dd213814000n

export function uuidV1(uuid: string): UuidV1 | null {
  const hex = uuid.replace(/-/g, '')
  if (!/^[0-9a-fA-F]{32}$/.test(hex) || hex[12] !== '1') return null
  // RFC 4122 variant only (10xx in the clock sequence's top bits).
  if ((parseInt(hex[16], 16) & 0xc) !== 0x8) return null
  const time =
    (BigInt(`0x${hex.slice(13, 16)}`) << 48n) |
    (BigInt(`0x${hex.slice(8, 12)}`) << 32n) |
    BigInt(`0x${hex.slice(0, 8)}`)
  if (time < EPOCH_OFFSET) return null
  const ticks = time - EPOCH_OFFSET
  const iso = new Date(Number(ticks / 10_000n)).toISOString()
  const micros = (ticks / 10n) % 1_000_000n
  const created = `${iso.slice(0, 10)} ${iso.slice(11, 19)}.${micros.toString().padStart(6, '0')}`
  const nodeHex = hex.slice(20).toUpperCase()
  const node = nodeHex.match(/../g)!.join(':')
  return { created, node, randomNode: (parseInt(nodeHex.slice(0, 2), 16) & 1) === 1 }
}
