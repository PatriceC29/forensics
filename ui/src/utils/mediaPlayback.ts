// What the media player does that needs no screen: reading the slab the application
// sends (pictures and sound decoded by the media helper), choosing the picture to
// show at a media time, the speeds. The player draws pictures on a canvas and plays
// the sound with WebAudio: the platform's own players never see the evidence.

export interface PlayerPicture {
  timeUs: number
  width: number
  height: number
  // 8-bit RGB, row after row.
  rgb: Uint8Array
}

export interface PlayerSound {
  timeUs: number
  sampleRate: number
  channels: number
  // Signed 16-bit little-endian samples, the channels interleaved.
  pcm: Uint8Array
}

export interface Slab {
  end: boolean
  // Errors met decoding this stretch (a damaged recording), and bytes of it that could
  // not be read (given to the decoder as zeros).
  damaged: number
  unreadableBytes: number
  pictures: PlayerPicture[]
  sounds: PlayerSound[]
}

// The slab as `media_player_next` packs it: `u8` end, `u32` pictures, `u32` sounds, `u32`
// errors, `u64` unreadable bytes, then
// each picture (`i64` time, `u32` width, `u32` height, RGB) and each sound (`i64` time,
// `u32` rate, `u8` channels, `u32` length, samples). Little endian; `null` for a body
// that does not add up (cut short, a count or a length past the end).
export function parseSlab(body: ArrayBuffer): Slab | null {
  const view = new DataView(body)
  const bytes = new Uint8Array(body)
  if (body.byteLength < 21) return null
  let at = 0
  const end = view.getUint8(at) !== 0
  const pictureCount = view.getUint32(at + 1, true)
  const soundCount = view.getUint32(at + 5, true)
  const damaged = view.getUint32(at + 9, true)
  const unreadableBytes = Number(view.getBigUint64(at + 13, true))
  at += 21
  // Each item is at least 16 bytes: a count the body cannot hold is a lie.
  if (pictureCount + soundCount > body.byteLength / 16) return null
  const pictures: PlayerPicture[] = []
  for (let i = 0; i < pictureCount; i++) {
    if (at + 16 > body.byteLength) return null
    const timeUs = Number(view.getBigInt64(at, true))
    const width = view.getUint32(at + 8, true)
    const height = view.getUint32(at + 12, true)
    at += 16
    const size = width * height * 3
    if (width === 0 || height === 0 || at + size > body.byteLength) return null
    pictures.push({ timeUs, width, height, rgb: bytes.subarray(at, at + size) })
    at += size
  }
  const sounds: PlayerSound[] = []
  for (let i = 0; i < soundCount; i++) {
    if (at + 17 > body.byteLength) return null
    const timeUs = Number(view.getBigInt64(at, true))
    const sampleRate = view.getUint32(at + 8, true)
    const channels = view.getUint8(at + 12)
    const length = view.getUint32(at + 13, true)
    at += 17
    if (channels < 1 || channels > 2 || length % (2 * channels) !== 0 || at + length > body.byteLength) {
      return null
    }
    sounds.push({ timeUs, sampleRate, channels, pcm: bytes.subarray(at, at + length) })
    at += length
  }
  return { end, damaged, unreadableBytes, pictures, sounds }
}

// The RGB pixels as RGBA (what a canvas takes), into `out` when it is big enough.
export function rgbToRgba(
  rgb: Uint8Array,
  out?: Uint8ClampedArray<ArrayBuffer>,
): Uint8ClampedArray<ArrayBuffer> {
  const pixels = Math.floor(rgb.length / 3)
  const rgba = out && out.length >= pixels * 4 ? out : new Uint8ClampedArray(pixels * 4)
  for (let i = 0, j = 0, k = 0; i < pixels; i++, j += 3, k += 4) {
    rgba[k] = rgb[j]
    rgba[k + 1] = rgb[j + 1]
    rgba[k + 2] = rgb[j + 2]
    rgba[k + 3] = 255
  }
  return rgba
}

// The sound as one array of floats per channel (what an `AudioBuffer` takes).
export function pcmToChannels(sound: PlayerSound): Float32Array[] {
  const frames = sound.pcm.length / (2 * sound.channels)
  const view = new DataView(sound.pcm.buffer, sound.pcm.byteOffset, sound.pcm.byteLength)
  const channels: Float32Array[] = []
  for (let c = 0; c < sound.channels; c++) {
    const data = new Float32Array(frames)
    for (let i = 0; i < frames; i++) data[i] = view.getInt16((i * sound.channels + c) * 2, true) / 32768
    channels.push(data)
  }
  return channels
}

// The playback speeds: how much faster than the recording, and how it is done. Up to
// ×8 every picture is decoded and one of `every` is shown (the sound is muted past ×1);
// from ×16 only the key pictures are decoded, which is what a fast scan of a long
// recording needs.
export interface Speed {
  factor: number
  every: number
  keyframesOnly: boolean
}

export const SPEEDS: readonly Speed[] = [
  { factor: 1, every: 1, keyframesOnly: false },
  { factor: 2, every: 2, keyframesOnly: false },
  { factor: 4, every: 4, keyframesOnly: false },
  { factor: 8, every: 8, keyframesOnly: false },
  { factor: 16, every: 1, keyframesOnly: true },
  { factor: 32, every: 1, keyframesOnly: true },
]

// The index in `queue` (sorted by time) of the last picture at or before `timeUs`;
// -1 when every picture is later.
export function lastAtOrBefore(queue: readonly { timeUs: number }[], timeUs: number): number {
  let low = 0
  let high = queue.length - 1
  let found = -1
  while (low <= high) {
    const mid = (low + high) >> 1
    if (queue[mid].timeUs <= timeUs) {
      found = mid
      low = mid + 1
    } else {
      high = mid - 1
    }
  }
  return found
}

// `1:02:03` or `2:03.4` for a time in microseconds.
export function clock(timeUs: number): string {
  const ms = Math.max(0, Math.floor(timeUs / 1000))
  const total = Math.floor(ms / 1000)
  const tenth = Math.floor((ms % 1000) / 100)
  const s = total % 60
  const m = Math.floor(total / 60) % 60
  const h = Math.floor(total / 3600)
  const two = (n: number) => String(n).padStart(2, '0')
  return h > 0 ? `${h}:${two(m)}:${two(s)}` : `${m}:${two(s)}.${tenth}`
}
