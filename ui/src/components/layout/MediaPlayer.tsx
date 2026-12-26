import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import { mediaPlayerClose, mediaPlayerNext, mediaPlayerOpen } from '../../api/tauri'
import type { PlayerInfo } from '../../types/bindings'
import {
  SPEEDS,
  clock,
  lastAtOrBefore,
  parseSlab,
  pcmToChannels,
  rgbToRgba,
  type PlayerPicture,
  type Slab,
} from '../../utils/mediaPlayback'
import { Told } from '../../utils/told'

// The longer side of the pictures asked for: what a panel shows, without carrying
// a full-size frame thirty times a second.
const MAX_SIDE = 720
// How much media time (in wall-clock seconds) is kept decoded ahead of the picture.
const LOOKAHEAD_S = 2
// The first stretch after a restart, so the first picture does not wait for a long one.
const FIRST_MS = 500
// How much is decoded to show the picture of a position while paused.
const STILL_MS = 400
// Seeking while the slider is dragged waits this long for the last move.
const SEEK_DEBOUNCE_MS = 120
const STEP_US = 5_000_000

interface MediaPlayerProps {
  // The recording, open as a source (the viewer's), and its name.
  sourceId: number
  name: string
}

// What the playback loop keeps between two renders (a ref: it changes every frame).
interface Engine {
  playerId: number | null
  info: PlayerInfo | null
  // Bumped by anything that restarts the pipeline (seek, speed, close): an answer of
  // an older one is dropped.
  generation: number
  pictures: PlayerPicture[]
  playing: boolean
  speed: number
  // Media time (microseconds) at the wall-clock instant `baseClock` (seconds).
  baseMedia: number
  baseClock: number
  // The media time the decoded stretches reach, and whether it is the end.
  fetchedUntil: number
  ended: boolean
  fetching: boolean
  // After a seek, nothing runs until the first stretch is there.
  waiting: boolean
  // A seek asked and not yet sent.
  seekTo: number | null
  // A picture for a position is wanted though not playing (paused seek).
  wantStill: boolean
  // The next stretch is the first after a restart: a short one, so the picture comes
  // soon (the following ones are the length the speed asks for).
  first: boolean
  context: AudioContext | null
  gain: GainNode | null
  sources: Set<AudioBufferSourceNode>
  drawn: number
  muted: boolean
  volume: number
}

function newEngine(): Engine {
  return {
    playerId: null,
    info: null,
    generation: 0,
    pictures: [],
    playing: false,
    speed: 0,
    baseMedia: 0,
    baseClock: 0,
    fetchedUntil: 0,
    ended: false,
    fetching: false,
    waiting: false,
    seekTo: null,
    wantStill: false,
    first: false,
    context: null,
    gain: null,
    sources: new Set(),
    drawn: -1,
    muted: false,
    volume: 1,
  }
}

const now = () => performance.now() / 1000

// The media player of the viewer: FFmpeg decodes in the sandboxed helper, the pictures
// are drawn on a canvas and the sound played with WebAudio -- the platform's own players
// never read the evidence. Play, pause, a position slider, ±5 s, a volume, and speeds
// up to ×32 (past ×8 only the key pictures are decoded, a fast scan).
export function MediaPlayer({ sourceId, name }: MediaPlayerProps) {
  const { t } = useTranslation()
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const engine = useRef<Engine>(newEngine())
  const [info, setInfo] = useState<PlayerInfo | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [playing, setPlaying] = useState(false)
  const [speedIndex, setSpeedIndex] = useState(0)
  const [positionUs, setPositionUs] = useState(0)
  const [muted, setMuted] = useState(false)
  const [volume, setVolume] = useState(1)
  const [buffering, setBuffering] = useState(false)
  const seekTimer = useRef<number | null>(null)
  // Where the recording is damaged, by second of media time (a stretch read again
  // after a seek is not counted twice): what the decoder could not read.
  const damage = useRef(new Map<number, { errors: number; bytes: number; timeUs: number }>())
  const [damageSummary, setDamageSummary] = useState<{
    seconds: number
    firstUs: number
    errors: number
    bytes: number
  } | null>(null)
  const rgbaBuffer = useRef<Uint8ClampedArray<ArrayBuffer> | undefined>(undefined)

  const durationUs = info?.durationUs ?? 0

  // Where the picture is now, in media time.
  const currentUs = useCallback((): number => {
    const e = engine.current
    if (!e.playing || e.waiting) return e.baseMedia
    return e.baseMedia + (now() - e.baseClock) * 1e6 * SPEEDS[e.speed].factor
  }, [])

  const stopSound = useCallback(() => {
    const e = engine.current
    for (const s of e.sources) {
      try {
        s.stop()
      } catch {
        // Already ended.
      }
    }
    e.sources.clear()
  }, [])

  // Puts one picture on the canvas.
  const draw = useCallback((p: PlayerPicture) => {
    const canvas = canvasRef.current
    if (!canvas) return
    if (canvas.width !== p.width || canvas.height !== p.height) {
      canvas.width = p.width
      canvas.height = p.height
      rgbaBuffer.current = undefined
    }
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    const rgba = rgbToRgba(p.rgb, rgbaBuffer.current)
    rgbaBuffer.current = rgba
    ctx.putImageData(new ImageData(rgba.subarray(0, p.width * p.height * 4), p.width, p.height), 0, 0)
  }, [])

  // Plays a block of sound at its media time (only at normal speed).
  const playSound = useCallback((slab: Slab, generation: number) => {
    const e = engine.current
    const ctx = e.context
    // A recording with pictures plays its sound at normal speed only; a sound alone goes
    // faster at the rate of its speed (the pitch rises with it).
    const factor = SPEEDS[e.speed].factor
    if (!ctx || !e.gain || generation !== e.generation) return
    if (e.info?.hasVideo && e.speed !== 0) return
    const nowMedia = e.baseMedia + (now() - e.baseClock) * 1e6 * factor
    for (const s of slab.sounds) {
      const channels = pcmToChannels(s)
      const frames = channels[0]?.length ?? 0
      if (frames === 0) continue
      const buffer = ctx.createBuffer(channels.length, frames, s.sampleRate)
      channels.forEach((data, c) => buffer.copyToChannel(new Float32Array(data), c))
      const when = ctx.currentTime + (s.timeUs - nowMedia) / 1e6 / factor
      const node = ctx.createBufferSource()
      node.buffer = buffer
      node.playbackRate.value = factor
      node.connect(e.gain)
      node.onended = () => e.sources.delete(node)
      // Late: starts from where it should be, or not at all.
      if (when >= ctx.currentTime) {
        node.start(when)
      } else {
        // Late by `late` seconds of the clock: that much of the block (in its own time) is lost.
        const lost = (ctx.currentTime - when) * factor
        if (lost >= buffer.duration) continue
        node.start(ctx.currentTime, lost)
      }
      e.sources.add(node)
    }
  }, [])

  // Asks for the next stretch (after a seek when one is waiting): one at a time.
  const fetchMore = useCallback(async () => {
    const e = engine.current
    if (e.fetching || e.playerId == null || e.ended) return
    e.fetching = true
    const generation = e.generation
    const speed = SPEEDS[e.speed]
    const seekUs = e.seekTo
    e.seekTo = null
    const still = e.wantStill && !e.playing
    const first = e.first
    e.first = false
    try {
      const body = await mediaPlayerNext({
        playerId: e.playerId,
        seekUs,
        spanMs: still ? STILL_MS : first ? Math.min(FIRST_MS, 1000 * speed.factor) : 1000 * speed.factor,
        // Pictures only where there are some: a sound alone is decoded whole.
        every: still || !e.info?.hasVideo ? 1 : speed.every,
        keyframesOnly: still || !e.info?.hasVideo ? false : speed.keyframesOnly,
        audio: !still && (e.speed === 0 || !e.info?.hasVideo) && !e.muted,
        maxSide: MAX_SIDE,
      })
      if (generation !== e.generation) return
      const slab = parseSlab(body)
      if (!slab) throw new Told(t('player.badData'))
      if (e.waiting) {
        // The first stretch after a seek: the clock starts with it.
        e.waiting = false
        e.baseClock = now()
        e.fetchedUntil = e.baseMedia
      }
      if (slab.damaged > 0 || slab.unreadableBytes > 0) {
        const at = slab.pictures[0]?.timeUs ?? e.baseMedia
        damage.current.set(Math.floor(at / 1e6), {
          errors: slab.damaged,
          bytes: slab.unreadableBytes,
          timeUs: at,
        })
        const all = [...damage.current.values()]
        setDamageSummary({
          seconds: all.length,
          firstUs: all.reduce((m, d) => Math.min(m, d.timeUs), Infinity),
          errors: all.reduce((n, d) => n + d.errors, 0),
          bytes: all.reduce((n, d) => n + d.bytes, 0),
        })
      }
      // The sound is scheduled against the clock as it is now.
      playSound(slab, generation)
      e.pictures.push(...slab.pictures)
      // What is decoded reaches the last picture (the sound is read ahead of the
      // pictures): only for a recording without pictures, the last block of sound.
      const items = e.info?.hasVideo ? slab.pictures : slab.sounds
      e.fetchedUntil = items.reduce((m, i) => Math.max(m, i.timeUs), e.fetchedUntil)
      if (slab.end) e.ended = true
      if (still) {
        e.wantStill = false
        const first = e.pictures[0]
        if (first) {
          draw(first)
          e.drawn = first.timeUs
          e.baseMedia = Math.max(e.baseMedia, 0)
          setPositionUs(first.timeUs)
        }
      }
      setBuffering(false)
    } catch (err) {
      if (generation === e.generation) {
        e.playing = false
        setPlaying(false)
        setBuffering(false)
        setError(String(err))
      }
    } finally {
      // Only the request of the current pipeline frees the way: an older one that
      // ends late must not let a second go out beside the new one.
      if (generation === e.generation) e.fetching = false
    }
  }, [draw, playSound, t])

  // Restarts the pipeline at `timeUs` (a seek, a new speed): nothing decoded before is kept.
  const restartAt = useCallback(
    (timeUs: number, resumeSound = true) => {
      const e = engine.current
      if (e.playerId == null) return
      // A whole number of microseconds: the clock gives fractions, the command wants an i64.
      const target = Math.round(Math.max(0, durationUs > 0 ? Math.min(timeUs, durationUs) : timeUs))
      e.generation++
      e.pictures = []
      e.drawn = -1
      e.ended = false
      e.fetching = false
      e.waiting = true
      e.baseMedia = target
      e.baseClock = now()
      e.fetchedUntil = target
      e.seekTo = target
      e.first = true
      e.wantStill = !e.playing
      stopSound()
      if (resumeSound && e.context?.state === 'suspended' && e.playing) void e.context.resume()
      setPositionUs(target)
      // A sound alone has no picture to show while paused: nothing is decoded until play.
      if (!e.info?.hasVideo && !e.playing) {
        e.waiting = false
        e.seekTo = null
        e.wantStill = false
        setBuffering(false)
        return
      }
      setBuffering(true)
      void fetchMore()
    },
    [durationUs, fetchMore, stopSound],
  )

  // The recording opens when the player does, and ends with it.
  useEffect(() => {
    let cancelled = false
    const e = engine.current
    setInfo(null)
    setError(null)
    setPlaying(false)
    setPositionUs(0)
    damage.current.clear()
    setDamageSummary(null)
    mediaPlayerOpen(sourceId)
      .then((opened) => {
        if (cancelled) {
          void mediaPlayerClose(opened.playerId).catch(() => {})
          return
        }
        e.playerId = opened.playerId
        e.info = opened
        setInfo(opened)
        // The first picture, for the screen: a still of the start.
        e.playing = false
        restartAt(0)
      })
      .catch((err) => {
        if (!cancelled) setError(String(err))
      })
    return () => {
      cancelled = true
      e.generation++
      e.playing = false
      stopSound()
      if (e.context) void e.context.close().catch(() => {})
      e.context = null
      e.gain = null
      if (e.playerId != null) void mediaPlayerClose(e.playerId).catch(() => {})
      e.playerId = null
      e.pictures = []
      if (seekTimer.current != null) window.clearTimeout(seekTimer.current)
    }
    // `restartAt` depends on what only the opening sets.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [sourceId])

  // The loop: draws the picture of the moment, keeps the decoded stretches ahead,
  // follows the end.
  useEffect(() => {
    const e = engine.current
    let frame = 0
    let lastShown = 0
    const tick = () => {
      frame = requestAnimationFrame(tick)
      if (e.playerId == null) return
      const at = currentUs()
      if (e.playing && !e.waiting) {
        const i = lastAtOrBefore(e.pictures, at)
        if (i >= 0) {
          const p = e.pictures[i]
          if (p.timeUs !== e.drawn) {
            draw(p)
            e.drawn = p.timeUs
          }
          if (i > 0) e.pictures.splice(0, i)
        }
        // Starved: the decoding is behind the clock (a heavy recording, a fast speed).
        // The clock waits for it, so the position stays that of the picture shown.
        const starved = !e.ended && at >= e.fetchedUntil
        if (starved) {
          e.baseMedia = e.fetchedUntil
          e.baseClock = now()
        }
        // Decoded far enough ahead? (In wall-clock seconds.)
        const ahead = (e.fetchedUntil - at) / 1e6 / SPEEDS[e.speed].factor
        if (!e.ended && ahead < LOOKAHEAD_S) void fetchMore()
        // The end: nothing left to show.
        const lastPicture = e.pictures[e.pictures.length - 1]
        if (e.ended && (!lastPicture || at >= lastPicture.timeUs) && at >= e.fetchedUntil) {
          e.playing = false
          e.baseMedia = Math.min(at, durationUs || at)
          setPlaying(false)
          if (e.context?.state === 'running') void e.context.suspend()
        }
        setBuffering(starved)
      } else if (e.waiting && !e.fetching && e.seekTo != null) {
        void fetchMore()
      }
      const t0 = now()
      if (t0 - lastShown > 0.1) {
        lastShown = t0
        setPositionUs(durationUs > 0 ? Math.min(currentUs(), durationUs) : currentUs())
      }
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [currentUs, draw, durationUs, fetchMore])

  const play = useCallback(async () => {
    const e = engine.current
    if (e.playerId == null) return
    if (!e.context) {
      // Created on the click: the browser lets sound start only after a gesture.
      const AudioCtx = window.AudioContext
      if (AudioCtx) {
        e.context = new AudioCtx()
        e.gain = e.context.createGain()
        e.gain.gain.value = e.muted ? 0 : e.volume
        e.gain.connect(e.context.destination)
      }
    }
    if (e.context?.state === 'suspended') await e.context.resume()
    // From the end: back to the start.
    const at = currentUs()
    const atEnd = durationUs > 0 && at >= durationUs - 200_000
    e.playing = true
    setPlaying(true)
    restartAt(atEnd ? 0 : at, true)
  }, [currentUs, durationUs, restartAt])

  const pause = useCallback(() => {
    const e = engine.current
    const at = currentUs()
    e.playing = false
    e.baseMedia = at
    e.generation++
    e.fetching = false
    stopSound()
    setPlaying(false)
    setBuffering(false)
    if (e.context?.state === 'running') void e.context.suspend()
  }, [currentUs, stopSound])

  const seekTo = useCallback(
    (us: number, immediately = false) => {
      const e = engine.current
      setPositionUs(us)
      // The clock holds at the new position, and what is on its way is dropped, until
      // the (debounced) seek has gone out and its first stretch is back.
      e.generation++
      e.fetching = false
      e.waiting = true
      e.baseMedia = us
      e.baseClock = now()
      stopSound()
      if (seekTimer.current != null) window.clearTimeout(seekTimer.current)
      const go = () => {
        seekTimer.current = null
        restartAt(us)
      }
      if (immediately) go()
      else seekTimer.current = window.setTimeout(go, SEEK_DEBOUNCE_MS)
    },
    [restartAt, stopSound],
  )

  const changeSpeed = (index: number) => {
    const e = engine.current
    const at = currentUs()
    e.speed = index
    setSpeedIndex(index)
    // The sound is for normal speed only.
    if (e.playing) restartAt(at)
  }

  const setVolumeTo = (v: number) => {
    const e = engine.current
    e.volume = v
    setVolume(v)
    if (e.gain && !e.muted) e.gain.gain.value = v
  }

  const toggleMute = () => {
    const e = engine.current
    e.muted = !e.muted
    setMuted(e.muted)
    if (e.gain) e.gain.gain.value = e.muted ? 0 : e.volume
    // Sound asked for again once unmuted: the pipeline is restarted at this point.
    if (e.playing && !e.muted) restartAt(currentUs())
  }

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.target instanceof HTMLInputElement && event.target.type === 'range') {
      if (event.key === ' ') {
        event.preventDefault()
        void (playing ? pause() : play())
      }
      return
    }
    if (event.key === ' ') {
      event.preventDefault()
      void (playing ? pause() : play())
    } else if (event.key === 'ArrowRight') {
      event.preventDefault()
      seekTo(Math.min(durationUs || Infinity, currentUs() + STEP_US), true)
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault()
      seekTo(Math.max(0, currentUs() - STEP_US), true)
    }
  }

  const ready = info != null && error == null
  const hasPicture = info?.hasVideo ?? false
  const durationLabel = durationUs > 0 ? clock(durationUs) : '–'
  const status = error
    ? t('common.error', { detail: error })
    : !info
      ? t('player.opening')
      : buffering
        ? t('player.buffering')
        : playing
          ? t('player.playingAt', { speed: SPEEDS[speedIndex].factor })
          : t('player.paused')

  return (
    <div className="media-player" tabIndex={0} onKeyDown={onKeyDown} aria-label={name}>
      <div className="media-player-screen">
        <canvas
          ref={canvasRef}
          className="media-player-canvas"
          style={hasPicture ? undefined : { display: 'none' }}
        />
        {info && !hasPicture && (
          <div className="media-player-audio-only">
            {info.title && <div className="media-player-song">{info.title}</div>}
            {(info.artist || info.album) && (
              <div>{[info.artist, info.album].filter(Boolean).join(' — ')}</div>
            )}
            <div className="media-player-audio-codec">
              {t('player.audioOnly', { codec: info.audioCodec, rate: info.sampleRate.toLocaleString(i18n.language) })}
            </div>
          </div>
        )}
      </div>
      <div className="media-player-bar">
        <button
          type="button"
          className="media-player-play"
          disabled={!ready}
          title={playing ? t('player.pause') : t('player.play')}
          aria-label={playing ? t('player.pause') : t('player.play')}
          onClick={() => void (playing ? pause() : play())}
        >
          {playing ? '❚❚' : '▶'}
        </button>
        <button
          type="button"
          disabled={!ready}
          title={t('player.back')}
          aria-label={t('player.back')}
          onClick={() => seekTo(Math.max(0, currentUs() - STEP_US), true)}
        >
          ⏪
        </button>
        <button
          type="button"
          disabled={!ready}
          title={t('player.forward')}
          aria-label={t('player.forward')}
          onClick={() => seekTo(Math.min(durationUs || Infinity, currentUs() + STEP_US), true)}
        >
          ⏩
        </button>
        <input
          type="range"
          className="media-player-seek"
          min={0}
          max={Math.max(1, durationUs)}
          step={1000}
          value={Math.min(positionUs, Math.max(1, durationUs))}
          disabled={!ready || durationUs <= 0}
          aria-label={t('player.position')}
          onChange={(e) => seekTo(Number(e.target.value))}
        />
        <span className="media-player-time">
          {clock(positionUs)} / {durationLabel}
        </span>
        <label className="media-player-speed" title={t('player.speedHint')}>
          {t('player.speed')}{' '}
          <select
            value={speedIndex}
            disabled={!ready}
            onChange={(e) => changeSpeed(Number(e.target.value))}
          >
            {SPEEDS.filter((s) => hasPicture || !s.keyframesOnly).map((s) => {
              const i = SPEEDS.indexOf(s)
              return (
                <option key={s.factor} value={i}>
                  ×{s.factor}
                  {s.keyframesOnly ? ' ⚡' : ''}
                </option>
              )
            })}
          </select>
        </label>
        <button
          type="button"
          disabled={!ready || !info?.hasAudio}
          title={!info?.hasAudio ? t('player.noSound') : muted ? t('player.unmute') : t('player.mute')}
          aria-label={muted ? t('player.unmute') : t('player.mute')}
          onClick={toggleMute}
        >
          {muted ? '🔇' : '🔊'}
        </button>
        <input
          type="range"
          className="media-player-volume"
          min={0}
          max={1}
          step={0.05}
          value={volume}
          disabled={!ready || !info?.hasAudio}
          aria-label={t('player.volume')}
          onChange={(e) => setVolumeTo(Number(e.target.value))}
        />
      </div>
      <div className="media-player-status" aria-live="polite">
        {damageSummary && (
          <span className="media-player-damage" title={t('player.damagedHint')}>
            ⚠{' '}
            {t('player.damaged', {
              count: damageSummary.seconds,
              first: clock(damageSummary.firstUs),
              errors: damageSummary.errors,
              bytes: damageSummary.bytes.toLocaleString(i18n.language),
            })}
            {' · '}
          </span>
        )}
        {status}
        {info && (
          <span className="media-player-info">
            {' · '}
            {[
              info.hasVideo ? `${info.videoCodec} ${info.width}×${info.height}` : null,
              info.hasAudio ? info.audioCodec : null,
            ]
              .filter(Boolean)
              .join(' + ')}
            {speedIndex > 0 && info.hasAudio && info.hasVideo ? ` · ${t('player.mutedFast')}` : ''}
          </span>
        )}
      </div>
    </div>
  )
}
