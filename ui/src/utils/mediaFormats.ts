// The recordings the media player is offered for, by extension: the media helper's
// engine (FFmpeg) reads far more containers than the file viewer's own media viewer
// recognises by signature (MP4, MP3, WAV/AVI, FLAC, Ogg, Matroska). What the engine
// cannot read says so when the player opens.
const VIDEO = [
  'mp4', 'm4v', 'mov', 'qt', '3gp', '3g2', 'mkv', 'webm', 'avi', 'wmv', 'asf', 'flv', 'f4v', 'swf',
  'ts', 'm2ts', 'mts', 'mpg', 'mpeg', 'mpe', 'vob', 'ogv', 'ogm', 'rm', 'rmvb', 'mxf', 'dv',
  'divx', 'gxf', 'nut', 'ivf', 'mjpeg', 'h264', '264', 'hevc', '265', 'obu', 'avs',
]
const AUDIO = [
  'mp3', 'mp2', 'wav', 'flac', 'aac', 'm4a', 'm4b', 'oga', 'ogg', 'opus', 'wma', 'ac3', 'eac3',
  'dts', 'amr', 'awb', 'aiff', 'aif', 'au', 'caf', 'mka', 'ape', 'wv', 'tta', 'ra',
]
const PLAYABLE = new Set([...VIDEO, ...AUDIO])

// Whether a file named `name` is a recording the player can be tried on.
export function isPlayableName(name: string): boolean {
  const dot = name.lastIndexOf('.')
  return dot >= 0 && PLAYABLE.has(name.slice(dot + 1).toLowerCase())
}
