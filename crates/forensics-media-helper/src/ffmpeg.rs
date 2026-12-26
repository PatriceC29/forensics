//! FFmpeg through the `forensics_media` shim (`scripts/media/forensics_media.c`),
//! the library loaded at run time. The shim reads through callbacks given
//! here, which fetch byte ranges from the application: FFmpeg never opens a
//! file.

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::io;

use forensics_media_protocol::{
    Frame, FrameWanted, Inspection, NextWanted, Picture, Slab, Sound, Stream, StreamKind,
    MAX_PICTURE_SIDE, MAX_SLAB_ITEMS, MAX_SPAN_US,
};
use libloading::Library;

use crate::engine::{Engine, Source};

/// The shim's interface version this helper speaks.
const API_VERSION: c_int = 2;
/// How much of the recording is fetched at a time, and how many such pieces
/// are kept (a seek back to the index of an `.mp4` finds it again).
const CHUNK: u64 = 1 << 20;
const CHUNKS_KEPT: usize = 8;
const MAX_TAGS: c_int = 256;

type ReadFn = unsafe extern "C" fn(*mut c_void, *mut u8, c_int) -> c_int;
type SeekFn = unsafe extern "C" fn(*mut c_void, i64, c_int) -> i64;

#[repr(C)]
struct StreamInfo {
    kind: c_int,
    codec: [c_char; 48],
    width: c_int,
    height: c_int,
    fps_num: c_int,
    fps_den: c_int,
    sample_rate: c_int,
    channels: c_int,
    bit_rate: i64,
    duration_us: i64,
    attached_picture: c_int,
}

type ApiVersion = unsafe extern "C" fn() -> c_int;
type FfmpegVersion = unsafe extern "C" fn() -> *const c_char;
type Free = unsafe extern "C" fn(*mut c_void);
type Open =
    unsafe extern "C" fn(*mut c_void, ReadFn, SeekFn, i64, *mut c_char, c_int) -> *mut c_void;
type Close = unsafe extern "C" fn(*mut c_void);
type Format = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type DurationUs = unsafe extern "C" fn(*mut c_void) -> i64;
type BitRate = unsafe extern "C" fn(*mut c_void) -> i64;
type StreamCount = unsafe extern "C" fn(*mut c_void) -> c_int;
type StreamGet = unsafe extern "C" fn(*mut c_void, c_int, *mut StreamInfo) -> c_int;
type Tag = unsafe extern "C" fn(
    *mut c_void,
    c_int,
    c_int,
    *mut c_char,
    c_int,
    *mut c_char,
    c_int,
) -> c_int;
type FrameFn = unsafe extern "C" fn(
    *mut c_void,
    i64,
    c_int,
    *mut c_int,
    *mut c_int,
    *mut c_char,
    c_int,
) -> *mut u8;

type PlayerOpen = unsafe extern "C" fn(*mut c_void, c_int, *mut c_char, c_int) -> *mut c_void;
type PlayerClose = unsafe extern "C" fn(*mut c_void);
type PlayerSeek = unsafe extern "C" fn(*mut c_void, i64) -> c_int;
type PlayerNext = unsafe extern "C" fn(
    *mut c_void,
    i64,
    c_int,
    c_int,
    c_int,
    c_int,
    *mut usize,
    *mut c_int,
    *mut c_int,
    *mut c_char,
    c_int,
) -> *mut u8;

pub struct Ffmpeg {
    // The library must outlive the pointers taken from it.
    _lib: Library,
    /// The recording open for playback, if any.
    playback: Option<Playback>,
    /// Threads the picture decoder may use: counted when the engine is loaded,
    /// before the sandbox, which may refuse to say how many processors there are.
    threads: c_int,
    version: String,
    free: Free,
    open: Open,
    close: Close,
    format: Format,
    duration_us: DurationUs,
    bit_rate: BitRate,
    stream_count: StreamCount,
    stream_get: StreamGet,
    tag: Tag,
    frame: FrameFn,
    player_open: PlayerOpen,
    player_close: PlayerClose,
    player_seek: PlayerSeek,
    player_next: PlayerNext,
}

/// Windows: the shim's own dependencies are looked for beside it.
#[cfg(windows)]
unsafe fn open_library(lib: &str) -> Result<Library, libloading::Error> {
    use libloading::os::windows::{Library as WinLibrary, LOAD_WITH_ALTERED_SEARCH_PATH};
    WinLibrary::load_with_flags(lib, LOAD_WITH_ALTERED_SEARCH_PATH).map(Into::into)
}

#[cfg(not(windows))]
unsafe fn open_library(lib: &str) -> Result<Library, libloading::Error> {
    Library::new(lib)
}

impl Ffmpeg {
    pub fn load(lib: &str) -> Result<Ffmpeg, String> {
        // SAFETY: loading runs the library's initialisers; it is the engine
        // the application ships, named by the application.
        let library = unsafe { open_library(lib) }.map_err(|e| {
            let why = std::error::Error::source(&e).map(|s| format!(" ({s})"));
            format!("{lib}: {e}{}", why.unwrap_or_default())
        })?;
        macro_rules! sym {
            ($name:literal, $ty:ty) => {
                // SAFETY: the shim exports this symbol with this signature.
                *unsafe { library.get::<$ty>(concat!($name, "\0").as_bytes()) }
                    .map_err(|e| format!("{}: {e}", $name))?
            };
        }
        let api: ApiVersion = sym!("fm_api_version", ApiVersion);
        // SAFETY: a plain function returning an integer.
        let got = unsafe { api() };
        if got != API_VERSION {
            return Err(format!(
                "the media library speaks interface {got}, this helper {API_VERSION}"
            ));
        }
        let version_fn: FfmpegVersion = sym!("fm_ffmpeg_version", FfmpegVersion);
        // SAFETY: returns a static NUL-terminated string.
        let version = unsafe { CStr::from_ptr(version_fn()) }
            .to_string_lossy()
            .into_owned();
        Ok(Ffmpeg {
            version,
            free: sym!("fm_free", Free),
            open: sym!("fm_open", Open),
            close: sym!("fm_close", Close),
            format: sym!("fm_format", Format),
            duration_us: sym!("fm_duration_us", DurationUs),
            bit_rate: sym!("fm_bit_rate", BitRate),
            stream_count: sym!("fm_stream_count", StreamCount),
            stream_get: sym!("fm_stream_get", StreamGet),
            tag: sym!("fm_tag", Tag),
            frame: sym!("fm_frame", FrameFn),
            player_open: sym!("fm_player_open", PlayerOpen),
            player_close: sym!("fm_player_close", PlayerClose),
            player_seek: sym!("fm_player_seek", PlayerSeek),
            player_next: sym!("fm_player_next", PlayerNext),
            playback: None,
            threads: std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(8) as c_int,
            _lib: library,
        })
    }
}

/// What the shim's read and seek callbacks reach: the recording as the
/// application hands it, a few pieces kept.
struct Reader {
    /// Where the bytes come from, set for the length of a request (the
    /// recording opened for playback outlives the request that opened it).
    source: Option<*mut (dyn Source + 'static)>,
    size: u64,
    pos: u64,
    chunks: VecDeque<(u64, Vec<u8>)>,
    error: Option<io::Error>,
}

impl Reader {
    /// The piece of the recording that holds `pos` (not empty before the end).
    fn chunk_at(&mut self, pos: u64) -> io::Result<usize> {
        let start = pos / CHUNK * CHUNK;
        if let Some(i) = self.chunks.iter().position(|(s, _)| *s == start) {
            return Ok(i);
        }
        let len = CHUNK.min(self.size - start) as u32;
        let Some(source) = self.source else {
            return Err(io::Error::other("no source between two requests"));
        };
        // SAFETY: `source` was made from the `&mut dyn Source` of the request
        // being served (see `erase`) and is cleared when it ends; the engine
        // runs one request at a time.
        let data = unsafe { &mut *source }.read_at(start, len)?;
        if self.chunks.len() == CHUNKS_KEPT {
            self.chunks.pop_front();
        }
        self.chunks.push_back((start, data));
        Ok(self.chunks.len() - 1)
    }

    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.size || out.is_empty() {
            return Ok(0);
        }
        let i = self.chunk_at(self.pos)?;
        let (start, data) = &self.chunks[i];
        let from = (self.pos - start) as usize;
        let n = data.len().saturating_sub(from).min(out.len());
        out[..n].copy_from_slice(&data[from..from + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

/// The source of a request as the pointer the reader keeps for its length.
///
/// # Safety
/// The pointer must not be used once the request is over (`Reader::source` is
/// cleared then).
unsafe fn erase(source: &mut dyn Source) -> *mut (dyn Source + 'static) {
    // SAFETY: only the lifetime is changed; see the contract above.
    unsafe { std::mem::transmute::<&mut dyn Source, *mut (dyn Source + 'static)>(source) }
}

/// A recording open for playback: its bytes' reader (boxed: the shim holds its
/// address), the shim's handle and cursor.
struct Playback {
    reader: Box<Reader>,
    media: *mut c_void,
    player: *mut c_void,
    close: Close,
    player_close: PlayerClose,
}

impl Drop for Playback {
    fn drop(&mut self) {
        // SAFETY: both came from the shim and are closed once, the cursor first.
        unsafe {
            (self.player_close)(self.player);
            (self.close)(self.media);
        }
    }
}

unsafe extern "C" fn read_cb(user: *mut c_void, buf: *mut u8, size: c_int) -> c_int {
    // SAFETY: `user` is the `Reader` that `inspect` keeps alive for every call
    // into the shim; `buf` holds `size` bytes.
    let reader = unsafe { &mut *user.cast::<Reader>() };
    let out = unsafe { std::slice::from_raw_parts_mut(buf, size.max(0) as usize) };
    match reader.read(out) {
        Ok(n) => n as c_int,
        Err(e) => {
            reader.error = Some(e);
            -1
        }
    }
}

unsafe extern "C" fn seek_cb(user: *mut c_void, offset: i64, whence: c_int) -> i64 {
    // SAFETY: as in `read_cb`.
    let reader = unsafe { &mut *user.cast::<Reader>() };
    let base = match whence {
        0 => 0,
        1 => reader.pos as i64,
        2 => reader.size as i64,
        _ => return -1,
    };
    match base.checked_add(offset) {
        Some(p) if p >= 0 => {
            reader.pos = p as u64;
            p
        }
        _ => -1,
    }
}

/// Closes the shim's handle whatever way `inspect` ends.
struct Handle<'a> {
    ffmpeg: &'a Ffmpeg,
    media: *mut c_void,
}

impl Drop for Handle<'_> {
    fn drop(&mut self) {
        // SAFETY: `media` came from `fm_open` and is closed once.
        unsafe { (self.ffmpeg.close)(self.media) }
    }
}

fn text(buf: &[c_char]) -> String {
    // SAFETY: the shim NUL-terminates what it writes (snprintf); the buffers
    // are zeroed first.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

impl Ffmpeg {
    fn tags(&self, media: *mut c_void, stream: c_int) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for i in 0..MAX_TAGS {
            let mut key: [c_char; 128] = [0; 128];
            let mut val: [c_char; 1024] = [0; 1024];
            // SAFETY: the buffers are the lengths given.
            let r = unsafe {
                (self.tag)(
                    media,
                    stream,
                    i,
                    key.as_mut_ptr(),
                    key.len() as c_int,
                    val.as_mut_ptr(),
                    val.len() as c_int,
                )
            };
            if r != 0 {
                break;
            }
            out.push((text(&key), text(&val)));
        }
        out
    }
}

impl Ffmpeg {
    /// What the open recording `media` is (no picture).
    fn describe(&self, media: *mut c_void) -> Inspection {
        // SAFETY: `media` is open for the whole function.
        let (format, duration, bit_rate, count) = unsafe {
            (
                CStr::from_ptr((self.format)(media))
                    .to_string_lossy()
                    .into_owned(),
                (self.duration_us)(media),
                (self.bit_rate)(media),
                (self.stream_count)(media),
            )
        };
        let mut streams = Vec::new();
        for i in 0..count {
            // SAFETY: zeroed is a valid `StreamInfo` (integers only).
            let mut info: StreamInfo = unsafe { std::mem::zeroed() };
            // SAFETY: `media` is open, `info` is the shim's struct.
            if unsafe { (self.stream_get)(media, i, &mut info) } != 0 {
                continue;
            }
            streams.push(Stream {
                kind: match info.kind {
                    0 => StreamKind::Video,
                    1 => StreamKind::Audio,
                    2 => StreamKind::Subtitle,
                    _ => StreamKind::Other,
                },
                codec: text(&info.codec),
                width: info.width.max(0) as u32,
                height: info.height.max(0) as u32,
                fps: (info.fps_num > 0 && info.fps_den > 0)
                    .then_some((info.fps_num as u32, info.fps_den as u32)),
                sample_rate: info.sample_rate.max(0) as u32,
                channels: info.channels.max(0) as u32,
                bit_rate: info.bit_rate,
                duration_us: (info.duration_us >= 0).then_some(info.duration_us),
                attached_picture: info.attached_picture != 0,
                tags: self.tags(media, i),
            });
        }
        Inspection {
            format,
            duration_us: (duration >= 0).then_some(duration),
            bit_rate,
            streams,
            tags: self.tags(media, -1),
            frame: None,
            frame_error: None,
        }
    }
}

impl Engine for Ffmpeg {
    fn name(&self) -> String {
        format!("FFmpeg {}", self.version)
    }

    fn inspect(
        &mut self,
        size: u64,
        frame: Option<FrameWanted>,
        source: &mut dyn Source,
    ) -> Result<Inspection, String> {
        let mut reader = Reader {
            // SAFETY: cleared (the reader is dropped) before this function returns.
            source: Some(unsafe { erase(source) }),
            size,
            pos: 0,
            chunks: VecDeque::new(),
            error: None,
        };
        let user = (&mut reader as *mut Reader).cast::<c_void>();
        let mut err: [c_char; 160] = [0; 160];
        // SAFETY: `user` outlives the handle (dropped before `reader`); the
        // callbacks match the shim's types.
        let media = unsafe {
            (self.open)(
                user,
                read_cb,
                seek_cb,
                size.min(i64::MAX as u64) as i64,
                err.as_mut_ptr(),
                err.len() as c_int,
            )
        };
        if media.is_null() {
            // A failed fetch is the reason, not FFmpeg's "invalid data".
            return Err(match reader.error.take() {
                Some(e) => format!("bytes not read: {e}"),
                None => text(&err),
            });
        }
        let handle = Handle {
            ffmpeg: self,
            media,
        };
        let mut out = self.describe(media);
        if let Some(w) = frame {
            let at = out
                .duration_us
                .map_or(0, |d| d / 1000 * i64::from(w.at_permille.min(1000)));
            let (mut fw, mut fh): (c_int, c_int) = (0, 0);
            let side = w.max_side.clamp(1, MAX_PICTURE_SIDE) as c_int;
            // SAFETY: the out-parameters and buffer are what the shim fills.
            let rgb = unsafe {
                (self.frame)(
                    media,
                    at,
                    side,
                    &mut fw,
                    &mut fh,
                    err.as_mut_ptr(),
                    err.len() as c_int,
                )
            };
            if rgb.is_null() {
                out.frame_error = Some(match reader.error.take() {
                    Some(e) => format!("bytes not read: {e}"),
                    None => text(&err),
                });
            } else {
                let (width, height) = (fw.max(0) as u32, fh.max(0) as u32);
                let n = width as usize * height as usize * 3;
                let ok = width <= MAX_PICTURE_SIDE && height <= MAX_PICTURE_SIDE;
                // SAFETY: the shim allocated width x height x 3 bytes.
                let picture = ok.then(|| unsafe { std::slice::from_raw_parts(rgb, n) }.to_vec());
                // SAFETY: allocated by the shim, freed once.
                unsafe { (self.free)(rgb.cast()) };
                match picture.map(|rgb| Frame { width, height, rgb }) {
                    Some(f) if f.is_valid() => out.frame = Some(f),
                    _ => out.frame_error = Some("picture size out of range".into()),
                }
            }
        }
        drop(handle);
        Ok(out)
    }

    fn open(&mut self, size: u64, source: &mut dyn Source) -> Result<Inspection, String> {
        self.close();
        let mut reader = Box::new(Reader {
            // SAFETY: cleared before this function returns.
            source: Some(unsafe { erase(source) }),
            size,
            pos: 0,
            chunks: VecDeque::new(),
            error: None,
        });
        let user = (&mut *reader as *mut Reader).cast::<c_void>();
        let mut err: [c_char; 160] = [0; 160];
        // SAFETY: the reader is boxed and kept as long as the handle; the callbacks
        // match the shim's types.
        let media = unsafe {
            (self.open)(
                user,
                read_cb,
                seek_cb,
                size.min(i64::MAX as u64) as i64,
                err.as_mut_ptr(),
                err.len() as c_int,
            )
        };
        if media.is_null() {
            return Err(match reader.error.take() {
                Some(e) => format!("bytes not read: {e}"),
                None => text(&err),
            });
        }
        let info = self.describe(media);
        // SAFETY: `media` is open.
        let player = unsafe {
            (self.player_open)(media, self.threads, err.as_mut_ptr(), err.len() as c_int)
        };
        if player.is_null() {
            let why = reader
                .error
                .take()
                .map_or_else(|| text(&err), |e| format!("bytes not read: {e}"));
            // SAFETY: `media` came from `fm_open` and is closed once.
            unsafe { (self.close)(media) };
            return Err(why);
        }
        reader.source = None;
        self.playback = Some(Playback {
            reader,
            media,
            player,
            close: self.close,
            player_close: self.player_close,
        });
        Ok(info)
    }

    fn seek(&mut self, time_us: i64, source: &mut dyn Source) -> Result<bool, String> {
        let player_seek = self.player_seek;
        let Some(pb) = self.playback.as_mut() else {
            return Err("no recording is open".into());
        };
        // SAFETY: cleared below, before the request ends.
        pb.reader.source = Some(unsafe { erase(source) });
        // SAFETY: the cursor is open.
        let r = unsafe { player_seek(pb.player, time_us) };
        pb.reader.source = None;
        match pb.reader.error.take() {
            Some(e) => Err(format!("bytes not read: {e}")),
            None => Ok(r == 0),
        }
    }

    fn next(&mut self, wanted: NextWanted, source: &mut dyn Source) -> Result<Slab, String> {
        let (next, free) = (self.player_next, self.free);
        let Some(pb) = self.playback.as_mut() else {
            return Err("no recording is open".into());
        };
        // SAFETY: cleared below, before the request ends.
        pb.reader.source = Some(unsafe { erase(source) });
        let (mut len, mut eof, mut damaged): (usize, c_int, c_int) = (0, 0, 0);
        let mut err: [c_char; 160] = [0; 160];
        // SAFETY: the cursor is open; the out-parameters and buffer are what the
        // shim fills.
        let data = unsafe {
            next(
                pb.player,
                wanted.span_us.clamp(1000, MAX_SPAN_US),
                c_int::from(wanted.every.max(1)),
                c_int::from(wanted.keyframes_only),
                c_int::from(wanted.audio),
                wanted.max_side.clamp(16, MAX_PICTURE_SIDE) as c_int,
                &mut len,
                &mut eof,
                &mut damaged,
                err.as_mut_ptr(),
                err.len() as c_int,
            )
        };
        pb.reader.source = None;
        if data.is_null() {
            return Err(match pb.reader.error.take() {
                Some(e) => format!("bytes not read: {e}"),
                None => text(&err),
            });
        }
        // SAFETY: the shim allocated `len` bytes.
        let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
        // SAFETY: allocated by the shim, freed once.
        unsafe { free(data.cast()) };
        let mut slab = parse_slab(&bytes)?;
        slab.end = eof != 0;
        slab.damaged = damaged.max(0) as u32;
        Ok(slab)
    }

    fn close(&mut self) {
        self.playback = None;
    }
}

impl Drop for Ffmpeg {
    fn drop(&mut self) {
        self.close();
    }
}

/// The items of a slab as the shim writes them (see `forensics_media.c`): a
/// `u32` kind (1 picture, 2 sound), a `u32` payload length, an `i64` time, two
/// `u32`, the payload. Everything is checked: the bytes come from a decoder
/// that reads a hostile file.
fn parse_slab(bytes: &[u8]) -> Result<Slab, String> {
    const HEADER: usize = 24;
    let mut slab = Slab::default();
    let mut at = 0usize;
    while at < bytes.len() {
        let head = bytes
            .get(at..at + HEADER)
            .ok_or("a slab item is cut short")?;
        let u32_at =
            |o: usize| u32::from_le_bytes([head[o], head[o + 1], head[o + 2], head[o + 3]]);
        let kind = u32_at(0);
        let len = u32_at(4) as usize;
        let time_us = i64::from_le_bytes(head[8..16].try_into().map_err(|_| "time")?);
        let (a, b) = (u32_at(16), u32_at(20));
        let payload = bytes
            .get(at + HEADER..at + HEADER + len)
            .ok_or("a slab item is cut short")?
            .to_vec();
        at += HEADER + len;
        match kind {
            1 => {
                let frame = Frame {
                    width: a,
                    height: b,
                    rgb: payload,
                };
                if frame.is_valid() {
                    slab.pictures.push(Picture { time_us, frame });
                }
            }
            2 => {
                let sound = Sound {
                    time_us,
                    sample_rate: a,
                    channels: u8::try_from(b).unwrap_or(0),
                    pcm: payload,
                };
                if sound.is_valid() {
                    slab.sounds.push(sound);
                }
            }
            _ => return Err("an unknown slab item".into()),
        }
        if slab.pictures.len() + slab.sounds.len() > MAX_SLAB_ITEMS {
            return Err("too many items in a slab".into());
        }
    }
    Ok(slab)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: u32, time: i64, a: u32, b: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(kind.to_le_bytes());
        v.extend((payload.len() as u32).to_le_bytes());
        v.extend(time.to_le_bytes());
        v.extend(a.to_le_bytes());
        v.extend(b.to_le_bytes());
        v.extend(payload);
        v
    }

    #[test]
    fn a_slab_is_read_item_by_item() {
        let mut bytes = item(1, 40_000, 2, 1, &[1, 2, 3, 4, 5, 6]);
        bytes.extend(item(2, 0, 44_100, 2, &[0, 0, 1, 0, 2, 0, 3, 0]));
        let slab = parse_slab(&bytes).unwrap();
        assert_eq!(slab.pictures.len(), 1);
        assert_eq!(slab.pictures[0].time_us, 40_000);
        assert_eq!(slab.pictures[0].frame.rgb, [1, 2, 3, 4, 5, 6]);
        assert_eq!(slab.sounds.len(), 1);
        assert_eq!(
            (slab.sounds[0].sample_rate, slab.sounds[0].channels),
            (44_100, 2)
        );
    }

    #[test]
    fn a_damaged_slab_is_refused_or_loses_only_the_bad_item() {
        // A picture whose pixels are not width x height x 3 is dropped, not trusted.
        let bytes = item(1, 0, 4, 4, &[0; 10]);
        assert!(parse_slab(&bytes).unwrap().pictures.is_empty());
        // Cut short, or a length past the end, or a kind nobody knows: an error.
        let whole = item(2, 0, 8000, 1, &[0, 0]);
        assert!(parse_slab(&whole[..whole.len() - 1]).is_err());
        assert!(parse_slab(&whole[..10]).is_err());
        assert!(parse_slab(&item(9, 0, 0, 0, &[])).is_err());
        let mut lie = item(2, 0, 8000, 1, &[0, 0]);
        lie[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_slab(&lie).is_err());
    }
}
