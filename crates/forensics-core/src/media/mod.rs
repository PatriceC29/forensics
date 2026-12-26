//! Recordings through `forensics-media-helper`: a description and one decoded
//! picture, from FFmpeg.
//!
//! FFmpeg is C and reads untrusted recordings, so it never runs in the
//! application: a helper process holds it, sandboxed by the operating system
//! once its library is loaded (no file, no network, no process). The helper is
//! never handed a recording nor a path: it **asks for byte ranges**
//! ([`MediaSession::inspect`] answers each from the evidence's `DataSource`)
//! -- `forensics-media-protocol` has no way to name anything else. A recording
//! the decoder chokes on costs the helper, not the application: a request past
//! its time kills the helper.
//!
//! The engine ships apart from the program, in a folder (`<app data>/media`
//! or the app's resource): `lib/libforensics_media.*` (FFmpeg, LGPL, static
//! inside it). [`locate`] says what is there.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use forensics_media_protocol::{
    read_message, write_message, Frame, FrameWanted, Inspection, NextWanted, Request, Response,
    Slab, MAX_FILE_BYTES, MAX_RANGE_BYTES, MAX_SPAN_US, PROTOCOL_VERSION,
};

use crate::datasource::DataSource;
use crate::ocr::spawn::{self, Launch};
use crate::ocr::{arm_watchdog, how_it_left, Killer};

#[derive(Debug)]
pub enum MediaError {
    /// The helper or the engine's library are not there.
    Unavailable(String),
    /// The helper failed or went away.
    Helper(String),
    /// The engine refused this recording.
    Engine(String),
    /// The helper took too long and was stopped.
    TimedOut,
}

impl std::fmt::Display for MediaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MediaError::Unavailable(m) | MediaError::Helper(m) | MediaError::Engine(m) => {
                f.write_str(m)
            }
            MediaError::TimedOut => f.write_str("the media helper took too long"),
        }
    }
}

impl std::error::Error for MediaError {}

/// What a session needs.
#[derive(Debug, Clone)]
pub struct MediaSetup {
    pub helper: PathBuf,
    pub library: PathBuf,
    /// A request taking longer than this ends the helper.
    pub timeout: Duration,
    /// More arguments for the helper (`--fake`, in tests).
    pub extra_args: Vec<String>,
}

impl MediaSetup {
    fn launch(&self) -> Launch {
        let mut args: Vec<std::ffi::OsString> = vec!["--lib".into(), self.library.clone().into()];
        args.extend(self.extra_args.iter().map(Into::into));
        Launch {
            helper: self.helper.clone(),
            args,
            readable: self
                .library
                .parent()
                .into_iter()
                .map(Path::to_path_buf)
                .collect(),
        }
    }
}

/// A session with the helper process.
pub type HelperSession = MediaSession<Box<dyn Read + Send>, Box<dyn Write + Send>>;

/// One running engine. Dropped, it ends the helper.
pub struct MediaSession<R: Read, W: Write> {
    from: BufReader<R>,
    to: BufWriter<W>,
    killer: Option<Killer>,
    timeout: Duration,
    pub engine: String,
    /// Whether the operating system's sandbox is on in the helper.
    pub sandboxed: bool,
    /// Bytes of the recording that could not be read and were given to the engine
    /// as zeros (playback only): the damaged part is skipped, not the rest.
    unreadable: u64,
}

impl HelperSession {
    /// Starts the helper and waits for it to say it is ready.
    pub fn start(setup: &MediaSetup) -> Result<Self, MediaError> {
        let (stdout, stdin, process) = spawn::spawn(&setup.launch())
            .map_err(|e| MediaError::Unavailable(format!("{}: {e}", setup.helper.display())))?;
        let mut session =
            MediaSession::from_streams(stdout, stdin, setup.timeout, Some(process.clone()));
        match session.hello() {
            Ok(()) => Ok(session),
            Err(e) => {
                let left = how_it_left(&process);
                Err(MediaError::Unavailable(format!(
                    "the media engine did not start: {e} ({left})"
                )))
            }
        }
    }
}

impl<R: Read, W: Write> MediaSession<R, W> {
    /// A session over any streams (the helper's, or a test's); `killer` ends
    /// the helper when a request is past its time.
    pub fn from_streams(from: R, to: W, timeout: Duration, killer: Option<Killer>) -> Self {
        MediaSession {
            from: BufReader::new(from),
            to: BufWriter::new(to),
            killer,
            timeout,
            engine: String::new(),
            sandboxed: false,
            unreadable: 0,
        }
    }

    /// Says hello and takes the engine's description.
    pub fn hello(&mut self) -> Result<(), MediaError> {
        write_message(
            &mut self.to,
            &Request::Hello {
                client_protocol_version: PROTOCOL_VERSION,
            },
        )
        .map_err(io_error)?;
        match self.read()? {
            Response::Ready {
                protocol_version,
                engine,
                sandboxed,
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    return Err(MediaError::Helper(format!(
                        "the media helper speaks protocol {protocol_version}, not {PROTOCOL_VERSION}"
                    )));
                }
                self.engine = engine;
                self.sandboxed = sandboxed;
                Ok(())
            }
            Response::Error(m) => Err(MediaError::Helper(m)),
            other => Err(MediaError::Helper(format!("unexpected answer {other:?}"))),
        }
    }

    /// Describes `source` and, when `frame` is set, decodes one picture of
    /// it. Every byte the engine reads comes from `source`, range by range.
    pub fn inspect(
        &mut self,
        source: &dyn DataSource,
        frame: Option<FrameWanted>,
    ) -> Result<Inspection, MediaError> {
        let size = source.len();
        if size == 0 || size > MAX_FILE_BYTES {
            return Err(MediaError::Engine("recording size out of range".into()));
        }
        let timer = arm_watchdog(self.killer.clone(), self.timeout);
        let result = self.exchange(source, size, frame);
        let timed_out = timer.disarm();
        match result {
            Ok(mut i) => {
                // A picture that does not add up is no picture.
                if i.frame.as_ref().is_some_and(|f| !f.is_valid()) {
                    i.frame = None;
                    i.frame_error = Some("picture size out of range".into());
                }
                Ok(i)
            }
            Err(_) if timed_out => Err(MediaError::TimedOut),
            Err(e) => Err(e),
        }
    }

    fn exchange(
        &mut self,
        source: &dyn DataSource,
        size: u64,
        frame: Option<FrameWanted>,
    ) -> Result<Inspection, MediaError> {
        match self.talk(source, &Request::Inspect { size, frame }, false)? {
            Response::Inspected(i) => Ok(*i),
            other => Err(MediaError::Helper(format!("unexpected answer {other:?}"))),
        }
    }

    /// Sends `request` and answers every byte range the helper asks for from
    /// `source`, until it gives an answer that is not a request for bytes
    /// (an `Error` becomes the engine's refusal).
    ///
    /// `lenient`: a range that cannot be read is given as zeros (and counted in
    /// `unreadable`) instead of reading as the end of the file -- what playback
    /// needs to go on past a bad sector; a description keeps the strict reading.
    fn talk(
        &mut self,
        source: &dyn DataSource,
        request: &Request,
        lenient: bool,
    ) -> Result<Response, MediaError> {
        write_message(&mut self.to, request).map_err(io_error)?;
        loop {
            match self.read()? {
                Response::Need { offset, len } => {
                    if len > MAX_RANGE_BYTES {
                        return Err(MediaError::Helper("range too long".into()));
                    }
                    // An unreadable region reads as the end of the file to the
                    // engine: it describes what it has -- or, for playback, as zeros.
                    let range = offset..offset.saturating_add(u64::from(len));
                    let data = if lenient {
                        let (data, bad) = read_lenient(source, range);
                        self.unreadable += bad;
                        data
                    } else {
                        source.read_range(range).unwrap_or_default()
                    };
                    write_message(&mut self.to, &Request::Range { offset, data })
                        .map_err(io_error)?;
                }
                Response::Error(m) => return Err(MediaError::Engine(m)),
                other => return Ok(other),
            }
        }
    }

    /// A request of the playback, with the helper's time limit.
    fn timed(
        &mut self,
        source: &dyn DataSource,
        request: &Request,
    ) -> Result<Response, MediaError> {
        let timer = arm_watchdog(self.killer.clone(), self.timeout);
        let result = self.talk(source, request, true);
        let timed_out = timer.disarm();
        match result {
            Err(_) if timed_out => Err(MediaError::TimedOut),
            other => other,
        }
    }

    /// Opens `source` for playback (what was open is closed): what the
    /// recording is. Every byte the engine reads comes from `source`.
    pub fn open_player(&mut self, source: &dyn DataSource) -> Result<Inspection, MediaError> {
        let size = source.len();
        if size == 0 || size > MAX_FILE_BYTES {
            return Err(MediaError::Engine("recording size out of range".into()));
        }
        match self.timed(source, &Request::Open { size })? {
            Response::Opened(i) => Ok(*i),
            other => Err(MediaError::Helper(format!("unexpected answer {other:?}"))),
        }
    }

    /// Puts the playback at `time_us`; whether it could be placed there (a
    /// recording that does not seek goes on from where it is).
    pub fn seek(&mut self, source: &dyn DataSource, time_us: i64) -> Result<bool, MediaError> {
        match self.timed(source, &Request::Seek { time_us })? {
            Response::Seeked { exact } => Ok(exact),
            other => Err(MediaError::Helper(format!("unexpected answer {other:?}"))),
        }
    }

    /// The next stretch of the recording: pictures and sound, decoded.
    pub fn next(
        &mut self,
        source: &dyn DataSource,
        mut wanted: NextWanted,
    ) -> Result<Slab, MediaError> {
        wanted.span_us = wanted.span_us.clamp(1000, MAX_SPAN_US);
        let before = self.unreadable;
        match self.timed(source, &Request::Next(wanted))? {
            // What does not add up is no stretch of a recording.
            Response::Slab(mut s) if s.is_valid() => {
                s.unreadable_bytes = self.unreadable - before;
                Ok(s)
            }
            Response::Slab(_) => Err(MediaError::Helper("a slab that does not add up".into())),
            other => Err(MediaError::Helper(format!("unexpected answer {other:?}"))),
        }
    }

    /// Closes the recording open for playback.
    pub fn close_player(&mut self, source: &dyn DataSource) -> Result<(), MediaError> {
        match self.timed(source, &Request::Close)? {
            Response::Closed => Ok(()),
            other => Err(MediaError::Helper(format!("unexpected answer {other:?}"))),
        }
    }

    fn read(&mut self) -> Result<Response, MediaError> {
        read_message(&mut self.from).map_err(io_error)
    }
}

impl<R: Read, W: Write> Drop for MediaSession<R, W> {
    fn drop(&mut self) {
        let _ = write_message(&mut self.to, &Request::Shutdown);
        if let Some(child) = &self.killer {
            if let Ok(mut c) = child.lock() {
                // Given a moment to leave by itself, then ended.
                std::thread::sleep(Duration::from_millis(20));
                if !c.has_ended() {
                    c.kill();
                }
                c.wait();
            }
        }
    }
}

/// The bytes of `range` (up to the source's end), the unreadable ones as zeros: a
/// range that fails is read again in 64 KiB blocks, and a block that fails in 4 KiB
/// pieces, so a bad sector costs a few kilobytes of picture, not the whole range.
/// How many bytes were unreadable comes with it.
fn read_lenient(source: &dyn DataSource, range: std::ops::Range<u64>) -> (Vec<u8>, u64) {
    if let Ok(data) = source.read_range(range.clone()) {
        return (data, 0);
    }
    let end = range.end.min(source.len());
    let mut out = Vec::with_capacity(end.saturating_sub(range.start).min(1 << 22) as usize);
    let mut bad = 0u64;
    let mut at = range.start;
    while at < end {
        let block_end = (at + (64 << 10)).min(end);
        match source.read_range(at..block_end) {
            Ok(data) => {
                let short = (block_end - at) as usize - data.len().min((block_end - at) as usize);
                out.extend_from_slice(&data);
                if short > 0 {
                    // The source ended inside the block: nothing more to give.
                    break;
                }
            }
            Err(_) => {
                let mut piece = at;
                while piece < block_end {
                    let piece_end = (piece + (4 << 10)).min(block_end);
                    match source.read_range(piece..piece_end) {
                        Ok(data) => out.extend_from_slice(&data),
                        Err(_) => {
                            out.resize(out.len() + (piece_end - piece) as usize, 0);
                            bad += piece_end - piece;
                        }
                    }
                    piece = piece_end;
                }
            }
        }
        at = block_end;
    }
    (out, bad)
}

fn io_error(e: io::Error) -> MediaError {
    MediaError::Helper(e.to_string())
}

/// `source` described, and a picture of it if `frame` is set, through a
/// helper started for the occasion.
pub fn inspect_once(
    setup: &MediaSetup,
    source: &dyn DataSource,
    frame: Option<FrameWanted>,
) -> Result<Inspection, MediaError> {
    HelperSession::start(setup)?.inspect(source, frame)
}

/// A decoded picture as a PNG.
pub fn frame_png(frame: &Frame) -> Option<Vec<u8>> {
    if !frame.is_valid() {
        return None;
    }
    let mut data = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut data, frame.width, frame.height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(&frame.rgb).ok()?;
        writer.finish().ok()?;
    }
    Some(data)
}

// ----------------------------------------------- the application's setting

static CONFIGURED: Mutex<Option<MediaSetup>> = Mutex::new(None);

/// Says where the helper and its engine are (the application, at start-up;
/// `None` where they are not): the viewer then decodes a picture of a video.
/// Process-wide, like the temporary folder of `filesystem::archive`.
pub fn configure(setup: Option<MediaSetup>) {
    *CONFIGURED.lock().unwrap_or_else(PoisonError::into_inner) = setup;
}

/// What [`configure`] was given.
pub fn configured() -> Option<MediaSetup> {
    CONFIGURED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

// ------------------------------------------------------------- discovery

/// Whether the helper can put itself in the operating system's sandbox here
/// (it refuses to run where it cannot).
pub fn sandbox_available() -> bool {
    crate::ocr::sandbox_available()
}

/// What is installed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MediaAvailability {
    pub helper: Option<PathBuf>,
    pub library: Option<PathBuf>,
}

impl MediaAvailability {
    pub fn usable(&self) -> bool {
        self.helper.is_some() && self.library.is_some()
    }
}

fn is_media_library(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    path.is_file()
        && (name.starts_with("libforensics_media") || name.starts_with("forensics_media"))
        // This system's kind of library only: a folder copied from another
        // system may hold theirs too.
        && if cfg!(windows) {
            name.ends_with(".dll")
        } else if cfg!(target_os = "macos") {
            name.ends_with(".dylib")
        } else {
            name.contains(".so")
        }
}

/// Looks for the helper beside `exe_dir` and the engine under `root`
/// (`lib/`).
pub fn locate(exe_dir: &Path, root: &Path) -> MediaAvailability {
    let helper_name = if cfg!(windows) {
        "forensics-media-helper.exe"
    } else {
        "forensics-media-helper"
    };
    let helper = Some(exe_dir.join(helper_name)).filter(|p| p.is_file());
    let mut libraries: Vec<PathBuf> = [root.join("lib"), root.to_path_buf()]
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_media_library(p))
        .collect();
    libraries.sort();
    MediaAvailability {
        helper,
        library: libraries.into_iter().next(),
    }
}

#[cfg(test)]
mod tests;
