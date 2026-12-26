//! OCR through `forensics-ocr-helper`: pictures in, text out.
//!
//! Tesseract is C++ and reads untrusted pictures, so it never runs in the
//! application: a helper process holds it, sandboxed by the operating system
//! once its data is loaded (no file, no network, no process --
//! `forensics-ocr-protocol` has no way to ask for more). A picture the engine
//! chokes on costs the helper, not the application: a request past its time
//! kills the helper, and the next one starts a new one.
//!
//! The engine's pieces ship apart from the program, in a folder
//! (`<app data>/ocr`): `lib/` (Tesseract's libraries) and `tessdata/` (the
//! `<language>.traineddata` files). [`locate`] says what is there.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use forensics_ocr_protocol::{
    read_message, write_message, Request, Response, MAX_PIXELS, MAX_SIDE, PROTOCOL_VERSION,
};

/// A picture, 8-bit grey, row after row.
#[derive(Debug, Clone)]
pub struct Gray {
    pub width: u32,
    pub height: u32,
    /// The resolution in dots per inch when known, else 0.
    pub dpi: u32,
    pub pixels: Vec<u8>,
}

impl Gray {
    /// Whether the picture is one the helper accepts.
    pub fn is_valid(&self) -> bool {
        self.width > 0
            && self.height > 0
            && self.width <= MAX_SIDE
            && self.height <= MAX_SIDE
            && u64::from(self.width) * u64::from(self.height) <= MAX_PIXELS
            && self.pixels.len() as u64 == u64::from(self.width) * u64::from(self.height)
    }

    /// `rgba` (8-bit, 4 bytes a pixel) as grey, transparency over white.
    pub fn from_rgba(width: u32, height: u32, dpi: u32, rgba: &[u8]) -> Gray {
        let pixels = rgba
            .chunks_exact(4)
            .map(|p| {
                let a = u32::from(p[3]);
                let over = |c: u8| (u32::from(c) * a + 255 * (255 - a)) / 255;
                // Rec. 601 luma.
                ((299 * over(p[0]) + 587 * over(p[1]) + 114 * over(p[2])) / 1000) as u8
            })
            .collect();
        Gray {
            width,
            height,
            dpi,
            pixels,
        }
    }
}

/// The text of a picture.
#[derive(Debug, Clone, PartialEq)]
pub struct Recognized {
    pub text: String,
    /// The engine's mean confidence, 0-100.
    pub confidence: i32,
}

#[derive(Debug)]
pub enum OcrError {
    /// The helper or the engine's pieces are not there.
    Unavailable(String),
    /// The helper failed or went away.
    Helper(String),
    /// The engine refused this picture.
    Engine(String),
    /// The helper took too long and was stopped.
    TimedOut,
}

impl std::fmt::Display for OcrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OcrError::Unavailable(m) | OcrError::Helper(m) | OcrError::Engine(m) => f.write_str(m),
            OcrError::TimedOut => f.write_str("OCR took too long"),
        }
    }
}

impl std::error::Error for OcrError {}

/// What a session needs.
#[derive(Debug, Clone)]
pub struct OcrSetup {
    pub helper: PathBuf,
    pub library: PathBuf,
    pub tessdata: PathBuf,
    /// Tesseract's language list: `fra+eng`.
    pub languages: String,
    /// A request taking longer than this ends the helper.
    pub timeout: Duration,
    /// More arguments for the helper (`--fake`, in tests).
    pub extra_args: Vec<String>,
}

impl OcrSetup {
    fn launch(&self) -> spawn::Launch {
        let mut args: Vec<std::ffi::OsString> = vec![
            "--lib".into(),
            self.library.clone().into(),
            "--tessdata".into(),
            self.tessdata.clone().into(),
            "--lang".into(),
            self.languages.clone().into(),
        ];
        args.extend(self.extra_args.iter().map(Into::into));
        spawn::Launch {
            helper: self.helper.clone(),
            args,
            readable: self
                .library
                .parent()
                .into_iter()
                .chain([self.tessdata.as_path()])
                .map(Into::into)
                .collect(),
        }
    }
}

/// A helper process that can be ended.
pub trait Terminate: Send {
    /// Ends it now.
    fn kill(&mut self);
    /// Whether it has ended.
    fn has_ended(&mut self) -> bool;
    /// Waits for it to be gone.
    fn wait(&mut self);
    /// Its exit code, once gone (`None`: ended by a signal).
    fn exit_code(&mut self) -> Option<i64>;
}

/// Ends a helper that did not get as far as its first answer, and says how it
/// left: its exit code is all a helper Windows could not load ever says.
pub(crate) fn how_it_left(process: &Killer) -> String {
    let mut p = process
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Its output closes just before it is gone: ended at once, its code would be ours.
    for _ in 0..50 {
        if p.has_ended() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    p.kill();
    p.wait();
    match p.exit_code() {
        Some(code) => format!("exit code {code:#x}"),
        None => "ended by a signal".into(),
    }
}

impl Terminate for Child {
    fn kill(&mut self) {
        let _ = Child::kill(self);
    }
    fn has_ended(&mut self) -> bool {
        self.try_wait().ok().flatten().is_some()
    }
    fn wait(&mut self) {
        let _ = Child::wait(self);
    }
    fn exit_code(&mut self) -> Option<i64> {
        Child::wait(self).ok()?.code().map(i64::from)
    }
}

pub(crate) type Killer = Arc<Mutex<dyn Terminate>>;

/// A session with the helper process.
pub type HelperSession = OcrSession<Box<dyn Read + Send>, Box<dyn Write + Send>>;

/// One running engine. Dropped, it ends the helper.
pub struct OcrSession<R: Read, W: Write> {
    from: BufReader<R>,
    to: BufWriter<W>,
    killer: Option<Killer>,
    timeout: Duration,
    pub engine: String,
    pub languages: String,
    /// Whether the operating system's sandbox is on in the helper.
    pub sandboxed: bool,
}

impl HelperSession {
    /// Starts the helper and waits for it to say it is ready.
    pub fn start(setup: &OcrSetup) -> Result<Self, OcrError> {
        let (stdout, stdin, process) = spawn::spawn(&setup.launch())
            .map_err(|e| OcrError::Unavailable(format!("{}: {e}", setup.helper.display())))?;
        let mut session =
            OcrSession::from_streams(stdout, stdin, setup.timeout, Some(process.clone()));
        match session.hello() {
            Ok(()) => Ok(session),
            Err(e) => {
                let left = how_it_left(&process);
                Err(OcrError::Unavailable(format!(
                    "the OCR engine did not start: {e} ({left})"
                )))
            }
        }
    }
}

impl<R: Read, W: Write> OcrSession<R, W> {
    /// A session over any streams (the helper's, or a test's); `killer`
    /// ends the helper when a request is past its time.
    pub fn from_streams(from: R, to: W, timeout: Duration, killer: Option<Killer>) -> Self {
        OcrSession {
            from: BufReader::new(from),
            to: BufWriter::new(to),
            killer,
            timeout,
            engine: String::new(),
            languages: String::new(),
            sandboxed: false,
        }
    }

    /// Says hello and takes the engine's description.
    pub fn hello(&mut self) -> Result<(), OcrError> {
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
                languages,
                sandboxed,
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    return Err(OcrError::Helper(format!(
                        "the OCR helper speaks protocol {protocol_version}, not {PROTOCOL_VERSION}"
                    )));
                }
                self.engine = engine;
                self.languages = languages;
                self.sandboxed = sandboxed;
                Ok(())
            }
            Response::Error(m) => Err(OcrError::Helper(m)),
            other => Err(OcrError::Helper(format!("unexpected answer {other:?}"))),
        }
    }

    /// The text of `picture`.
    pub fn recognize(&mut self, picture: &Gray) -> Result<Recognized, OcrError> {
        if !picture.is_valid() {
            return Err(OcrError::Engine("picture size out of range".into()));
        }
        let timer = self.arm_watchdog();
        let result = (|| {
            write_message(
                &mut self.to,
                &Request::Recognize {
                    width: picture.width,
                    height: picture.height,
                    dpi: picture.dpi,
                    gray: picture.pixels.clone(),
                },
            )
            .map_err(io_error)?;
            self.read()
        })();
        let timed_out = timer.disarm();
        match result {
            Ok(Response::Text { text, confidence }) => Ok(Recognized { text, confidence }),
            Ok(Response::Error(m)) => Err(OcrError::Engine(m)),
            Ok(other) => Err(OcrError::Helper(format!("unexpected answer {other:?}"))),
            Err(_) if timed_out => Err(OcrError::TimedOut),
            Err(e) => Err(e),
        }
    }

    fn read(&mut self) -> Result<Response, OcrError> {
        read_message(&mut self.from).map_err(io_error)
    }

    fn arm_watchdog(&self) -> Watchdog {
        arm_watchdog(self.killer.clone(), self.timeout)
    }
}

/// Kills the helper if the request is still running after `timeout`.
pub(crate) fn arm_watchdog(killer: Option<Killer>, timeout: Duration) -> Watchdog {
    let done = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let fired = Arc::new(Mutex::new(false));
    if let Some(child) = killer {
        let (done, fired) = (done.clone(), fired.clone());
        std::thread::spawn(move || {
            let (lock, cv) = &*done;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (guard, wait) = cv
                .wait_timeout_while(guard, timeout, |finished| !*finished)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if wait.timed_out() && !*guard {
                *fired
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
                if let Ok(mut c) = child.lock() {
                    c.kill();
                }
            }
        });
    }
    Watchdog { done, fired }
}

pub(crate) struct Watchdog {
    done: Arc<(Mutex<bool>, std::sync::Condvar)>,
    fired: Arc<Mutex<bool>>,
}

impl Watchdog {
    /// Stops the timer; whether it had fired.
    pub(crate) fn disarm(self) -> bool {
        let (lock, cv) = &*self.done;
        *lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        cv.notify_all();
        *self
            .fired
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl<R: Read, W: Write> Drop for OcrSession<R, W> {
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

fn io_error(e: io::Error) -> OcrError {
    OcrError::Helper(e.to_string())
}

/// What reads pictures: a session, or a stand-in.
pub trait PictureReader: Send {
    fn recognize(&mut self, picture: &Gray) -> Result<Recognized, OcrError>;
}

impl<R: Read + Send, W: Write + Send> PictureReader for OcrSession<R, W> {
    fn recognize(&mut self, picture: &Gray) -> Result<Recognized, OcrError> {
        OcrSession::recognize(self, picture)
    }
}

// ------------------------------------------------------------- discovery

/// Whether the helper can put itself in the operating system's sandbox here
/// (it refuses to run where it cannot).
pub fn sandbox_available() -> bool {
    cfg!(any(target_os = "macos", target_os = "linux", windows))
}

/// What is installed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OcrAvailability {
    pub helper: Option<PathBuf>,
    pub library: Option<PathBuf>,
    pub tessdata: PathBuf,
    /// The languages with data in `tessdata`.
    pub languages: Vec<String>,
}

impl OcrAvailability {
    /// Whether a session can start: the helper, the library and one language.
    pub fn usable(&self) -> bool {
        self.helper.is_some() && self.library.is_some() && !self.languages.is_empty()
    }
}

/// Where a system keeps Tesseract when it is installed as a package (Linux):
/// searched after the application's own folder.
#[derive(Debug, Clone, Default)]
pub struct SystemPaths {
    pub lib_dirs: Vec<PathBuf>,
    /// Folders holding `<language>.traineddata`, or holding folders named by a
    /// version that do (`/usr/share/tesseract-ocr/5/tessdata`).
    pub tessdata_dirs: Vec<PathBuf>,
}

impl SystemPaths {
    /// The usual places of the distributions' packages (`libtesseract5`,
    /// `tesseract-ocr-fra`...); none on the other systems, which ship their
    /// own copy.
    pub fn current() -> SystemPaths {
        if !cfg!(target_os = "linux") {
            return SystemPaths::default();
        }
        let p = |s: &str| PathBuf::from(s);
        SystemPaths {
            lib_dirs: [
                "/usr/lib/x86_64-linux-gnu",
                "/usr/lib/aarch64-linux-gnu",
                "/usr/lib64",
                "/usr/lib",
                "/usr/local/lib",
            ]
            .iter()
            .map(|d| p(d))
            .collect(),
            tessdata_dirs: [
                "/usr/share/tesseract-ocr",
                "/usr/share/tessdata",
                "/usr/share/tesseract/tessdata",
                "/usr/local/share/tessdata",
            ]
            .iter()
            .map(|d| p(d))
            .collect(),
        }
    }
}

fn is_tesseract_library(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    path.is_file()
        && (name.starts_with("libtesseract") || name.starts_with("tesseract"))
        && (name.ends_with(".dylib") || name.contains(".so") || name.ends_with(".dll"))
}

/// The library of `dirs`, a versioned one (`libtesseract.so.5`) before the
/// development link, which exists only where the `-dev` package is.
fn find_library(dirs: &[PathBuf]) -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_tesseract_library(p))
        .collect();
    found.sort();
    found.into_iter().next()
}

fn languages_in(dir: &Path) -> Vec<String> {
    let mut languages: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".traineddata"))
                // `osd` is orientation data, not a language.
                .filter(|l| *l != "osd")
                .map(str::to_string)
        })
        .collect();
    languages.sort();
    languages
}

/// Looks for the helper beside `exe_dir` and the engine under `root`
/// (`lib/`, `tessdata/`), then in the system's own places.
pub fn locate(exe_dir: &Path, root: &Path) -> OcrAvailability {
    locate_with(exe_dir, root, &SystemPaths::current())
}

pub fn locate_with(exe_dir: &Path, root: &Path, system: &SystemPaths) -> OcrAvailability {
    let helper_name = if cfg!(windows) {
        "forensics-ocr-helper.exe"
    } else {
        "forensics-ocr-helper"
    };
    let helper = Some(exe_dir.join(helper_name)).filter(|p| p.is_file());
    let library = find_library(&[root.join("lib"), root.to_path_buf()])
        .or_else(|| find_library(&system.lib_dirs));
    let mut tessdata = root.join("tessdata");
    let mut languages = languages_in(&tessdata);
    if languages.is_empty() {
        // The system's: a folder of data, or of versions each holding `tessdata`.
        let candidates = system.tessdata_dirs.iter().flat_map(|d| {
            let versions: Vec<PathBuf> = std::fs::read_dir(d)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path().join("tessdata"))
                .collect();
            std::iter::once(d.clone()).chain(versions)
        });
        for dir in candidates {
            let found = languages_in(&dir);
            if !found.is_empty() {
                tessdata = dir;
                languages = found;
                break;
            }
        }
    }
    OcrAvailability {
        helper,
        library,
        tessdata,
        languages,
    }
}

pub(crate) mod spawn;

#[cfg(test)]
mod tests;
