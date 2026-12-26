//! Starting the helper: a plain child process where the helper puts itself in
//! the system's sandbox (macOS, Linux), and a process created already inside
//! one on Windows (an AppContainer), where a process cannot put itself in one.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::Terminate;

/// What to start: the helper, its arguments, and the folders it must be able
/// to read (its engine's libraries and data -- the Windows sandbox grants
/// nothing else). Shared by the OCR and the media helpers.
pub(crate) struct Launch {
    pub helper: PathBuf,
    pub args: Vec<OsString>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub readable: Vec<PathBuf>,
}

type Streams = (
    Box<dyn Read + Send>,
    Box<dyn Write + Send>,
    Arc<Mutex<dyn Terminate>>,
);

#[cfg(not(windows))]
pub(crate) fn spawn(launch: &Launch) -> io::Result<Streams> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(&launch.helper)
        .args(&launch.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(io::Error::other("no pipes"));
    };
    Ok((
        Box::new(stdout),
        Box::new(stdin),
        Arc::new(Mutex::new(child)),
    ))
}

#[cfg(windows)]
pub(crate) fn spawn(launch: &Launch) -> io::Result<Streams> {
    windows_sandbox::spawn(launch)
}

#[cfg(windows)]
mod windows_sandbox;
