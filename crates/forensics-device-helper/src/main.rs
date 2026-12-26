//! Privileged raw block-device helper (cahier des charges §23 Phase 2).
//!
//! Deliberately minimal: this binary does raw block I/O and nothing else —
//! no UI, no dependency on `forensics-core` or `tauri` — since it is the
//! only part of the application ever launched with elevated (admin/root)
//! privileges. `src-tauri` launches it on demand, with OS-native elevation,
//! and talks to it over the transport named on the command line.

mod device;
mod logging;
mod state;

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use forensics_device_protocol::{
    read_message, write_message, ProtocolError, Request, Response, PROTOCOL_VERSION,
};

use state::HelperState;

/// No device open and no request for this long: assume the main app is
/// gone (or forgot about us) and exit, rather than holding elevated rights
/// indefinitely in the background.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(5);

struct Args {
    transport: String,
    name: String,
    /// The app process that launched us: the only one allowed to connect.
    client_pid: u32,
    /// Windows: the app user's SID -- the only account the pipe admits.
    #[cfg_attr(not(windows), allow(dead_code))]
    client_sid: Option<String>,
}

const USAGE: &str = "usage: forensics-device-helper --transport <socket|pipe> --name <path> \
                     --client-pid <pid> [--client-sid <sid>]";

fn parse_args() -> Args {
    let mut transport = None;
    let mut name = None;
    let mut client_pid = None;
    let mut client_sid = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--transport" => transport = args.next(),
            "--name" => name = args.next(),
            "--client-pid" => client_pid = args.next().and_then(|p| p.parse().ok()),
            "--client-sid" => client_sid = args.next(),
            _ => {}
        }
    }
    Args {
        transport: transport.unwrap_or_else(|| "socket".to_string()),
        name: name.expect(USAGE),
        client_pid: client_pid.expect(USAGE),
        client_sid,
    }
}

/// Refuses a client that isn't the app that launched us: the socket/pipe
/// is reachable by more than that process (a socket's mode, an
/// administrator), and whoever holds it reads any disk raw.
fn check_client(peer_pid: io::Result<u32>, expected: u32) -> io::Result<()> {
    match peer_pid? {
        pid if pid == expected => Ok(()),
        pid => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refused a connection from process {pid} (expected {expected})"),
        )),
    }
}

/// The process at the other end of a Unix socket.
#[cfg(unix)]
fn peer_pid(stream: &std::os::unix::net::UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    #[cfg(target_os = "macos")]
    {
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: `fd` is a connected socket owned by `stream`; `pid`/`len`
        // are a correctly sized out-buffer for LOCAL_PEERPID.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid as u32)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: as above, SO_PEERCRED fills a `ucred`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.pid as u32)
    }
}

fn dispatch(state: &mut HelperState, req: Request) -> Response {
    match req {
        Request::Hello {
            client_protocol_version,
        } => {
            if client_protocol_version != PROTOCOL_VERSION {
                Response::Err(ProtocolError::VersionMismatch {
                    helper: PROTOCOL_VERSION,
                    client: client_protocol_version,
                })
            } else {
                Response::Hello {
                    helper_protocol_version: PROTOCOL_VERSION,
                    helper_pid: std::process::id(),
                }
            }
        }
        Request::ListDevices => match device::list_devices() {
            Ok(devices) => Response::Devices(devices),
            Err(e) => Response::Err(e),
        },
        Request::OpenDevice { device_id } => match device::open_device(state, &device_id) {
            Ok((handle, info)) => Response::Opened {
                handle,
                info: Box::new(info),
            },
            Err(e) => Response::Err(e),
        },
        Request::ReadAt {
            handle,
            offset,
            length,
        } => match device::read_at(state, handle, offset, length) {
            Ok(data) => Response::Data {
                bytes_read: data.len() as u32,
                data,
            },
            Err(e) => Response::Err(e),
        },
        Request::CloseDevice { handle } => {
            device::close_device(state, handle);
            Response::Closed
        }
        Request::Ping => Response::Pong,
    }
}

/// Serves exactly one long-lived connection over any already-connected,
/// bidirectional stream — matching the client's own single-connection
/// design (see `forensics_core::datasource::device`), so there is never
/// more than one privileged conversation happening, and no concurrency to
/// reason about inside the dispatch loop itself. Shared between the Unix
/// socket and Windows named-pipe transports, which differ only in how they
/// establish `stream`.
fn serve<S: Read + Write>(mut stream: S) -> io::Result<()> {
    logging::log("client connected");

    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let open_device_count = Arc::new(AtomicUsize::new(0));

    {
        let last_activity = last_activity.clone();
        let open_device_count = open_device_count.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(WATCHDOG_INTERVAL);
            let idle = last_activity
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .elapsed()
                > IDLE_TIMEOUT;
            if idle && open_device_count.load(Ordering::SeqCst) == 0 {
                logging::log("idle timeout with no device open, exiting");
                std::process::exit(0);
            }
        });
    }

    let mut state = HelperState::default();
    loop {
        let req: Request = match read_message(&mut stream) {
            Ok(req) => req,
            Err(e) => {
                logging::log(&format!("connection ended ({e}), exiting"));
                break;
            }
        };
        // Reads and pings come by the million in an acquisition: logged only
        // when they fail (a line each made ~100 MB a terabyte acquired).
        let routine = matches!(req, Request::ReadAt { .. } | Request::Ping);
        let kept = routine.then(|| req.clone());
        if !routine {
            logging::log(&format!("request: {req:?}"));
        }
        *last_activity.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
        let resp = dispatch(&mut state, req);
        let failed = matches!(resp, Response::Err(_));
        if let (Some(req), true) = (&kept, failed) {
            logging::log(&format!("request: {req:?}"));
        }
        if !routine || failed {
            logging::log(&format!("response: {}", logging::summarize_response(&resp)));
        }
        open_device_count.store(state.open_devices.len(), Ordering::SeqCst);
        if write_message(&mut stream, &resp).is_err() {
            logging::log("failed to write response, exiting");
            break;
        }
    }
    Ok(())
}

/// Binds the helper's socket at `socket_path`, connectable by the
/// unprivileged app.
#[cfg(unix)]
fn bind_socket(socket_path: &str) -> io::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::net::UnixListener;

    // Clean up a stale socket file left by a previous crashed run.
    let _ = std::fs::remove_file(socket_path);
    // The helper runs elevated (root), so the socket file `bind` creates
    // would be root-owned with root's umask -- typically 0755, which lacks
    // the write bit a non-root client's connect() needs (macOS/BSD require
    // write access on the socket path to connect), so the unprivileged app
    // would fail with EACCES. The socket is created 0666 directly, through
    // the umask, rather than chmod-ed afterwards: a chmod by path follows a
    // symlink swapped in between. The containing directory is private to
    // this user (their own $TMPDIR on macOS, a fresh 0700 directory on
    // Linux) and the peer's pid is checked: that is the access boundary,
    // not this file's mode bits. Single-threaded here (the watchdog starts
    // later), so the process-wide umask change can't leak elsewhere.
    // SAFETY: `umask` has no memory-safety preconditions.
    let previous = unsafe { libc::umask(0o111) };
    let bound = UnixListener::bind(socket_path);
    // SAFETY: as above.
    unsafe { libc::umask(previous) };
    bound
}

#[cfg(unix)]
fn run_unix_socket(socket_path: &str, client_pid: u32) -> io::Result<()> {
    let listener = bind_socket(socket_path)?;
    logging::log(&format!(
        "listening on {socket_path} (pid {})",
        std::process::id()
    ));

    let (stream, _) = listener.accept()?;
    check_client(peer_pid(&stream), client_pid)?;
    serve(stream)
}

#[cfg(windows)]
fn run_named_pipe(pipe_name: &str, client_pid: u32, client_sid: Option<&str>) -> io::Result<()> {
    let sid = client_sid.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, USAGE))?;
    let (stream, peer) = device_helper_windows_ipc::create_and_accept(pipe_name, sid)?;
    check_client(Ok(peer), client_pid)?;
    serve(stream)
}

fn main() {
    logging::init();
    let args = parse_args();
    match args.transport.as_str() {
        #[cfg(unix)]
        "socket" => {
            if let Err(e) = run_unix_socket(&args.name, args.client_pid) {
                logging::log(&format!("fatal: {e}"));
                std::process::exit(1);
            }
        }
        #[cfg(windows)]
        "pipe" => {
            if let Err(e) = run_named_pipe(&args.name, args.client_pid, args.client_sid.as_deref())
            {
                logging::log(&format!("fatal: {e}"));
                std::process::exit(1);
            }
        }
        other => {
            logging::log(&format!("unsupported transport '{other}' on this platform"));
            std::process::exit(1);
        }
    }
}

#[cfg(windows)]
mod device_helper_windows_ipc {
    //! Named-pipe transport setup. Kept in its own module (rather than
    //! inline in `main.rs`) purely for readability given how much Win32
    //! ceremony a secured named pipe requires.

    use std::fs::File;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::io::FromRawHandle;

    use windows::core::PCWSTR;
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn win_io_err(e: windows::core::Error) -> io::Error {
        io::Error::other(e.to_string())
    }

    /// Creates a named pipe server and blocks until a client connects,
    /// returning a `File` wrapping the connected pipe handle (so the shared
    /// `serve()` loop can use it via the ordinary `Read`/`Write` traits,
    /// exactly like a `UnixStream`).
    ///
    /// The security descriptor is the single highest-risk detail in the
    /// whole Phase 2 design (see the plan): a pipe created by this
    /// elevated (High integrity) process is High-labeled by default, and
    /// Windows' Mandatory Integrity Control blocks the unprivileged
    /// (Medium integrity) main app from writing to it even though the DACL
    /// would otherwise allow same-user access. `S:(ML;;;;;ME)` explicitly
    /// labels the pipe *object* Medium so a Medium-IL client can still
    /// write to it. This must be verified empirically against a real UAC
    /// elevation in the VM -- a wrong SDDL fails silently with
    /// `ERROR_ACCESS_DENIED`.
    /// Whether `sid` is a plain SID string (`S-1-5-21-...`): it goes into
    /// an SDDL string, where anything else could change its meaning.
    pub fn is_sid(sid: &str) -> bool {
        let mut parts = sid.split('-');
        parts.next() == Some("S")
            && parts.next() == Some("1")
            && sid.split('-').count() >= 3
            && sid
                .split('-')
                .skip(1)
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    }

    /// Returns the connected pipe and the client's process id.
    ///
    /// **Who may connect** (the access boundary of an elevated process):
    /// read/write is granted to the app user's own SID only -- not to every
    /// interactive user, so another account logged on to the same machine
    /// can't reach it -- plus SYSTEM and Administrators. The pipe is created
    /// as the *first instance* of its name, so a process that squatted the
    /// name first makes this fail instead of being served beside it; and the
    /// caller checks the client's process id against the app's.
    pub fn create_and_accept(pipe_name: &str, client_sid: &str) -> io::Result<(File, u32)> {
        if !is_sid(client_sid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid client SID",
            ));
        }
        let wide_name = to_wide(pipe_name);
        let sddl = to_wide(&format!(
            "D:(A;;GRGW;;;{client_sid})(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;;;;ME)"
        ));

        let mut security_descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut security_descriptor,
                None,
            )
            .map_err(win_io_err)?;
        }

        let security_attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: security_descriptor.0,
            bInheritHandle: false.into(),
        };

        let pipe_handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1, // max instances -- single, long-lived connection by design
                65536,
                65536,
                0,
                Some(&security_attributes),
            )
        };
        if pipe_handle.is_invalid() {
            return Err(io::Error::last_os_error());
        }

        crate::logging::log(&format!(
            "listening on pipe {pipe_name} (pid {})",
            std::process::id()
        ));

        unsafe {
            // Ok(()) means a client connected; ERROR_PIPE_CONNECTED means
            // one connected between creation and this call -- both are
            // success for our purposes.
            if let Err(e) = ConnectNamedPipe(pipe_handle, None) {
                if e.code() != windows::Win32::Foundation::ERROR_PIPE_CONNECTED.to_hresult() {
                    return Err(win_io_err(e));
                }
            }
        }

        // SAFETY: `pipe_handle` is a valid, connected, owned named-pipe
        // HANDLE; wrapping it in a `File` hands ownership to `File`'s Drop
        // (which calls CloseHandle), matching how `CreateNamedPipeW`
        // documents this handle should eventually be closed.
        let file = unsafe { File::from_raw_handle(pipe_handle.0 as *mut _) };
        let mut client_pid = 0u32;
        // SAFETY: `pipe_handle` is still owned (by `file`) and connected.
        unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut client_pid) }.map_err(win_io_err)?;
        Ok((file, client_pid))
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn only_a_plain_sid_is_accepted() {
            assert!(super::is_sid(
                "S-1-5-21-3623811015-3361044348-30300820-1013"
            ));
            assert!(super::is_sid("S-1-5-18"));
            for bad in [
                "",
                "S-1",
                "S-1-",
                "S-1-5-21)(A;;GA;;;WD",
                "s-1-5-18",
                "S-1-5-x",
            ] {
                assert!(!super::is_sid(bad), "{bad}");
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The process umask is shared by the tests that run in parallel: one
    /// that changes it (`bind_socket`) must not overlap one creating a
    /// folder, which then came out without its execute bit (and the socket
    /// in it failed to bind, now and then).
    static UMASK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The pid read off a connected socket is the connecting process's:
    /// the launching app is served, anyone else refused.
    #[test]
    fn only_the_launching_process_is_served() {
        let _umask = UMASK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("fdh-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        let (served, _) = listener.accept().unwrap();
        let me = std::process::id();
        assert_eq!(peer_pid(&served).unwrap(), me);
        assert!(check_client(peer_pid(&served), me).is_ok());
        assert!(check_client(peer_pid(&served), me + 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The socket is created connectable by the app (0666) without a chmod
    /// afterwards, and the process umask is put back.
    #[test]
    fn the_socket_is_created_writable_by_its_client() {
        use std::os::unix::fs::PermissionsExt;
        let _umask = UMASK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("fdh-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let before = unsafe { libc::umask(0o022) };
        let _listener = bind_socket(path.to_str().unwrap()).unwrap();
        let after = unsafe { libc::umask(before) };
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
        assert_eq!(after, 0o022);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
