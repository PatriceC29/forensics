//! What reads a picture: Tesseract, or a stand-in for the tests.

pub trait Engine {
    fn name(&self) -> String;
    fn languages(&self) -> String;
    /// The text of an 8-bit grey picture and the mean confidence (0-100).
    fn recognize(
        &mut self,
        width: u32,
        height: u32,
        dpi: u32,
        gray: &[u8],
    ) -> Result<(String, i32), String>;
}

/// An engine that reads nothing: it reports the picture's size and the sum of
/// its pixels, to test the protocol and the process without Tesseract.
pub struct Fake {
    probe_port: Option<u16>,
}

impl Fake {
    pub fn new(probe_port: Option<u16>) -> Self {
        // Opens the network library while it still can (Windows' `WSAStartup`,
        // which Rust's standard library otherwise calls on first use -- and
        // panics on if it fails): the probe then tests the network itself.
        let _ = std::net::UdpSocket::bind("127.0.0.1:0");
        Fake { probe_port }
    }
}

impl Engine for Fake {
    fn name(&self) -> String {
        "fake".into()
    }
    fn languages(&self) -> String {
        "fake".into()
    }
    fn recognize(
        &mut self,
        w: u32,
        h: u32,
        dpi: u32,
        gray: &[u8],
    ) -> Result<(String, i32), String> {
        // A 3 x 3 picture asks the stand-in what the process may still do.
        if (w, h) == (3, 3) {
            // Windows: the user's own folder (the system's files stay
            // readable from an AppContainer).
            let file = if cfg!(windows) {
                std::env::var_os("USERPROFILE").is_some_and(|h| std::fs::read_dir(h).is_ok())
            } else {
                std::fs::File::open("/etc/hosts").is_ok()
            };
            // A port someone listens on: only the sandbox can refuse it.
            // Without one, a closed port answers too (only an access error
            // counts as denied).
            let net = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.probe_port.unwrap_or(9))),
                std::time::Duration::from_secs(2),
            )
            .map(|_| true)
            .unwrap_or_else(|e| {
                // Denied: EPERM (macOS's sandbox), or ENOSYS (38: Linux's
                // filter answers every refused call so).
                let denied = e.kind() == std::io::ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(1)
                    || (cfg!(target_os = "linux") && e.raw_os_error() == Some(38));
                self.probe_port.is_none() && !denied
            });
            let process = std::process::Command::new(if cfg!(windows) {
                r"C:\Windows\System32\cmd.exe"
            } else {
                "/bin/echo"
            })
            .output()
            .is_ok();
            return Ok((format!("file={file} net={net} process={process}"), 100));
        }
        let sum: u64 = gray.iter().map(|b| u64::from(*b)).sum();
        Ok((format!("fake {w}x{h} dpi={dpi} sum={sum}"), 100))
    }
}
