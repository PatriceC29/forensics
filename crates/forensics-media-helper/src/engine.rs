//! What reads a recording: FFmpeg, or a stand-in for the tests.

use std::io;

use forensics_media_protocol::{Frame, FrameWanted, Inspection, NextWanted, Picture, Slab, Sound};

/// Where the engine gets the recording's bytes: the application, asked one
/// range at a time. The engine can name nothing else.
pub trait Source {
    /// Up to `len` bytes from `offset` (fewer at the end of the file).
    fn read_at(&mut self, offset: u64, len: u32) -> io::Result<Vec<u8>>;
}

pub trait Engine {
    fn name(&self) -> String;
    /// Describes the recording of `size` bytes and, if `frame` is set, gives
    /// one picture of it.
    fn inspect(
        &mut self,
        size: u64,
        frame: Option<FrameWanted>,
        source: &mut dyn Source,
    ) -> Result<Inspection, String>;
    /// Opens the recording of `size` bytes for playback (closing the previous).
    fn open(&mut self, size: u64, source: &mut dyn Source) -> Result<Inspection, String>;
    /// Puts the playback at `time_us`; whether it could be (a recording that
    /// does not seek goes on from where it is).
    fn seek(&mut self, time_us: i64, source: &mut dyn Source) -> Result<bool, String>;
    /// The next stretch of the recording.
    fn next(&mut self, wanted: NextWanted, source: &mut dyn Source) -> Result<Slab, String>;
    /// Closes the recording opened for playback.
    fn close(&mut self);
}

/// An engine that decodes nothing: it reports the first bytes it is given and
/// a 2 x 1 picture, to test the protocol and the process without FFmpeg.
pub struct Fake {
    probe_port: Option<u16>,
    /// Playback: where it is, in microseconds; none when nothing is open.
    position: Option<i64>,
}

/// The stand-in's recording: ten seconds, 25 pictures a second, a mono sound.
const FAKE_LENGTH_US: i64 = 10_000_000;
const FAKE_PICTURE_US: i64 = 40_000;
const FAKE_SOUND_US: i64 = 100_000;
const FAKE_RATE: u32 = 8000;

impl Fake {
    pub fn new(probe_port: Option<u16>) -> Self {
        // Opens the network library while it still can (Windows' `WSAStartup`),
        // so the probe tests the sandbox and not an uninitialised socket layer.
        let _ = std::net::UdpSocket::bind("127.0.0.1:0");
        Fake {
            probe_port,
            position: None,
        }
    }
}

impl Engine for Fake {
    fn name(&self) -> String {
        "fake".into()
    }

    fn inspect(
        &mut self,
        size: u64,
        frame: Option<FrameWanted>,
        source: &mut dyn Source,
    ) -> Result<Inspection, String> {
        // A recording of 3 bytes asks the stand-in what the process may still do.
        if size == 3 {
            let file = if cfg!(windows) {
                std::env::var_os("USERPROFILE").is_some_and(|h| std::fs::read_dir(h).is_ok())
            } else {
                std::fs::File::open("/etc/hosts").is_ok()
            };
            let net = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.probe_port.unwrap_or(9))),
                std::time::Duration::from_secs(2),
            )
            .map(|_| true)
            .unwrap_or_else(|e| {
                // Denied: EPERM (macOS's sandbox), or ENOSYS (38: Linux's
                // filter answers every refused call so).
                let denied = e.kind() == io::ErrorKind::PermissionDenied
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
            return Ok(inspection(format!(
                "file={file} net={net} process={process}"
            )));
        }
        let head = source.read_at(0, 16).map_err(|e| e.to_string())?;
        let sum: u64 = head.iter().map(|b| u64::from(*b)).sum();
        let mut i = inspection(format!("fake size={size} head={} sum={sum}", head.len()));
        if let Some(w) = frame {
            i.frame = Some(Frame {
                width: 2,
                height: 1,
                rgb: vec![w.at_permille as u8, 0, 0, 0, 0, 255],
            });
            i.frame_error = None;
        }
        Ok(i)
    }

    fn open(&mut self, size: u64, source: &mut dyn Source) -> Result<Inspection, String> {
        // Reads the first bytes, as a real engine does, so the protocol's byte
        // requests are exercised.
        let head = source.read_at(0, 16).map_err(|e| e.to_string())?;
        self.position = Some(0);
        let mut i = inspection(format!("fake size={size} head={}", head.len()));
        i.duration_us = Some(FAKE_LENGTH_US);
        Ok(i)
    }

    fn seek(&mut self, time_us: i64, _source: &mut dyn Source) -> Result<bool, String> {
        let at = self.position.as_mut().ok_or("no recording is open")?;
        *at = time_us.clamp(0, FAKE_LENGTH_US);
        Ok(true)
    }

    fn next(&mut self, wanted: NextWanted, _source: &mut dyn Source) -> Result<Slab, String> {
        let from = self.position.ok_or("no recording is open")?;
        let to = (from + wanted.span_us).min(FAKE_LENGTH_US);
        let mut slab = Slab::default();
        let step = if wanted.keyframes_only {
            1_000_000
        } else {
            FAKE_PICTURE_US
        };
        let mut t = (from + step - 1) / step * step;
        let mut n = 0u64;
        while t < to {
            if n.is_multiple_of(u64::from(wanted.every.max(1))) {
                slab.pictures.push(Picture {
                    time_us: t,
                    frame: Frame {
                        width: 2,
                        height: 1,
                        rgb: vec![(t / 1000 % 256) as u8, 0, 0, 0, 0, 255],
                    },
                });
            }
            n += 1;
            t += step;
        }
        if wanted.audio {
            let mut t = (from + FAKE_SOUND_US - 1) / FAKE_SOUND_US * FAKE_SOUND_US;
            while t < to {
                slab.sounds.push(Sound {
                    time_us: t,
                    sample_rate: FAKE_RATE,
                    channels: 1,
                    pcm: vec![0; (FAKE_RATE as usize / 10) * 2],
                });
                t += FAKE_SOUND_US;
            }
        }
        slab.end = to >= FAKE_LENGTH_US;
        self.position = Some(to);
        Ok(slab)
    }

    fn close(&mut self) {
        self.position = None;
    }
}

fn inspection(format: String) -> Inspection {
    Inspection {
        format,
        duration_us: None,
        bit_rate: 0,
        streams: Vec::new(),
        tags: Vec::new(),
        frame: None,
        frame_error: None,
    }
}
