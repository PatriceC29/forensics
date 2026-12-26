use std::io::{Read, Write};
use std::sync::mpsc;

use super::*;
use crate::datasource::memory::BytesSource;

/// A pipe made of a channel, for the two ends of a session in one process.
struct Pipe(mpsc::Receiver<Vec<u8>>, Vec<u8>);
struct PipeWriter(mpsc::Sender<Vec<u8>>);

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1.is_empty() {
            match self.0.recv() {
                Ok(chunk) => self.1 = chunk,
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.1.len());
        buf[..n].copy_from_slice(&self.1[..n]);
        self.1.drain(..n);
        Ok(n)
    }
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = self.0.send(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn pipe() -> (PipeWriter, Pipe) {
    let (tx, rx) = mpsc::channel();
    (PipeWriter(tx), Pipe(rx, Vec::new()))
}

/// A session whose helper is a thread: it asks for the first and the last
/// bytes of the recording (`ask`), as an engine reading an index at the end
/// would, and describes what it received.
fn session(ask: Vec<(u64, u32)>) -> MediaSession<Pipe, PipeWriter> {
    let (to_helper, helper_in) = pipe();
    let (to_client, client_in) = pipe();
    std::thread::spawn(move || {
        let mut input = std::io::BufReader::new(helper_in);
        let mut output = to_client;
        let mut send = |r: &Response| write_message(&mut output, r).is_ok();
        while let Ok(request) = read_message::<_, Request>(&mut input) {
            match request {
                Request::Hello { .. } => {
                    if !send(&Response::Ready {
                        protocol_version: PROTOCOL_VERSION,
                        engine: "test".into(),
                        sandboxed: true,
                    }) {
                        return;
                    }
                }
                Request::Inspect { size, .. } => {
                    let mut seen = Vec::new();
                    for &(offset, len) in &ask {
                        let offset = if offset == u64::MAX {
                            size - u64::from(len)
                        } else {
                            offset
                        };
                        if !send(&Response::Need { offset, len }) {
                            return;
                        }
                        match read_message::<_, Request>(&mut input) {
                            Ok(Request::Range { offset: o, data }) if o == offset => {
                                seen.extend(data)
                            }
                            _ => return,
                        }
                    }
                    let format = format!("{size}:{seen:?}");
                    if !send(&Response::Inspected(Box::new(Inspection {
                        format,
                        duration_us: None,
                        bit_rate: 0,
                        streams: vec![],
                        tags: vec![],
                        frame: None,
                        frame_error: None,
                    }))) {
                        return;
                    }
                }
                _ => return,
            }
        }
    });
    MediaSession::from_streams(client_in, to_helper, Duration::from_secs(5), None)
}

#[test]
fn the_helper_is_given_the_ranges_it_asks_for() {
    let data: Vec<u8> = (0..100).collect();
    let source = BytesSource::new(data);
    let mut s = session(vec![(0, 3), (u64::MAX, 2), (98, 50)]);
    s.hello().unwrap();
    assert_eq!(s.engine, "test");
    let i = s.inspect(&source, None).unwrap();
    // The last range is cut at the end of the recording.
    assert_eq!(i.format, "100:[0, 1, 2, 98, 99, 98, 99]");
    // The session serves a second recording too.
    let i = s.inspect(&BytesSource::new(vec![7; 5]), None).unwrap();
    assert_eq!(i.format, "5:[7, 7, 7, 7, 7]");
}

#[test]
fn a_range_past_the_limit_is_refused_and_an_empty_recording_too() {
    let mut s = session(vec![(0, MAX_RANGE_BYTES + 1)]);
    s.hello().unwrap();
    assert!(matches!(
        s.inspect(&BytesSource::new(vec![1; 10]), None),
        Err(MediaError::Helper(_))
    ));
    let mut s = session(vec![]);
    s.hello().unwrap();
    assert!(matches!(
        s.inspect(&BytesSource::new(vec![]), None),
        Err(MediaError::Engine(_))
    ));
}

#[test]
fn a_picture_becomes_a_png() {
    let frame = Frame {
        width: 2,
        height: 1,
        rgb: vec![255, 0, 0, 0, 0, 255],
    };
    let png = frame_png(&frame).unwrap();
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    assert!(frame_png(&Frame {
        width: 2,
        height: 2,
        rgb: vec![0; 3],
    })
    .is_none());
}

#[test]
fn the_helper_and_the_library_are_looked_for_in_their_places() {
    let dir = std::env::temp_dir().join(format!("media-locate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("root/lib")).unwrap();
    assert!(!locate(&dir, &dir.join("root")).usable());
    let helper = if cfg!(windows) {
        "forensics-media-helper.exe"
    } else {
        "forensics-media-helper"
    };
    std::fs::write(dir.join(helper), b"x").unwrap();
    let lib = if cfg!(windows) {
        "forensics_media.dll"
    } else if cfg!(target_os = "macos") {
        "libforensics_media.dylib"
    } else {
        "libforensics_media.so"
    };
    // Another system's library beside it is not taken.
    std::fs::write(dir.join("root/lib/libforensics_media.foreign"), b"x").unwrap();
    std::fs::write(dir.join("root/lib").join(lib), b"x").unwrap();
    let found = locate(&dir, &dir.join("root"));
    assert!(found.usable());
    assert!(found.library.unwrap().ends_with(lib));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Needs the helper built (`cargo build -p forensics-media-helper`). The
/// helper started the way the application starts it -- an AppContainer on
/// Windows, its own sandbox elsewhere -- can open no file, reach no network and
/// start no process (the stand-in engine probes that when it is handed a
/// recording of 3 bytes).
#[test]
#[ignore]
fn real_the_helper_started_by_the_application_is_sandboxed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let helper = root.join(if cfg!(windows) {
        "target/debug/forensics-media-helper.exe"
    } else {
        "target/debug/forensics-media-helper"
    });
    assert!(helper.is_file(), "{helper:?}");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let setup = MediaSetup {
        helper,
        // Ignored by the stand-in, but a path the sandbox can read.
        library: root.join("src-tauri/media/README.md"),
        timeout: Duration::from_secs(30),
        // A port someone listens on: only the sandbox can refuse it.
        extra_args: vec![
            "--fake".into(),
            "--probe-port".into(),
            listener.local_addr().unwrap().port().to_string(),
        ],
    };
    let mut session = HelperSession::start(&setup).unwrap();
    assert!(session.sandboxed);
    let probe = session
        .inspect(&BytesSource::new(vec![0; 3]), None)
        .unwrap();
    assert_eq!(probe.format, "file=false net=false process=false");
}

/// A session whose helper plays a fake recording: `Open` asks for the first
/// byte, `Next` gives a slab (a bad one when `bad`).
fn playing_session(bad: bool) -> MediaSession<Pipe, PipeWriter> {
    use forensics_media_protocol::{Picture, Slab};
    let (to_helper, helper_in) = pipe();
    let (to_client, client_in) = pipe();
    std::thread::spawn(move || {
        let mut input = std::io::BufReader::new(helper_in);
        let mut output = to_client;
        let mut send = |r: &Response| write_message(&mut output, r).is_ok();
        let mut at = 0i64;
        while let Ok(request) = read_message::<_, Request>(&mut input) {
            let ok = match request {
                Request::Hello { .. } => send(&Response::Ready {
                    protocol_version: PROTOCOL_VERSION,
                    engine: "test".into(),
                    sandboxed: true,
                }),
                Request::Open { size } => {
                    if !send(&Response::Need { offset: 0, len: 1 }) {
                        return;
                    }
                    let Ok(Request::Range { data, .. }) = read_message::<_, Request>(&mut input)
                    else {
                        return;
                    };
                    send(&Response::Opened(Box::new(Inspection {
                        format: format!("{size}:{data:?}"),
                        duration_us: Some(5_000_000),
                        bit_rate: 0,
                        streams: vec![],
                        tags: vec![],
                        frame: None,
                        frame_error: None,
                    })))
                }
                Request::Seek { time_us } => {
                    at = time_us;
                    send(&Response::Seeked { exact: true })
                }
                Request::Next(w) => {
                    let frame = Frame {
                        width: 1,
                        height: 1,
                        rgb: if bad { vec![0] } else { vec![1, 2, 3] },
                    };
                    let slab = Slab {
                        pictures: vec![Picture { time_us: at, frame }],
                        sounds: vec![],
                        end: at + w.span_us >= 5_000_000,
                        ..Default::default()
                    };
                    at += w.span_us;
                    send(&Response::Slab(slab))
                }
                Request::Close => send(&Response::Closed),
                _ => return,
            };
            if !ok {
                return;
            }
        }
    });
    MediaSession::from_streams(client_in, to_helper, Duration::from_secs(5), None)
}

#[test]
fn a_recording_is_played_in_slabs_from_the_ranges_the_helper_asks_for() {
    let source = BytesSource::new(vec![9, 8, 7]);
    let mut s = playing_session(false);
    s.hello().unwrap();
    let info = s.open_player(&source).unwrap();
    assert_eq!(info.format, "3:[9]");
    let wanted = NextWanted {
        span_us: 2_000_000,
        every: 1,
        keyframes_only: false,
        audio: true,
        max_side: 320,
    };
    assert!(s.seek(&source, 1_000_000).unwrap());
    let slab = s.next(&source, wanted).unwrap();
    assert_eq!(slab.pictures[0].time_us, 1_000_000);
    assert!(!slab.end);
    // The span is bounded whatever the caller asks.
    let slab = s
        .next(
            &source,
            NextWanted {
                span_us: i64::MAX,
                ..wanted
            },
        )
        .unwrap();
    assert!(slab.end);
    s.close_player(&source).unwrap();
    // An empty recording is refused before the helper hears of it.
    assert!(matches!(
        s.open_player(&BytesSource::new(vec![])),
        Err(MediaError::Engine(_))
    ));
}

#[test]
fn a_slab_that_does_not_add_up_is_refused() {
    let source = BytesSource::new(vec![1]);
    let mut s = playing_session(true);
    s.hello().unwrap();
    s.open_player(&source).unwrap();
    let wanted = NextWanted {
        span_us: 1_000_000,
        every: 1,
        keyframes_only: false,
        audio: false,
        max_side: 64,
    };
    assert!(matches!(
        s.next(&source, wanted),
        Err(MediaError::Helper(_))
    ));
}

/// Playback through the real helper and the real engine (`cargo build -p
/// forensics-media-helper`, the engine in `src-tauri/media/lib`): a film is
/// opened, played a second at a time and timed -- how much faster than the
/// recording the engine decodes. `FORENSICS_MEDIA_FILM=<file>` plays that file
/// instead of the one made with the system's `ffmpeg`.
#[test]
#[ignore]
fn real_a_film_plays_through_the_helper() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let helper = root.join("target/debug/forensics-media-helper");
    let library = root.join("src-tauri/media/lib/libforensics_media.dylib");
    let film = match std::env::var_os("FORENSICS_MEDIA_FILM") {
        Some(f) => std::path::PathBuf::from(f),
        None => {
            let out = std::env::temp_dir().join(format!("play-{}.mp4", std::process::id()));
            let ok = std::process::Command::new("/opt/homebrew/bin/ffmpeg")
                .args([
                    "-v",
                    "error",
                    "-y",
                    "-f",
                    "lavfi",
                    "-i",
                    "testsrc2=duration=10:size=1920x1080:rate=30",
                    "-f",
                    "lavfi",
                    "-i",
                    "sine=frequency=440:duration=10",
                    "-c:v",
                    "libx264",
                    "-pix_fmt",
                    "yuv420p",
                    "-g",
                    "60",
                    "-c:a",
                    "aac",
                    "-shortest",
                ])
                .arg(&out)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return;
            }
            out
        }
    };
    let file = crate::datasource::file_source::FileDataSource::open(&film).unwrap();
    // `FORENSICS_MEDIA_BAD=<start>,<length>`: that region reads as a bad sector does.
    let bad = std::env::var("FORENSICS_MEDIA_BAD").ok().and_then(|v| {
        let (a, b) = v.split_once(',')?;
        let start: u64 = a.parse().ok()?;
        Some(start..start + b.parse::<u64>().ok()?)
    });
    struct Bad(
        crate::datasource::file_source::FileDataSource,
        Option<std::ops::Range<u64>>,
    );
    impl DataSource for Bad {
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let end = offset + buf.len() as u64;
            if self
                .1
                .as_ref()
                .is_some_and(|r| offset < r.end && end > r.start)
            {
                return Err(io::Error::other("unreadable"));
            }
            self.0.read_at(offset, buf)
        }
        fn metadata(&self) -> &crate::datasource::SourceMetadata {
            self.0.metadata()
        }
    }
    let source = Bad(file, bad);
    let setup = MediaSetup {
        helper,
        library,
        timeout: Duration::from_secs(60),
        extra_args: Vec::new(),
    };
    let mut s = HelperSession::start(&setup).unwrap();
    println!("engine {} sandboxed {}", s.engine, s.sandboxed);
    let info = s.open_player(&source).unwrap();
    println!(
        "{} duration {:?} streams {:?}",
        info.format,
        info.duration_us,
        info.streams
            .iter()
            .map(|x| (x.kind, x.codec.clone(), x.width, x.height))
            .collect::<Vec<_>>()
    );
    let normal = NextWanted {
        span_us: 1_000_000,
        every: 1,
        keyframes_only: false,
        audio: true,
        max_side: 720,
    };
    let started = std::time::Instant::now();
    let (mut pictures, mut sounds, mut media_us) = (0, 0, 0i64);
    for _ in 0..30 {
        let t = std::time::Instant::now();
        let slab = s.next(&source, normal).unwrap();
        pictures += slab.pictures.len();
        sounds += slab.sounds.len();
        media_us += 1_000_000;
        println!(
            "slab: {} pictures {} sounds in {:?}, first {:?}, damaged {} unreadable {}",
            slab.pictures.len(),
            slab.sounds.len(),
            t.elapsed(),
            slab.pictures.first().map(|p| p.time_us),
            slab.damaged,
            slab.unreadable_bytes
        );
        if slab.end {
            break;
        }
    }
    let took = started.elapsed();
    println!(
        "{pictures} pictures, {sounds} sound blocks of ~{} s in {took:?}: x{:.1} of real time",
        media_us / 1_000_000,
        10.0 / took.as_secs_f64()
    );
    assert!(pictures >= 100);
    // ×8: 8 s of media in one slab, one picture of eight.
    s.seek(&source, 0).unwrap();
    let t = std::time::Instant::now();
    let fast = s
        .next(
            &source,
            NextWanted {
                span_us: 8_000_000,
                every: 8,
                audio: false,
                ..normal
            },
        )
        .unwrap();
    println!("x8: {} pictures in {:?}", fast.pictures.len(), t.elapsed());
    s.seek(&source, 0).unwrap();
    let t = std::time::Instant::now();
    let scan = s
        .next(
            &source,
            NextWanted {
                span_us: 16_000_000,
                keyframes_only: true,
                audio: false,
                ..normal
            },
        )
        .unwrap();
    println!(
        "x16 scan: {} pictures in {:?}",
        scan.pictures.len(),
        t.elapsed()
    );
    s.close_player(&source).unwrap();
}

/// A source with a bad region: a read that touches it fails, as a bad sector does.
struct Flaky {
    inner: BytesSource,
    bad: std::ops::Range<u64>,
}

impl DataSource for Flaky {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let end = offset + buf.len() as u64;
        if offset < self.bad.end && end > self.bad.start {
            return Err(io::Error::other("unreadable"));
        }
        self.inner.read_at(offset, buf)
    }
    fn metadata(&self) -> &crate::datasource::SourceMetadata {
        self.inner.metadata()
    }
}

#[test]
fn an_unreadable_region_is_given_as_zeros_for_playback_and_counted() {
    let data: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
    let source = Flaky {
        inner: BytesSource::new(data.clone()),
        bad: 100_000..104_096 + 4096,
    };
    // Strict reading: the region is the end (nothing); lenient: zeros in place of the
    // bad pieces only, the rest as it is.
    let (got, bad) = read_lenient(&source, 0..300_000);
    assert_eq!(got.len(), 300_000);
    assert_eq!(bad, 12_288);
    // The pieces of 4 KiB that touch the bad region (100000..108192) are zeros: three of
    // them, from 98304 to 110592; everything else is as it is.
    assert_eq!(&got[..98_304], &data[..98_304]);
    assert!(got[98_304..110_592].iter().all(|&b| b == 0));
    assert_eq!(&got[110_592..], &data[110_592..]);
    // A readable range costs nothing.
    let (got, bad) = read_lenient(&source, 0..1000);
    assert_eq!((got.as_slice(), bad), (&data[..1000], 0));
    // Past the end: what is there.
    let (got, _) = read_lenient(&BytesSource::new(vec![1; 10]), 5..100);
    assert_eq!(got.len(), 5);
}

/// `FORENSICS_AMR=<a .amr recording>`, with the helper built (`cargo build -p
/// forensics-media-helper`) and its library (`src-tauri/media/lib`): the helper
/// decodes a telephone recording (a voicemail) for the player. Run alone.
#[test]
#[ignore]
fn real_an_amr_voicemail_is_decoded_by_the_media_helper() {
    let Some(path) = std::env::var_os("FORENSICS_AMR") else {
        return;
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = locate(&root.join("target/debug"), &root.join("src-tauri/media"));
    assert!(found.usable(), "{found:?}");
    let setup = MediaSetup {
        helper: found.helper.unwrap(),
        library: found.library.unwrap(),
        timeout: std::time::Duration::from_secs(60),
        extra_args: Vec::new(),
    };
    let mut session = MediaSession::start(&setup).unwrap();
    let source = BytesSource::new(std::fs::read(path).unwrap());
    let info = session.open_player(&source).unwrap();
    println!(
        "{} {:?} us, streams {:?}",
        info.format,
        info.duration_us,
        info.streams
            .iter()
            .map(|s| (&s.codec, s.sample_rate, s.channels))
            .collect::<Vec<_>>()
    );
    let slab = session
        .next(
            &source,
            NextWanted {
                span_us: 2_000_000,
                every: 1,
                keyframes_only: false,
                audio: true,
                max_side: 64,
            },
        )
        .unwrap();
    let samples: usize = slab.sounds.iter().map(|s| s.pcm.len()).sum();
    println!(
        "{} sound blocks, {samples} bytes of sound, end {}",
        slab.sounds.len(),
        slab.end
    );
    assert!(samples > 0);
}
