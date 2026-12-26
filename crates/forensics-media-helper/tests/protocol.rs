//! The helper as a process: the protocol, the byte-range exchange, the sandbox
//! -- with the stand-in engine, and with FFmpeg when its library is built.

use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

use forensics_media_protocol::{
    read_message, write_message, FrameWanted, Inspection, NextWanted, Request, Response, Slab,
    StreamKind, PROTOCOL_VERSION,
};

struct Helper {
    child: std::process::Child,
    to: BufWriter<ChildStdin>,
    from: BufReader<ChildStdout>,
}

impl Helper {
    fn start(args: &[&str]) -> (Helper, Response) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_forensics-media-helper"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut to = BufWriter::new(child.stdin.take().unwrap());
        let mut from = BufReader::new(child.stdout.take().unwrap());
        write_message(
            &mut to,
            &Request::Hello {
                client_protocol_version: PROTOCOL_VERSION,
            },
        )
        .unwrap();
        let ready = read_message::<_, Response>(&mut from).unwrap();
        (Helper { child, to, from }, ready)
    }

    /// Asks for an inspection and answers every `Need` from `data`; returns
    /// the answer and how many ranges were asked.
    fn inspect(
        &mut self,
        data: &mut (impl Read + Seek),
        size: u64,
        frame: Option<FrameWanted>,
    ) -> (Response, usize) {
        write_message(&mut self.to, &Request::Inspect { size, frame }).unwrap();
        let mut asked = 0;
        loop {
            match read_message::<_, Response>(&mut self.from).unwrap() {
                Response::Need { offset, len } => {
                    asked += 1;
                    data.seek(SeekFrom::Start(offset)).unwrap();
                    let mut buf = vec![0; len as usize];
                    let mut n = 0;
                    while n < buf.len() {
                        let k = data.read(&mut buf[n..]).unwrap();
                        if k == 0 {
                            break;
                        }
                        n += k;
                    }
                    buf.truncate(n);
                    write_message(&mut self.to, &Request::Range { offset, data: buf }).unwrap();
                }
                other => return (other, asked),
            }
        }
    }

    /// Sends `request` and answers every `Need` from `data`; the answer and
    /// the number of ranges asked.
    fn ask(&mut self, data: &mut (impl Read + Seek), request: &Request) -> (Response, usize) {
        write_message(&mut self.to, request).unwrap();
        let mut asked = 0;
        loop {
            match read_message::<_, Response>(&mut self.from).unwrap() {
                Response::Need { offset, len } => {
                    asked += 1;
                    data.seek(SeekFrom::Start(offset)).unwrap();
                    let mut buf = vec![0; len as usize];
                    let mut n = 0;
                    while n < buf.len() {
                        let k = data.read(&mut buf[n..]).unwrap();
                        if k == 0 {
                            break;
                        }
                        n += k;
                    }
                    buf.truncate(n);
                    write_message(&mut self.to, &Request::Range { offset, data: buf }).unwrap();
                }
                other => return (other, asked),
            }
        }
    }

    fn slab(&mut self, data: &mut (impl Read + Seek), wanted: NextWanted) -> Slab {
        match self.ask(data, &Request::Next(wanted)).0 {
            Response::Slab(s) => s,
            other => panic!("{other:?}"),
        }
    }

    fn finish(mut self) {
        write_message(&mut self.to, &Request::Shutdown).unwrap();
        drop(self.to);
        assert!(self.child.wait().unwrap().success());
    }
}

#[test]
fn the_stand_in_asks_for_bytes_and_answers() {
    let (mut h, ready) = Helper::start(&["--fake", "--unsandboxed"]);
    match ready {
        Response::Ready {
            protocol_version,
            engine,
            sandboxed,
        } => {
            assert_eq!(protocol_version, PROTOCOL_VERSION);
            assert_eq!(engine, "fake");
            assert_eq!(
                sandboxed,
                cfg!(any(target_os = "macos", target_os = "linux"))
            );
        }
        other => panic!("{other:?}"),
    }
    let mut data = std::io::Cursor::new(vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let (r, asked) = h.inspect(
        &mut data,
        10,
        Some(FrameWanted {
            at_permille: 7,
            max_side: 64,
        }),
    );
    assert_eq!(asked, 1);
    let Response::Inspected(i) = r else {
        panic!("{r:?}")
    };
    assert_eq!(i.format, "fake size=10 head=10 sum=55");
    assert_eq!(i.frame.unwrap().rgb[0], 7);
    // A size out of range is an error and the helper goes on.
    let (r, asked) = h.inspect(&mut data, 0, None);
    assert!(matches!(r, Response::Error(_)));
    assert_eq!(asked, 0);
    let (r, _) = h.inspect(&mut data, 10, None);
    assert!(matches!(r, Response::Inspected(_)));
    h.finish();
}

fn wanted(span_us: i64, every: u16, keyframes_only: bool, audio: bool) -> NextWanted {
    NextWanted {
        span_us,
        every,
        keyframes_only,
        audio,
        max_side: 64,
    }
}

#[test]
fn the_stand_in_plays_a_recording_in_slabs() {
    let (mut h, _) = Helper::start(&["--fake", "--unsandboxed"]);
    let mut data = std::io::Cursor::new(vec![0u8; 64]);
    // Nothing is open yet.
    let (r, _) = h.ask(&mut data, &Request::Next(wanted(1_000_000, 1, false, true)));
    assert!(matches!(r, Response::Error(_)));
    let (r, asked) = h.ask(&mut data, &Request::Open { size: 64 });
    assert_eq!(asked, 1);
    let Response::Opened(info) = r else {
        panic!("{r:?}")
    };
    assert_eq!(info.duration_us, Some(10_000_000));
    // One second: 25 pictures and ten blocks of sound, in order.
    let slab = h.slab(&mut data, wanted(1_000_000, 1, false, true));
    assert_eq!(slab.pictures.len(), 25);
    assert_eq!(slab.sounds.len(), 10);
    assert!(!slab.end);
    assert!(slab
        .pictures
        .windows(2)
        .all(|w| w[0].time_us < w[1].time_us));
    // Every fourth picture, and no sound when it is not wanted.
    let slab = h.slab(&mut data, wanted(1_000_000, 4, false, false));
    assert_eq!(slab.pictures.len(), 7);
    assert!(slab.sounds.is_empty());
    assert_eq!(slab.pictures[0].time_us, 1_000_000);
    // A seek, then the end: the last slab says so.
    let (r, _) = h.ask(&mut data, &Request::Seek { time_us: 9_500_000 });
    assert!(matches!(r, Response::Seeked { exact: true }));
    let slab = h.slab(&mut data, wanted(5_000_000, 1, false, true));
    assert!(slab.end);
    assert_eq!(slab.pictures.first().map(|p| p.time_us), Some(9_520_000));
    // A fast scan gives one picture a second.
    h.ask(&mut data, &Request::Seek { time_us: 0 });
    let slab = h.slab(&mut data, wanted(5_000_000, 1, true, false));
    assert_eq!(slab.pictures.len(), 5);
    let (r, _) = h.ask(&mut data, &Request::Close);
    assert!(matches!(r, Response::Closed));
    let (r, _) = h.ask(&mut data, &Request::Next(wanted(1_000_000, 1, false, true)));
    assert!(matches!(r, Response::Error(_)));
    h.finish();
}

#[test]
fn a_client_that_goes_away_ends_the_helper() {
    let (mut h, _) = Helper::start(&["--fake", "--unsandboxed"]);
    drop(h.to);
    assert!(h.child.wait().unwrap().success());
}

#[test]
fn a_missing_engine_is_told_not_crashed_on() {
    let status = Command::new(env!("CARGO_BIN_EXE_forensics-media-helper"))
        .args([
            "--lib",
            "/nonexistent/libforensics_media.so",
            "--unsandboxed",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(3));
}

/// The point of the helper: once ready it can open no file, reach no network
/// and start no process (where the sandbox exists).
#[test]
fn the_sandbox_denies_files_network_and_processes() {
    let (mut h, _) = Helper::start(&["--fake", "--unsandboxed"]);
    let mut data = std::io::Cursor::new(vec![0u8; 3]);
    let (r, _) = h.inspect(&mut data, 3, None);
    let Response::Inspected(i) = r else {
        panic!("{r:?}")
    };
    println!("{}", i.format);
    if cfg!(any(target_os = "macos", target_os = "linux")) {
        assert_eq!(i.format, "file=false net=false process=false");
    }
    h.finish();
}

// ---------------------------------------------------------------- FFmpeg

fn library() -> Option<std::path::PathBuf> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src-tauri/media/lib");
    // This system's library only: the folder may hold another's, copied over.
    let name = if cfg!(windows) {
        "forensics_media.dll"
    } else if cfg!(target_os = "macos") {
        "libforensics_media.dylib"
    } else {
        "libforensics_media.so"
    };
    let found = Some(root.join(name)).filter(|p| p.exists());
    // A run that must exercise the engine (a machine where it was built) says so,
    // so a missing library is a failure, not a quiet skip.
    assert!(
        found.is_some() || std::env::var_os("FORENSICS_REQUIRE_MEDIA").is_none(),
        "{name} is not built in src-tauri/media/lib"
    );
    found
}

/// Makes a short recording with the system's `ffmpeg` (a test fixture, never
/// the helper's). `FORENSICS_MEDIA_FIXTURES=<folder>` is a store of them: one
/// already there is copied (a machine with no `ffmpeg` -- a VM -- runs the same
/// tests), one made is kept there. `None` when there is neither.
fn make(dir: &std::path::Path, name: &str, args: &[&str]) -> Option<std::path::PathBuf> {
    let out = dir.join(name);
    let store = std::env::var_os("FORENSICS_MEDIA_FIXTURES").map(std::path::PathBuf::from);
    if let Some(kept) = store.as_ref().map(|s| s.join(name)).filter(|k| k.exists()) {
        std::fs::copy(kept, &out).ok()?;
        return Some(out);
    }
    let ffmpeg = [
        "/opt/homebrew/bin/ffmpeg",
        "/usr/local/bin/ffmpeg",
        "/usr/bin/ffmpeg",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists())?;
    let ok = Command::new(ffmpeg)
        .args(["-v", "error", "-y"])
        .args(args)
        .arg(&out)
        .status()
        .ok()?
        .success();
    if ok {
        if let Some(store) = store {
            let _ = std::fs::create_dir_all(&store);
            let _ = std::fs::copy(&out, store.join(name));
        }
    }
    ok.then_some(out)
}

/// The helper's arguments to run the engine: sandboxed by itself where it can
/// (macOS, Linux); on Windows the application creates it inside an
/// AppContainer, which a test does not, so it runs without (the application's
/// own path is checked by the core's `real_*` test).
fn engine_args(lib: &str, sandboxed: bool) -> Vec<&str> {
    if sandboxed && !cfg!(windows) {
        vec!["--lib", lib]
    } else {
        vec!["--lib", lib, "--unsandboxed"]
    }
}

fn check_recording(lib: &str, path: &std::path::Path, expect_video: &str, sandboxed: bool) {
    let args = engine_args(lib, sandboxed);
    let (mut h, ready) = Helper::start(&args);
    let Response::Ready {
        engine,
        sandboxed: s,
        ..
    } = ready
    else {
        panic!("{ready:?}")
    };
    assert!(engine.starts_with("FFmpeg"), "{engine}");
    assert_eq!(
        s,
        sandboxed && !cfg!(windows) || cfg!(any(target_os = "macos", target_os = "linux"))
    );
    let mut file = std::fs::File::open(path).unwrap();
    let size = file.metadata().unwrap().len();
    let (r, asked) = h.inspect(
        &mut file,
        size,
        Some(FrameWanted {
            at_permille: 500,
            max_side: 96,
        }),
    );
    let Response::Inspected(i) = r else {
        panic!("{path:?}: {r:?}")
    };
    let i: Inspection = *i;
    println!(
        "{path:?}: {} -- {asked} ranges, {:?}",
        i.format, i.duration_us
    );
    let video = i
        .streams
        .iter()
        .find(|s| s.kind == StreamKind::Video)
        .expect("a video stream");
    assert_eq!(video.codec, expect_video);
    assert_eq!((video.width, video.height), (320, 180));
    assert!(i.duration_us.unwrap() > 1_500_000);
    let f = i
        .frame
        .unwrap_or_else(|| panic!("no frame: {:?}", i.frame_error));
    assert!(f.is_valid());
    assert_eq!((f.width, f.height), (96, 54));
    // The test source is a colour bar pattern: not one flat colour.
    assert!(f.rgb.iter().any(|b| *b != f.rgb[0]));
    // A second inspection on the same process works too.
    let (r, _) = h.inspect(&mut file, size, None);
    assert!(matches!(r, Response::Inspected(_)));
    h.finish();
}

#[test]
fn ffmpeg_reads_recordings_from_byte_ranges() {
    let Some(lib) = library() else {
        eprintln!("media library not built (scripts/media/build-ffmpeg-unix.sh): skipped");
        return;
    };
    let lib = lib.to_str().unwrap().to_string();
    let dir = std::env::temp_dir().join(format!("fmh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = [
        "-f",
        "lavfi",
        "-i",
        "testsrc=duration=2:size=320x180:rate=15",
        "-f",
        "lavfi",
        "-i",
        "sine=duration=2",
    ];
    let mut made = 0;
    for (name, codec, extra) in [
        (
            "a.mp4",
            "h264",
            vec![
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-shortest",
            ],
        ),
        (
            "b.mkv",
            "vp9",
            vec!["-c:v", "libvpx-vp9", "-c:a", "libopus", "-shortest"],
        ),
        (
            "c.avi",
            "mpeg4",
            vec!["-c:v", "mpeg4", "-c:a", "mp3", "-shortest"],
        ),
        // Containers the viewers do not read, and an HEVC stream: the helper alone.
        ("d.wmv", "wmv2", vec!["-c:v", "wmv2", "-an"]),
        ("e.flv", "flv1", vec!["-c:v", "flv", "-an"]),
        ("f.mpg", "mpeg2video", vec!["-c:v", "mpeg2video", "-an"]),
        (
            "h.mp4",
            "hevc",
            vec!["-c:v", "libx265", "-pix_fmt", "yuv420p", "-an"],
        ),
    ] {
        let mut args: Vec<&str> = src.to_vec();
        args.extend(extra);
        if let Some(p) = make(&dir, name, &args) {
            made += 1;
            check_recording(&lib, &p, codec, false);
            // ...and with the sandbox on: the decoder runs in it.
            check_recording(&lib, &p, codec, true);
        }
    }
    if made == 0 {
        eprintln!("no system ffmpeg to make fixtures with: skipped");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn damaged_recordings_never_crash_the_helper() {
    let Some(lib) = library() else { return };
    let lib = lib.to_str().unwrap();
    let dir = std::env::temp_dir().join(format!("fmh-dmg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let Some(good) = make(
        &dir,
        "g.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=1:size=160x90:rate=10",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ],
    ) else {
        return;
    };
    let bytes = std::fs::read(&good).unwrap();
    let (mut h, _) = Helper::start(&engine_args(lib, true));
    // Truncations and corruptions, deterministic.
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..40 {
        let mut b = bytes.clone();
        if round % 2 == 0 {
            b.truncate((next() as usize % b.len()).max(1));
        } else {
            for _ in 0..20 {
                let i = next() as usize % b.len();
                b[i] = next() as u8;
            }
        }
        let size = b.len() as u64;
        let (r, _) = h.inspect(
            &mut std::io::Cursor::new(b),
            size,
            Some(FrameWanted {
                at_permille: 300,
                max_side: 64,
            }),
        );
        assert!(
            matches!(r, Response::Inspected(_) | Response::Error(_)),
            "{r:?}"
        );
    }
    h.finish();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A recording of several megabytes, its index at the end: a picture from the
/// middle needs only a few ranges, not the whole file.
#[test]
fn a_picture_needs_only_a_few_ranges_of_a_big_recording() {
    let Some(lib) = library() else { return };
    let dir = std::env::temp_dir().join(format!("fmh-big-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let Some(big) = make(
        &dir,
        "big.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "testsrc2=duration=60:size=1280x720:rate=25",
            "-c:v",
            "libx264",
            "-b:v",
            "6M",
            "-pix_fmt",
            "yuv420p",
            "-g",
            "50",
        ],
    ) else {
        return;
    };
    let (mut h, _) = Helper::start(&engine_args(lib.to_str().unwrap(), true));
    let mut file = std::fs::File::open(&big).unwrap();
    let size = file.metadata().unwrap().len();
    let started = std::time::Instant::now();
    let (r, asked) = h.inspect(
        &mut file,
        size,
        Some(FrameWanted {
            at_permille: 500,
            max_side: 256,
        }),
    );
    let Response::Inspected(i) = r else {
        panic!("{r:?}")
    };
    println!(
        "{size} bytes, {asked} ranges of 1 MiB at most, {:?}",
        started.elapsed()
    );
    assert!(i.frame.is_some(), "{:?}", i.frame_error);
    assert!(size > 20 << 20);
    assert!(
        (asked as u64) < size / (1 << 20) / 2,
        "{asked} ranges for {size} bytes"
    );
    h.finish();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Playback with FFmpeg: a film with a sound, played in slabs, sought, scanned.
#[test]
fn ffmpeg_plays_a_recording_in_slabs() {
    let Some(lib) = library() else { return };
    let dir = std::env::temp_dir().join(format!("fmh-play-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let Some(film) = make(
        &dir,
        "play.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "testsrc2=duration=8:size=320x180:rate=25",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=8:sample_rate=44100",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-g",
            "25",
            "-c:a",
            "aac",
            "-shortest",
        ],
    ) else {
        return;
    };
    let (mut h, _) = Helper::start(&engine_args(lib.to_str().unwrap(), true));
    let mut file = std::fs::File::open(&film).unwrap();
    let size = file.metadata().unwrap().len();
    let (r, _) = h.ask(&mut file, &Request::Open { size });
    let Response::Opened(info) = r else {
        panic!("{r:?}")
    };
    assert!(info.streams.iter().any(|s| s.kind == StreamKind::Video));
    assert!(info.streams.iter().any(|s| s.kind == StreamKind::Audio));
    // A second from the start: about 25 pictures, the sound after them, in time.
    let slab = h.slab(&mut file, wanted(1_000_000, 1, false, true));
    println!(
        "{} pictures, {} sound blocks, first {:?}",
        slab.pictures.len(),
        slab.sounds.len(),
        slab.pictures.first().map(|p| p.time_us)
    );
    assert!(
        (24..=28).contains(&slab.pictures.len()),
        "{}",
        slab.pictures.len()
    );
    assert!(!slab.sounds.is_empty());
    assert!(slab
        .pictures
        .windows(2)
        .all(|w| w[0].time_us < w[1].time_us));
    assert!(slab
        .pictures
        .iter()
        .all(|p| p.frame.width <= 64 && p.frame.height <= 64));
    assert!(slab
        .sounds
        .iter()
        .all(|s| s.sample_rate == 44_100 && s.channels == 1));
    // The slabs go on where the last stopped, and end with the recording.
    let mut pictures = slab.pictures.len();
    let mut last = slab.pictures.last().unwrap().time_us;
    let mut end = false;
    for _ in 0..12 {
        let slab = h.slab(&mut file, wanted(1_000_000, 1, false, true));
        if let Some(first) = slab.pictures.first() {
            assert!(first.time_us > last, "{} then {}", last, first.time_us);
            last = slab.pictures.last().unwrap().time_us;
        }
        pictures += slab.pictures.len();
        if slab.end {
            end = true;
            break;
        }
    }
    assert!(end, "the end of the recording is told");
    assert!(
        (195..=205).contains(&pictures),
        "{pictures} pictures in 8 s"
    );
    // A seek: nothing before the time, and the first picture is at it (or just after).
    let (r, _) = h.ask(&mut file, &Request::Seek { time_us: 4_000_000 });
    assert!(matches!(r, Response::Seeked { exact: true }));
    let slab = h.slab(&mut file, wanted(1_000_000, 1, false, true));
    let first = slab.pictures.first().unwrap().time_us;
    assert!((4_000_000..4_100_000).contains(&first), "{first}");
    assert!(slab.sounds.first().unwrap().time_us >= 4_000_000 - 1);
    // Fast play, one picture every four frame durations of media time (160 ms at 25
    // pictures a second) whatever the decoder skips: the pictures are evenly spaced
    // in time, so the speed is what it says.
    h.ask(&mut file, &Request::Seek { time_us: 0 });
    let slab = h.slab(&mut file, wanted(2_000_000, 4, false, false));
    let times: Vec<i64> = slab.pictures.iter().map(|p| p.time_us).collect();
    println!("x4: {times:?}");
    assert!(times.len() >= 10, "{}", times.len());
    // A picture is the first at or after its grid time (the decoder skips some): a gap
    // is a little more or less than 160 ms, and the average is the speed's.
    for w in times.windows(2) {
        let gap = w[1] - w[0];
        assert!((80_000..=320_000).contains(&gap), "{times:?}");
    }
    let mean = (times[times.len() - 1] - times[0]) / (times.len() as i64 - 1);
    assert!((140_000..=210_000).contains(&mean), "{mean} in {times:?}");
    assert!(slab.sounds.is_empty());
    // A fast scan decodes only the key pictures: one a second here.
    h.ask(&mut file, &Request::Seek { time_us: 0 });
    let slab = h.slab(&mut file, wanted(6_000_000, 1, true, false));
    println!(
        "scan: {:?}",
        slab.pictures.iter().map(|p| p.time_us).collect::<Vec<_>>()
    );
    // About a second apart (the decoder's own delay may give one more).
    assert!(
        (5..=8).contains(&slab.pictures.len()),
        "{}",
        slab.pictures.len()
    );
    // Another recording opened over this one.
    let (r, _) = h.ask(&mut file, &Request::Open { size });
    assert!(matches!(r, Response::Opened(_)));
    let (r, _) = h.ask(&mut file, &Request::Close);
    assert!(matches!(r, Response::Closed));
    h.finish();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Playback of damaged copies of a film: the helper answers each request (a
/// slab or an error) and never goes away.
#[test]
fn damaged_recordings_never_crash_playback() {
    let Some(lib) = library() else { return };
    let dir = std::env::temp_dir().join(format!("fmh-playdmg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let Some(film) = make(
        &dir,
        "dmg.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "testsrc2=duration=3:size=160x90:rate=25",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=330:duration=3:sample_rate=22050",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-g",
            "10",
            "-c:a",
            "aac",
            "-shortest",
        ],
    ) else {
        return;
    };
    let original = std::fs::read(&film).unwrap();
    let (mut h, _) = Helper::start(&engine_args(lib.to_str().unwrap(), true));
    // A small deterministic generator: the same damage on every run.
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut played = 0;
    let mut damaged = 0u64;
    for round in 0..40 {
        let mut bytes = original.clone();
        match round % 3 {
            0 => bytes.truncate((next() as usize) % original.len() + 1),
            _ => {
                for _ in 0..(1 + next() % 40) {
                    let at = (next() as usize) % bytes.len();
                    bytes[at] ^= (next() % 255 + 1) as u8;
                }
            }
        }
        let size = bytes.len() as u64;
        let mut data = std::io::Cursor::new(bytes);
        let (r, _) = h.ask(&mut data, &Request::Open { size });
        if !matches!(r, Response::Opened(_)) {
            assert!(matches!(r, Response::Error(_)), "{r:?}");
            continue;
        }
        for k in 0..3 {
            let at = i64::from(k) * 700_000;
            let (r, _) = h.ask(&mut data, &Request::Seek { time_us: at });
            assert!(
                matches!(r, Response::Seeked { .. } | Response::Error(_)),
                "{r:?}"
            );
            let (r, _) = h.ask(
                &mut data,
                &Request::Next(wanted(1_000_000, 1, k == 2, true)),
            );
            match r {
                Response::Slab(s) => {
                    assert!(s.is_valid());
                    played += 1;
                    damaged += u64::from(s.damaged);
                }
                Response::Error(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }
    println!("{played} slabs from damaged copies, {damaged} errors told");
    // The damage is told, not silently skipped.
    assert!(damaged > 0);
    h.finish();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Many containers and codecs, each a small recording made with the system's
/// `ffmpeg` (the ones its encoders can make), opened and played a second: the
/// engine's list of formats, checked rather than believed. A format the system
/// cannot make is skipped; one the engine does not read fails the test.
#[test]
fn ffmpeg_plays_many_formats() {
    let Some(lib) = library() else { return };
    let dir = std::env::temp_dir().join(format!("fmh-formats-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // (file, size of the picture or none, sound, the output's own arguments)
    let v = |s: &'static str| Some(s);
    #[rustfmt::skip]
    let cases: Vec<(&str, Option<&str>, bool, Vec<&str>)> = vec![
        // The containers, with the codecs they usually hold.
        ("a.mp4", v("160x90"), true, vec!["-c:v", "libx265", "-tag:v", "hvc1", "-c:a", "aac"]),
        ("b.wmv", v("160x90"), true, vec!["-c:v", "wmv2", "-c:a", "wmav2"]),
        ("c.flv", v("160x90"), true, vec!["-c:v", "flv", "-c:a", "mp3"]),
        ("d.ts", v("160x90"), true, vec!["-c:v", "mpeg2video", "-c:a", "mp2"]),
        ("e.mpg", v("160x90"), true, vec!["-c:v", "mpeg1video", "-c:a", "mp2"]),
        ("f.3gp", v("176x144"), true, vec!["-c:v", "h263", "-c:a", "aac"]),
        ("g.webm", v("160x90"), true, vec!["-c:v", "libvpx", "-c:a", "libopus"]),
        ("h.mkv", v("160x90"), true, vec!["-c:v", "libvpx-vp9", "-c:a", "flac"]),
        ("i.avi", v("160x90"), true, vec!["-c:v", "mpeg4", "-c:a", "mp3"]),
        ("j.mov", v("160x90"), true, vec!["-c:v", "mjpeg", "-c:a", "pcm_s24be"]),
        ("k.dv", v("720x576"), false, vec!["-c:v", "dvvideo", "-pix_fmt", "yuv420p", "-r", "25"]),
        ("l.mxf", v("720x576"), false, vec!["-c:v", "mpeg2video", "-pix_fmt", "yuv422p", "-r", "25"]),
        // Codecs that were not in the engine before (lossless, professional, screen).
        ("m.mkv", v("160x90"), false, vec!["-c:v", "ffv1"]),
        ("n.avi", v("160x90"), false, vec!["-c:v", "huffyuv"]),
        ("o.avi", v("160x90"), false, vec!["-c:v", "ffvhuff"]),
        ("p.avi", v("160x90"), false, vec!["-c:v", "utvideo"]),
        ("q.mov", v("1920x1080"), false, vec!["-c:v", "dnxhd", "-b:v", "120M", "-pix_fmt", "yuv422p", "-r", "25"]),
        ("r.avi", v("160x90"), false, vec!["-c:v", "msrle", "-pix_fmt", "pal8"]),
        ("s.mov", v("160x90"), false, vec!["-c:v", "qtrle"]),
        ("t.avi", v("160x90"), false, vec!["-c:v", "zmbv"]),
        ("u.flv", v("160x90"), false, vec!["-c:v", "flashsv"]),
        ("v.avi", v("160x90"), false, vec!["-c:v", "msvideo1"]),
        ("w.mov", v("160x90"), false, vec!["-c:v", "rpza"]),
        ("x.mov", v("160x90"), false, vec!["-c:v", "prores_ks"]),
        ("y.avi", v("160x90"), false, vec!["-c:v", "cinepak"]),
        ("z.mov", v("160x90"), false, vec!["-c:v", "svq1"]),
        // AV1 (dav1d), in the containers it travels in.
        ("av1.mp4", v("160x90"), false, vec!["-c:v", "libsvtav1", "-preset", "12"]),
        ("av1.mkv", v("160x90"), true, vec!["-c:v", "libsvtav1", "-preset", "12", "-c:a", "libopus"]),
        // Sound alone.
        ("s1.mp3", None, true, vec!["-c:a", "libmp3lame"]),
        ("s2.ogg", None, true, vec!["-c:a", "vorbis", "-strict", "-2"]),
        ("s3.opus", None, true, vec!["-c:a", "libopus"]),
        ("s4.flac", None, true, vec!["-c:a", "flac"]),
        ("s5.wav", None, true, vec!["-c:a", "pcm_s16le"]),
        ("s6.aac", None, true, vec!["-c:a", "aac"]),
        ("s7.ac3", None, true, vec!["-c:a", "ac3"]),
        ("s8.eac3", None, true, vec!["-c:a", "eac3"]),
        ("s9.wma", None, true, vec!["-c:a", "wmav2"]),
        ("t1.m4a", None, true, vec!["-c:a", "alac"]),
        ("t2.mp2", None, true, vec!["-c:a", "mp2"]),
        ("t3.flv", None, true, vec!["-c:a", "nellymoser"]),
        ("t4.mov", None, true, vec!["-c:a", "pcm_f64le"]),
        ("t5.swf", None, true, vec!["-c:a", "adpcm_swf"]),
    ];
    let (mut ok, mut skipped, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    for (name, size, sound, out) in cases {
        let mut args: Vec<String> = Vec::new();
        if let Some(size) = size {
            args.extend(
                ["-f", "lavfi", "-i"]
                    .map(String::from)
                    .into_iter()
                    .chain([format!("testsrc2=duration=1.5:size={size}:rate=25")]),
            );
        }
        if sound {
            args.extend(
                ["-f", "lavfi", "-i"]
                    .map(String::from)
                    .into_iter()
                    .chain(["sine=frequency=440:duration=1.5:sample_rate=44100".to_string()]),
            );
        }
        args.extend(out.iter().map(|a| a.to_string()));
        if size.is_some() && sound {
            args.push("-shortest".into());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let Some(path) = make(&dir, name, &refs) else {
            skipped.push(name);
            continue;
        };
        let (mut h, _) = Helper::start(&engine_args(lib.to_str().unwrap(), true));
        let mut file = std::fs::File::open(&path).unwrap();
        let size_bytes = file.metadata().unwrap().len();
        let (r, _) = h.ask(&mut file, &Request::Open { size: size_bytes });
        let played = match r {
            Response::Opened(_) => {
                let slab = h.slab(&mut file, wanted(1_000_000, 1, false, true));
                (size.is_none() || !slab.pictures.is_empty()) && (!sound || !slab.sounds.is_empty())
            }
            _ => false,
        };
        h.finish();
        if played {
            ok.push(name);
        } else {
            failed.push(name);
        }
    }
    println!("played: {ok:?}\nskipped (no encoder here): {skipped:?}\nNOT PLAYED: {failed:?}");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failed.is_empty(), "not played: {failed:?}");
}

/// A sound alone (no picture stream): played in slabs to its end, the slabs' length told
/// by the sound, none of them an error (the player of the interface asks for no
/// picture while paused, and decodes the sound whole at every speed).
#[test]
fn ffmpeg_plays_a_sound_alone_to_its_end() {
    let Some(lib) = library() else { return };
    let dir = std::env::temp_dir().join(format!("fmh-sound-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let Some(song) = make(
        &dir,
        "song.mp3",
        &[
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=6:sample_rate=44100",
            "-c:a",
            "libmp3lame",
        ],
    ) else {
        return;
    };
    let (mut h, _) = Helper::start(&engine_args(lib.to_str().unwrap(), true));
    let mut file = std::fs::File::open(&song).unwrap();
    let size = file.metadata().unwrap().len();
    let (r, _) = h.ask(&mut file, &Request::Open { size });
    assert!(matches!(r, Response::Opened(_)));
    let (mut samples, mut slabs, mut end) = (0usize, 0, false);
    let mut last = -1i64;
    for _ in 0..20 {
        let slab = h.slab(&mut file, wanted(2_000_000, 1, false, true));
        assert!(slab.pictures.is_empty());
        for s in &slab.sounds {
            assert!(s.time_us > last, "{} then {}", last, s.time_us);
            last = s.time_us;
            samples += s.pcm.len() / 2;
        }
        slabs += 1;
        if slab.end {
            end = true;
            break;
        }
    }
    assert!(end);
    // Six seconds of a mono sound at 44.1 kHz, in slabs of about two.
    assert!((3..=5).contains(&slabs), "{slabs}");
    assert!((250_000..=290_000).contains(&samples), "{samples}");
    // A seek to the middle: the sound starts there.
    let (r, _) = h.ask(&mut file, &Request::Seek { time_us: 3_000_000 });
    assert!(matches!(r, Response::Seeked { .. }));
    let slab = h.slab(&mut file, wanted(1_000_000, 1, false, true));
    assert!(slab.sounds.first().unwrap().time_us >= 2_999_000);
    h.finish();
    let _ = std::fs::remove_dir_all(&dir);
}
