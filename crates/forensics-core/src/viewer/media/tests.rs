//! Files made by ffmpeg (`testdata/media/`, test data only): each format
//! with a title, an artist, and where the format has them a cover, a
//! recording location and a rotation.

use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;

fn open(name: &str) -> Arc<dyn DataSource> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/media")
        .join(name);
    Arc::new(FileDataSource::open(&path).unwrap())
}

fn view(name: &str, page: u32) -> ViewerOutput {
    let source = open(name);
    let head = source.read_range(0..4096).unwrap();
    assert!(MediaViewer.accepts(&head, name), "{name}");
    MediaViewer
        .render(
            &source,
            name,
            &ViewOptions {
                page,
                encoding: None,
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .unwrap_or_else(|| panic!("{name}: declined"))
}

/// The details of the format: the last page (a picture, when there is one, comes first).
fn groups(name: &str) -> Vec<(String, Vec<(String, String)>)> {
    let pages = view(name, 0).pages;
    match view(name, pages - 1).content {
        Some(ViewerContent::Properties { groups }) => groups,
        _ => panic!("{name}: no properties"),
    }
}

fn get<'a>(g: &'a [(String, Vec<(String, String)>)], group: &str, code: &str) -> Option<&'a str> {
    g.iter()
        .find(|(n, _)| n == group)?
        .1
        .iter()
        .find(|(c, _)| c == code)
        .map(|(_, v)| v.as_str())
}

#[test]
fn an_mp4_says_what_a_phone_would() {
    let g = groups("clip.mp4");
    assert_eq!(get(&g, "general", "format"), Some("MPEG-4"));
    assert_eq!(get(&g, "general", "created"), Some("2026-03-01 08:00:00"));
    assert_eq!(get(&g, "general", "duration"), Some("0:02"));
    assert_eq!(get(&g, "video:1", "codec"), Some("H.264"));
    assert_eq!(get(&g, "video:1", "dimensions"), Some("160 × 120"));
    assert_eq!(get(&g, "video:1", "frameRate"), Some("10"));
    assert!(get(&g, "video:1", "profile").unwrap().starts_with("High"));
    assert_eq!(get(&g, "audio:1", "codec"), Some("AAC"));
    assert_eq!(get(&g, "audio:1", "sampleRate"), Some("44100 Hz"));
    assert_eq!(get(&g, "tags", "title"), Some("Rapport vidéo"));
    assert_eq!(get(&g, "tags", "artist"), Some("Alice Martin"));
    assert_eq!(get(&g, "location", "coordinates"), Some("48.8566, 2.3522"));
    // No H.264 decoder: no frame.
    assert_eq!(view("clip.mp4", 0).pages, 1);
}

/// HEVC is decoded here: the first frame is the first page, the details the second.
#[test]
fn an_hevc_video_shows_its_first_frame() {
    let out = view("clip_hevc.mp4", 0);
    assert_eq!(out.pages, 2);
    let g = groups("clip_hevc.mp4");
    assert_eq!(get(&g, "video:1", "codec"), Some("H.265 (HEVC)"));
    let frame = view("clip_hevc.mp4", 0);
    assert_eq!((frame.width, frame.height), (160, 120));
    assert_eq!(frame.mime_type, "image/png");
}

#[test]
fn audio_files_give_tags_and_their_cover() {
    let g = groups("song.mp3");
    assert_eq!(get(&g, "tags", "title"), Some("Chanson"));
    assert_eq!(get(&g, "tags", "artist"), Some("Bob Durand"));
    assert_eq!(get(&g, "tags", "genre"), Some("Rock"));
    assert_eq!(get(&g, "audio:1", "codec"), Some("MPEG-1 Layer III"));
    assert_eq!(get(&g, "general", "duration"), Some("0:03"));
    let cover = view("song.mp3", 0);
    assert_eq!((cover.width, cover.height), (64, 48));

    let g = groups("song.flac");
    assert_eq!(get(&g, "tags", "title"), Some("Flac title"));
    assert_eq!(get(&g, "audio:1", "bitsPerSample"), Some("16"));
    assert_eq!(view("song.flac", 0).width, 64);

    let g = groups("tone.wav");
    assert_eq!(get(&g, "audio:1", "sampleRate"), Some("8000 Hz"));
    assert_eq!(get(&g, "tags", "artist"), Some("Carla"));
    assert_eq!(get(&g, "general", "duration"), Some("0:01"));
}

#[test]
fn ogg_avi_and_matroska() {
    let g = groups("song.opus");
    assert_eq!(get(&g, "general", "format"), Some("Ogg Opus"));
    assert_eq!(get(&g, "tags", "title"), Some("Opus title"));
    assert_eq!(get(&g, "general", "duration"), Some("0:02"));
    let g = groups("song.ogg");
    assert_eq!(get(&g, "audio:1", "codec"), Some("Vorbis"));
    assert_eq!(get(&g, "tags", "artist"), Some("Eve"));
    let g = groups("clip.avi");
    assert_eq!(get(&g, "video:1", "codec"), Some("MPEG-4 Visual"));
    assert_eq!(get(&g, "video:1", "dimensions"), Some("160 × 120"));
    assert_eq!(get(&g, "tags", "title"), Some("Avi title"));
    let g = groups("clip.mkv");
    assert_eq!(get(&g, "general", "format"), Some("Matroska"));
    assert_eq!(get(&g, "video:1", "codec"), Some("VP9"));
    assert_eq!(get(&g, "audio:1", "codec"), Some("Opus"));
    assert_eq!(get(&g, "audio:1", "frameRate"), None);
    assert_eq!(get(&g, "tags", "title"), Some("Mkv title"));
}

/// Damage never panics.
#[test]
fn damaged_media_never_panics() {
    let mut seed = 0xD1B5_4A32_D192_ED03u64;
    for name in [
        "clip.mp4",
        "clip_hevc.mp4",
        "song.mp3",
        "tone.wav",
        "song.flac",
        "song.ogg",
        "song.opus",
        "clip.avi",
        "clip.mkv",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/media")
            .join(name);
        let original = std::fs::read(&path).unwrap();
        for round in 0..60 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut bytes = original.clone();
            if round % 3 == 0 {
                bytes.truncate((seed % bytes.len() as u64) as usize);
            } else {
                for k in 0..8 {
                    let at = ((seed >> (k * 5)) % bytes.len() as u64) as usize;
                    bytes[at] ^= 0xa5;
                }
            }
            let source: Arc<dyn DataSource> =
                Arc::new(crate::viewer::testing::MemorySource::new(bytes));
            for page in 0..2 {
                let _ = crate::viewer::ViewerRegistry::with_defaults().render(
                    &source,
                    name,
                    &ViewOptions {
                        page,
                        encoding: None,
                        ..Default::default()
                    },
                );
            }
        }
    }
}

/// Needs the media helper and its library built (`cargo build -p
/// forensics-media-helper`, `scripts/media/build-ffmpeg-unix.sh`): with them,
/// the H.264 clip no native decoder shows gets its picture from FFmpeg in the
/// sandboxed helper. Run alone (`-- --ignored`): the setting is process-wide.
#[test]
#[ignore]
fn real_an_h264_video_shows_a_picture_from_the_media_helper() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // `FORENSICS_MEDIA_DIST=<folder>`: a delivered build (the Windows zip) instead of the tree's.
    let (exe_dir, media) = match std::env::var_os("FORENSICS_MEDIA_DIST") {
        Some(d) => (
            std::path::PathBuf::from(&d),
            std::path::PathBuf::from(d).join("media"),
        ),
        None => (root.join("target/debug"), root.join("src-tauri/media")),
    };
    let found = crate::media::locate(&exe_dir, &media);
    assert!(found.usable(), "{found:?}");
    let setup = crate::media::MediaSetup {
        helper: found.helper.unwrap(),
        library: found.library.unwrap(),
        timeout: std::time::Duration::from_secs(60),
        extra_args: Vec::new(),
    };
    // The helper starts, in its sandbox, before anything is asked of it.
    match crate::media::HelperSession::start(&setup) {
        Ok(session) => assert!(session.sandboxed, "the helper is not sandboxed"),
        Err(e) => panic!("the helper does not start: {e}"),
    }
    crate::media::configure(Some(setup));
    let out = view("clip.mp4", 0);
    assert_eq!(out.pages, 2);
    let frame = view("clip.mp4", 0);
    assert_eq!((frame.width, frame.height), (160, 120));
    assert_eq!(frame.mime_type, "image/png");
    crate::media::configure(None);
}

/// An AMR file made of the given frames (`(frame type, good, speech bytes)`).
fn amr_file(magic: &[u8], frames: &[(u8, bool, usize)]) -> Vec<u8> {
    let mut out = magic.to_vec();
    for &(ft, good, n) in frames {
        out.push((ft << 3) | (u8::from(good) << 2));
        out.extend(std::iter::repeat_n(0x55, n));
    }
    out
}

fn amr_groups(bytes: Vec<u8>) -> Vec<(String, Vec<(String, String)>)> {
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(bytes));
    let head = source.read_range(0..source.len().min(4096)).unwrap();
    assert!(MediaViewer.accepts(&head, "voicemail.amr"));
    match MediaViewer
        .render(&source, "voicemail.amr", &ViewOptions::default())
        .unwrap()
        .unwrap()
        .content
    {
        Some(ViewerContent::Properties { groups }) => groups,
        _ => panic!("no properties"),
    }
}

#[test]
fn an_amr_voicemail_says_its_codec_modes_and_silences() {
    // 100 frames at 12.2 kb/s (type 7, 31 bytes), 20 at 7.4 (type 4, 19), 30 of
    // comfort noise (type 8, 5), 10 with no data (15), one marked bad.
    let mut frames = vec![(7, true, 31); 99];
    frames.push((7, false, 31));
    frames.extend(vec![(4, true, 19); 20]);
    frames.extend(vec![(8, true, 5); 30]);
    frames.extend(vec![(15, true, 0); 10]);
    let g = amr_groups(amr_file(b"#!AMR\n", &frames));
    assert_eq!(
        get(&g, "general", "format"),
        Some("AMR (storage format, narrow band)")
    );
    // 160 frames of 20 ms.
    assert_eq!(get(&g, "general", "duration"), Some("0:03"));
    assert_eq!(get(&g, "audio:1", "codec"), Some("AMR-NB"));
    assert_eq!(get(&g, "audio:1", "sampleRate"), Some("8000 Hz"));
    assert_eq!(get(&g, "audio:1", "channels"), Some("1"));
    assert_eq!(get(&g, "audio:1", "frames"), Some("160 (0:03)"));
    assert_eq!(get(&g, "audio:1", "speechFrames"), Some("120"));
    assert_eq!(
        get(&g, "audio:1", "modes"),
        Some("7.4 kb/s: 20 (13%); 12.2 kb/s: 100 (63%)")
    );
    assert_eq!(
        get(&g, "audio:1", "silenceFrames"),
        Some("30 comfort noise (SID), 10 no data")
    );
    assert_eq!(get(&g, "audio:1", "badFrames"), Some("1"));
    // (100 * 12.2 + 20 * 7.4) / 120
    assert_eq!(get(&g, "audio:1", "speechBitrate"), Some("11.40 kb/s"));
    assert_eq!(get(&g, "audio:1", "trailingBytes"), None);
    assert_eq!(get(&g, "audio:1", "stoppedAt"), None);
}

#[test]
fn an_amr_wb_file_and_a_multi_channel_one_are_told_apart() {
    let wb = amr_groups(amr_file(b"#!AMR-WB\n", &vec![(8, true, 60); 50]));
    assert_eq!(get(&wb, "audio:1", "codec"), Some("AMR-WB (G.722.2)"));
    assert_eq!(get(&wb, "audio:1", "sampleRate"), Some("16000 Hz"));
    assert_eq!(get(&wb, "audio:1", "modes"), Some("23.85 kb/s: 50 (100%)"));
    assert_eq!(get(&wb, "general", "duration"), Some("0:01"));
    // Two channels: a frame-block is two frames, so 50 frames last 25 blocks of 20 ms.
    let mut stereo = b"#!AMR_MC1.0\n".to_vec();
    stereo.extend([0, 0, 0, 2]);
    for _ in 0..50 {
        stereo.push(7 << 3 | 4);
        stereo.extend([0x55; 31]);
    }
    let g = amr_groups(stereo);
    assert_eq!(get(&g, "audio:1", "channels"), Some("2"));
    assert_eq!(get(&g, "audio:1", "frames"), Some("50 (0:01)"));
    assert_eq!(get(&g, "general", "duration"), Some("0:01"));
}

#[test]
fn a_cut_or_damaged_amr_file_says_where_it_stops() {
    // The last frame cut short.
    let mut cut = amr_file(b"#!AMR\n", &[(7, true, 31); 10]);
    cut.truncate(cut.len() - 10);
    let g = amr_groups(cut);
    assert_eq!(get(&g, "audio:1", "speechFrames"), Some("9"));
    assert_eq!(get(&g, "audio:1", "trailingBytes"), Some("22"));
    // A reserved frame type (12) after three good frames.
    let mut bad = amr_file(b"#!AMR\n", &[(7, true, 31); 3]);
    bad.push(12 << 3 | 4);
    bad.extend([0; 20]);
    let g = amr_groups(bad);
    assert_eq!(get(&g, "audio:1", "speechFrames"), Some("3"));
    assert!(get(&g, "audio:1", "stoppedAt")
        .unwrap()
        .contains("frame type 12"));
    // A header and nothing else, and random bytes after a magic: no panic.
    let _ = amr_groups(b"#!AMR\n".to_vec());
    let _ = amr_groups([b"#!AMR\n".as_slice(), &[0xFFu8; 300]].concat());
    let _ = amr_groups(b"#!AMR_MC1.0\n\0".to_vec());
}

/// `FORENSICS_AMR=<a .amr recording>`: what the viewer says of a real one.
#[test]
#[ignore]
fn real_an_amr_voicemail_is_described() {
    let Some(path) = std::env::var_os("FORENSICS_AMR") else {
        return;
    };
    for (group, items) in amr_groups(std::fs::read(path).unwrap()) {
        for (code, value) in items {
            println!("{group} {code} = {value}");
        }
    }
}

/// `FORENSICS_DHFS_E01`: a real Dahua disk. Its first recording of the first channel, described and given its
/// picture by the media helper (FFmpeg's `dhav` demuxer: `scripts/media/build-ffmpeg-unix.sh`, and `cargo build -p
/// forensics-media-helper`). Run alone.
#[test]
#[ignore]
fn real_a_dahua_recording_is_described_and_shows_a_picture() {
    let Ok(path) = std::env::var("FORENSICS_DHFS_E01") else {
        return;
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = crate::media::locate(&root.join("target/debug"), &root.join("src-tauri/media"));
    assert!(found.usable(), "{found:?}");
    crate::media::configure(Some(crate::media::MediaSetup {
        helper: found.helper.unwrap(),
        library: found.library.unwrap(),
        timeout: std::time::Duration::from_secs(120),
        extra_args: Vec::new(),
    }));
    let image: Arc<dyn DataSource> =
        Arc::new(crate::datasource::ewf_image::EwfDataSource::open(Path::new(&path)).unwrap());
    let fs = crate::filesystem::dhfs::open(image).unwrap();
    let ch = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "CH01")
        .unwrap();
    let file = fs.read_dir(&format!("/{}", ch.name)).unwrap().remove(0);
    let source: Arc<dyn DataSource> =
        Arc::from(fs.open_file(&format!("/CH01/{}", file.name)).unwrap());
    let head = source.read_range(0..4096).unwrap();
    assert!(MediaViewer.accepts(&head, &file.name));
    let started = std::time::Instant::now();
    let opts = |page| ViewOptions {
        page,
        encoding: None,
        ..Default::default()
    };
    let first = MediaViewer
        .render(&source, &file.name, &opts(0))
        .unwrap()
        .unwrap();
    println!(
        "{}: {} pages, page 0 {} {}x{} in {:?}",
        file.name,
        first.pages,
        first.mime_type,
        first.width,
        first.height,
        started.elapsed()
    );
    let details = MediaViewer
        .render(&source, &file.name, &opts(first.pages - 1))
        .unwrap()
        .unwrap();
    println!("{:?}", details.content);
    // The miniature the "Miniatures" treatment makes of it.
    assert!(crate::thumbnail::probably_picture(&file.name));
    match crate::thumbnail::make(&source, &file.name, 256) {
        crate::thumbnail::Outcome::Made(t) => println!("miniature {}x{}", t.width, t.height),
        crate::thumbnail::Outcome::Unsupported => panic!("no miniature: unsupported"),
        crate::thumbnail::Outcome::Failed(e) => panic!("no miniature: {e}"),
    }
    crate::media::configure(None);
}

/// A DAV frame: `DHAV`, type, channel, number, length, packed date, extension, payload, `dhav` + length.
fn dav_frame(kind: u8, ch: u8, date: u32, ext: &[u8], payload: &[u8]) -> Vec<u8> {
    let len = 24 + ext.len() + payload.len() + 8;
    let mut f = b"DHAV".to_vec();
    f.extend([kind, 0, ch, 0]);
    f.extend(1u32.to_le_bytes());
    f.extend((len as u32).to_le_bytes());
    f.extend(date.to_le_bytes());
    f.extend([0, 0, ext.len() as u8, 0]);
    f.extend(ext);
    f.extend(payload);
    f.extend(b"dhav");
    f.extend((len as u32).to_le_bytes());
    f
}

#[test]
fn a_dav_stream_gives_its_codecs_size_channel_and_dates() {
    // 2026-01-02 10:00:00 and 10:05:30 (packed).
    let at = |m: u32, s: u32| (26 << 26) | (1 << 22) | (2 << 17) | (10 << 12) | (m << 6) | s;
    let mut b = dav_frame(
        0xFD,
        2,
        at(0, 0),
        &[0x80, 0, 240, 135, 0x81, 0, 0x0C, 25],
        &[0, 0, 0, 1, 0x40, 1],
    );
    b.extend(dav_frame(
        0xF0,
        2,
        at(0, 0),
        &[0x83, 1, 0x0E, 2],
        &[0xD5; 16],
    ));
    b.extend(dav_frame(0xFC, 2, at(5, 30), &[], &[0; 8]));
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(b));
    let head = source.read_range(0..64).unwrap();
    assert!(MediaViewer.accepts(&head, "x.dav"));
    let out = MediaViewer
        .render(&source, "x.dav", &ViewOptions::default())
        .unwrap()
        .unwrap();
    let text = format!("{:?}", out.content);
    for want in [
        "Dahua DAV",
        "CH03",
        "2026-01-02 10:00:00 LT",
        "2026-01-02 10:05:30 LT",
        "05:30",
        "1920 × 1080",
        "HEVC",
        "A-law",
        "8000 Hz",
    ] {
        assert!(text.contains(want), "{want} in {text}");
    }
}

/// `FORENSICS_DHFS_E01` and `FORENSICS_DHFS_FILE` (a recording's path in the volume): its miniature, and why not.
#[test]
#[ignore]
fn real_a_dahua_recordings_miniature() {
    let (Ok(path), Ok(file)) = (
        std::env::var("FORENSICS_DHFS_E01"),
        std::env::var("FORENSICS_DHFS_FILE"),
    ) else {
        return;
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = crate::media::locate(&root.join("target/debug"), &root.join("src-tauri/media"));
    crate::media::configure(Some(crate::media::MediaSetup {
        helper: found.helper.unwrap(),
        library: found.library.unwrap(),
        timeout: std::time::Duration::from_secs(120),
        extra_args: Vec::new(),
    }));
    let image: Arc<dyn DataSource> =
        Arc::new(crate::datasource::ewf_image::EwfDataSource::open(Path::new(&path)).unwrap());
    let fs = crate::filesystem::dhfs::open(image).unwrap();
    let source: Arc<dyn DataSource> = Arc::from(fs.open_file(&file).unwrap());
    let name = file.rsplit('/').next().unwrap();
    println!("length {}", source.len());
    let setup = crate::media::configured().unwrap();
    let wanted = forensics_media_protocol::FrameWanted {
        at_permille: 100,
        max_side: 256,
    };
    match crate::media::inspect_once(&setup, source.as_ref(), Some(wanted)) {
        Ok(i) => println!(
            "helper: frame {:?}, error {:?}, duration {:?}",
            i.frame.as_ref().map(|f| (f.width, f.height)),
            i.frame_error,
            i.duration_us
        ),
        Err(e) => println!("helper failed: {e}"),
    }
    match crate::thumbnail::make(&source, name, 256) {
        crate::thumbnail::Outcome::Made(t) => println!("miniature {}x{}", t.width, t.height),
        crate::thumbnail::Outcome::Unsupported => println!("miniature: unsupported"),
        crate::thumbnail::Outcome::Failed(e) => println!("miniature failed: {e}"),
    }
    crate::media::configure(None);
}
