use std::io::{Read, Write};
use std::sync::mpsc;

use super::*;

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

/// A session whose helper is a thread answering as the real one does.
fn session(
    answer: impl Fn(Request) -> Option<Response> + Send + 'static,
) -> OcrSession<Pipe, PipeWriter> {
    let (to_helper, helper_in) = pipe();
    let (to_client, client_in) = pipe();
    std::thread::spawn(move || {
        let (mut input, mut output) = (std::io::BufReader::new(helper_in), to_client);
        while let Ok(request) = read_message::<_, Request>(&mut input) {
            match answer(request) {
                Some(r) => {
                    if write_message(&mut output, &r).is_err() {
                        return;
                    }
                }
                None => return,
            }
        }
    });
    OcrSession::from_streams(client_in, to_helper, Duration::from_secs(5), None)
}

fn ready() -> Response {
    Response::Ready {
        protocol_version: PROTOCOL_VERSION,
        engine: "test".into(),
        languages: "fra+eng".into(),
        sandboxed: true,
    }
}

#[test]
fn a_session_says_hello_and_reads_pictures() {
    let mut s = session(|r| match r {
        Request::Hello { .. } => Some(ready()),
        Request::Recognize { width, height, .. } => Some(Response::Text {
            text: format!("{width}x{height}"),
            confidence: 88,
        }),
        Request::Shutdown => None,
    });
    s.hello().unwrap();
    assert_eq!(
        (s.engine.as_str(), s.languages.as_str(), s.sandboxed),
        ("test", "fra+eng", true)
    );
    let picture = Gray {
        width: 3,
        height: 2,
        dpi: 300,
        pixels: vec![0; 6],
    };
    assert_eq!(
        s.recognize(&picture).unwrap(),
        Recognized {
            text: "3x2".into(),
            confidence: 88
        }
    );
    // A picture the helper would refuse never goes out.
    let bad = Gray {
        pixels: vec![0; 5],
        ..picture.clone()
    };
    assert!(matches!(s.recognize(&bad), Err(OcrError::Engine(_))));
}

#[test]
fn the_engine_refusing_a_picture_is_an_error_the_session_survives() {
    let mut s = session(|r| match r {
        Request::Hello { .. } => Some(ready()),
        Request::Recognize { width: 1, .. } => Some(Response::Error("no".into())),
        Request::Recognize { .. } => Some(Response::Text {
            text: "ok".into(),
            confidence: 1,
        }),
        Request::Shutdown => None,
    });
    s.hello().unwrap();
    let pic = |w| Gray {
        width: w,
        height: 1,
        dpi: 0,
        pixels: vec![0; w as usize],
    };
    assert!(matches!(s.recognize(&pic(1)), Err(OcrError::Engine(m)) if m == "no"));
    assert_eq!(s.recognize(&pic(2)).unwrap().text, "ok");
}

#[test]
fn a_helper_of_another_protocol_version_is_refused() {
    let mut s = session(|_| {
        Some(Response::Ready {
            protocol_version: PROTOCOL_VERSION + 1,
            engine: String::new(),
            languages: String::new(),
            sandboxed: true,
        })
    });
    assert!(matches!(s.hello(), Err(OcrError::Helper(_))));
}

#[test]
fn a_helper_that_goes_away_is_an_error_not_a_hang() {
    let mut s = session(|r| match r {
        Request::Hello { .. } => Some(ready()),
        _ => None, // dies on the first picture
    });
    s.hello().unwrap();
    let pic = Gray {
        width: 1,
        height: 1,
        dpi: 0,
        pixels: vec![0],
    };
    assert!(matches!(s.recognize(&pic), Err(OcrError::Helper(_))));
}

#[test]
fn greys_come_from_rgba_over_white() {
    let g = Gray::from_rgba(2, 1, 0, &[255, 0, 0, 255, 10, 10, 10, 0]);
    assert_eq!(g.pixels, [76, 255]);
    assert!(g.is_valid());
    assert!(!Gray {
        width: 0,
        ..g.clone()
    }
    .is_valid());
}

#[test]
fn the_engines_pieces_are_found_where_they_ship() {
    let dir = tempfile::tempdir().unwrap();
    let (exe, root) = (dir.path().join("bin"), dir.path().join("ocr"));
    std::fs::create_dir_all(&exe).unwrap();
    std::fs::create_dir_all(root.join("lib")).unwrap();
    std::fs::create_dir_all(root.join("tessdata")).unwrap();
    assert!(!locate(&exe, &root).usable());
    std::fs::write(
        exe.join(if cfg!(windows) {
            "forensics-ocr-helper.exe"
        } else {
            "forensics-ocr-helper"
        }),
        b"x",
    )
    .unwrap();
    std::fs::write(root.join("lib/libtesseract.5.dylib"), b"x").unwrap();
    std::fs::write(root.join("lib/libleptonica.6.dylib"), b"x").unwrap();
    for l in ["fra", "eng", "osd"] {
        std::fs::write(root.join(format!("tessdata/{l}.traineddata")), b"x").unwrap();
    }
    let found = locate(&exe, &root);
    assert!(found.usable());
    assert_eq!(found.languages, ["eng", "fra"]);
    assert!(found.library.unwrap().ends_with("libtesseract.5.dylib"));
}

#[test]
fn a_package_installed_engine_is_found_when_the_applications_folder_has_none() {
    let dir = tempfile::tempdir().unwrap();
    let (exe, root) = (dir.path().join("bin"), dir.path().join("ocr"));
    std::fs::create_dir_all(&exe).unwrap();
    std::fs::write(
        exe.join(if cfg!(windows) {
            "forensics-ocr-helper.exe"
        } else {
            "forensics-ocr-helper"
        }),
        b"x",
    )
    .unwrap();
    let lib = dir.path().join("usr/lib/x86_64-linux-gnu");
    let data = dir.path().join("usr/share/tesseract-ocr");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::create_dir_all(data.join("5/tessdata")).unwrap();
    std::fs::write(lib.join("libtesseract.so.5"), b"x").unwrap();
    std::fs::write(lib.join("libtesseract.so.5.0.5"), b"x").unwrap();
    std::fs::write(lib.join("libother.so.1"), b"x").unwrap();
    for l in ["eng", "fra", "osd"] {
        std::fs::write(data.join(format!("5/tessdata/{l}.traineddata")), b"x").unwrap();
    }
    let system = SystemPaths {
        lib_dirs: vec![lib.clone()],
        tessdata_dirs: vec![data.clone()],
    };
    let found = locate_with(&exe, &root, &system);
    assert!(found.usable());
    assert_eq!(found.languages, ["eng", "fra"]);
    assert!(found.library.unwrap().ends_with("libtesseract.so.5"));
    assert!(found.tessdata.ends_with("5/tessdata"));
    // The application's own folder wins.
    std::fs::create_dir_all(root.join("tessdata")).unwrap();
    std::fs::write(root.join("tessdata/deu.traineddata"), b"x").unwrap();
    assert_eq!(locate_with(&exe, &root, &system).languages, ["deu"]);
    // Nothing installed, nothing found.
    assert!(!locate_with(&exe, &dir.path().join("none"), &SystemPaths::default()).usable());
}

/// A helper that leaves before its first answer: its exit code is in the message.
#[cfg(unix)]
#[test]
fn a_helper_gone_before_its_first_answer_says_how_it_left() {
    let Err(why) = HelperSession::start(&OcrSetup {
        helper: "/usr/bin/false".into(),
        library: "none".into(),
        tessdata: "none".into(),
        languages: "eng".into(),
        timeout: Duration::from_secs(20),
        extra_args: vec![],
    }) else {
        panic!("started");
    };
    assert!(matches!(why, OcrError::Unavailable(_)));
    assert!(why.to_string().contains("exit code 0x1"), "{why}");
}

/// `FORENSICS_OCR_HELPER`: the real helper binary, launched the way the
/// application launches it -- on Windows already in its sandbox -- with the
/// stand-in engine: it must say it is sandboxed and be unable to open a file,
/// reach the network or start a process.
#[test]
#[ignore]
fn the_helper_started_by_the_application_is_sandboxed() {
    let Ok(helper) = std::env::var("FORENSICS_OCR_HELPER") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    // Something to connect to: refused only by the sandbox.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut session = HelperSession::start(&OcrSetup {
        helper: PathBuf::from(helper),
        library: dir.path().join("none"),
        tessdata: dir.path().to_path_buf(),
        languages: "fake".into(),
        timeout: Duration::from_secs(20),
        extra_args: vec!["--fake".into(), "--probe-port".into(), port.to_string()],
    })
    .unwrap();
    assert!(session.sandboxed, "the helper is not sandboxed");
    // 3 x 3: the stand-in reports what the process can still do.
    let probe = Gray {
        width: 3,
        height: 3,
        dpi: 0,
        pixels: vec![0; 9],
    };
    assert_eq!(
        session.recognize(&probe).unwrap().text,
        "file=false net=false process=false"
    );
    // And it still reads pictures.
    let pic = Gray {
        width: 2,
        height: 2,
        dpi: 0,
        pixels: vec![1, 2, 3, 4],
    };
    assert!(session
        .recognize(&pic)
        .unwrap()
        .text
        .starts_with("fake 2x2"));
}

/// `FORENSICS_OCR_HELPER`, `FORENSICS_OCR_LIB` (libtesseract),
/// `FORENSICS_OCR_TESSDATA`: the real engine, in its sandbox, reads a line of
/// text drawn with the machine's fonts -- what the sandbox must still allow
/// (the engine's threads) once it is on.
#[test]
#[ignore]
fn real_tesseract_reads_text_in_its_sandbox() {
    let (Ok(helper), Ok(lib), Ok(tessdata)) = (
        std::env::var("FORENSICS_OCR_HELPER"),
        std::env::var("FORENSICS_OCR_LIB"),
        std::env::var("FORENSICS_OCR_TESSDATA"),
    ) else {
        return;
    };
    use resvg::{tiny_skia, usvg};
    let mut fonts = usvg::fontdb::Database::new();
    fonts.load_system_fonts();
    // A family the machine has (the generic `sans-serif` maps to Arial, absent
    // from a Linux system), a sans one when there is.
    let family = fonts
        .faces()
        .flat_map(|f| f.families.iter().map(|(n, _)| n.clone()))
        .find(|n| n.contains("Sans"))
        .or_else(|| fonts.faces().next().map(|f| f.families[0].0.clone()))
        .expect("a font on the machine");
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="900" height="160">
        <rect width="900" height="160" fill="white"/>
        <text x="30" y="105" font-family="{family}" font-size="72" fill="black">FORENSICS 2026</text>
        </svg>"#
    );
    let svg = svg.as_bytes();
    let options = usvg::Options {
        fontdb: std::sync::Arc::new(fonts),
        ..usvg::Options::default()
    };
    let tree = usvg::Tree::from_data(svg, &options).unwrap();
    let mut pixmap = tiny_skia::Pixmap::new(900, 160).unwrap();
    resvg::render(
        &tree,
        tiny_skia::Transform::identity(),
        &mut pixmap.as_mut(),
    );
    let pixels: Vec<u8> = pixmap.data().chunks_exact(4).map(|p| p[0]).collect();
    let dark = pixels.iter().filter(|&&p| p < 128).count();
    assert!(dark > 1000, "no text drawn ({dark} dark pixels): no font?");
    let mut session = HelperSession::start(&OcrSetup {
        helper: PathBuf::from(helper),
        library: PathBuf::from(lib),
        tessdata: PathBuf::from(tessdata),
        languages: "eng".into(),
        timeout: Duration::from_secs(60),
        extra_args: vec![],
    })
    .unwrap();
    assert!(session.sandboxed, "the helper is not sandboxed");
    let text = session
        .recognize(&Gray {
            width: 900,
            height: 160,
            dpi: 300,
            pixels,
        })
        .unwrap()
        .text;
    println!("{text}");
    assert!(text.contains("FORENSICS"), "{text}");
}

/// `FORENSICS_OCR_HELPER`, `FORENSICS_OCR_ROOT`, `FORENSICS_OCR_BENCH` (a folder
/// of pictures): each picture through what "Indexer le contenu" does with it
/// (decoded and scaled, then recognized by the real engine), the time of each
/// step by the file's size, and how many gave text the index would keep.
#[test]
#[ignore]
fn real_ocr_cost_by_picture_size() {
    use crate::datasource::memory::BytesSource;
    let (Ok(helper), Ok(root), Ok(dir)) = (
        std::env::var("FORENSICS_OCR_HELPER"),
        std::env::var("FORENSICS_OCR_ROOT"),
        std::env::var("FORENSICS_OCR_BENCH"),
    ) else {
        return;
    };
    let helper = std::path::PathBuf::from(helper);
    let found = super::locate(helper.parent().unwrap(), std::path::Path::new(&root));
    let mut session = super::OcrSession::start(&super::OcrSetup {
        helper,
        library: found.library.clone().unwrap(),
        tessdata: found.tessdata.clone(),
        languages: "fra+eng".into(),
        timeout: std::time::Duration::from_secs(120),
        extra_args: Vec::new(),
    })
    .unwrap();
    // (count, decode ms, ocr ms, with text, sent to the engine) by size range.
    let mut buckets: std::collections::BTreeMap<&str, (u32, f64, f64, u32, u32)> =
        Default::default();
    for e in std::fs::read_dir(&dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if !["png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp"]
            .iter()
            .any(|x| name.ends_with(&format!(".{x}")))
        {
            continue;
        }
        let bytes = std::fs::read(e.path()).unwrap();
        let bucket = match bytes.len() {
            0..=2047 => "a <2K",
            2048..=10239 => "b 2-10K",
            10240..=51199 => "c 10-50K",
            51200..=511_999 => "d 50-500K",
            _ => "e >500K",
        };
        let src = BytesSource::named(bytes, name.clone());
        let t = std::time::Instant::now();
        let picture = crate::viewer::images::ocr_picture(&src, &name);
        let decode = t.elapsed().as_secs_f64() * 1000.0;
        let b = buckets.entry(bucket).or_default();
        b.0 += 1;
        b.1 += decode;
        let Some(gray) = picture else { continue };
        b.4 += 1;
        let gray = super::Gray {
            width: gray.width(),
            height: gray.height(),
            dpi: 0,
            pixels: gray.into_raw(),
        };
        let t = std::time::Instant::now();
        let r = session.recognize(&gray);
        b.2 += t.elapsed().as_secs_f64() * 1000.0;
        if let Ok(r) = r {
            if r.confidence >= 30 && r.text.chars().filter(|c| c.is_alphanumeric()).count() >= 3 {
                b.3 += 1;
            }
        }
    }
    for (k, (n, d, o, text, sent)) in &buckets {
        println!(
            "{k:10} {n:4} pictures, {sent:4} to OCR: decode {:7.1} ms/pic, OCR {:7.1} ms/pic sent, {text} with text",
            d / *n as f64,
            o / (*sent).max(1) as f64
        );
    }
}
