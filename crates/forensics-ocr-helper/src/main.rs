//! `forensics-ocr-helper`: reads the text of pictures with Tesseract, in a
//! process that can do nothing else.
//!
//! The application starts it with the engine's library (`--lib`), its
//! language data (`--tessdata`) and the languages (`--lang fra+eng`). The
//! helper loads them, **switches the operating system's sandbox on** (nothing
//! to open, no network, no process to start), and only then answers: a
//! picture in, its text out, over standard input and output
//! (`forensics-ocr-protocol`). A malformed picture can crash the engine or
//! fool it, never reach a file. Where no sandbox is implemented the helper
//! refuses to run unless told `--unsandboxed` (tests, development).

mod engine;
mod tesseract;

use std::io::{self, BufReader, BufWriter};
use std::process::ExitCode;

use forensics_ocr_protocol::{
    read_message, write_message, Request, Response, MAX_PIXELS, MAX_SIDE, PROTOCOL_VERSION,
};

use engine::Engine;
use forensics_sandbox as sandbox;

struct Args {
    lib: Option<String>,
    tessdata: Option<String>,
    lang: String,
    unsandboxed: bool,
    fake: bool,
    /// The stand-in's network probe connects to this local port (a test
    /// listens on it): a refusal then means the sandbox, not a closed port.
    probe_port: Option<u16>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        lib: None,
        tessdata: None,
        lang: "eng".into(),
        unsandboxed: false,
        fake: false,
        probe_port: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--lib" => a.lib = it.next(),
            "--tessdata" => a.tessdata = it.next(),
            "--lang" => a.lang = it.next().ok_or("--lang needs a value")?,
            "--unsandboxed" => a.unsandboxed = true,
            "--fake" => a.fake = true,
            "--probe-port" => {
                a.probe_port = it.next().and_then(|p| p.parse().ok());
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(a)
}

/// Nothing will be read: says why in answer to the application's first message
/// (its own words were lost: the application only saw a helper gone).
fn refuse(why: &str, code: u8) -> ExitCode {
    eprintln!("forensics-ocr-helper: {why}");
    if read_message::<_, Request>(&mut io::stdin().lock()).is_ok() {
        let _ = write_message(&mut io::stdout().lock(), &Response::Error(why.into()));
    }
    ExitCode::from(code)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("forensics-ocr-helper: {e}");
            return ExitCode::from(2);
        }
    };
    // One thread for the engine: the pool already runs several helpers.
    std::env::set_var("OMP_THREAD_LIMIT", "1");
    // The engine first (it reads its data), the sandbox next, requests last.
    let mut engine: Box<dyn Engine> = if args.fake {
        Box::new(engine::Fake::new(args.probe_port))
    } else {
        let (Some(lib), Some(tessdata)) = (&args.lib, &args.tessdata) else {
            eprintln!("forensics-ocr-helper: --lib and --tessdata are required");
            return ExitCode::from(2);
        };
        match tesseract::Tesseract::load(lib, tessdata, &args.lang) {
            Ok(t) => Box::new(t),
            Err(e) => {
                return refuse(&e, 3);
            }
        }
    };
    // One recognition before the lock: the engine's lazy parts are bound
    // while files can still be opened.
    let _ = engine.recognize(64, 32, 0, &[255; 64 * 32]);
    let sandboxed = match sandbox::lock_down() {
        Ok(()) => true,
        Err(e) if args.unsandboxed => {
            eprintln!("forensics-ocr-helper: running unsandboxed ({e})");
            false
        }
        Err(e) => {
            return refuse(&format!("no sandbox ({e})"), 4);
        }
    };
    match serve(engine.as_mut(), sandboxed) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("forensics-ocr-helper: {e}");
            ExitCode::from(1)
        }
    }
}

fn serve(engine: &mut dyn Engine, sandboxed: bool) -> io::Result<()> {
    let mut input = BufReader::new(io::stdin().lock());
    let mut output = BufWriter::new(io::stdout().lock());
    match read_message::<_, Request>(&mut input)? {
        Request::Hello { .. } => write_message(
            &mut output,
            &Response::Ready {
                protocol_version: PROTOCOL_VERSION,
                engine: engine.name(),
                languages: engine.languages(),
                sandboxed,
            },
        )?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the first message must be Hello",
            ))
        }
    }
    loop {
        // The client going away ends the helper.
        let request = match read_message::<_, Request>(&mut input) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let response = match request {
            Request::Shutdown => return Ok(()),
            Request::Hello { .. } => Response::Error("already said hello".into()),
            Request::Recognize {
                width,
                height,
                dpi,
                gray,
            } => {
                if width == 0
                    || height == 0
                    || width > MAX_SIDE
                    || height > MAX_SIDE
                    || u64::from(width) * u64::from(height) > MAX_PIXELS
                    || gray.len() as u64 != u64::from(width) * u64::from(height)
                {
                    Response::Error("picture size out of range".into())
                } else {
                    match engine.recognize(width, height, dpi, &gray) {
                        Ok((text, confidence)) => Response::Text { text, confidence },
                        Err(e) => Response::Error(e),
                    }
                }
            }
        };
        write_message(&mut output, &response)?;
    }
}
