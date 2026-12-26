//! `forensics-media-helper`: describes recordings and decodes a picture of
//! them with FFmpeg, in a process that can do nothing else.
//!
//! The application starts it with the engine's library (`--lib`). The helper
//! loads it, **switches the operating system's sandbox on** (nothing to open,
//! no network, no process to start), and only then answers. It is never
//! handed a recording whole nor a path: it *asks* for the byte ranges it
//! needs and the application gives them (`forensics-media-protocol`). A
//! malformed recording can crash the decoder or fool it, never reach a file.
//! Where no sandbox is implemented the helper refuses to run unless told
//! `--unsandboxed` (tests, development).

mod engine;
mod ffmpeg;

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::process::ExitCode;

use forensics_media_protocol::{
    read_message, write_message, Request, Response, MAX_FILE_BYTES, MAX_RANGE_BYTES,
    PROTOCOL_VERSION,
};

use engine::{Engine, Source};
use forensics_sandbox as sandbox;

struct Args {
    lib: Option<String>,
    unsandboxed: bool,
    fake: bool,
    /// The stand-in's network probe connects to this local port (a test
    /// listens on it): a refusal then means the sandbox, not a closed port.
    probe_port: Option<u16>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        lib: None,
        unsandboxed: false,
        fake: false,
        probe_port: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--lib" => a.lib = it.next(),
            "--unsandboxed" => a.unsandboxed = true,
            "--fake" => a.fake = true,
            "--probe-port" => a.probe_port = it.next().and_then(|p| p.parse().ok()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(a)
}

/// Nothing will be read: says why in answer to the application's first message
/// (its own words were lost: the application only saw a helper gone).
fn refuse(why: &str, code: u8) -> ExitCode {
    eprintln!("forensics-media-helper: {why}");
    if read_message::<_, Request>(&mut io::stdin().lock()).is_ok() {
        let _ = write_message(&mut io::stdout().lock(), &Response::Error(why.into()));
    }
    ExitCode::from(code)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("forensics-media-helper: {e}");
            return ExitCode::from(2);
        }
    };
    let mut engine: Box<dyn Engine> = if args.fake {
        Box::new(engine::Fake::new(args.probe_port))
    } else {
        let Some(lib) = &args.lib else {
            eprintln!("forensics-media-helper: --lib is required");
            return ExitCode::from(2);
        };
        match ffmpeg::Ffmpeg::load(lib) {
            Ok(f) => Box::new(f),
            Err(e) => {
                return refuse(&e, 3);
            }
        }
    };
    let sandboxed = match sandbox::lock_down() {
        Ok(()) => true,
        Err(e) if args.unsandboxed => {
            eprintln!("forensics-media-helper: running unsandboxed ({e})");
            false
        }
        Err(e) => {
            return refuse(&format!("no sandbox ({e})"), 4);
        }
    };
    match serve(engine.as_mut(), sandboxed) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("forensics-media-helper: {e}");
            ExitCode::from(1)
        }
    }
}

/// The engine's bytes: each range is asked of the application over the same
/// pipes the requests come on.
struct Wire<'a, R: Read, W: Write> {
    input: &'a mut R,
    output: &'a mut W,
}

impl<R: Read, W: Write> Source for Wire<'_, R, W> {
    fn read_at(&mut self, offset: u64, len: u32) -> io::Result<Vec<u8>> {
        let len = len.min(MAX_RANGE_BYTES);
        write_message(self.output, &Response::Need { offset, len })?;
        match read_message::<_, Request>(self.input)? {
            Request::Range { offset: o, data } if o == offset && data.len() <= len as usize => {
                Ok(data)
            }
            Request::Range { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the range given is not the one asked",
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a range was expected",
            )),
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
            Request::Range { .. } => Response::Error("no range was asked".into()),
            Request::Open { size } => {
                if size == 0 || size > MAX_FILE_BYTES {
                    Response::Error("recording size out of range".into())
                } else {
                    let mut wire = Wire {
                        input: &mut input,
                        output: &mut output,
                    };
                    match engine.open(size, &mut wire) {
                        Ok(i) => Response::Opened(Box::new(i)),
                        Err(e) => Response::Error(e),
                    }
                }
            }
            Request::Seek { time_us } => {
                let mut wire = Wire {
                    input: &mut input,
                    output: &mut output,
                };
                match engine.seek(time_us, &mut wire) {
                    Ok(exact) => Response::Seeked { exact },
                    Err(e) => Response::Error(e),
                }
            }
            Request::Next(wanted) => {
                let mut wire = Wire {
                    input: &mut input,
                    output: &mut output,
                };
                match engine.next(wanted, &mut wire) {
                    Ok(slab) if slab.is_valid() => Response::Slab(slab),
                    Ok(_) => Response::Error("the engine gave a slab that does not add up".into()),
                    Err(e) => Response::Error(e),
                }
            }
            Request::Close => {
                engine.close();
                Response::Closed
            }
            Request::Inspect { size, frame } => {
                if size == 0 || size > MAX_FILE_BYTES {
                    Response::Error("recording size out of range".into())
                } else {
                    let mut wire = Wire {
                        input: &mut input,
                        output: &mut output,
                    };
                    match engine.inspect(size, frame, &mut wire) {
                        Ok(i) => Response::Inspected(Box::new(i)),
                        Err(e) => Response::Error(e),
                    }
                }
            }
        };
        write_message(&mut output, &response)?;
    }
}
