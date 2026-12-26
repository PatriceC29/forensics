//! The helper as a process, with the stand-in engine: the protocol, the
//! limits and the way it ends.

use std::io::{BufReader, BufWriter};
use std::process::{Command, Stdio};

use forensics_ocr_protocol::{read_message, write_message, Request, Response, PROTOCOL_VERSION};

fn helper() -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_forensics-ocr-helper"))
        .args(["--fake", "--unsandboxed"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn a_picture_goes_in_and_its_text_comes_out() {
    let mut child = helper();
    let mut to = BufWriter::new(child.stdin.take().unwrap());
    let mut from = BufReader::new(child.stdout.take().unwrap());
    write_message(
        &mut to,
        &Request::Hello {
            client_protocol_version: PROTOCOL_VERSION,
        },
    )
    .unwrap();
    match read_message::<_, Response>(&mut from).unwrap() {
        Response::Ready {
            protocol_version,
            engine,
            sandboxed,
            ..
        } => {
            assert_eq!(protocol_version, PROTOCOL_VERSION);
            assert_eq!(engine, "fake");
            // Where a sandbox exists the helper is in it, flag or not.
            assert_eq!(
                sandboxed,
                cfg!(any(target_os = "macos", target_os = "linux"))
            );
        }
        other => panic!("{other:?}"),
    }
    let ask = |to: &mut BufWriter<_>, from: &mut BufReader<_>, w: u32, h: u32, gray: Vec<u8>| {
        write_message(
            to,
            &Request::Recognize {
                width: w,
                height: h,
                dpi: 300,
                gray,
            },
        )
        .unwrap();
        read_message::<_, Response>(from).unwrap()
    };
    assert_eq!(
        ask(&mut to, &mut from, 2, 2, vec![1, 2, 3, 4]),
        Response::Text {
            text: "fake 2x2 dpi=300 sum=10".into(),
            confidence: 100
        }
    );
    // A picture that does not add up, or is out of range, is an error and the
    // helper goes on.
    for (w, h, n) in [(2, 2, 3), (0, 5, 0), (20_001, 1, 20_001)] {
        assert!(matches!(
            ask(&mut to, &mut from, w, h, vec![0; n]),
            Response::Error(_)
        ));
    }
    assert!(matches!(
        ask(&mut to, &mut from, 1, 1, vec![9]),
        Response::Text { .. }
    ));
    write_message(&mut to, &Request::Shutdown).unwrap();
    drop(to);
    assert!(child.wait().unwrap().success());
}

#[test]
fn a_client_that_goes_away_ends_the_helper() {
    let mut child = helper();
    let mut to = BufWriter::new(child.stdin.take().unwrap());
    let mut from = BufReader::new(child.stdout.take().unwrap());
    write_message(
        &mut to,
        &Request::Hello {
            client_protocol_version: PROTOCOL_VERSION,
        },
    )
    .unwrap();
    let _ = read_message::<_, Response>(&mut from).unwrap();
    drop(to);
    assert!(child.wait().unwrap().success());
}

#[test]
fn without_a_sandbox_the_helper_refuses_to_run_unless_told() {
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let status = Command::new(env!("CARGO_BIN_EXE_forensics-ocr-helper"))
            .arg("--fake")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(4));
    }
}

#[test]
fn a_missing_engine_is_told_not_crashed_on() {
    let status = Command::new(env!("CARGO_BIN_EXE_forensics-ocr-helper"))
        .args([
            "--lib",
            "/nonexistent/libtesseract.so",
            "--tessdata",
            "/nonexistent",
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
/// and start no process (macOS; asserted where the sandbox exists).
#[test]
fn the_sandbox_denies_files_network_and_processes() {
    let mut child = helper();
    let mut to = BufWriter::new(child.stdin.take().unwrap());
    let mut from = BufReader::new(child.stdout.take().unwrap());
    write_message(
        &mut to,
        &Request::Hello {
            client_protocol_version: PROTOCOL_VERSION,
        },
    )
    .unwrap();
    let _ = read_message::<_, Response>(&mut from).unwrap();
    write_message(
        &mut to,
        &Request::Recognize {
            width: 3,
            height: 3,
            dpi: 0,
            gray: vec![0; 9],
        },
    )
    .unwrap();
    let Response::Text { text, .. } = read_message::<_, Response>(&mut from).unwrap() else {
        panic!("no text")
    };
    println!("{text}");
    if cfg!(any(target_os = "macos", target_os = "linux")) {
        assert_eq!(text, "file=false net=false process=false");
    }
    drop(to);
    let _ = child.wait();
}
