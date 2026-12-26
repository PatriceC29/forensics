//! What the application and the OCR helper (`forensics-ocr-helper`) say to
//! each other over the helper's standard input and output: a request, then
//! its response, framed as a `u32` little-endian length and a postcard body.
//!
//! The helper runs Tesseract (C++) on pictures it is *handed*: it opens no
//! file, no socket and starts no process once it is ready (the operating
//! system's sandbox is switched on after the engine has loaded its data), so
//! the pixels and the text are all that cross. Like the device helper's, the
//! protocol has no way to ask for anything else. `PROTOCOL_VERSION` changes
//! with any change here (postcard is positional).

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

/// A message is at most this long: a 12 000 x 12 000 grey picture fits.
pub const MAX_MESSAGE_BYTES: u32 = 200 * 1024 * 1024;

/// A picture side the helper accepts at most, and its pixels in all.
pub const MAX_SIDE: u32 = 20_000;
pub const MAX_PIXELS: u64 = 150_000_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// The first message: the client's protocol version.
    Hello { client_protocol_version: u32 },
    /// Reads the text of a picture: `width` x `height` 8-bit grey pixels, row
    /// after row, no padding. `dpi`: the resolution when known (0: unknown).
    Recognize {
        width: u32,
        height: u32,
        dpi: u32,
        #[serde(with = "serde_bytes")]
        gray: Vec<u8>,
    },
    /// Ends the helper.
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Response {
    /// The engine is loaded: its name and version, the languages it reads
    /// (`fra+eng`), and whether the operating system's sandbox is on.
    Ready {
        protocol_version: u32,
        engine: String,
        languages: String,
        sandboxed: bool,
    },
    /// The text of the picture and the engine's mean confidence (0-100).
    Text { text: String, confidence: i32 },
    /// The request failed; the helper goes on.
    Error(String),
}

pub fn write_message<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let body =
        postcard::to_stdvec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() as u64 > u64::from(MAX_MESSAGE_BYTES) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "message exceeds MAX_MESSAGE_BYTES",
        ));
    }
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

/// Reads one message, refusing an oversized length before allocating for it.
pub fn read_message<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len);
    if len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message length exceeds MAX_MESSAGE_BYTES",
        ));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    postcard::from_bytes(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip() {
        let requests = [
            Request::Hello {
                client_protocol_version: PROTOCOL_VERSION,
            },
            Request::Recognize {
                width: 2,
                height: 2,
                dpi: 300,
                gray: vec![0, 255, 128, 7],
            },
            Request::Shutdown,
        ];
        let mut wire = Vec::new();
        for r in &requests {
            write_message(&mut wire, r).unwrap();
        }
        let mut reader = io::Cursor::new(wire);
        for r in &requests {
            assert_eq!(&read_message::<_, Request>(&mut reader).unwrap(), r);
        }
        let resp = Response::Text {
            text: "bonjour é".into(),
            confidence: 91,
        };
        let mut wire = Vec::new();
        write_message(&mut wire, &resp).unwrap();
        assert_eq!(
            read_message::<_, Response>(&mut io::Cursor::new(wire)).unwrap(),
            resp
        );
    }

    #[test]
    fn an_oversized_or_cut_message_is_refused_without_allocating() {
        let mut wire = (MAX_MESSAGE_BYTES + 1).to_le_bytes().to_vec();
        wire.extend([0u8; 8]);
        assert!(read_message::<_, Request>(&mut io::Cursor::new(wire)).is_err());
        let mut cut = Vec::new();
        write_message(&mut cut, &Request::Shutdown).unwrap();
        cut.pop();
        assert!(read_message::<_, Request>(&mut io::Cursor::new(cut)).is_err());
        // Garbage of a plausible length is an error, not a panic.
        let mut junk = 5u32.to_le_bytes().to_vec();
        junk.extend([0xff; 5]);
        assert!(read_message::<_, Request>(&mut io::Cursor::new(junk)).is_err());
    }
}
