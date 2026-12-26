//! What the application and the media helper (`forensics-media-helper`) say to
//! each other over the helper's standard input and output: a message is a
//! `u32` little-endian length and a postcard body.
//!
//! The helper runs FFmpeg (C) on recordings it is **never handed whole and
//! never opens**: once the operating system's sandbox is on it has no file, no
//! socket and starts no process. It *asks the application for byte ranges*
//! ([`Response::Need`]) and the application answers ([`Request::Range`]) --
//! the protocol has no way to name a path or a URL. What leaves the helper is
//! a description of the recording ([`Inspection`]) and, if asked, one
//! decoded picture -- or, for **playback**, slabs of decoded pictures and sound
//! ([`Request::Open`], [`Request::Seek`], [`Request::Next`]): the helper keeps the
//! recording open between requests, the application draws and plays what it
//! gets. `PROTOCOL_VERSION` changes with any change here (postcard is
//! positional).

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 3;

/// A message is at most this long (a picture of 4096 x 4096 RGB fits).
pub const MAX_MESSAGE_BYTES: u32 = 64 * 1024 * 1024;

/// A range of bytes asked or given at most this long.
pub const MAX_RANGE_BYTES: u32 = 4 * 1024 * 1024;

/// A picture side asked for at most.
pub const MAX_PICTURE_SIDE: u32 = 4096;

/// A recording's size accepted: a petabyte is no file.
pub const MAX_FILE_BYTES: u64 = 1 << 50;

/// The media time one slab covers at most (a minute: a fast scan asks for more
/// than a second of a long recording at a time).
pub const MAX_SPAN_US: i64 = 60_000_000;

/// Pictures and sound blocks in one slab at most.
pub const MAX_SLAB_ITEMS: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// The first message: the client's protocol version.
    Hello { client_protocol_version: u32 },
    /// Describes the recording of `size` bytes the client holds, and when
    /// `frame` is set gives one picture of it. The helper asks for the bytes
    /// it needs ([`Response::Need`]) and the client answers each with
    /// [`Request::Range`] until the [`Response::Inspected`] or
    /// [`Response::Error`] comes.
    Inspect {
        size: u64,
        frame: Option<FrameWanted>,
    },
    /// The answer to a [`Response::Need`]: the bytes from `offset` (fewer than
    /// asked at the end of the file, none past it).
    Range {
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Ends the helper.
    Shutdown,
    /// Opens the recording of `size` bytes for playback (the previous one is
    /// closed): answered by [`Response::Opened`], after the [`Response::Need`]s.
    Open { size: u64 },
    /// Puts the playback at `time_us` from the start (the key picture before
    /// it; what is decoded before the time itself is dropped).
    Seek { time_us: i64 },
    /// Decodes the next stretch of the recording.
    Next(NextWanted),
    /// Closes the recording opened for playback.
    Close,
}

/// What a [`Request::Next`] wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextWanted {
    /// About this much media time (at most [`MAX_SPAN_US`]).
    pub span_us: i64,
    /// Gives one picture of `every` (all are decoded: 1 gives them all).
    pub every: u16,
    /// Decodes only the key pictures: a fast scan.
    pub keyframes_only: bool,
    /// Gives the sound too.
    pub audio: bool,
    /// The longer side of a picture at most.
    pub max_side: u32,
}

/// Which picture, how big.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameWanted {
    /// Where in the recording, in thousandths of its duration (0: the start;
    /// a recording of unknown length gives its first picture).
    pub at_permille: u16,
    /// The longer side of the picture at most.
    pub max_side: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Response {
    /// The engine is loaded: its name and version, and whether the operating
    /// system's sandbox is on.
    Ready {
        protocol_version: u32,
        engine: String,
        sandboxed: bool,
    },
    /// The helper needs `len` bytes of the recording from `offset`.
    Need { offset: u64, len: u32 },
    /// What the recording is.
    Inspected(Box<Inspection>),
    /// The request failed; the helper goes on.
    Error(String),
    /// The recording is open for playback: what it is, no picture.
    Opened(Box<Inspection>),
    /// The playback was put where asked (`exact`), or could not be (the
    /// recording does not seek: it goes on from where it is).
    Seeked { exact: bool },
    /// The next stretch.
    Slab(Slab),
    /// The recording was closed.
    Closed,
}

/// A stretch of a recording, decoded.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Slab {
    pub pictures: Vec<Picture>,
    pub sounds: Vec<Sound>,
    /// The end of the recording was reached.
    pub end: bool,
    /// Errors met while decoding this stretch (a damaged recording: a packet the
    /// decoder refused, a stretch of the container it could not read): what is
    /// given is what could be read, the playback goes on.
    #[serde(default)]
    pub damaged: u32,
    /// Bytes of the recording the application could not read for this stretch
    /// (given to the engine as zeros). Set by the application, never the helper.
    #[serde(default)]
    pub unreadable_bytes: u64,
}

/// A decoded picture and when it is, from the start of the recording.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Picture {
    pub time_us: i64,
    pub frame: Frame,
}

/// Decoded sound: signed 16-bit little-endian samples, the channels interleaved
/// (one or two), at the recording's own rate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sound {
    pub time_us: i64,
    pub sample_rate: u32,
    pub channels: u8,
    #[serde(with = "serde_bytes")]
    pub pcm: Vec<u8>,
}

impl Sound {
    /// Whether the block is a well-formed one.
    pub fn is_valid(&self) -> bool {
        (1..=2).contains(&self.channels)
            && (1000..=400_000).contains(&self.sample_rate)
            && !self.pcm.is_empty()
            && self
                .pcm
                .len()
                .is_multiple_of(2 * usize::from(self.channels))
    }
}

impl Slab {
    /// Whether every item is well-formed and there are not too many.
    pub fn is_valid(&self) -> bool {
        self.pictures.len() + self.sounds.len() <= MAX_SLAB_ITEMS
            && self.pictures.iter().all(|p| p.frame.is_valid())
            && self.sounds.iter().all(Sound::is_valid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamKind {
    Video,
    Audio,
    Subtitle,
    Other,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stream {
    pub kind: StreamKind,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    /// Frames a second as numerator and denominator, when known.
    pub fps: Option<(u32, u32)>,
    pub sample_rate: u32,
    pub channels: u32,
    pub bit_rate: i64,
    pub duration_us: Option<i64>,
    /// A cover picture carried in the tags, not a moving picture.
    pub attached_picture: bool,
    pub tags: Vec<(String, String)>,
}

/// One decoded picture: 8-bit RGB, row after row, no padding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    #[serde(with = "serde_bytes")]
    pub rgb: Vec<u8>,
}

impl Frame {
    /// Whether the picture is a well-formed one.
    pub fn is_valid(&self) -> bool {
        self.width > 0
            && self.height > 0
            && self.width <= MAX_PICTURE_SIDE
            && self.height <= MAX_PICTURE_SIDE
            && self.rgb.len() as u64 == u64::from(self.width) * u64::from(self.height) * 3
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Inspection {
    /// The container, as the engine names it (`QuickTime / MOV`).
    pub format: String,
    pub duration_us: Option<i64>,
    pub bit_rate: i64,
    pub streams: Vec<Stream>,
    /// The container's own tags: title, `creation_time`, encoder, location...
    pub tags: Vec<(String, String)>,
    /// The picture asked for, when it was decoded.
    pub frame: Option<Frame>,
    /// Why there is none, when one was asked for.
    pub frame_error: Option<String>,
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

    fn inspection() -> Inspection {
        Inspection {
            format: "QuickTime / MOV".into(),
            duration_us: Some(12_500_000),
            bit_rate: 2_000_000,
            streams: vec![Stream {
                kind: StreamKind::Video,
                codec: "h264".into(),
                width: 1920,
                height: 1080,
                fps: Some((30000, 1001)),
                sample_rate: 0,
                channels: 0,
                bit_rate: 1_800_000,
                duration_us: Some(12_500_000),
                attached_picture: false,
                tags: vec![("handler_name".into(), "VideoHandler".into())],
            }],
            tags: vec![("creation_time".into(), "2026-03-02T10:00:00Z".into())],
            frame: Some(Frame {
                width: 2,
                height: 1,
                rgb: vec![1, 2, 3, 4, 5, 6],
            }),
            frame_error: None,
        }
    }

    #[test]
    fn messages_round_trip() {
        let requests = [
            Request::Hello {
                client_protocol_version: PROTOCOL_VERSION,
            },
            Request::Inspect {
                size: 123_456,
                frame: Some(FrameWanted {
                    at_permille: 100,
                    max_side: 512,
                }),
            },
            Request::Range {
                offset: 4096,
                data: vec![0, 1, 2, 255],
            },
            Request::Shutdown,
            Request::Open { size: 77 },
            Request::Seek { time_us: -5 },
            Request::Next(NextWanted {
                span_us: 1_000_000,
                every: 2,
                keyframes_only: false,
                audio: true,
                max_side: 640,
            }),
            Request::Close,
        ];
        let mut wire = Vec::new();
        for r in &requests {
            write_message(&mut wire, r).unwrap();
        }
        let mut reader = io::Cursor::new(wire);
        for r in &requests {
            assert_eq!(&read_message::<_, Request>(&mut reader).unwrap(), r);
        }
        let responses = [
            Response::Ready {
                protocol_version: PROTOCOL_VERSION,
                engine: "FFmpeg 9.0.1".into(),
                sandboxed: true,
            },
            Response::Need {
                offset: 8,
                len: 65536,
            },
            Response::Inspected(Box::new(inspection())),
            Response::Error("no picture stream".into()),
            Response::Opened(Box::new(inspection())),
            Response::Seeked { exact: true },
            Response::Slab(Slab {
                pictures: vec![Picture {
                    time_us: 40_000,
                    frame: inspection().frame.unwrap(),
                }],
                sounds: vec![Sound {
                    time_us: 0,
                    sample_rate: 48_000,
                    channels: 2,
                    pcm: vec![0, 1, 2, 3],
                }],
                end: true,
                ..Default::default()
            }),
            Response::Closed,
        ];
        let mut wire = Vec::new();
        for r in &responses {
            write_message(&mut wire, r).unwrap();
        }
        let mut reader = io::Cursor::new(wire);
        for r in &responses {
            assert_eq!(&read_message::<_, Response>(&mut reader).unwrap(), r);
        }
    }

    #[test]
    fn a_picture_is_valid_only_when_its_pixels_fit_its_size() {
        let mut f = inspection().frame.unwrap();
        assert!(f.is_valid());
        f.rgb.pop();
        assert!(!f.is_valid());
        let huge = Frame {
            width: MAX_PICTURE_SIDE + 1,
            height: 1,
            rgb: vec![0; (MAX_PICTURE_SIDE as usize + 1) * 3],
        };
        assert!(!huge.is_valid());
        assert!(!Frame {
            width: 0,
            height: 0,
            rgb: vec![]
        }
        .is_valid());
    }

    #[test]
    fn a_slab_is_valid_only_when_its_items_are() {
        let good = Slab {
            pictures: vec![Picture {
                time_us: 0,
                frame: inspection().frame.unwrap(),
            }],
            sounds: vec![Sound {
                time_us: 0,
                sample_rate: 44_100,
                channels: 1,
                pcm: vec![0; 8],
            }],
            end: false,
            ..Default::default()
        };
        assert!(good.is_valid());
        let mut odd = good.clone();
        odd.sounds[0].pcm.pop();
        assert!(!odd.is_valid());
        let mut three = good.clone();
        three.sounds[0].channels = 3;
        assert!(!three.is_valid());
        let mut slow = good.clone();
        slow.sounds[0].sample_rate = 10;
        assert!(!slow.is_valid());
        let mut bad = good;
        bad.pictures[0].frame.rgb.pop();
        assert!(!bad.is_valid());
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
        let mut junk = 5u32.to_le_bytes().to_vec();
        junk.extend([0xff; 5]);
        assert!(read_message::<_, Request>(&mut io::Cursor::new(junk)).is_err());
    }
}
