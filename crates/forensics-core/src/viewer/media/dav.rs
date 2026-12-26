//! Dahua's DAV stream (`docs/dhfs.md`): `DHAV` frames -- a recording of a DHFS4.1 disk, or a recorder's
//! export. Each frame: `DHAV`, its type (0xFD key picture, 0xFC picture, 0xF0 sound, 0xF1 data), its channel,
//! its number, its length, the recorder's packed date, then a header extension of `ext` bytes (its byte 22):
//! 0x80 the picture's size in eighths, 0x81 the codec and the frame rate, 0x83 the sound's codec and rate; the
//! payload; `dhav` and the length again. Read here as FFmpeg's `dhav` demuxer describes them (a reference of the
//! format, no code of it).

use super::{read, Media};
use crate::datasource::DataSource;

/// Bytes read from the start for the description.
const HEAD: u64 = 4 << 20;
/// Bytes read from the end for the last date (a recording's last block holds older data past its frames).
const TAIL: u64 = 4 << 20;
/// Frames looked at, at most.
const MAX_FRAMES: usize = 4096;

pub fn is_dav(head: &[u8]) -> bool {
    head.starts_with(b"DHAV") || head.starts_with(b"DAHUA")
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// A frame at `i` of `b`: its type, channel, packed date, length and extension.
fn frame(b: &[u8], i: usize) -> Option<(u8, u8, u32, usize, &[u8])> {
    if b.get(i..i + 4)? != b"DHAV" {
        return None;
    }
    let len = u32_at(b, i + 12)? as usize;
    let ext = usize::from(*b.get(i + 22)?);
    if len < 24 + ext {
        return None;
    }
    Some((
        b[i + 4],
        b[i + 6],
        u32_at(b, i + 16)?,
        len,
        b.get(i + 24..i + 24 + ext)?,
    ))
}

fn codec(code: u8) -> Option<&'static str> {
    Some(match code {
        0x02 | 0x08 => "H.264",
        0x0C => "HEVC",
        0x01 => "MPEG-4",
        _ => return None,
    })
}

fn audio(code: u8) -> Option<&'static str> {
    Some(match code {
        0x0E => "A-law",
        0x0A => "µ-law",
        0x07 | 0x10 | 0x30 => "PCM",
        0x1A => "AAC",
        _ => return None,
    })
}

const RATES: [u32; 13] = [
    8000, 4000, 8000, 11025, 16000, 20000, 22050, 32000, 44100, 48000, 96000, 192000, 64000,
];

/// The seconds of a packed date since 2000 (for a duration), and the date as text.
fn when(v: u32) -> Option<(i64, String)> {
    let text = crate::filesystem::dhfs::date(v)?;
    Some((crate::dates::secs_of(&text)?, text))
}

pub fn parse(src: &dyn DataSource, m: &mut Media) {
    m.add("general", "format", "Dahua DAV");
    let b = read(src, 0, HEAD);
    let Some(mut i) = b.windows(4).position(|w| w == b"DHAV") else {
        return;
    };
    let (mut channel, mut first, mut video, mut sound) = (None, None, false, false);
    for _ in 0..MAX_FRAMES {
        let Some((kind, ch, date, len, ext)) = frame(&b, i) else {
            break;
        };
        channel.get_or_insert(ch);
        if first.is_none() {
            first = when(date);
        }
        let mut e = 0;
        while e + 4 <= ext.len() {
            match ext[e] {
                0x80 if !video => {
                    m.add(
                        "video:1",
                        "dimensions",
                        format!(
                            "{} × {}",
                            u32::from(ext[e + 2]) * 8,
                            u32::from(ext[e + 3]) * 8
                        ),
                    );
                }
                0x81 if !video => {
                    if let Some(c) = codec(ext[e + 2]) {
                        m.add("video:1", "codec", c);
                    }
                    if ext[e + 3] > 0 {
                        m.add("video:1", "frameRate", ext[e + 3].to_string());
                    }
                    video = true;
                }
                0x83 if !sound && kind == 0xF0 => {
                    if let Some(c) = audio(ext[e + 2]) {
                        m.add("audio:1", "codec", c);
                    }
                    if let Some(r) = RATES.get(usize::from(ext[e + 3])) {
                        m.add("audio:1", "sampleRate", format!("{r} Hz"));
                    }
                    sound = true;
                }
                _ => {}
            }
            e += 4;
        }
        if video && sound {
            break;
        }
        i += len;
    }
    // The last date: the latest frame of the same channel in the last bytes.
    let len = src.len();
    let tail_at = len.saturating_sub(TAIL);
    let t = read(src, tail_at, TAIL);
    let mut last = None;
    let mut at = 0;
    while let Some(p) = t[at..].windows(4).position(|w| w == b"DHAV") {
        let j = at + p;
        if let Some((_, ch, date, _, _)) = frame(&t, j) {
            if Some(ch) == channel {
                if let Some(w) = when(date) {
                    if first.as_ref().is_some_and(|f| w.0 >= f.0)
                        && last.as_ref().is_none_or(|l: &(i64, String)| w.0 > l.0)
                    {
                        last = Some(w);
                    }
                }
            }
        }
        at = j + 4;
    }
    if let Some(ch) = channel {
        m.add("general", "source", format!("CH{:02}", u32::from(ch) + 1));
    }
    if let Some((s, text)) = &first {
        m.add("general", "created", format!("{text} LT"));
        if let Some((e, text)) = &last {
            m.add("general", "modified", format!("{text} LT"));
            m.set_duration((e - s) as f64);
        }
    }
}
