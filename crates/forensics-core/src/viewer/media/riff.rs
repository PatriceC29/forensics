//! RIFF files: WAV (format, data size, `LIST INFO` tags, the Broadcast
//! Wave `bext` chunk, an embedded `id3 ` tag) and AVI (main header,
//! one `strl` per stream with its codec, `LIST INFO`).

use super::{codec_name, id3, read, text_of, Media};
use crate::datasource::DataSource;

/// Chunks visited at most.
const MAX_CHUNKS: usize = 100_000;
/// A chunk read whole at most (tags, headers).
const MAX_CHUNK: u64 = 8 << 20;

fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// The chunks of a RIFF level `[from, to)`: `(id, body offset, size)`.
fn chunks(src: &dyn DataSource, from: u64, to: u64) -> Vec<([u8; 4], u64, u64)> {
    let mut out = Vec::new();
    let mut at = from;
    while at + 8 <= to && out.len() < MAX_CHUNKS {
        let h = read(src, at, 8);
        let (Some(size), Some(id)) = (le32(&h, 4), h.get(0..4)) else {
            break;
        };
        let size = (size as u64).min(to.saturating_sub(at + 8));
        out.push((id.try_into().unwrap_or([0; 4]), at + 8, size));
        // Chunks are padded to an even size.
        at += 8 + size + (size & 1);
    }
    out
}

fn info_code(id: &[u8; 4]) -> Option<&'static str> {
    Some(match id {
        b"INAM" => "title",
        b"IART" => "artist",
        b"IPRD" => "album",
        b"ICMT" => "comment",
        b"ICRD" => "date",
        b"ISFT" => "software",
        b"IGNR" => "genre",
        b"ICOP" => "copyright",
        b"IENG" => "engineer",
        b"ITCH" => "technician",
        b"ISRC" => "source",
        b"ICMS" => "commissioned",
        b"ITRK" => "track",
        b"IKEY" => "keywords",
        b"ISBJ" => "subject",
        _ => return None,
    })
}

fn info_list(src: &dyn DataSource, start: u64, size: u64, m: &mut Media) {
    // `LIST` body: the list type ("INFO"), then the sub-chunks.
    for (id, off, len) in chunks(src, start + 4, start + size) {
        if let Some(code) = info_code(&id) {
            m.add("tags", code, text_of(&read(src, off, len.min(4096))));
        }
    }
}

fn wave_format(tag: u16) -> String {
    match tag {
        1 => "PCM".into(),
        3 => "PCM (float)".into(),
        6 => "A-law".into(),
        7 => "µ-law".into(),
        0x11 => "IMA ADPCM".into(),
        0x55 => "MP3".into(),
        0x161 => "Windows Media Audio".into(),
        0xFFFE => "WAVE extensible".into(),
        0x2000 => "AC-3".into(),
        other => format!("0x{other:04X}"),
    }
}

pub(super) fn parse(src: &dyn DataSource, m: &mut Media, avi: bool) {
    let all = chunks(src, 12, src.len());
    m.add("general", "format", if avi { "AVI" } else { "WAV" });
    let mut data = 0u64;
    let mut rate_bytes = 0u32;
    let mut streams = (0, 0);
    for (id, off, size) in all {
        match &id {
            b"fmt " if !avi => {
                let b = read(src, off, size.min(64));
                let (Some(tag), Some(ch), Some(rate), Some(avg)) =
                    (le16(&b, 0), le16(&b, 2), le32(&b, 4), le32(&b, 8))
                else {
                    continue;
                };
                rate_bytes = avg;
                m.add("audio:1", "codec", wave_format(tag));
                m.add("audio:1", "channels", ch.to_string());
                m.add("audio:1", "sampleRate", format!("{rate} Hz"));
                if let Some(bits) = le16(&b, 14).filter(|&b| b > 0) {
                    m.add("audio:1", "bitsPerSample", bits.to_string());
                }
                if avg > 0 {
                    m.add(
                        "audio:1",
                        "bitrate",
                        format!("{} kb/s", avg as u64 * 8 / 1000),
                    );
                }
            }
            b"data" => data = size,
            b"bext" => {
                let b = read(src, off, size.min(602));
                m.add("tags", "description", text_of(b.get(0..256).unwrap_or(&[])));
                m.add(
                    "tags",
                    "originator",
                    text_of(b.get(256..288).unwrap_or(&[])),
                );
                m.add(
                    "tags",
                    "originatorRef",
                    text_of(b.get(288..320).unwrap_or(&[])),
                );
                let d = text_of(b.get(320..330).unwrap_or(&[]));
                let t = text_of(b.get(330..338).unwrap_or(&[]));
                m.add("tags", "date", format!("{d} {t}"));
            }
            b"id3 " | b"ID3 " => {
                id3::id3v2(&read(src, off, size.min(MAX_CHUNK)), m);
            }
            b"LIST" => {
                let kind = read(src, off, 4);
                match kind.as_slice() {
                    b"INFO" => info_list(src, off, size, m),
                    b"hdrl" if avi => avi_header(src, off, size, m, &mut streams),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if !avi && rate_bytes > 0 {
        m.set_duration(data as f64 / rate_bytes as f64);
    }
}

fn avi_header(src: &dyn DataSource, off: u64, size: u64, m: &mut Media, n: &mut (u32, u32)) {
    let mut frames = 0u32;
    let mut us_per_frame = 0u32;
    for (id, o, s) in chunks(src, off + 4, off + size) {
        match &id {
            b"avih" => {
                let b = read(src, o, s.min(56));
                us_per_frame = le32(&b, 0).unwrap_or(0);
                frames = le32(&b, 16).unwrap_or(0);
            }
            b"LIST" if read(src, o, 4) == b"strl" => {
                let mut kind = [0u8; 4];
                let (mut handler, mut scale, mut rate) = ([0u8; 4], 0u32, 0u32);
                for (cid, co, cs) in chunks(src, o + 4, o + s) {
                    let b = read(src, co, cs.min(64));
                    match &cid {
                        b"strh" => {
                            kind = b
                                .get(0..4)
                                .and_then(|k| k.try_into().ok())
                                .unwrap_or([0; 4]);
                            handler = b
                                .get(4..8)
                                .and_then(|k| k.try_into().ok())
                                .unwrap_or([0; 4]);
                            scale = le32(&b, 20).unwrap_or(0);
                            rate = le32(&b, 24).unwrap_or(0);
                        }
                        b"strf" => match &kind {
                            b"vids" => {
                                n.0 += 1;
                                let g = format!("video:{}", n.0);
                                let fourcc = String::from_utf8_lossy(
                                    b.get(16..20)
                                        .filter(|f| f.iter().any(|&c| c != 0))
                                        .unwrap_or(&handler),
                                )
                                .into_owned();
                                m.add(&g, "codec", codec_name(&fourcc));
                                if let (Some(w), Some(h)) = (le32(&b, 4), le32(&b, 8)) {
                                    m.add(
                                        &g,
                                        "dimensions",
                                        format!("{w} × {}", h as i32 as i64).replace("× -", "× "),
                                    );
                                }
                                if let Some(bits) = le16(&b, 14).filter(|&b| b > 0) {
                                    m.add(&g, "bitsPerSample", bits.to_string());
                                }
                                if scale > 0 && rate > 0 {
                                    let f = rate as f64 / scale as f64;
                                    m.add(
                                        &g,
                                        "frameRate",
                                        format!("{f:.3}")
                                            .trim_end_matches('0')
                                            .trim_end_matches('.'),
                                    );
                                }
                            }
                            b"auds" => {
                                n.1 += 1;
                                let g = format!("audio:{}", n.1);
                                m.add(&g, "codec", wave_format(le16(&b, 0).unwrap_or(0)));
                                m.add(&g, "channels", le16(&b, 2).unwrap_or(0).to_string());
                                m.add(&g, "sampleRate", format!("{} Hz", le32(&b, 4).unwrap_or(0)));
                                let avg = le32(&b, 8).unwrap_or(0);
                                if avg > 0 {
                                    m.add(&g, "bitrate", format!("{} kb/s", avg as u64 * 8 / 1000));
                                }
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if us_per_frame > 0 && frames > 0 {
        m.set_duration(frames as f64 * us_per_frame as f64 / 1e6);
    }
}
