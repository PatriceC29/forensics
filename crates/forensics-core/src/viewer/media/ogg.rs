//! FLAC (stream info, Vorbis comments, pictures) and Ogg (Vorbis, Opus,
//! FLAC-in-Ogg identification header, comments, duration from the last
//! page's granule position).

use super::{codec_name, read, text_of, Media};
use crate::datasource::DataSource;
use base64::Engine;

/// A metadata block read whole at most.
const MAX_BLOCK: u64 = 32 << 20;

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Vorbis comments: vendor, then `KEY=value` entries (from `b`'s start).
fn comments(b: &[u8], m: &mut Media) {
    let Some(vendor_len) = le32(b, 0) else { return };
    let mut at = 4 + vendor_len as usize;
    m.add(
        "general",
        "encoder",
        text_of(b.get(4..at.min(b.len())).unwrap_or(&[])),
    );
    let Some(count) = le32(b, at) else { return };
    at += 4;
    for _ in 0..count.min(10_000) {
        let Some(len) = le32(b, at) else { break };
        let Some(entry) = b.get(at + 4..at + 4 + len as usize) else {
            break;
        };
        at += 4 + len as usize;
        let text = String::from_utf8_lossy(entry);
        let Some((key, value)) = text.split_once('=') else {
            continue;
        };
        let key = key.to_ascii_uppercase();
        if key == "METADATA_BLOCK_PICTURE" {
            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(value.trim()) {
                picture(&raw, m);
            }
            continue;
        }
        let code = match key.as_str() {
            "TITLE" => "title",
            "ARTIST" => "artist",
            "ALBUM" => "album",
            "ALBUMARTIST" => "albumArtist",
            "DATE" | "YEAR" => "date",
            "GENRE" => "genre",
            "TRACKNUMBER" => "track",
            "DISCNUMBER" => "disc",
            "COMMENT" | "DESCRIPTION" => "comment",
            "COMPOSER" => "composer",
            "COPYRIGHT" => "copyright",
            "ENCODER" => "encoder",
            "LANGUAGE" => "language",
            "ORGANIZATION" | "LABEL" => "publisher",
            "LYRICS" => "lyrics",
            other => {
                m.add("tags", &other.to_ascii_lowercase(), value);
                continue;
            }
        };
        m.add("tags", code, value);
    }
}

/// A FLAC picture block: type, MIME, description, size, colors, data.
fn picture(b: &[u8], m: &mut Media) {
    let mut at = 4;
    for _ in 0..2 {
        let Some(n) = be32(b, at) else { return };
        at += 4 + n as usize;
    }
    at += 16;
    let Some(n) = be32(b, at) else { return };
    if let Some(data) = b.get(at + 4..at + 4 + n as usize) {
        m.set_cover(data.to_vec());
    }
}

pub(super) fn read_flac(src: &dyn DataSource, m: &mut Media) {
    m.add("general", "format", "FLAC");
    let len = src.len();
    let mut at = 4u64;
    for _ in 0..1000 {
        let h = read(src, at, 4);
        let Some(&first) = h.first() else { break };
        let size = h[1..4].iter().fold(0u64, |v, &x| v << 8 | x as u64);
        let (last, kind) = (first & 0x80 != 0, first & 0x7F);
        if at + 4 + size > len || size > MAX_BLOCK {
            break;
        }
        let body = read(src, at + 4, size);
        match kind {
            0 if body.len() >= 18 => {
                let packed = u64::from_be_bytes(body[10..18].try_into().unwrap_or([0; 8]));
                let rate = (packed >> 44) as u32;
                let channels = ((packed >> 41) & 7) + 1;
                let bits = ((packed >> 36) & 31) + 1;
                let total = packed & 0xF_FFFF_FFFF;
                m.add("audio:1", "codec", "FLAC");
                m.add("audio:1", "sampleRate", format!("{rate} Hz"));
                m.add("audio:1", "channels", channels.to_string());
                m.add("audio:1", "bitsPerSample", bits.to_string());
                if rate > 0 && total > 0 {
                    m.set_duration(total as f64 / rate as f64);
                }
            }
            4 => comments(&body, m),
            6 => picture(&body, m),
            _ => {}
        }
        if last {
            break;
        }
        at += 4 + size;
    }
}

pub(super) fn read_ogg(src: &dyn DataSource, m: &mut Media) {
    // The first pages' packets: the identification header, the comments.
    let window = read(src, 0, 16 << 20);
    let mut packets: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let (mut at, mut serial) = (0usize, None);
    for _ in 0..4000 {
        if window.get(at..at + 4) != Some(b"OggS") {
            break;
        }
        let Some(&nseg) = window.get(at + 26) else {
            break;
        };
        let table = window.get(at + 27..at + 27 + nseg as usize).unwrap_or(&[]);
        let this = le32(&window, at + 14);
        let mut body = at + 27 + nseg as usize;
        let size: usize = table.iter().map(|&s| s as usize).sum();
        if serial.is_none() {
            serial = this;
        }
        if this == serial {
            for &s in table {
                cur.extend_from_slice(window.get(body..body + s as usize).unwrap_or(&[]));
                body += s as usize;
                if s < 255 {
                    packets.push(std::mem::take(&mut cur));
                }
            }
        }
        at += 27 + nseg as usize + size;
        if packets.len() >= 3 {
            break;
        }
    }
    let Some(first) = packets.first() else { return };
    let mut rate = 0u32;
    let mut preskip = 0u32;
    if first.starts_with(b"\x01vorbis") {
        m.add("general", "format", "Ogg Vorbis");
        m.add("audio:1", "codec", codec_name("A_VORBIS"));
        m.add(
            "audio:1",
            "channels",
            first.get(11).copied().unwrap_or(0).to_string(),
        );
        rate = le32(first, 12).unwrap_or(0);
        m.add("audio:1", "sampleRate", format!("{rate} Hz"));
        if let Some(b) = le32(first, 20).filter(|&b| b > 0) {
            m.add("audio:1", "bitrate", format!("{} kb/s (nominal)", b / 1000));
        }
        if let Some(c) = packets.get(1).filter(|p| p.starts_with(b"\x03vorbis")) {
            comments(&c[7..], m);
        }
    } else if first.starts_with(b"OpusHead") {
        m.add("general", "format", "Ogg Opus");
        m.add("audio:1", "codec", codec_name("Opus"));
        m.add(
            "audio:1",
            "channels",
            first.get(9).copied().unwrap_or(0).to_string(),
        );
        rate = 48_000;
        preskip = first
            .get(10..12)
            .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as u32);
        m.add(
            "audio:1",
            "sampleRate",
            format!("{} Hz (input {} Hz)", rate, le32(first, 12).unwrap_or(0)),
        );
        if let Some(c) = packets.get(1).filter(|p| p.starts_with(b"OpusTags")) {
            comments(&c[8..], m);
        }
    } else if first.starts_with(b"\x7fFLAC") {
        m.add("general", "format", "Ogg FLAC");
        m.add("audio:1", "codec", "FLAC");
    } else if first.starts_with(b"\x80theora") {
        m.add("general", "format", "Ogg Theora");
        m.add("video:1", "codec", "Theora");
    } else {
        m.add("general", "format", "Ogg");
    }
    // Duration: the granule position of the last page.
    let len = src.len();
    let tail_at = len.saturating_sub(128 * 1024);
    let tail = read(src, tail_at, 128 * 1024);
    if rate > 0 {
        if let Some(p) = tail.windows(4).rposition(|w| w == b"OggS") {
            if let Some(g) = tail
                .get(p + 6..p + 14)
                .map(|b| i64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
            {
                if g > 0 {
                    m.set_duration((g as f64 - preskip as f64) / rate as f64);
                }
            }
        }
    }
}
