//! MP3 and ID3 tags: the ID3v2 tag at the start (versions 2.2, 2.3, 2.4:
//! text frames, comments, lyrics, the cover picture), the ID3v1 block at
//! the end, and the first MPEG audio frame (version, layer, bit rate,
//! sample rate, channels), with the Xing/Info header's frame count for
//! the duration of a variable bit rate file (else the bit rate and the
//! size give it).

use super::{read, text_of, Media};
use crate::datasource::DataSource;

/// The 80 standard ID3v1 genres.
const GENRES: [&str; 80] = [
    "Blues",
    "Classic Rock",
    "Country",
    "Dance",
    "Disco",
    "Funk",
    "Grunge",
    "Hip-Hop",
    "Jazz",
    "Metal",
    "New Age",
    "Oldies",
    "Other",
    "Pop",
    "R&B",
    "Rap",
    "Reggae",
    "Rock",
    "Techno",
    "Industrial",
    "Alternative",
    "Ska",
    "Death Metal",
    "Pranks",
    "Soundtrack",
    "Euro-Techno",
    "Ambient",
    "Trip-Hop",
    "Vocal",
    "Jazz+Funk",
    "Fusion",
    "Trance",
    "Classical",
    "Instrumental",
    "Acid",
    "House",
    "Game",
    "Sound Clip",
    "Gospel",
    "Noise",
    "AlternRock",
    "Bass",
    "Soul",
    "Punk",
    "Space",
    "Meditative",
    "Instrumental Pop",
    "Instrumental Rock",
    "Ethnic",
    "Gothic",
    "Darkwave",
    "Techno-Industrial",
    "Electronic",
    "Pop-Folk",
    "Eurodance",
    "Dream",
    "Southern Rock",
    "Comedy",
    "Cult",
    "Gangsta",
    "Top 40",
    "Christian Rap",
    "Pop/Funk",
    "Jungle",
    "Native American",
    "Cabaret",
    "New Wave",
    "Psychedelic",
    "Rave",
    "Showtunes",
    "Trailer",
    "Lo-Fi",
    "Tribal",
    "Acid Punk",
    "Acid Jazz",
    "Polka",
    "Retro",
    "Musical",
    "Rock & Roll",
    "Hard Rock",
];

pub(super) fn genre_name(n: u32) -> Option<String> {
    GENRES.get(n as usize).map(|g| g.to_string())
}

/// An ID3 genre text: a number, or `(n)` before an optional name.
fn genre(text: &str) -> String {
    let t = text.trim();
    let digits = t
        .strip_prefix('(')
        .and_then(|r| r.split_once(')'))
        .or(Some((t, "")));
    if let Some((n, rest)) = digits {
        if let Ok(n) = n.parse::<u32>() {
            if !rest.is_empty() {
                return rest.to_string();
            }
            return genre_name(n).unwrap_or_else(|| t.to_string());
        }
    }
    t.to_string()
}

fn synchsafe(b: &[u8]) -> usize {
    b.iter().fold(0usize, |v, &x| v << 7 | (x & 0x7F) as usize)
}

/// Text of `enc` (0 Latin-1, 1 UTF-16 with a mark, 2 UTF-16BE, 3 UTF-8),
/// its NUL-separated values joined.
fn decode(enc: u8, b: &[u8]) -> String {
    let text = match enc {
        1 | 2 => {
            let (e, b) = match b {
                [0xFF, 0xFE, rest @ ..] => (encoding_rs::UTF_16LE, rest),
                [0xFE, 0xFF, rest @ ..] => (encoding_rs::UTF_16BE, rest),
                _ if enc == 2 => (encoding_rs::UTF_16BE, b),
                _ => (encoding_rs::UTF_16LE, b),
            };
            e.decode(b).0.into_owned()
        }
        3 => String::from_utf8_lossy(b).into_owned(),
        _ => b.iter().map(|&c| c as char).collect(),
    };
    text.split('\0')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

/// The text after the first terminator of `enc` (a description's end).
fn after_terminator(enc: u8, b: &[u8]) -> &[u8] {
    if matches!(enc, 1 | 2) {
        let mut i = 0;
        while i + 1 < b.len() {
            if b[i] == 0 && b[i + 1] == 0 {
                return &b[i + 2..];
            }
            i += 2;
        }
        &[]
    } else {
        b.iter()
            .position(|&c| c == 0)
            .map_or(&[][..], |p| &b[p + 1..])
    }
}

/// Removes the unsynchronisation (a 0 after each 0xFF).
fn unsync(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        out.push(b[i]);
        if b[i] == 0xFF && b.get(i + 1) == Some(&0) {
            i += 1;
        }
        i += 1;
    }
    out
}

/// ID3v2.2's three-letter frame ids as the later four-letter ones.
fn v22_id(id: &[u8]) -> &'static str {
    match id {
        b"TT2" => "TIT2",
        b"TP1" => "TPE1",
        b"TP2" => "TPE2",
        b"TAL" => "TALB",
        b"TRK" => "TRCK",
        b"TPA" => "TPOS",
        b"TYE" => "TYER",
        b"TCO" => "TCON",
        b"TCM" => "TCOM",
        b"TEN" => "TENC",
        b"TSS" => "TSSE",
        b"TCR" => "TCOP",
        b"TPB" => "TPUB",
        b"TLA" => "TLAN",
        b"TBP" => "TBPM",
        b"COM" => "COMM",
        b"ULT" => "USLT",
        b"PIC" => "APIC",
        _ => "",
    }
}

/// An ID3v2 tag (`data` from its "ID3" header): its frames into `m`, and
/// how many bytes the tag takes.
pub(super) fn id3v2(data: &[u8], m: &mut Media) -> usize {
    if data.len() < 10 || &data[..3] != b"ID3" {
        return 0;
    }
    let (version, flags) = (data[3], data[5]);
    let size = synchsafe(&data[6..10]);
    let total = 10 + size;
    let end = total.min(data.len());
    let mut body: Vec<u8> = data[10..end].to_vec();
    if version <= 3 && flags & 0x80 != 0 {
        body = unsync(&body);
    }
    let mut at = 0usize;
    // The extended header.
    if flags & 0x40 != 0 && version >= 3 {
        let n = body.get(..4).map_or(0, |b| {
            if version == 4 {
                synchsafe(b)
            } else {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize + 4
            }
        });
        at = n.min(body.len());
    }
    m.add("general", "id3", format!("ID3v2.{version}"));
    let (idlen, hdr) = if version == 2 { (3, 6) } else { (4, 10) };
    while at + hdr <= body.len() {
        let id = &body[at..at + idlen];
        if id[0] == 0 {
            break;
        }
        let size = if version == 2 {
            body[at + 3..at + 6]
                .iter()
                .fold(0usize, |v, &x| v << 8 | x as usize)
        } else if version == 4 {
            synchsafe(&body[at + 4..at + 8])
        } else {
            u32::from_be_bytes([body[at + 4], body[at + 5], body[at + 6], body[at + 7]]) as usize
        };
        let fflags = if version == 2 {
            [0, 0]
        } else {
            [body[at + 8], body[at + 9]]
        };
        let start = at + hdr;
        let Some(mut frame) = body
            .get(start..start.saturating_add(size))
            .map(|f| f.to_vec())
        else {
            break;
        };
        at = start + size;
        // Compressed or encrypted frames can't be read here.
        let (compressed, encrypted, has_len, unsynced) = if version == 4 {
            (
                fflags[1] & 0x08 != 0,
                fflags[1] & 0x04 != 0,
                fflags[1] & 0x01 != 0,
                fflags[1] & 0x02 != 0,
            )
        } else {
            (fflags[1] & 0x80 != 0, fflags[1] & 0x40 != 0, false, false)
        };
        if compressed || encrypted {
            continue;
        }
        if unsynced {
            frame = unsync(&frame);
        }
        if has_len && frame.len() >= 4 {
            frame.drain(..4);
        }
        let id = if version == 2 {
            v22_id(id).to_string()
        } else {
            String::from_utf8_lossy(id).into_owned()
        };
        frame_into(&id, &frame, m);
    }
    total
}

fn frame_into(id: &str, f: &[u8], m: &mut Media) {
    let Some((&enc, rest)) = f.split_first() else {
        return;
    };
    let code = match id {
        "TIT2" => "title",
        "TPE1" => "artist",
        "TPE2" => "albumArtist",
        "TALB" => "album",
        "TRCK" => "track",
        "TPOS" => "disc",
        "TYER" | "TDRC" | "TDRL" | "TDAT" => "date",
        "TCOM" => "composer",
        "TENC" => "encodedBy",
        "TSSE" => "encoder",
        "TPUB" => "publisher",
        "TCOP" => "copyright",
        "TLAN" => "language",
        "TBPM" => "bpm",
        "TKEY" => "key",
        "TIT1" => "grouping",
        "TIT3" => "subtitle",
        "TCON" => {
            m.add("tags", "genre", genre(&decode(enc, rest)));
            return;
        }
        "COMM" | "USLT" => {
            // Language (3 bytes), a description, then the text.
            let body = after_terminator(enc, rest.get(3..).unwrap_or(&[]));
            let mut text = decode(enc, body);
            if text.chars().count() > 4000 {
                text = text.chars().take(4000).collect();
            }
            m.add(
                "tags",
                if id == "COMM" { "comment" } else { "lyrics" },
                text,
            );
            return;
        }
        "TXXX" => {
            let desc = decode(enc, &rest[..rest.len() - after_terminator(enc, rest).len()]);
            let value = decode(enc, after_terminator(enc, rest));
            m.add("tags", if desc.is_empty() { "TXXX" } else { &desc }, value);
            return;
        }
        "APIC" => {
            // MIME type (a three-letter format in 2.2), the picture's role,
            // a description, then the picture.
            let after_mime = if id == "APIC"
                && rest.len() > 3
                && rest[..3].iter().all(u8::is_ascii_alphabetic)
                && !rest.contains(&b'/')
            {
                &rest[3..]
            } else {
                after_terminator(0, rest)
            };
            let after_mime = after_mime.get(1..).unwrap_or(&[]);
            m.set_cover(after_terminator(enc, after_mime).to_vec());
            return;
        }
        _ => return,
    };
    m.add("tags", code, decode(enc, rest));
}

/// The ID3v1 block: the last 128 bytes, when they start with "TAG".
fn id3v1(src: &dyn DataSource, m: &mut Media) -> bool {
    let len = src.len();
    if len < 128 {
        return false;
    }
    let b = read(src, len - 128, 128);
    if &b[..3] != b"TAG" {
        return false;
    }
    let field = |r: std::ops::Range<usize>| text_of(&b[r]).trim().to_string();
    // ID3v1.1 has a track number in the comment's last two bytes.
    let track = (b[125] == 0 && b[126] != 0).then(|| b[126]);
    m.add("tags", "title", field(3..33));
    m.add("tags", "artist", field(33..63));
    m.add("tags", "album", field(63..93));
    m.add("tags", "date", field(93..97));
    m.add(
        "tags",
        "comment",
        field(97..if track.is_some() { 125 } else { 127 }),
    );
    if let Some(t) = track {
        m.add("tags", "track", t.to_string());
    }
    m.add(
        "tags",
        "genre",
        genre_name(b[127] as u32).unwrap_or_default(),
    );
    m.add("general", "id3", "ID3v1");
    true
}

pub(super) fn read_mp3(src: &dyn DataSource, m: &mut Media) {
    m.add("general", "format", "MP3");
    let len = src.len();
    let head = read(src, 0, 10);
    let mut start = 0u64;
    if head.starts_with(b"ID3") && head.len() == 10 {
        let size = 10 + synchsafe(&head[6..10]) as u64;
        let tag = read(src, 0, size);
        start = id3v2(&tag, m) as u64;
    }
    let had_v2 = start > 0;
    let has_v1 = if had_v2 && m.has("tags", "title") {
        false
    } else {
        id3v1(src, m)
    };
    let end = len - if has_v1 { 128.min(len) } else { 0 };
    mpeg(src, start, end, m);
}

/// The first MPEG audio frame after `start`, and the file's duration.
fn mpeg(src: &dyn DataSource, start: u64, end: u64, m: &mut Media) {
    const V1_L3: [u32; 15] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const V1_L2: [u32; 15] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
    ];
    const V1_L1: [u32; 15] = [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ];
    const V2_L3: [u32; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    const V2_L1: [u32; 15] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
    ];
    let window = read(src, start, 64 * 1024);
    for i in 0..window.len().saturating_sub(4) {
        let h = u32::from_be_bytes([window[i], window[i + 1], window[i + 2], window[i + 3]]);
        if h >> 21 != 0x7FF {
            continue;
        }
        let version = (h >> 19) & 3; // 3: MPEG-1, 2: MPEG-2, 0: MPEG-2.5
        let layer = (h >> 17) & 3; // 1: III, 2: II, 3: I
        let bitrate_idx = ((h >> 12) & 15) as usize;
        let rate_idx = ((h >> 10) & 3) as usize;
        if version == 1 || layer == 0 || bitrate_idx == 0 || bitrate_idx == 15 || rate_idx == 3 {
            continue;
        }
        let mpeg1 = version == 3;
        let table = match (mpeg1, layer) {
            (true, 1) => &V1_L3,
            (true, 2) => &V1_L2,
            (true, _) => &V1_L1,
            (false, 3) => &V2_L1,
            (false, _) => &V2_L3,
        };
        let bitrate = table[bitrate_idx];
        let base = [44100u32, 48000, 32000][rate_idx];
        let rate = match version {
            3 => base,
            2 => base / 2,
            _ => base / 4,
        };
        let mode = (h >> 6) & 3;
        let mono = mode == 3;
        let spf = match (layer, mpeg1) {
            (3, _) => 384,
            (2, _) => 1152,
            (_, true) => 1152,
            _ => 576,
        };
        let name = format!(
            "MPEG-{} Layer {}",
            match version {
                3 => "1",
                2 => "2",
                _ => "2.5",
            },
            match layer {
                1 => "III",
                2 => "II",
                _ => "I",
            }
        );
        m.add("audio:1", "codec", name);
        m.add("audio:1", "sampleRate", format!("{rate} Hz"));
        m.add(
            "audio:1",
            "channels",
            match mode {
                0 => "2 (stereo)",
                1 => "2 (joint stereo)",
                2 => "2 (dual channel)",
                _ => "1 (mono)",
            },
        );
        // A Xing/Info header (variable bit rate) holds the frame count.
        let side = match (mpeg1, mono) {
            (true, true) => 17,
            (true, false) => 32,
            (false, true) => 9,
            (false, false) => 17,
        };
        let tag_at = i + 4 + side;
        let vbr = matches!(window.get(tag_at..tag_at + 4), Some(b"Xing" | b"Info"));
        let frames = if vbr {
            let flags = window
                .get(tag_at + 4..tag_at + 8)
                .map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
            window
                .get(tag_at + 8..tag_at + 12)
                .filter(|_| flags & 1 != 0)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        } else {
            None
        };
        if let Some(frames) = frames {
            let secs = frames as f64 * spf as f64 / rate as f64;
            m.set_duration(secs);
            let bytes = end.saturating_sub(start + i as u64) as f64;
            if secs > 0.0 {
                m.add(
                    "audio:1",
                    "bitrate",
                    format!("{} kb/s (VBR)", (bytes * 8.0 / secs / 1000.0).round()),
                );
            }
        } else {
            m.add("audio:1", "bitrate", format!("{bitrate} kb/s"));
            let bytes = end.saturating_sub(start + i as u64) as f64;
            m.set_duration(bytes * 8.0 / (bitrate as f64 * 1000.0));
        }
        return;
    }
}
