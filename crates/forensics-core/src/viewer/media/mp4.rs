//! ISO base media files: MP4, M4A/M4V, QuickTime MOV, 3GP. The `moov` box
//! holds everything: movie header (dates, duration), one `trak` per track
//! (type, language, codec, dimensions, rotation, channels, sample rate),
//! and the tags -- iTunes' `ilst`, Apple's `keys`/`ilst` pairs (where
//! phones put the recording **location**, `©xyz` for older ones).

use super::{codec_name, duration, read as read_at, Media};
use crate::datasource::DataSource;
use crate::filesystem::archive::unix_utc;

/// `moov` read at most.
const MAX_MOOV: u64 = 64 << 20;
/// Seconds between 1904-01-01 (QuickTime's epoch) and 1970-01-01.
const MAC_TO_UNIX: i64 = 2_082_844_800;

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn be64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// The boxes of one level: `(type, body)`; a box past the end is cut
/// there, a size of 0 runs to the end.
fn boxes(b: &[u8]) -> impl Iterator<Item = ([u8; 4], &[u8])> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        let size = be32(b, at)? as u64;
        let kind: [u8; 4] = b.get(at + 4..at + 8)?.try_into().ok()?;
        let (size, header) = match size {
            1 => (be64(b, at + 8)?, 16),
            0 => ((b.len() - at) as u64, 8),
            s => (s, 8),
        };
        let end = (at as u64).saturating_add(size).min(b.len() as u64) as usize;
        let body = b.get(at + header..end)?;
        at = end;
        Some((kind, body))
    })
}

fn find<'a>(b: &'a [u8], kind: &[u8; 4]) -> Option<&'a [u8]> {
    boxes(b).find(|(k, _)| k == kind).map(|(_, body)| body)
}

pub(super) fn parse(src: &dyn DataSource, m: &mut Media) {
    let len = src.len();
    let mut off = 0u64;
    let mut moov = None;
    for _ in 0..100_000 {
        if off + 8 > len {
            break;
        }
        let h = read_at(src, off, 16);
        let (Some(size), Some(kind)) = (be32(&h, 0), h.get(4..8)) else {
            break;
        };
        let (size, header) = match size {
            1 => (be64(&h, 8).unwrap_or(0), 16),
            0 => (len - off, 8),
            s => (s as u64, 8),
        };
        if size < header {
            break;
        }
        match kind {
            b"ftyp" => {
                let body = read_at(src, off + header, (size - header).min(4096));
                brands(&body, m);
            }
            b"moov" if size - header <= MAX_MOOV && moov.is_none() => {
                moov = Some(read_at(src, off + header, size - header));
            }
            _ => {}
        }
        off += size;
    }
    if let Some(moov) = moov {
        if let Some(key) = movie(&moov, m) {
            keyframe(src, key, m);
        }
    }
}

/// The first sample decoded to a picture (HEVC and AV1: this crate has
/// decoders for those; the rest is left to the media helper).
fn keyframe(src: &dyn DataSource, key: KeyFrame, m: &mut Media) {
    if key.size == 0 || key.size > 16 << 20 {
        return;
    }
    let sample = read_at(src, key.offset, key.size as u64);
    if sample.len() != key.size as usize {
        return;
    }
    let png = std::panic::catch_unwind(|| {
        crate::viewer::images::keyframe(&key.codec, key.config.0, &key.config.1, &sample)
    });
    if let Ok(Some(png)) = png {
        m.set_keyframe(png);
    }
}

fn brands(body: &[u8], m: &mut Media) {
    let major = String::from_utf8_lossy(body.get(0..4).unwrap_or(&[])).to_string();
    let label = match major.as_str() {
        "qt  " => "QuickTime (MOV)",
        "M4A " => "MPEG-4 audio (M4A)",
        "M4V " | "M4VH" | "M4VP" => "MPEG-4 video (M4V)",
        b if b.starts_with("3g") => "3GPP",
        "isom" | "iso2" | "mp41" | "mp42" | "avc1" => "MPEG-4",
        _ => "ISO base media",
    };
    m.add("general", "format", label);
    m.add("general", "brand", major.trim());
}

fn date(secs: u64) -> Option<String> {
    if secs == 0 {
        return None;
    }
    unix_utc(secs as i64 - MAC_TO_UNIX)
}

/// A video's first coded sample, to be decoded into a picture.
struct KeyFrame {
    codec: [u8; 4],
    config: (&'static [u8; 4], Vec<u8>),
    offset: u64,
    size: u32,
}

fn movie(moov: &[u8], m: &mut Media) -> Option<KeyFrame> {
    let mut key = None;
    let (mut video, mut audio, mut other) = (0, 0, 0);
    for (kind, body) in boxes(moov) {
        match &kind {
            b"mvhd" => {
                let v1 = body.first() == Some(&1);
                let (c, md, scale, dur) = if v1 {
                    (
                        be64(body, 4),
                        be64(body, 12),
                        be32(body, 20),
                        be64(body, 24),
                    )
                } else {
                    (
                        be32(body, 4).map(u64::from),
                        be32(body, 8).map(u64::from),
                        be32(body, 12),
                        be32(body, 16).map(u64::from),
                    )
                };
                if let (Some(scale), Some(dur)) = (scale.filter(|&s| s > 0), dur) {
                    m.set_duration(dur as f64 / scale as f64);
                }
                if let Some(d) = c.and_then(date) {
                    m.add("general", "created", d);
                }
                if let Some(d) = md.and_then(date) {
                    m.add("general", "modified", d);
                }
            }
            b"trak" => {
                let mut t = track(body);
                let (group, n) = match t.handler.as_str() {
                    "vide" => ("video", &mut video),
                    "soun" => ("audio", &mut audio),
                    "text" | "sbtl" | "subt" | "clcp" => ("subtitle", &mut other),
                    // Timecode and metadata tracks say nothing a reader needs.
                    _ => continue,
                };
                *n += 1;
                let g = format!("{group}:{n}");
                if !t.codec.is_empty() {
                    m.add(&g, "codec", codec_name(&t.codec));
                }
                if let Some(p) = &t.profile {
                    m.add(&g, "profile", p);
                }
                if let Some(c) = &t.color {
                    m.add(&g, "colorSpace", c);
                }
                if let Some(a) = &t.aspect {
                    m.add(&g, "pixelAspect", a);
                }
                if let Some(b) = t.bitrate {
                    m.add(&g, "bitrate", format!("{} kb/s", (b / 1000.0).round()));
                }
                if group == "video" && key.is_none() {
                    key = t.key.take();
                }
                if let (Some(w), Some(h)) = (t.width, t.height) {
                    if w > 0 && h > 0 {
                        m.add(&g, "dimensions", format!("{w} × {h}"));
                    }
                }
                if t.rotation != 0 {
                    m.add(&g, "rotation", format!("{}°", t.rotation));
                }
                if let Some(f) = t.fps {
                    m.add(
                        &g,
                        "frameRate",
                        format!("{f:.3}")
                            .trim_end_matches('0')
                            .trim_end_matches('.'),
                    );
                }
                if let Some(c) = t.channels {
                    m.add(&g, "channels", c.to_string());
                }
                if let Some(r) = t.rate {
                    m.add(&g, "sampleRate", format!("{r} Hz"));
                }
                // The sample size means something for PCM only.
                if let Some(b) = t.bits.filter(|&b| b > 0 && is_pcm(&t.codec)) {
                    m.add(&g, "bitsPerSample", b.to_string());
                }
                if let Some(l) = t.language {
                    m.add(&g, "language", l);
                }
                // The track's own date, when the movie's differs.
                if let Some(d) = t.created.and_then(date).filter(|d| {
                    !m.has("general", "created")
                        || !m.groups.iter().any(|(gn, it)| {
                            gn == "general" && it.iter().any(|(c, v)| c == "created" && v == d)
                        })
                }) {
                    m.add(&g, "created", d);
                }
                if let Some(d) = t.seconds {
                    m.add(&g, "duration", duration(d));
                }
            }
            b"udta" => user_data(body, m),
            b"meta" => meta(body, m),
            _ => {}
        }
    }
    key
}

fn is_pcm(codec: &str) -> bool {
    matches!(
        codec,
        "sowt" | "twos" | "lpcm" | "in24" | "in32" | "fl32" | "fl64" | "raw "
    )
}

#[derive(Default)]
struct Track {
    handler: String,
    codec: String,
    width: Option<u32>,
    height: Option<u32>,
    rotation: u32,
    fps: Option<f64>,
    channels: Option<u16>,
    rate: Option<u32>,
    bits: Option<u16>,
    language: Option<String>,
    created: Option<u64>,
    seconds: Option<f64>,
    profile: Option<String>,
    color: Option<String>,
    aspect: Option<String>,
    /// Bits per second, from the sample sizes.
    bitrate: Option<f64>,
    key: Option<KeyFrame>,
}

fn track(trak: &[u8]) -> Track {
    let mut t = Track::default();
    if let Some(tkhd) = find(trak, b"tkhd") {
        // The matrix and the size sit 12 bytes later in version 1.
        let o = if tkhd.first() == Some(&1) { 12 } else { 0 };
        if let (Some(a), Some(b)) = (be32(tkhd, 40 + o), be32(tkhd, 44 + o)) {
            t.rotation = match (a as i32, b as i32) {
                (0, x) if x > 0 => 90,
                (x, 0) if x < 0 => 180,
                (0, x) if x < 0 => 270,
                _ => 0,
            };
        }
        // 16.16 fixed point.
        t.width = be32(tkhd, 76 + o).map(|w| w >> 16);
        t.height = be32(tkhd, 80 + o).map(|h| h >> 16);
    }
    let Some(mdia) = find(trak, b"mdia") else {
        return t;
    };
    if let Some(mdhd) = find(mdia, b"mdhd") {
        let v1 = mdhd.first() == Some(&1);
        let (c, scale, dur, lang) = if v1 {
            (
                be64(mdhd, 4),
                be32(mdhd, 20),
                be64(mdhd, 24),
                be16(mdhd, 32),
            )
        } else {
            (
                be32(mdhd, 4).map(u64::from),
                be32(mdhd, 12),
                be32(mdhd, 16).map(u64::from),
                be16(mdhd, 20),
            )
        };
        t.created = c;
        if let (Some(s), Some(d)) = (scale.filter(|&s| s > 0), dur) {
            t.seconds = Some(d as f64 / s as f64);
        }
        t.language = lang.and_then(|l| {
            let c = |s: u16| char::from_u32(((l >> s) & 0x1F) as u32 + 0x60);
            let code: String = [c(10)?, c(5)?, c(0)?].iter().collect();
            (l != 0 && l != 0x7FFF && code != "und" && code.chars().all(|c| c.is_ascii_lowercase()))
                .then_some(code)
        });
    }
    if let Some(hdlr) = find(mdia, b"hdlr") {
        t.handler = String::from_utf8_lossy(hdlr.get(8..12).unwrap_or(&[])).to_string();
    }
    let stbl = find(mdia, b"minf").and_then(|minf| find(minf, b"stbl"));
    if let Some(stbl) = stbl {
        if let Some(stsd) = find(stbl, b"stsd") {
            // Version/flags, entry count, then the first entry: size, format.
            if let Some(entry) = stsd.get(8..) {
                t.codec = String::from_utf8_lossy(entry.get(4..8).unwrap_or(&[])).to_string();
                match t.handler.as_str() {
                    "vide" => {
                        // The sample entry's own boxes follow its 78 fixed
                        // bytes: codec configuration, color, pixel aspect.
                        for (k, body) in boxes(entry.get(86..).unwrap_or(&[])) {
                            match &k {
                                b"avcC" => t.profile = avc_profile(body),
                                b"hvcC" => t.profile = hevc_profile(body),
                                b"colr" => t.color = color(body),
                                b"pasp" => {
                                    if let (Some(h), Some(v)) = (be32(body, 0), be32(body, 4)) {
                                        if h != v && h > 0 && v > 0 {
                                            t.aspect = Some(format!("{h}:{v}"));
                                        }
                                    }
                                }
                                b"av1C" => t.profile = Some("AV1".into()),
                                _ => {}
                            }
                        }
                        // Width and height are not repeated here for QuickTime
                        // files whose track header says 0: take the entry's.
                        let (w, h) = (be16(entry, 32), be16(entry, 34));
                        if t.width.unwrap_or(0) == 0 {
                            t.width = w.map(u32::from);
                        }
                        if t.height.unwrap_or(0) == 0 {
                            t.height = h.map(u32::from);
                        }
                    }
                    "soun" => {
                        t.channels = be16(entry, 24);
                        t.bits = be16(entry, 26);
                        t.rate = be32(entry, 32).map(|r| r >> 16);
                    }
                    _ => {}
                }
            }
        }
        // Bit rate: the sample sizes' sum over the track's duration.
        if let (Some(stsz), Some(secs)) = (find(stbl, b"stsz"), t.seconds) {
            let fixed = be32(stsz, 4).unwrap_or(0) as u64;
            let count = be32(stsz, 8).unwrap_or(0) as u64;
            let total = if fixed != 0 {
                fixed * count
            } else {
                (0..count.min(50_000_000) as usize)
                    .filter_map(|i| be32(stsz, 12 + i * 4))
                    .map(u64::from)
                    .sum()
            };
            if secs > 0.0 && total > 0 {
                t.bitrate = Some(total as f64 * 8.0 / secs);
            }
        }
        // The first sample: first chunk's offset, first size. HEVC and AV1
        // can be decoded to a picture.
        if t.handler == "vide" {
            let config = stbl_config(stbl);
            let offset = find(stbl, b"stco")
                .and_then(|b| be32(b, 8).map(u64::from))
                .or_else(|| find(stbl, b"co64").and_then(|b| be64(b, 8)));
            let size = find(stbl, b"stsz").and_then(|b| match be32(b, 4)? {
                0 => be32(b, 12),
                n => Some(n),
            });
            let codec: Option<[u8; 4]> = t.codec.as_bytes().try_into().ok();
            if let (Some(config), Some(offset), Some(size), Some(codec)) =
                (config, offset, size, codec)
            {
                t.key = Some(KeyFrame {
                    codec,
                    config,
                    offset,
                    size,
                });
            }
        }
        // Frame rate: samples over the track's duration.
        if t.handler == "vide" {
            if let (Some(stsz), Some(secs)) = (find(stbl, b"stsz"), t.seconds) {
                if let (Some(n), true) = (be32(stsz, 8), secs > 0.0) {
                    t.fps = Some(n as f64 / secs);
                }
            }
        }
    }
    t
}

/// `©xyz`: the old way to record a location, "+48.8566+002.3522/".
fn user_data(udta: &[u8], m: &mut Media) {
    for (kind, body) in boxes(udta) {
        match &kind {
            b"\xa9xyz" => {
                // 16-bit length, 16-bit language, the string.
                if let Some(loc) = body
                    .get(4..)
                    .map(|s| String::from_utf8_lossy(s).to_string())
                {
                    location(&loc, m);
                }
            }
            b"meta" => meta(body, m),
            b"\xa9mak" | b"\xa9mod" | b"\xa9swr" => {
                let code = match &kind {
                    b"\xa9mak" => "make",
                    b"\xa9mod" => "model",
                    _ => "software",
                };
                let text = body
                    .get(4..)
                    .map(|s| String::from_utf8_lossy(s).to_string());
                if let Some(t) = text {
                    m.add("tags", code, t);
                }
            }
            _ => {}
        }
    }
}

/// An ISO 6709 location as decimal degrees (and altitude).
fn location(s: &str, m: &mut Media) {
    let s = s.trim().trim_end_matches('/');
    let mut nums: Vec<f64> = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices().chain(std::iter::once((s.len(), '+'))) {
        if c == '+' || c == '-' {
            if let Some(st) = start {
                if let Ok(v) = s[st..i].parse::<f64>() {
                    nums.push(v);
                }
            }
            start = Some(i);
        }
    }
    if nums.len() >= 2 {
        let mut text = format!("{}, {}", nums[0], nums[1]);
        if let Some(alt) = nums.get(2) {
            text.push_str(&format!(" ({alt} m)"));
        }
        m.add("location", "coordinates", text);
    }
}

/// A `meta` box (a full box in QuickTime and ISO files): `keys`/`ilst`.
fn meta(body: &[u8], m: &mut Media) {
    // Some writers omit the version/flags word: tell by what follows.
    let inner = if body
        .get(4..8)
        .is_some_and(|k| k == b"hdlr" || k == b"keys" || k == b"ilst")
    {
        body.get(0..).unwrap_or(&[])
    } else {
        body.get(4..).unwrap_or(&[])
    };
    let mut keys: Vec<String> = Vec::new();
    if let Some(k) = find(inner, b"keys") {
        // Version/flags, count, then (size, namespace, name) entries.
        let mut at = 8;
        while let Some(size) = be32(k, at) {
            let size = size as usize;
            if size < 8 {
                break;
            }
            keys.push(String::from_utf8_lossy(k.get(at + 8..at + size).unwrap_or(&[])).to_string());
            at += size;
        }
    }
    let Some(ilst) = find(inner, b"ilst") else {
        return;
    };
    for (kind, item) in boxes(ilst) {
        let Some(data) = find(item, b"data") else {
            continue;
        };
        let indicator = be32(data, 0).unwrap_or(0) & 0x00FF_FFFF;
        let value = data.get(8..).unwrap_or(&[]);
        let key = match &kind {
            k if keys.is_empty() => k.iter().map(|&c| c as char).collect(),
            k => {
                let idx = u32::from_be_bytes(*k) as usize;
                keys.get(idx.wrapping_sub(1)).cloned().unwrap_or_default()
            }
        };
        if &kind == b"covr" || matches!(indicator, 13 | 14) {
            m.set_cover(value.to_vec());
            continue;
        }
        let text = match (key.as_str(), indicator) {
            ("trkn" | "disk", _) => {
                let (n, t) = (be16(value, 2).unwrap_or(0), be16(value, 4).unwrap_or(0));
                if t > 0 {
                    format!("{n}/{t}")
                } else {
                    n.to_string()
                }
            }
            ("gnre", _) => be16(value, 0)
                .and_then(|g| super::id3::genre_name(g.wrapping_sub(1) as u32))
                .unwrap_or_default(),
            (_, 21 | 22) => value
                .iter()
                .fold(0u64, |v, &b| v << 8 | b as u64)
                .to_string(),
            _ => String::from_utf8_lossy(value).to_string(),
        };
        let code = match key.as_str() {
            "\u{a9}nam" => "title",
            "\u{a9}ART" => "artist",
            "\u{a9}alb" => "album",
            "aART" => "albumArtist",
            "\u{a9}day" => "date",
            "\u{a9}gen" | "gnre" => "genre",
            "\u{a9}cmt" => "comment",
            "\u{a9}too" => "encoder",
            "\u{a9}wrt" => "composer",
            "\u{a9}grp" => "grouping",
            "\u{a9}lyr" => "lyrics",
            "cprt" => "copyright",
            "desc" | "ldes" => "description",
            "trkn" => "track",
            "disk" => "disc",
            "tmpo" => "bpm",
            "com.apple.quicktime.location.ISO6709" => {
                location(&text, m);
                continue;
            }
            "location" | "\u{a9}xyz" => {
                location(&text, m);
                continue;
            }
            "com.apple.quicktime.creationdate" | "creation_time" => "creationDate",
            "com.apple.quicktime.make" => "make",
            "com.apple.quicktime.model" => "model",
            "com.apple.quicktime.software" => "software",
            other => other.rsplit('.').next().unwrap_or(other),
        };
        m.add("tags", code, text);
    }
}

/// The decodable codec's configuration box of the first sample entry.
fn stbl_config(stbl: &[u8]) -> Option<(&'static [u8; 4], Vec<u8>)> {
    let entry = find(stbl, b"stsd")?.get(8..)?;
    boxes(entry.get(86..)?).find_map(|(k, body)| match &k {
        b"hvcC" => Some((b"hvcC", body.to_vec())),
        b"av1C" => Some((b"av1C", body.to_vec())),
        _ => None,
    })
}

fn avc_profile(c: &[u8]) -> Option<String> {
    let name = match *c.get(1)? {
        66 => "Baseline",
        77 => "Main",
        88 => "Extended",
        100 => "High",
        110 => "High 10",
        122 => "High 4:2:2",
        244 => "High 4:4:4 Predictive",
        _ => "",
    };
    let level = *c.get(3)? as f32 / 10.0;
    Some(format!("{name} @ L{level}").trim().to_string())
}

fn hevc_profile(c: &[u8]) -> Option<String> {
    let b = *c.get(1)?;
    let name = match b & 0x1F {
        1 => "Main",
        2 => "Main 10",
        3 => "Main Still Picture",
        4 => "Range extensions",
        _ => "",
    };
    let tier = if b & 0x20 != 0 {
        "High tier"
    } else {
        "Main tier"
    };
    let level = *c.get(12)? as f32 / 30.0;
    Some(format!("{name} @ L{level}, {tier}").trim().to_string())
}

/// `colr` (`nclx`): primaries / transfer / matrix, and the range.
fn color(c: &[u8]) -> Option<String> {
    if c.get(0..4)? != b"nclx" {
        return None;
    }
    let primaries = match be16(c, 4)? {
        1 => "BT.709",
        5 => "BT.601 625",
        6 => "BT.601 525",
        9 => "BT.2020",
        12 => "Display P3",
        n => return Some(format!("{n} / {} / {}", be16(c, 6)?, be16(c, 8)?)),
    };
    let transfer = match be16(c, 6)? {
        1 | 6 | 14 | 15 => "BT.709",
        13 => "sRGB",
        16 => "PQ (HDR10)",
        18 => "HLG",
        n => return Some(format!("{primaries} / {n}")),
    };
    let matrix = match be16(c, 8)? {
        0 => "identity",
        1 => "BT.709",
        5 | 6 => "BT.601",
        9 | 10 => "BT.2020",
        _ => "?",
    };
    let range = if c.get(10)? & 0x80 != 0 {
        "full range"
    } else {
        "limited range"
    };
    Some(format!("{primaries} / {transfer} / {matrix}, {range}"))
}
