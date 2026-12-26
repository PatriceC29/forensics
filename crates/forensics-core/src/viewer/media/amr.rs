//! AMR and AMR-WB files (the storage format of RFC 4867 §5, what a phone's
//! voicemail or voice recorder writes: `.amr`, `.awb`): the codec, the bit rate of
//! every mode used, the frames of silence, the duration -- read from the frame
//! headers, no sound is decoded.
//!
//! A file is a magic (`#!AMR\n`, `#!AMR-WB\n`; the multi-channel forms
//! `#!AMR_MC1.0\n` and `#!AMR-WB_MC1.0\n` carry a 32-bit channel field, the channel
//! count in its low four bits) then frames of 20 ms, each a header byte
//! `0 FFFF Q 00` (`F` the frame type, `Q` 1 for a good frame) and as many bytes
//! of speech as the type says. The speech bytes of each type are the bits
//! of 3GPP TS 26.101 (narrow band) and TS 26.201 (wide band), rounded up.

use super::{read, Media};
use crate::datasource::DataSource;

/// The bytes after a frame's header, by frame type, for AMR (`None`: a type the
/// format reserves). 0..=7 the speech modes, 8 the comfort-noise frame (SID), 9..=11
/// other systems' comfort noise (never written to a file), 15 no data.
const NB_BYTES: [Option<u8>; 16] = [
    Some(12),
    Some(13),
    Some(15),
    Some(17),
    Some(19),
    Some(20),
    Some(26),
    Some(31),
    Some(5),
    Some(5),
    Some(5),
    Some(5),
    None,
    None,
    None,
    Some(0),
];
const NB_KBPS: [&str; 8] = ["4.75", "5.15", "5.9", "6.7", "7.4", "7.95", "10.2", "12.2"];

/// The same for AMR-WB: 0..=8 the speech modes, 9 the comfort-noise frame, 14
/// speech lost, 15 no data.
const WB_BYTES: [Option<u8>; 16] = [
    Some(17),
    Some(23),
    Some(32),
    Some(36),
    Some(40),
    Some(46),
    Some(50),
    Some(58),
    Some(60),
    Some(5),
    None,
    None,
    None,
    None,
    Some(0),
    Some(0),
];
const WB_KBPS: [&str; 9] = [
    "6.6", "8.85", "12.65", "14.25", "15.85", "18.25", "19.85", "23.05", "23.85",
];

/// A frame lasts 20 ms.
const FRAME_MS: u64 = 20;

/// The longest stretch of frames read (a file past it is told as cut).
const MAX_BYTES: u64 = 256 << 20;

/// The file's magics, longest first (`#!AMR` is the start of all of them).
const MAGICS: [(&[u8], bool, bool); 4] = [
    (b"#!AMR-WB_MC1.0\n", true, true),
    (b"#!AMR_MC1.0\n", false, true),
    (b"#!AMR-WB\n", true, false),
    (b"#!AMR\n", false, false),
];

/// Whether `head` starts an AMR file.
pub(super) fn is_amr(head: &[u8]) -> bool {
    MAGICS.iter().any(|(m, ..)| head.starts_with(m))
}

pub(super) fn parse(src: &dyn DataSource, m: &mut Media) {
    let head = read(src, 0, 64);
    let Some((magic, wide, multi)) = MAGICS
        .iter()
        .find(|(m, ..)| head.starts_with(m))
        .map(|(m, w, c)| (m.len(), *w, *c))
    else {
        return;
    };
    let mut at = magic;
    let mut channels = 1u32;
    if multi {
        // Reserved bits, then the channel count (four bits), most significant byte first.
        if let Some(f) = head.get(at..at + 4) {
            channels = u32::from(f[3] & 0x0F).max(1);
        }
        at += 4;
    }
    let (sizes, rates, rate_hz) = if wide {
        (&WB_BYTES, &WB_KBPS[..], 16_000)
    } else {
        (&NB_BYTES, &NB_KBPS[..], 8_000)
    };

    let len = src.len();
    let body = read(src, at as u64, len.saturating_sub(at as u64).min(MAX_BYTES));
    let mut pos = 0usize;
    // Frames by type, those marked bad, and the first place the walk stopped.
    let mut by_type = [0u64; 16];
    let mut bad = 0u64;
    let mut stopped: Option<String> = None;
    while pos < body.len() {
        let b = body[pos];
        // The padding bits are zero; a frame type the format reserves ends the walk.
        let ft = usize::from((b >> 3) & 0x0F);
        let Some(Some(n)) = (b & 0x83 == 0).then(|| sizes[ft]) else {
            stopped = Some(format!(
                "byte {:#x} (frame type {ft}) at offset {}",
                b,
                at + pos
            ));
            break;
        };
        let end = pos + 1 + usize::from(n);
        if end > body.len() {
            break;
        }
        by_type[ft] += 1;
        if b & 0x04 == 0 && ft != 15 {
            bad += 1;
        }
        pos = end;
    }

    let speech: u64 = by_type[..rates.len()].iter().sum();
    let sid_ft = if wide { 9 } else { 8 };
    let silence = by_type[sid_ft];
    let no_data = by_type[15];
    let lost = if wide { by_type[14] } else { 0 };
    let frames: u64 = speech + silence + no_data + lost;
    // A multi-channel frame-block is one frame per channel.
    let blocks = frames / u64::from(channels);
    let secs = (blocks * FRAME_MS) as f64 / 1000.0;

    m.add(
        "general",
        "format",
        match (wide, multi) {
            (false, false) => "AMR (storage format, narrow band)",
            (true, false) => "AMR-WB (storage format, wide band)",
            (false, true) => "AMR (storage format, multi-channel)",
            (true, true) => "AMR-WB (storage format, multi-channel)",
        },
    );
    m.set_duration(secs);
    m.add(
        "audio:1",
        "codec",
        if wide { "AMR-WB (G.722.2)" } else { "AMR-NB" },
    );
    m.add("audio:1", "channels", channels.to_string());
    m.add("audio:1", "sampleRate", format!("{rate_hz} Hz"));
    if frames == 0 {
        return;
    }
    // The bit rate of the speech: the modes' own rates, by the frames in each.
    let used: Vec<String> = (0..rates.len())
        .filter(|&i| by_type[i] > 0)
        .map(|i| {
            format!(
                "{} kb/s: {} ({}%)",
                rates[i],
                by_type[i],
                (by_type[i] * 1000 / frames + 5) / 10
            )
        })
        .collect();
    m.add("audio:1", "modes", used.join("; "));
    if speech > 0 {
        let mean: f64 = (0..rates.len())
            .map(|i| by_type[i] as f64 * rates[i].parse::<f64>().unwrap_or(0.0))
            .sum::<f64>()
            / speech as f64;
        m.add("audio:1", "speechBitrate", format!("{mean:.2} kb/s"));
    }
    m.add(
        "audio:1",
        "frames",
        format!("{frames} ({})", super::duration(secs)),
    );
    m.add("audio:1", "speechFrames", speech.to_string());
    if silence + no_data + lost > 0 {
        // Discontinuous transmission: the sender stops while nobody speaks.
        let mut parts = Vec::new();
        if silence > 0 {
            parts.push(format!("{silence} comfort noise (SID)"));
        }
        if no_data > 0 {
            parts.push(format!("{no_data} no data"));
        }
        if lost > 0 {
            parts.push(format!("{lost} speech lost"));
        }
        m.add("audio:1", "silenceFrames", parts.join(", "));
    }
    if bad > 0 {
        m.add("audio:1", "badFrames", bad.to_string());
    }
    let left = body.len() - pos;
    if let Some(why) = stopped {
        m.add("audio:1", "stoppedAt", why);
    } else if left > 0 {
        m.add("audio:1", "trailingBytes", left.to_string());
    }
    if len > at as u64 + MAX_BYTES {
        m.add("audio:1", "readOnly", format!("{} MiB", MAX_BYTES >> 20));
    }
}
