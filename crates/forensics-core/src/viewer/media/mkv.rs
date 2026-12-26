//! Matroska and WebM (EBML): the segment's `Info` (duration, title, the
//! muxing and writing applications, date) and `Tracks` (type, codec,
//! language, dimensions, frame rate, channels, sampling rate). Read from
//! the first megabytes, where muxers put them; clusters are never walked.

use super::{codec_name, read, Media};
use crate::datasource::DataSource;
use crate::filesystem::archive::unix_utc;

/// Bytes of the start of the file looked at.
const WINDOW: u64 = 4 << 20;
const CLUSTER: u32 = 0x1F43_B675;

/// The elements of one level: `(id, body)`; an unknown size (or one past
/// the end) runs to the end.
fn elements(b: &[u8]) -> Vec<(u32, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < b.len() && out.len() < 100_000 {
        let Some(&first) = b.get(at) else { break };
        let idlen = first.leading_zeros() as usize + 1;
        if idlen > 4 {
            break;
        }
        let Some(idb) = b.get(at..at + idlen) else {
            break;
        };
        let id = idb.iter().fold(0u32, |v, &x| v << 8 | x as u32);
        at += idlen;
        let Some(&s) = b.get(at) else { break };
        let slen = s.leading_zeros() as usize + 1;
        if slen > 8 {
            break;
        }
        let Some(sb) = b.get(at..at + slen) else {
            break;
        };
        let mut size = (sb[0] as u64) & ((1u64 << (8 - slen)) - 1);
        let mut unknown = size == (1u64 << (8 - slen)) - 1;
        for &x in &sb[1..] {
            size = size << 8 | x as u64;
            unknown &= x == 0xFF;
        }
        at += slen;
        let end = if unknown {
            b.len()
        } else {
            (at as u64).saturating_add(size).min(b.len() as u64) as usize
        };
        out.push((id, &b[at..end]));
        if id == CLUSTER {
            break;
        }
        at = end;
    }
    out
}

fn uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |v, &x| v << 8 | x as u64)
}

fn float(b: &[u8]) -> Option<f64> {
    match b.len() {
        4 => Some(f32::from_be_bytes(b.try_into().ok()?) as f64),
        8 => Some(f64::from_be_bytes(b.try_into().ok()?)),
        _ => None,
    }
}

fn string(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(b)).into_owned()
}

pub(super) fn parse(src: &dyn DataSource, m: &mut Media) {
    let b = read(src, 0, WINDOW);
    let top = elements(&b);
    let doc = top
        .iter()
        .find(|(id, _)| *id == 0x1A45_DFA3)
        .and_then(|(_, h)| elements(h).into_iter().find(|(i, _)| *i == 0x4282))
        .map(|(_, v)| string(v))
        .unwrap_or_default();
    m.add(
        "general",
        "format",
        if doc == "webm" { "WebM" } else { "Matroska" },
    );
    let Some((_, segment)) = top.iter().find(|(id, _)| *id == 0x1853_8067) else {
        return;
    };
    let (mut video, mut audio, mut subs) = (0, 0, 0);
    for (id, body) in elements(segment) {
        match id {
            0x1549_A966 => {
                let kids = elements(body);
                let scale = kids
                    .iter()
                    .find(|(i, _)| *i == 0x2A_D7B1)
                    .map_or(1_000_000, |(_, v)| uint(v));
                for (i, v) in &kids {
                    match *i {
                        0x4489 => {
                            if let Some(d) = float(v) {
                                m.set_duration(d * scale as f64 / 1e9);
                            }
                        }
                        0x7BA9 => m.add("tags", "title", string(v)),
                        0x4D80 => m.add("general", "muxingApp", string(v)),
                        0x5741 => m.add("general", "writingApp", string(v)),
                        // Signed nanoseconds from 2001-01-01.
                        0x4461 => {
                            let ns = uint(v) as i64;
                            if let Some(d) = unix_utc(978_307_200 + ns / 1_000_000_000) {
                                m.add("general", "created", d);
                            }
                        }
                        _ => {}
                    }
                }
            }
            0x1654_AE6B => {
                for (tid, entry) in elements(body) {
                    if tid != 0xAE {
                        continue;
                    }
                    let kids = elements(entry);
                    let get = |id: u32| kids.iter().find(|(i, _)| *i == id).map(|(_, v)| *v);
                    let kind = get(0x83).map_or(0, uint);
                    let group = match kind {
                        1 => {
                            video += 1;
                            format!("video:{video}")
                        }
                        2 => {
                            audio += 1;
                            format!("audio:{audio}")
                        }
                        17 => {
                            subs += 1;
                            format!("subtitle:{subs}")
                        }
                        _ => continue,
                    };
                    if let Some(c) = get(0x86) {
                        m.add(&group, "codec", codec_name(&string(c)));
                    }
                    if let Some(n) = get(0x536E) {
                        m.add(&group, "name", string(n));
                    }
                    if let Some(l) = get(0x0022_B59C).or(get(0x0022_B59D)) {
                        let l = string(l);
                        if l != "und" {
                            m.add(&group, "language", l);
                        }
                    }
                    if let Some(v) = get(0xE0) {
                        let k = elements(v);
                        let f = |id: u32| k.iter().find(|(i, _)| *i == id).map(|(_, v)| uint(v));
                        if let (Some(w), Some(h)) = (f(0xB0), f(0xBA)) {
                            m.add(&group, "dimensions", format!("{w} × {h}"));
                        }
                    }
                    if let Some(d) = get(0x0023_E383).map(uint).filter(|&d| d > 0 && kind == 1) {
                        m.add(
                            &group,
                            "frameRate",
                            format!("{:.3}", 1e9 / d as f64)
                                .trim_end_matches('0')
                                .trim_end_matches('.'),
                        );
                    }
                    if let Some(a) = get(0xE1) {
                        let k = elements(a);
                        let f = |id: u32| k.iter().find(|(i, _)| *i == id).map(|(_, v)| *v);
                        if let Some(r) = f(0xB5).and_then(float) {
                            m.add(&group, "sampleRate", format!("{} Hz", r as u64));
                        }
                        if let Some(c) = f(0x9F) {
                            m.add(&group, "channels", uint(c).to_string());
                        }
                        if let Some(b) = f(0x6264) {
                            m.add(&group, "bitsPerSample", uint(b).to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
