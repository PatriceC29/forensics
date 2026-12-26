//! What a video container carries besides its video and sound: the
//! **attachments** of a Matroska file (covers, fonts), its **chapters**, its
//! **text subtitle tracks** rebuilt as `.srt` / `.ass` files, an MP4's
//! **cover picture**, its **chapter list** and its **text tracks** (3GPP
//! timed text, QuickTime text, WebVTT) rebuilt the same way.
//!
//! Subtitles are read from the cluster blocks / the sample tables at open,
//! walking element headers only (a frame's data is skipped unless it
//! belongs to a text track), so a multi-GB file costs reads of headers.
//! The audio and video streams themselves aren't exposed here (a stream of
//! frames is no file until it is re-wrapped).

use std::sync::Arc;

use super::{element, field};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::filesystem::archive::{Content, Item};
use crate::filesystem::MetadataField;

/// Elements walked at most in one file.
const MAX_ELEMENTS: usize = 4_000_000;
/// A table or a block read whole at most.
const MAX_READ: u64 = 64 << 20;
/// Subtitle events kept at most per track.
const MAX_EVENTS: usize = 500_000;

pub(super) fn sniff(head: &[u8]) -> bool {
    head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) || head.get(4..8) == Some(b"ftyp")
}

pub(super) fn items(source: Arc<dyn DataSource>, name: Option<&str>) -> Vec<Item> {
    let head = source.read_range(0..16).unwrap_or_default();
    let mut out = Vec::new();
    if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        mkv(&source, name, &mut out);
    } else if head.get(4..8) == Some(b"ftyp") {
        mp4(&source, &mut out);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn read(src: &dyn DataSource, off: u64, len: u64) -> Vec<u8> {
    src.read_range(off..off.saturating_add(len.min(MAX_READ)))
        .unwrap_or_default()
}

fn bytes_item(path: String, data: Vec<u8>, metadata: Vec<MetadataField>) -> Item {
    let len = data.len() as u64;
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(data));
    element(path, len, Content::Range(source, 0, len), metadata)
}

/// A file name safe as a path segment.
fn safe_name(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let s = s.trim();
    if s.is_empty() {
        "unnamed".into()
    } else {
        s.to_string()
    }
}

// ------------------------------------------------------------- subtitles

struct Event {
    start_ms: u64,
    end_ms: u64,
    text: String,
}

fn srt_time(ms: u64) -> String {
    format!(
        "{:02}:{:02}:{:02},{:03}",
        ms / 3_600_000,
        ms / 60_000 % 60,
        ms / 1000 % 60,
        ms % 1000
    )
}

fn ass_time(ms: u64) -> String {
    format!(
        "{}:{:02}:{:02}.{:02}",
        ms / 3_600_000,
        ms / 60_000 % 60,
        ms / 1000 % 60,
        ms % 1000 / 10
    )
}

fn srt(events: &[Event]) -> Vec<u8> {
    let mut out = String::new();
    for (i, e) in events.iter().enumerate() {
        out.push_str(&format!(
            "{}\n{} --> {}\n{}\n\n",
            i + 1,
            srt_time(e.start_ms),
            srt_time(e.end_ms.max(e.start_ms)),
            e.text.trim_end()
        ));
    }
    out.into_bytes()
}

// ------------------------------------------------------------- Matroska

/// Subtitle blocks by track: `(start ms, duration ms, data)`.
type Blocks = std::collections::HashMap<u64, Vec<(u64, u64, Vec<u8>)>>;

/// One element header: `(id, data offset, data size or None if unknown)`.
fn ebml_header(src: &dyn DataSource, at: u64) -> Option<(u32, u64, Option<u64>)> {
    let b = read(src, at, 12);
    let first = *b.first()?;
    let idlen = first.leading_zeros() as usize + 1;
    if idlen > 4 {
        return None;
    }
    let id = b.get(..idlen)?.iter().fold(0u32, |v, &x| v << 8 | x as u32);
    let s = *b.get(idlen)?;
    let slen = s.leading_zeros() as usize + 1;
    if slen > 8 {
        return None;
    }
    let sb = b.get(idlen..idlen + slen)?;
    let mut size = (sb[0] as u64) & ((1u64 << (8 - slen)) - 1);
    let mut unknown = size == (1u64 << (8 - slen)) - 1;
    for &x in &sb[1..] {
        size = size << 8 | x as u64;
        unknown &= x == 0xFF;
    }
    Some((id, at + (idlen + slen) as u64, (!unknown).then_some(size)))
}

/// `ticks` of a timescale (`scale` units to a millisecond's million) as
/// milliseconds: wide arithmetic, saturating -- both come from the file.
fn scaled(ticks: u64, scale: u64) -> u64 {
    u64::try_from(u128::from(ticks) * u128::from(scale) / 1_000_000).unwrap_or(u64::MAX)
}

fn uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |v, &x| v << 8 | x as u64)
}

/// The children of an in-memory element: `(id, data)`.
fn children(b: &[u8]) -> Vec<(u32, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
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
        at = end;
    }
    out
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(b)).into_owned()
}

struct SubTrack {
    number: u64,
    codec: String,
    language: String,
    name: String,
    private: Vec<u8>,
}

fn mkv(src: &Arc<dyn DataSource>, _name: Option<&str>, out: &mut Vec<Item>) {
    let container = "Matroska file";
    let len = src.len();
    let mut scale = 1_000_000u64;
    let mut tracks: Vec<SubTrack> = Vec::new();
    let mut clusters: Vec<(u64, u64)> = Vec::new();
    // The segment: its top-level elements by header.
    let Some((_, seg_data, seg_size)) = (|| {
        let mut at = 0;
        for _ in 0..8 {
            let (id, data, size) = ebml_header(src.as_ref(), at)?;
            if id == 0x1853_8067 {
                return Some((id, data, size));
            }
            at = data.saturating_add(size?);
        }
        None
    })() else {
        return;
    };
    let seg_end = seg_size.map_or(len, |s| seg_data.saturating_add(s).min(len));
    let mut at = seg_data;
    let mut seen = 0;
    while at < seg_end && seen < MAX_ELEMENTS {
        seen += 1;
        let Some((id, data, size)) = ebml_header(src.as_ref(), at) else {
            break;
        };
        let end = size.map_or(seg_end, |s| data.saturating_add(s).min(seg_end));
        match id {
            0x1549_A966 => {
                for (cid, v) in children(&read(src.as_ref(), data, end.saturating_sub(data))) {
                    if cid == 0x002A_D7B1 {
                        scale = uint(v).max(1);
                    }
                }
            }
            0x1654_AE6B => {
                for (tid, entry) in children(&read(src.as_ref(), data, end.saturating_sub(data))) {
                    if tid != 0xAE {
                        continue;
                    }
                    let kids = children(entry);
                    let get = |i: u32| kids.iter().find(|(k, _)| *k == i).map(|(_, v)| *v);
                    if get(0x83).map(uint) == Some(17) {
                        tracks.push(SubTrack {
                            number: get(0xD7).map_or(0, uint),
                            codec: get(0x86).map(text).unwrap_or_default(),
                            language: get(0x0022_B59C)
                                .or(get(0x0022_B59D))
                                .map(text)
                                .unwrap_or_default(),
                            name: get(0x536E).map(text).unwrap_or_default(),
                            private: get(0x63A2).map(<[u8]>::to_vec).unwrap_or_default(),
                        });
                    }
                }
            }
            // Attachments: covers, fonts.
            0x1941_A469 => {
                for (aid, file) in children(&read(src.as_ref(), data, end.saturating_sub(data))) {
                    if aid != 0x61A7 {
                        continue;
                    }
                    let kids = children(file);
                    let get = |i: u32| kids.iter().find(|(k, _)| *k == i).map(|(_, v)| *v);
                    let (Some(name), Some(content)) = (get(0x466E), get(0x465C)) else {
                        continue;
                    };
                    let mut metadata =
                        vec![field("Embedded in", container), field("Kind", "attachment")];
                    if let Some(m) = get(0x4660) {
                        metadata.push(field("MIME type", text(m)));
                    }
                    if let Some(d) = get(0x467E) {
                        metadata.push(field("Description", text(d)));
                    }
                    if let Some(u) = get(0x46AE) {
                        metadata.push(field("Attachment UID", uint(u).to_string()));
                    }
                    out.push(bytes_item(
                        format!("attachments/{}", safe_name(&text(name))),
                        content.to_vec(),
                        metadata,
                    ));
                }
            }
            0x1043_A770 => chapters(
                &read(src.as_ref(), data, end.saturating_sub(data)),
                container,
                out,
            ),
            0x1F43_B675 => clusters.push((data, end)),
            _ => {}
        }
        if end <= at {
            break;
        }
        at = end;
    }
    if tracks.is_empty() {
        return;
    }
    let wanted: Vec<u64> = tracks.iter().map(|t| t.number).collect();
    let mut events: Blocks = Default::default();
    for (start, end) in clusters {
        cluster_blocks(src.as_ref(), start, end, scale, &wanted, &mut events);
    }
    for t in &tracks {
        let mut list = events.remove(&t.number).unwrap_or_default();
        list.sort_by_key(|e| e.0);
        let codec = t.codec.as_str();
        let (ext, data) = match codec {
            "S_TEXT/UTF8" | "S_TEXT/ASCII" => {
                let ev: Vec<Event> = list
                    .iter()
                    .take(MAX_EVENTS)
                    .map(|(s, d, b)| Event {
                        start_ms: *s,
                        end_ms: s + d,
                        text: String::from_utf8_lossy(b).replace("\r\n", "\n"),
                    })
                    .collect();
                ("srt", srt(&ev))
            }
            "S_TEXT/ASS" | "S_TEXT/SSA" => ("ass", ass(t, &list)),
            _ => continue,
        };
        let mut metadata = vec![
            field("Embedded in", container),
            field("Kind", "subtitle track"),
            field("Track number", t.number.to_string()),
            field("Codec", codec),
            field("Events", list.len().to_string()),
        ];
        if !t.language.is_empty() {
            metadata.push(field("Language", t.language.clone()));
        }
        if !t.name.is_empty() {
            metadata.push(field("Track name", t.name.clone()));
        }
        let label = if t.language.is_empty() {
            "und"
        } else {
            &t.language
        };
        out.push(bytes_item(
            format!("subtitles/track{}-{label}.{ext}", t.number),
            data,
            metadata,
        ));
    }
}

/// The blocks of a cluster that belong to `wanted` tracks: `(start ms,
/// duration ms, data)` by track.
fn cluster_blocks(
    src: &dyn DataSource,
    start: u64,
    end: u64,
    scale: u64,
    wanted: &[u64],
    events: &mut Blocks,
) {
    let mut at = start;
    let mut cluster_time = 0u64;
    let mut seen = 0;
    // A block: track (vint), time (i16), flags, then the frame.
    let take = |data: &[u8], duration: u64, cluster_time: u64, events: &mut Blocks| {
        let Some(&first) = data.first() else { return };
        let tl = first.leading_zeros() as usize + 1;
        if tl > 2 || data.len() < tl + 3 {
            return;
        }
        let mut number = (first as u64) & ((1u64 << (8 - tl)) - 1);
        for &x in &data[1..tl] {
            number = number << 8 | x as u64;
        }
        if !wanted.contains(&number) {
            return;
        }
        let rel = i16::from_be_bytes([data[tl], data[tl + 1]]) as i64;
        let ticks = (cluster_time.min(i64::MAX as u64) as i64)
            .saturating_add(rel)
            .max(0) as u64;
        let ms = scaled(ticks, scale);
        events.entry(number).or_default().push((
            ms,
            scaled(duration, scale),
            data[tl + 3..].to_vec(),
        ));
    };
    while at < end && seen < MAX_ELEMENTS {
        seen += 1;
        let Some((id, data, size)) = ebml_header(src, at) else {
            break;
        };
        let stop = size.map_or(end, |s| data.saturating_add(s).min(end));
        match id {
            0xE7 => cluster_time = uint(&read(src, data, stop.saturating_sub(data))),
            // SimpleBlock: only the first bytes decide.
            0xA3 => {
                let head = read(src, data, 2);
                let tl = head.first().map_or(9, |f| f.leading_zeros() as usize + 1);
                let number = if tl == 1 {
                    (head[0] & 0x7F) as u64
                } else {
                    u64::MAX
                };
                if wanted.contains(&number) || tl == 2 {
                    take(
                        &read(src, data, stop.saturating_sub(data)),
                        0,
                        cluster_time,
                        events,
                    );
                }
            }
            0xA0 if stop.saturating_sub(data) <= 1 << 20 => {
                let group = read(src, data, stop.saturating_sub(data));
                let kids = children(&group);
                let dur = kids
                    .iter()
                    .find(|(k, _)| *k == 0x9B)
                    .map_or(0, |(_, v)| uint(v));
                if let Some((_, block)) = kids.iter().find(|(k, _)| *k == 0xA1) {
                    take(block, dur, cluster_time, events);
                }
            }
            _ => {}
        }
        if stop <= at {
            break;
        }
        at = stop;
    }
}

/// The ASS file of a track: its header (the codec private data, with an
/// `[Events]` section) and one `Dialogue` line per block.
fn ass(t: &SubTrack, list: &[(u64, u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = String::from_utf8_lossy(&t.private).into_owned();
    if !out.contains("[Events]") {
        out.push_str("\n[Events]\nFormat: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n");
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    for (start, dur, data) in list.iter().take(MAX_EVENTS) {
        // "ReadOrder,Layer,Style,Name,MarginL,MarginR,MarginV,Effect,Text".
        let line = String::from_utf8_lossy(data);
        let fields: Vec<&str> = line.splitn(9, ',').collect();
        if fields.len() == 9 {
            out.push_str(&format!(
                "Dialogue: {},{},{},{}\n",
                fields[1],
                ass_time(*start),
                ass_time(start + dur),
                fields[2..].join(",")
            ));
        }
    }
    out.into_bytes()
}

/// Chapters as a text list: `HH:MM:SS.mmm  title`.
fn chapters(b: &[u8], container: &str, out: &mut Vec<Item>) {
    let mut lines = String::new();
    for (id, edition) in children(b) {
        if id != 0x45B9 {
            continue;
        }
        let mut atoms: Vec<(u64, String)> = Vec::new();
        let mut stack = vec![edition];
        while let Some(level) = stack.pop() {
            for (cid, atom) in children(level) {
                if cid != 0xB6 {
                    continue;
                }
                let kids = children(atom);
                let start = kids
                    .iter()
                    .find(|(k, _)| *k == 0x91)
                    .map_or(0, |(_, v)| uint(v));
                let title = kids
                    .iter()
                    .find(|(k, _)| *k == 0x80)
                    .and_then(|(_, d)| children(d).into_iter().find(|(k, _)| *k == 0x85))
                    .map(|(_, v)| text(v))
                    .unwrap_or_default();
                atoms.push((start / 1_000_000, title));
                stack.push(atom);
            }
        }
        atoms.sort_by_key(|a| a.0);
        for (ms, title) in atoms {
            lines.push_str(&format!("{}  {title}\n", srt_time(ms).replace(',', ".")));
        }
    }
    if !lines.is_empty() {
        out.push(bytes_item(
            "chapters.txt".into(),
            lines.into_bytes(),
            vec![field("Embedded in", container), field("Kind", "chapters")],
        ));
    }
}

// ------------------------------------------------------------------ MP4

fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn be64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn boxes(b: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let (Some(size), Some(kind)) = (be32(b, at), b.get(at + 4..at + 8)) {
        let (size, header) = match size {
            1 => (be64(b, at + 8).unwrap_or(0), 16),
            0 => ((b.len() - at) as u64, 8),
            s => (s as u64, 8),
        };
        let end = (at as u64).saturating_add(size).min(b.len() as u64) as usize;
        let Some(body) = b.get(at + header..end) else {
            break;
        };
        out.push((kind.try_into().unwrap_or([0; 4]), body));
        if end <= at {
            break;
        }
        at = end;
        if out.len() > 100_000 {
            break;
        }
    }
    out
}

fn find<'a>(b: &'a [u8], kind: &[u8; 4]) -> Option<&'a [u8]> {
    boxes(b)
        .into_iter()
        .find(|(k, _)| k == kind)
        .map(|(_, v)| v)
}

fn mp4(src: &Arc<dyn DataSource>, out: &mut Vec<Item>) {
    let container = "MP4 / QuickTime file";
    let len = src.len();
    let mut off = 0u64;
    let mut moov = None;
    for _ in 0..100_000 {
        if off.saturating_add(8) > len {
            break;
        }
        let h = read(src.as_ref(), off, 16);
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
        if kind == b"moov" && size.saturating_sub(header) <= MAX_READ {
            moov = Some(read(
                src.as_ref(),
                off.saturating_add(header),
                size.saturating_sub(header),
            ));
            break;
        }
        off = off.saturating_add(size);
    }
    let Some(moov) = moov else { return };
    for (kind, body) in boxes(&moov) {
        match &kind {
            b"trak" => text_track(src, body, container, out),
            b"udta" => {
                if let Some(meta) = find(body, b"meta") {
                    cover(meta, container, out);
                }
                if let Some(chpl) = find(body, b"chpl") {
                    chapter_list(chpl, container, out);
                }
            }
            b"meta" => cover(body, container, out),
            _ => {}
        }
    }
}

/// `covr` pictures of the iTunes tag block.
fn cover(meta: &[u8], container: &str, out: &mut Vec<Item>) {
    let inner = if meta.get(4..8).is_some_and(|k| k == b"hdlr" || k == b"ilst") {
        meta
    } else {
        meta.get(4..).unwrap_or(&[])
    };
    let Some(ilst) = find(inner, b"ilst") else {
        return;
    };
    let Some(covr) = find(ilst, b"covr") else {
        return;
    };
    for (n, (kind, data)) in boxes(covr).into_iter().enumerate() {
        if &kind != b"data" {
            continue;
        }
        let Some(picture) = data.get(8..) else {
            continue;
        };
        let ext = if picture.starts_with(b"\x89PNG") {
            "png"
        } else {
            "jpg"
        };
        out.push(bytes_item(
            format!("cover-{}.{ext}", n + 1),
            picture.to_vec(),
            vec![
                field("Embedded in", container),
                field("Kind", "cover picture"),
            ],
        ));
    }
}

/// QuickTime/Nero chapter list: version/flags, reserved, count, then
/// (start in 100 ns units: u64, title length: u8, title).
fn chapter_list(b: &[u8], container: &str, out: &mut Vec<Item>) {
    let count = b.get(8).copied().unwrap_or(0) as usize;
    let mut at = 9;
    let mut lines = String::new();
    for _ in 0..count {
        let (Some(start), Some(&n)) = (be64(b, at), b.get(at + 8)) else {
            break;
        };
        let title = b.get(at + 9..at + 9 + n as usize).unwrap_or(&[]);
        lines.push_str(&format!(
            "{}  {}\n",
            srt_time(start / 10_000).replace(',', "."),
            String::from_utf8_lossy(title)
        ));
        at += 9 + n as usize;
    }
    if !lines.is_empty() {
        out.push(bytes_item(
            "chapters.txt".into(),
            lines.into_bytes(),
            vec![field("Embedded in", container), field("Kind", "chapters")],
        ));
    }
}

/// The samples of a track: `(offset, size, start in media ticks, duration)`.
fn samples(stbl: &[u8]) -> Vec<(u64, u32, u64, u32)> {
    let stsz = find(stbl, b"stsz").unwrap_or(&[]);
    let fixed = be32(stsz, 4).unwrap_or(0);
    // A damaged count is bounded by what the table can hold (or a sane
    // number for fixed-size samples).
    let count = (be32(stsz, 8).unwrap_or(0) as usize).min(if fixed != 0 {
        MAX_EVENTS * 10
    } else {
        stsz.len().saturating_sub(12) / 4
    });
    let size_of = |i: usize| -> Option<u32> {
        if fixed != 0 {
            Some(fixed)
        } else {
            be32(stsz, 12 + i * 4)
        }
    };
    let offsets: Vec<u64> = if let Some(co) = find(stbl, b"stco") {
        (0..be32(co, 4).unwrap_or(0) as usize)
            .map_while(|i| be32(co, 8 + i * 4).map(u64::from))
            .collect()
    } else if let Some(co) = find(stbl, b"co64") {
        (0..be32(co, 4).unwrap_or(0) as usize)
            .map_while(|i| be64(co, 8 + i * 8))
            .collect()
    } else {
        Vec::new()
    };
    // Sample-to-chunk: (first chunk, samples per chunk).
    let stsc = find(stbl, b"stsc").unwrap_or(&[]);
    let runs: Vec<(u32, u32)> = (0..be32(stsc, 4).unwrap_or(0) as usize)
        .map_while(|i| Some((be32(stsc, 8 + i * 12)?, be32(stsc, 12 + i * 12)?)))
        .collect();
    // Time-to-sample.
    let stts = find(stbl, b"stts").unwrap_or(&[]);
    let mut deltas: Vec<u32> = Vec::new();
    for i in 0..be32(stts, 4).unwrap_or(0) as usize {
        let (Some(n), Some(d)) = (be32(stts, 8 + i * 8), be32(stts, 12 + i * 8)) else {
            break;
        };
        deltas.extend(std::iter::repeat_n(
            d,
            (n as usize).min(count.saturating_sub(deltas.len())),
        ));
    }
    let mut out = Vec::with_capacity(count.min(1 << 20));
    let (mut index, mut time) = (0usize, 0u64);
    for (chunk, &offset) in offsets.iter().enumerate() {
        let chunk_no = chunk as u32 + 1;
        let per = runs
            .iter()
            .rev()
            .find(|(first, _)| *first <= chunk_no)
            .map_or(0, |r| r.1);
        let mut at = offset;
        for _ in 0..per {
            if index >= count {
                return out;
            }
            let Some(size) = size_of(index) else {
                return out;
            };
            let d = deltas.get(index).copied().unwrap_or(0);
            out.push((at, size, time, d));
            at += size as u64;
            time += d as u64;
            index += 1;
        }
    }
    out
}

/// A text track (3GPP `tx3g`, QuickTime `text`, WebVTT `wvtt`) as an `.srt`.
fn text_track(src: &Arc<dyn DataSource>, trak: &[u8], container: &str, out: &mut Vec<Item>) {
    let Some(mdia) = find(trak, b"mdia") else {
        return;
    };
    let handler = find(mdia, b"hdlr")
        .and_then(|h| h.get(8..12))
        .unwrap_or(&[]);
    if !matches!(handler, b"text" | b"sbtl" | b"subt") {
        return;
    }
    let mdhd = find(mdia, b"mdhd").unwrap_or(&[]);
    let (scale, lang) = if mdhd.first() == Some(&1) {
        (be32(mdhd, 20).unwrap_or(1000), be16(mdhd, 32))
    } else {
        (be32(mdhd, 12).unwrap_or(1000), be16(mdhd, 20))
    };
    let scale = scale.max(1) as u64;
    let language = lang
        .filter(|&l| l != 0 && l != 0x7FFF)
        .and_then(|l| {
            let c = |s: u16| char::from_u32(((l >> s) & 0x1F) as u32 + 0x60);
            Some([c(10)?, c(5)?, c(0)?].iter().collect::<String>())
        })
        .filter(|l| l != "und");
    let Some(stbl) = find(mdia, b"minf").and_then(|m| find(m, b"stbl")) else {
        return;
    };
    let codec = find(stbl, b"stsd")
        .and_then(|s| s.get(12..16))
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .unwrap_or_default();
    let list = samples(stbl);
    let mut events = Vec::new();
    for (offset, size, start, dur) in list.iter().take(MAX_EVENTS) {
        if *size == 0 || *size > 1 << 20 {
            continue;
        }
        let data = read(src.as_ref(), *offset, *size as u64);
        let text = match codec.as_str() {
            // A 16-bit length, then the text (an empty sample clears the line).
            "tx3g" | "text" => {
                let n = be16(&data, 0).unwrap_or(0) as usize;
                String::from_utf8_lossy(data.get(2..2 + n).unwrap_or(&[])).into_owned()
            }
            // WebVTT cue boxes: `vttc` holding a `payl`.
            "wvtt" => boxes(&data)
                .into_iter()
                .filter(|(k, _)| k == b"vttc")
                .filter_map(|(_, b)| {
                    find(b, b"payl").map(|p| String::from_utf8_lossy(p).into_owned())
                })
                .collect::<Vec<_>>()
                .join("\n"),
            _ => return,
        };
        if text.trim().is_empty() {
            continue;
        }
        events.push(Event {
            start_ms: start.saturating_mul(1000) / scale,
            end_ms: start.saturating_add(*dur as u64).saturating_mul(1000) / scale,
            text,
        });
    }
    if events.is_empty() {
        return;
    }
    let mut metadata = vec![
        field("Embedded in", container),
        field("Kind", "subtitle track"),
        field("Codec", codec),
        field("Events", events.len().to_string()),
    ];
    if let Some(l) = &language {
        metadata.push(field("Language", l.clone()));
    }
    let id = find(trak, b"tkhd")
        .and_then(|t| be32(t, if t.first() == Some(&1) { 20 } else { 12 }))
        .unwrap_or(0);
    out.push(bytes_item(
        format!(
            "subtitles/track{id}-{}.srt",
            language.as_deref().unwrap_or("und")
        ),
        srt(&events),
        metadata,
    ));
}
