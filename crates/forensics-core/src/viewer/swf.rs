//! Adobe Flash files (`.swf`), shown as what they hold: the header (version,
//! compression, frame size and rate), the kind of script (ActionScript 1/2 or
//! 3), the document class, how many shapes, pictures, fonts, sounds and video
//! frames the file defines, and the traces a build leaves (the debugger's
//! password hash, the XMP metadata). Nothing is run or drawn: a SWF is an
//! animation and a program, not a recording -- the player is offered only for
//! the video and sound a file carries.
//!
//! The layout is Adobe's SWF File Format Specification: `FWS`/`CWS`/`ZWS`
//! (uncompressed, zlib, LZMA), the version, the length, then (compressed
//! from here for CWS and ZWS) the frame rectangle, the rate, the frame count
//! and a stream of tags. A `ZWS` (LZMA, version 13 and later) has, after the
//! eight clear bytes, the length of what follows, the LZMA properties (one
//! byte of lc/lp/pb and four of dictionary size) and the raw stream: not the
//! `.lzma` file layout, whose 8-byte size is missing -- the size is the
//! header's length less its own eight bytes.

use std::io::Read;
use std::sync::Arc;

use super::{ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// What is read of a file, and of what a zlib stream gives: a bound on the
/// work whatever the file claims (a zlib bomb ends here).
const MAX_BODY: usize = 32 << 20;
/// `DefineSprite` inside `DefineSprite`: deeper is not followed.
const MAX_DEPTH: u32 = 4;
/// The largest LZMA dictionary a `ZWS` may ask for, in KiB of memory (the
/// decoder allocates it up front: its size is the file's word, not ours).
const MAX_LZMA_KIB: u32 = 64 << 10;
/// The XMP metadata shown at most (bytes).
const MAX_METADATA: usize = 2000;

type Group = Vec<(String, String)>;

/// `FWS`, `CWS` or `ZWS` and a believable version.
pub fn accepts(head: &[u8], _name: &str) -> bool {
    head.len() >= 8 && matches!(&head[..3], b"FWS" | b"CWS" | b"ZWS") && (1..=60).contains(&head[3])
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// `n` bits at bit `at`, most significant first, as a signed number.
fn signed_bits(d: &[u8], at: usize, n: usize) -> Option<i64> {
    let mut v: i64 = 0;
    for i in 0..n {
        let bit = at + i;
        let b = (d.get(bit / 8)? >> (7 - bit % 8)) & 1;
        v = (v << 1) | i64::from(b);
    }
    if n > 0 && v >> (n - 1) & 1 == 1 {
        v -= 1 << n;
    }
    Some(v)
}

/// The frame rectangle (twips: 20 to a pixel) and the bytes it takes.
fn rect(d: &[u8]) -> Option<([i64; 4], usize)> {
    let n = usize::from(*d.first()? >> 3);
    let mut out = [0i64; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = signed_bits(d, 5 + i * n, n)?;
    }
    Some((out, (5 + 4 * n).div_ceil(8)))
}

fn trimmed(v: f64) -> String {
    let s = format!("{v:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn cstring(d: &[u8]) -> String {
    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
    String::from_utf8_lossy(&d[..end]).into_owned()
}

fn video_codec(id: u8) -> String {
    match id {
        2 => "Sorenson H.263".into(),
        3 => "Screen video".into(),
        4 => "VP6".into(),
        5 => "VP6 with alpha".into(),
        6 => "Screen video 2".into(),
        7 => "H.264".into(),
        n => format!("codec {n}"),
    }
}

/// What the tags say, nested sprites included.
#[derive(Default)]
struct Stats {
    shapes: u32,
    bitmaps: u32,
    fonts: u32,
    texts: u32,
    sounds: u32,
    videos: u32,
    video_frames: u32,
    video_codec: Option<String>,
    video_size: Option<(u16, u16)>,
    sprites: u32,
    binary: u32,
    actions: u32,
    abc: u32,
    protect: bool,
    debugger: bool,
    debug_password: String,
    attributes: Option<u8>,
    document_class: Option<String>,
    metadata: Option<String>,
}

/// How a stream of tags ended.
enum End {
    /// At an `End` tag, this many bytes after the start of the stream.
    Tag(usize),
    /// Ran out of bytes inside a tag, or before any `End`.
    Cut,
}

fn walk(d: &[u8], depth: u32, st: &mut Stats) -> End {
    let mut pos = 0usize;
    loop {
        let Some(head) = u16_at(d, pos) else {
            return End::Cut;
        };
        let (code, short) = (head >> 6, usize::from(head & 0x3F));
        let (len, header) = if short == 0x3F {
            match u32_at(d, pos + 2) {
                Some(l) => (l as usize, 6),
                None => return End::Cut,
            }
        } else {
            (short, 2)
        };
        let start = pos + header;
        let Some(body) = start.checked_add(len).and_then(|end| d.get(start..end)) else {
            return End::Cut;
        };
        pos = start + len;
        match code {
            0 => return End::Tag(pos),
            2 | 22 | 32 | 83 => st.shapes += 1,
            6 | 8 | 20 | 21 | 35 | 36 | 90 => st.bitmaps += 1,
            10 | 13 | 48 | 62 | 73 | 75 | 88 | 91 => st.fonts += 1,
            11 | 33 | 37 => st.texts += 1,
            14 | 18 | 45 => st.sounds += 1,
            60 => {
                st.videos += 1;
                if st.video_codec.is_none() {
                    // Id, frames, width, height, flags, codec.
                    st.video_codec = body.get(9).map(|&c| video_codec(c));
                    st.video_size = u16_at(body, 4).zip(u16_at(body, 6));
                }
            }
            61 => st.video_frames += 1,
            87 => st.binary += 1,
            12 | 59 => st.actions += 1,
            72 | 82 => st.abc += 1,
            24 => st.protect = true,
            58 | 64 => {
                st.debugger = true;
                let password = cstring(body.get(if code == 64 { 2 } else { 0 }..).unwrap_or(&[]));
                if st.debug_password.is_empty() {
                    st.debug_password = password;
                }
            }
            69 => st.attributes = body.first().copied(),
            76 => {
                // Symbols: the one numbered 0 is the document's class.
                let mut at = 2usize;
                for _ in 0..u16_at(body, 0).unwrap_or(0).min(10_000) {
                    let Some(id) = u16_at(body, at) else { break };
                    let raw = body.get(at + 2..).unwrap_or(&[]);
                    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    if id == 0 && st.document_class.is_none() && end > 0 {
                        st.document_class = Some(String::from_utf8_lossy(&raw[..end]).into_owned());
                    }
                    at += 2 + end + 1;
                }
            }
            77 if st.metadata.is_none() => {
                let text = cstring(&body[..body.len().min(MAX_METADATA)]);
                if !text.trim().is_empty() {
                    st.metadata = Some(text);
                }
            }
            39 => {
                st.sprites += 1;
                // Id, frame count, then tags of its own.
                if depth < MAX_DEPTH {
                    if let Some(inner) = body.get(4..) {
                        walk(inner, depth + 1, st);
                    }
                }
            }
            _ => {}
        }
    }
}

/// All `r` gives, at most `MAX_BODY` bytes: a stream that is damaged or cut
/// still gives what came before, and a bomb is stopped.
fn drain(r: impl Read, what: &str, notes: &mut Vec<String>) -> Vec<u8> {
    let mut out = Vec::new();
    if r.take(MAX_BODY as u64 + 1).read_to_end(&mut out).is_err() {
        notes.push(format!(
            "the {what} stream is damaged or cut: what it gave is read"
        ));
    }
    if out.len() > MAX_BODY {
        out.truncate(MAX_BODY);
        notes.push("decompressed size capped: only the first part is read".into());
    }
    out
}

/// What a `ZWS` holds once inflated -- `None` (and a note) when its LZMA
/// header is cut, its properties are not usable or it asks for too much memory.
fn lzma_body(bytes: &[u8], declared: u64, notes: &mut Vec<String>) -> Option<Vec<u8>> {
    let (Some(&props), Some(dict), Some(stream)) =
        (bytes.get(12), u32_at(bytes, 13), bytes.get(17..))
    else {
        notes.push("the LZMA header is cut".into());
        return None;
    };
    match lzma_rust2::lzma_get_memory_usage_by_props(dict, props) {
        Ok(kib) if kib <= MAX_LZMA_KIB => {}
        Ok(_) => {
            notes.push("the LZMA dictionary is too large: the content is not read".into());
            return None;
        }
        Err(_) => {
            notes.push("the LZMA properties are not valid: the content is not read".into());
            return None;
        }
    }
    // The size the stream inflates to is the header's, less the clear bytes.
    let size = declared.saturating_sub(8).min(MAX_BODY as u64 + 1);
    match lzma_rust2::LzmaReader::new_with_props(stream, size, props, dict, None) {
        Ok(r) => Some(drain(r, "LZMA", notes)),
        Err(_) => {
            notes.push("the LZMA stream does not start: the content is not read".into());
            None
        }
    }
}

fn push(g: &mut Group, code: &str, v: impl Into<String>) {
    let v = v.into();
    if !v.is_empty() {
        g.push((code.into(), v));
    }
}

fn count(g: &mut Group, code: &str, n: u32) {
    if n > 0 {
        g.push((code.into(), n.to_string()));
    }
}

/// The groups shown for a file's first bytes (`bytes`, at most `MAX_BODY`),
/// `file_len` being the whole file's length.
pub fn parse(bytes: &[u8], file_len: u64) -> Option<Vec<(String, Group)>> {
    if !accepts(bytes, "") {
        return None;
    }
    let sig = &bytes[..3];
    let version = bytes[3];
    let declared = u64::from(u32_at(bytes, 4)?);
    let mut notes: Vec<String> = Vec::new();
    let mut info = Group::new();
    let (compression, body): (&str, Option<Vec<u8>>) = match sig {
        b"FWS" => ("uncompressed (FWS)", Some(bytes[8..].to_vec())),
        b"CWS" => {
            let z = flate2::read::ZlibDecoder::new(&bytes[8..]);
            ("zlib (CWS)", Some(drain(z, "zlib", &mut notes)))
        }
        _ => ("LZMA (ZWS)", lzma_body(bytes, declared, &mut notes)),
    };
    push(
        &mut info,
        "swfFormat",
        format!("SWF {version}, {compression}"),
    );
    push(&mut info, "swfDeclaredLength", declared.to_string());

    let mut content = Group::new();
    if let Some(body) = &body {
        if sig == b"FWS" {
            if file_len != declared {
                notes.push(format!(
                    "the file is {file_len} bytes, the header says {declared}"
                ));
            }
        } else if notes.is_empty() && declared != 8 + body.len() as u64 {
            notes.push(format!(
                "decompressed to {} bytes, the header says {declared}",
                8 + body.len()
            ));
        }
        if let Some(((x0, x1, y0, y1), used)) =
            rect(body).map(|(r, u)| ((r[0], r[1], r[2], r[3]), u))
        {
            push(
                &mut info,
                "swfFrameSize",
                format!(
                    "{} × {} px",
                    trimmed((x1 - x0) as f64 / 20.0),
                    trimmed((y1 - y0) as f64 / 20.0)
                ),
            );
            if let (Some(rate), Some(frames)) = (u16_at(body, used), u16_at(body, used + 2)) {
                push(
                    &mut info,
                    "swfFrameRate",
                    trimmed(f64::from(rate >> 8) + f64::from(rate & 0xFF) / 256.0),
                );
                push(&mut info, "swfFrameCount", frames.to_string());
                let mut st = Stats::default();
                let tags = body.get(used + 4..).unwrap_or(&[]);
                match walk(tags, 0, &mut st) {
                    End::Tag(after) if after < tags.len() => {
                        notes.push(format!("{} bytes after the End tag", tags.len() - after));
                    }
                    End::Tag(_) => {}
                    End::Cut => notes.push("the tags stop short of an End tag".into()),
                }
                fill(&mut info, &mut content, &st);
            } else {
                notes.push("the header is cut".into());
            }
        } else {
            notes.push("the header is cut".into());
        }
    }
    push(&mut info, "swfNote", notes.join("; "));
    let mut groups = vec![("swf".to_string(), info)];
    if !content.is_empty() {
        groups.push(("swfContent".to_string(), content));
    }
    Some(groups)
}

fn fill(info: &mut Group, content: &mut Group, st: &Stats) {
    let mut attributes = Vec::new();
    if st.abc > 0 || st.attributes.is_some_and(|a| a & 0x08 != 0) {
        attributes.push("ActionScript 3");
    } else if st.actions > 0 {
        attributes.push("ActionScript 1/2");
    }
    if st.attributes.is_some_and(|a| a & 0x01 != 0) {
        attributes.push("network access");
    }
    push(info, "swfScripts", attributes.join(", "));
    push(
        info,
        "swfDocumentClass",
        st.document_class.clone().unwrap_or_default(),
    );
    if st.debugger {
        push(info, "swfDebugger", "debugging enabled");
        push(info, "swfDebugPassword", st.debug_password.clone());
    }
    if st.protect {
        push(info, "swfProtected", "protected against import");
    }
    count(content, "swfShapes", st.shapes);
    count(content, "swfBitmaps", st.bitmaps);
    count(content, "swfFonts", st.fonts);
    count(content, "swfTexts", st.texts);
    count(content, "swfSounds", st.sounds);
    count(content, "swfVideos", st.videos);
    if let Some(codec) = &st.video_codec {
        push(content, "swfVideoCodec", codec.clone());
    }
    if let Some((w, h)) = st.video_size {
        push(content, "swfVideoSize", format!("{w} × {h} px"));
    }
    count(content, "swfVideoFrames", st.video_frames);
    count(content, "swfSprites", st.sprites);
    count(content, "swfBinaryData", st.binary);
    count(content, "swfActionBlocks", st.actions);
    count(content, "swfAbcBlocks", st.abc);
    push(
        content,
        "swfMetadata",
        st.metadata.clone().unwrap_or_default(),
    );
}

pub struct SwfViewer;

impl ViewerProvider for SwfViewer {
    fn name(&self) -> &'static str {
        "swf"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        accepts(head, name)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let len = source.len();
        let bytes = source.read_range(0..len.min(MAX_BODY as u64))?;
        Ok(parse(&bytes, len).map(|groups| {
            ViewerOutput::content(
                "swf",
                ViewerContent::Properties { groups },
                0,
                1,
                Vec::new(),
            )
        }))
    }
}

#[cfg(test)]
mod tests;
