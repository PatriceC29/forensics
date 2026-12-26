//! Audio and video (§12): what a media file says about itself -- format,
//! duration, codecs, bit rate, dimensions, creation date, the tags
//! (title, artist, encoder...) and where it was recorded -- read from the
//! container's own structures here (MP4/MOV/M4A/3GP, MP3 with ID3, WAV,
//! AVI, FLAC, Ogg Vorbis/Opus, Matroska/WebM, AMR), never played or decoded by
//! the platform. A **cover picture** carried in the tags is the first page
//! (shown by the image viewer, the details of the format coming second), and so
//! is a video's picture: decoded here for
//! HEVC and AV1, by the media helper (`crate::media`) for the rest. No sound
//! is decoded.
//!
//! Metadata is looked for where each format keeps it, which for several is
//! the end of the file (an MP4's `moov` after its `mdat`, ID3v1): the
//! source is read by ranges, never loaded whole, and every size read from
//! the file is bounded.

mod amr;
mod dav;
mod id3;
mod mkv;
mod mp4;
mod ogg;
mod riff;

use std::sync::Arc;

use super::images::ImageViewer;
use super::{ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// A range read at most.
const MAX_READ: u64 = 64 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Mp4,
    Mp3,
    Wav,
    Avi,
    Flac,
    Ogg,
    Mkv,
    Amr,
    Dav,
}

/// The container of `head`, by signature (a bare MPEG audio stream only
/// with its extension: eleven set bits are too common otherwise).
fn kind_of(head: &[u8], name: &str) -> Option<Kind> {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if head.get(4..8) == Some(b"ftyp") {
        // HEIF pictures share the container.
        let brand = head.get(8..12).unwrap_or(&[]);
        let picture = [
            &b"heic"[..],
            b"heix",
            b"hevc",
            b"mif1",
            b"msf1",
            b"avif",
            b"avis",
        ];
        return (!picture.contains(&brand)).then_some(Kind::Mp4);
    }
    if matches!(head.get(4..8), Some(b"moov" | b"mdat" | b"wide" | b"free"))
        && matches!(ext.as_str(), "mov" | "qt" | "mp4" | "m4v" | "m4a" | "3gp")
    {
        return Some(Kind::Mp4);
    }
    if head.starts_with(b"ID3") {
        return Some(Kind::Mp3);
    }
    if head.starts_with(b"RIFF") {
        return match head.get(8..12) {
            Some(b"WAVE") => Some(Kind::Wav),
            Some(b"AVI ") => Some(Kind::Avi),
            _ => None,
        };
    }
    if head.starts_with(b"fLaC") {
        return Some(Kind::Flac);
    }
    if head.starts_with(b"OggS") {
        return Some(Kind::Ogg);
    }
    if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some(Kind::Mkv);
    }
    if amr::is_amr(head) {
        return Some(Kind::Amr);
    }
    if dav::is_dav(head) {
        return Some(Kind::Dav);
    }
    if ext == "mp3" && head.len() > 1 && head[0] == 0xFF && head[1] & 0xE0 == 0xE0 {
        return Some(Kind::Mp3);
    }
    None
}

/// What was learnt: the properties by group, and a cover picture.
#[derive(Default)]
pub(super) struct Media {
    groups: Vec<(String, Vec<(String, String)>)>,
    cover: Option<Vec<u8>>,
    /// The duration in seconds, when the file says.
    secs: Option<f64>,
    /// Where the picture comes from: `cover` (a tag's) or `video` (a
    /// decoded key frame).
    cover_from: &'static str,
}

impl Media {
    /// Adds `code = value` to `group` (a track's group is `video:2`):
    /// nothing for an empty value.
    pub fn add(&mut self, group: &str, code: &str, value: impl AsRef<str>) {
        let value = value.as_ref().trim().trim_matches('\0').trim();
        if value.is_empty() {
            return;
        }
        let at = self
            .groups
            .iter()
            .position(|(g, _)| g == group)
            .unwrap_or_else(|| {
                self.groups.push((group.to_string(), Vec::new()));
                self.groups.len() - 1
            });
        self.groups[at]
            .1
            .push((code.to_string(), value.to_string()));
    }

    /// The duration, shown and kept (the overall bit rate comes from it).
    pub fn set_duration(&mut self, secs: f64) {
        if secs.is_finite() && secs > 0.0 && self.secs.is_none() {
            self.secs = Some(secs);
            self.add("general", "duration", duration(secs));
        }
    }

    pub fn has(&self, group: &str, code: &str) -> bool {
        self.groups
            .iter()
            .any(|(g, items)| g == group && items.iter().any(|(c, _)| c == code))
    }

    pub fn set_cover(&mut self, data: Vec<u8>) {
        if self.cover.is_none() && !data.is_empty() {
            self.cover = Some(data);
            self.cover_from = "cover";
        }
    }

    /// A video's decoded key frame (a PNG), unless a cover is there.
    pub fn set_keyframe(&mut self, png: Vec<u8>) {
        if self.cover.is_none() && !png.is_empty() {
            self.cover = Some(png);
            self.cover_from = "video";
        }
    }
}

/// `len` bytes at `offset`, at most [`MAX_READ`], what the source has.
pub(super) fn read(src: &dyn DataSource, offset: u64, len: u64) -> Vec<u8> {
    src.read_range(offset..offset.saturating_add(len.min(MAX_READ)))
        .unwrap_or_default()
}

/// A size in bytes as KiB/MiB/GiB with its exact count.
pub(super) fn human(n: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut unit = None;
    for u in UNITS {
        if v < 1024.0 {
            break;
        }
        v /= 1024.0;
        unit = Some(u);
    }
    match unit {
        Some(u) => format!("{v:.1} {u} ({n} bytes)"),
        None => format!("{n} bytes"),
    }
}

/// `1:02:03` or `2:03` (seconds rounded to the nearest).
pub(super) fn duration(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return String::new();
    }
    let s = secs.round() as u64;
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

/// A UTF-8 string if it is one, else Latin-1 (RIFF and ID3v1 text).
pub(super) fn text_of(bytes: &[u8]) -> String {
    let bytes = bytes.split(|&b| b == 0).next().unwrap_or(bytes);
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

/// A well-known codec's name from its FourCC or identifier.
pub(super) fn codec_name(code: &str) -> String {
    let name = match code {
        "avc1" | "avc3" | "H264" | "h264" | "X264" | "x264" | "V_MPEG4/ISO/AVC" => "H.264",
        "hvc1" | "hev1" | "HEVC" | "V_MPEGH/ISO/HEVC" => "H.265 (HEVC)",
        "av01" | "V_AV1" => "AV1",
        "vp08" | "V_VP8" => "VP8",
        "vp09" | "V_VP9" => "VP9",
        "mp4v" | "XVID" | "xvid" | "DIVX" | "DX50" | "FMP4" | "MP4V" => "MPEG-4 Visual",
        "mjpg" | "MJPG" | "jpeg" => "Motion JPEG",
        "mp4a" | "A_AAC" => "AAC",
        "ac-3" | "A_AC3" => "AC-3",
        "ec-3" | "A_EAC3" => "E-AC-3",
        "alac" => "Apple Lossless",
        "Opus" | "A_OPUS" => "Opus",
        "fLaC" | "A_FLAC" => "FLAC",
        "A_VORBIS" => "Vorbis",
        "samr" => "AMR",
        "sowt" | "twos" | "lpcm" | "in24" | "in32" | "fl32" | "A_PCM/INT/LIT" => "PCM",
        "ulaw" => "µ-law",
        "alaw" => "A-law",
        "A_MPEG/L3" | ".mp3" => "MP3",
        "WMV1" | "WMV2" | "WMV3" => "Windows Media Video",
        "apch" | "apcn" | "apcs" | "apco" | "ap4h" => "Apple ProRes",
        "dvc " | "dvcp" | "dvh1" => "DV",
        _ => return code.trim().to_string(),
    };
    name.to_string()
}

/// A video no native decoder showed (H.264, VP9, MPEG-4...): one picture
/// from the media helper (FFmpeg in a sandbox, fed the file's byte ranges),
/// when the application has one. A tenth in, not the first frame, which is
/// often black.
fn poster_frame(source: &Arc<dyn DataSource>, media: &mut Media) {
    if media.cover.is_some() || !media.groups.iter().any(|(g, _)| g.starts_with("video:")) {
        return;
    }
    let Some(setup) = crate::media::configured() else {
        return;
    };
    let wanted = forensics_media_protocol::FrameWanted {
        at_permille: 100,
        max_side: 1280,
    };
    if let Some(png) = crate::media::inspect_once(&setup, source.as_ref(), Some(wanted))
        .ok()
        .and_then(|i| i.frame)
        .and_then(|f| crate::media::frame_png(&f))
    {
        media.set_keyframe(png);
    }
}

pub struct MediaViewer;

impl ViewerProvider for MediaViewer {
    fn name(&self) -> &'static str {
        "media"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        kind_of(head, name).is_some()
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let head = read(source.as_ref(), 0, 4096);
        let Some(kind) = kind_of(&head, name) else {
            return Ok(None);
        };
        let mut media = Media::default();
        let src = source.as_ref();
        match kind {
            Kind::Mp4 => mp4::parse(src, &mut media),
            Kind::Mp3 => id3::read_mp3(src, &mut media),
            Kind::Wav | Kind::Avi => riff::parse(src, &mut media, kind == Kind::Avi),
            Kind::Flac => ogg::read_flac(src, &mut media),
            Kind::Ogg => ogg::read_ogg(src, &mut media),
            Kind::Mkv => mkv::parse(src, &mut media),
            Kind::Amr => amr::parse(src, &mut media),
            Kind::Dav => dav::parse(src, &mut media),
        }
        poster_frame(source, &mut media);
        media.add("general", "size", human(src.len()));
        if let Some(secs) = media.secs.filter(|&s| s >= 1.0) {
            media.add(
                "general",
                "bitrate",
                format!("{} kb/s", (src.len() as f64 * 8.0 / secs / 1000.0).round()),
            );
        }
        let pages = 1 + u32::from(media.cover.is_some());
        // The picture (a cover, a video's frame) comes first, drawn by the image
        // viewer; the details of the format are the second page.
        let mut details_page = 0;
        if media.cover.is_some() {
            details_page = 1;
        }
        if options.page == 0 && media.cover.is_some() {
            if let Some(cover) = media.cover.take() {
                let ext = if cover.starts_with(&[0x89, b'P']) {
                    "png"
                } else {
                    "jpg"
                };
                let cover: Arc<dyn DataSource> = Arc::new(BytesSource::new(cover));
                if let Some(mut out) =
                    ImageViewer.render(&cover, &format!("cover.{ext}"), &ViewOptions::default())?
                {
                    out.page = 0;
                    out.pages = pages;
                    out.notes.push(ViewerNote::EmbeddedPreview {
                        from: media.cover_from,
                    });
                    return Ok(Some(out));
                }
                // A picture that does not draw: the details alone.
                details_page = 0;
            }
        }
        if media.groups.is_empty() {
            return Ok(None);
        }
        Ok(Some(ViewerOutput::content(
            "media",
            ViewerContent::Properties {
                groups: media.groups,
            },
            details_page,
            if details_page == 0 { 1 } else { pages },
            Vec::new(),
        )))
    }
}

#[cfg(test)]
mod tests;
