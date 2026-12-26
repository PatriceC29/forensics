//! Video pictures: where the media helper and its engine are, and telling the
//! core (`forensics_core::media`), which the viewer asks.
//!
//! The helper (`forensics-media-helper`) is a sibling of the running program;
//! FFmpeg's library ships apart in `<app data>/media/lib` or the application's
//! resources (`FORENSICS_MEDIA_ROOT` overrides both for development; a debug build also looks in `src-tauri/media`).

use std::path::PathBuf;
use std::time::Duration;

use forensics_core::media::{locate, MediaSetup};
use tauri::{AppHandle, Manager};

/// A recording taking longer than this to describe ends its helper (a decoder that hangs). It counts the
/// reading of the ranges the helper asks for too: an hour of a video recorder's recording in an E01 on a USB disk
/// took 45 s alone, and timed out at 60 s with other miniatures read at once.
const MEDIA_TIMEOUT: Duration = Duration::from_secs(180);

/// The folders the engine may be in, best first.
fn roots(app: &AppHandle) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dev) = std::env::var_os("FORENSICS_MEDIA_ROOT") {
        roots.push(PathBuf::from(dev));
    }
    // `tauri dev`: the engine staged in the source tree (`src-tauri/media`).
    if cfg!(debug_assertions) {
        roots.push(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/media")));
    }
    if let Ok(dir) = app.path().app_data_dir() {
        roots.push(dir.join("media"));
    }
    if let Ok(dir) = app.path().resource_dir() {
        roots.push(dir.join("media"));
    }
    roots
}

/// Tells the core where the helper is, if it is usable here: without it (or
/// without a sandbox to run it in) a video simply shows no picture.
pub(crate) fn configure(app: &AppHandle) {
    let setup = (|| {
        if !forensics_core::media::sandbox_available() {
            return None;
        }
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        roots(app).iter().find_map(|root| {
            let found = locate(dir, root);
            Some(MediaSetup {
                helper: found.helper?,
                library: found.library?,
                timeout: MEDIA_TIMEOUT,
                extra_args: Vec::new(),
            })
        })
    })();
    match &setup {
        Some(s) => tracing::info!("media helper: {}", s.helper.display()),
        None => tracing::info!("media helper not installed: videos show no picture"),
    }
    forensics_core::media::configure(setup);
}

// ------------------------------------------------------------------ playback

/// What the interface needs to set up a player: the recording's duration, its
/// picture (size, rate) and its sound (rate, channels) when it has them.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayerInfo {
    pub player_id: u64,
    pub format: String,
    pub duration_us: Option<i64>,
    pub has_video: bool,
    pub video_codec: String,
    pub width: u32,
    pub height: u32,
    pub fps: Option<f64>,
    pub has_audio: bool,
    pub audio_codec: String,
    pub sample_rate: u32,
    pub channels: u32,
    pub sandboxed: bool,
    /// What the recording says of itself (a song: title, artist, album).
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
}

/// Opens the file `source_id` for playback: the previous recording is closed.
/// FFmpeg decodes in the sandboxed media helper, fed the file's byte ranges (the
/// platform's own players never see the evidence).
#[tauri::command]
pub async fn media_player_open(
    state: tauri::State<'_, crate::state::AppState>,
    source_id: crate::state::SourceId,
) -> Result<PlayerInfo, String> {
    let source = state.get_source(source_id).map_err(|e| e.to_string())?;
    let owned = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let setup = forensics_core::media::configured().ok_or_else(|| {
            "the video engine is not installed (or the system has no sandbox for it)".to_string()
        })?;
        let mut session =
            forensics_core::media::HelperSession::start(&setup).map_err(|e| e.to_string())?;
        let info = session
            .open_player(source.as_ref())
            .map_err(|e| e.to_string())?;
        use forensics_media_protocol::StreamKind;
        let video = info
            .streams
            .iter()
            .find(|s| s.kind == StreamKind::Video && !s.attached_picture);
        let audio = info.streams.iter().find(|s| s.kind == StreamKind::Audio);
        let sandboxed = session.sandboxed;
        // The container's tags, then the sound stream's (Ogg and Matroska keep them there).
        let tag = |key: &str| {
            info.tags
                .iter()
                .chain(audio.iter().flat_map(|a| a.tags.iter()))
                .find(|(k, v)| k.eq_ignore_ascii_case(key) && !v.trim().is_empty())
                .map(|(_, v)| v.trim().to_string())
        };
        let (title, artist, album) = (tag("title"), tag("artist"), tag("album"));
        let player_id = owned.begin_player(session, source);
        Ok(PlayerInfo {
            player_id,
            format: info.format,
            duration_us: info.duration_us,
            has_video: video.is_some(),
            video_codec: video.map(|v| v.codec.clone()).unwrap_or_default(),
            width: video.map_or(0, |v| v.width),
            height: video.map_or(0, |v| v.height),
            fps: video
                .and_then(|v| v.fps)
                .map(|(n, d)| f64::from(n) / f64::from(d.max(1))),
            has_audio: audio.is_some(),
            audio_codec: audio.map(|a| a.codec.clone()).unwrap_or_default(),
            sample_rate: audio.map_or(0, |a| a.sample_rate),
            channels: audio.map_or(0, |a| a.channels),
            sandboxed,
            title,
            artist,
            album,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The next stretch of the recording `player_id`, after a seek when `seek_us` is
/// given: pictures and sound, decoded, in one binary answer (little endian):
/// `u8` end of the recording, `u32` pictures, `u32` sounds, `u32` errors met
/// decoding (a damaged recording), `u64` bytes unreadable (given as zeros); then
/// each picture
/// (`i64` time in microseconds, `u32` width, `u32` height, RGB24) and each sound
/// (`i64` time, `u32` rate, `u8` channels, `u32` length, signed 16-bit samples).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn media_player_next(
    state: tauri::State<'_, crate::state::AppState>,
    player_id: u64,
    seek_us: Option<i64>,
    span_ms: u32,
    every: u16,
    keyframes_only: bool,
    audio: bool,
    max_side: u32,
) -> Result<tauri::ipc::Response, String> {
    let owned = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let wanted = forensics_media_protocol::NextWanted {
            span_us: i64::from(span_ms) * 1000,
            every: every.max(1),
            keyframes_only,
            audio,
            max_side: max_side.clamp(16, 1920),
        };
        let result = owned
            .with_player(player_id, |p| {
                if let Some(at) = seek_us {
                    p.session.seek(p.source.as_ref(), at)?;
                }
                p.session.next(p.source.as_ref(), wanted)
            })
            .ok_or_else(|| "this player has ended".to_string())?;
        match result {
            Ok(slab) => Ok(tauri::ipc::Response::new(pack_slab(&slab))),
            Err(e) => {
                // A helper that went away or took too long is no player any more.
                if !matches!(e, forensics_core::media::MediaError::Engine(_)) {
                    owned.end_player(player_id);
                }
                Err(e.to_string())
            }
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Ends the player `player_id` (its helper too).
#[tauri::command]
pub async fn media_player_close(
    state: tauri::State<'_, crate::state::AppState>,
    player_id: u64,
) -> Result<(), String> {
    let owned = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || owned.end_player(player_id))
        .await
        .map_err(|e| e.to_string())
}

/// The size of a packed slab's header.
const HEADER: usize = 21;

/// The binary form of a slab (see [`media_player_next`]).
fn pack_slab(slab: &forensics_media_protocol::Slab) -> Vec<u8> {
    let size: usize = HEADER
        + slab
            .pictures
            .iter()
            .map(|p| 16 + p.frame.rgb.len())
            .sum::<usize>()
        + slab.sounds.iter().map(|s| 17 + s.pcm.len()).sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.push(u8::from(slab.end));
    out.extend((slab.pictures.len() as u32).to_le_bytes());
    out.extend((slab.sounds.len() as u32).to_le_bytes());
    out.extend(slab.damaged.to_le_bytes());
    out.extend(slab.unreadable_bytes.to_le_bytes());
    for p in &slab.pictures {
        out.extend(p.time_us.to_le_bytes());
        out.extend(p.frame.width.to_le_bytes());
        out.extend(p.frame.height.to_le_bytes());
        out.extend(&p.frame.rgb);
    }
    for s in &slab.sounds {
        out.extend(s.time_us.to_le_bytes());
        out.extend(s.sample_rate.to_le_bytes());
        out.push(s.channels);
        out.extend((s.pcm.len() as u32).to_le_bytes());
        out.extend(&s.pcm);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensics_media_protocol::{Frame, Picture, Slab, Sound};

    #[test]
    fn a_slab_is_packed_the_way_the_interface_reads_it() {
        let slab = Slab {
            pictures: vec![Picture {
                time_us: 40_000,
                frame: Frame {
                    width: 2,
                    height: 1,
                    rgb: vec![1, 2, 3, 4, 5, 6],
                },
            }],
            sounds: vec![Sound {
                time_us: 0,
                sample_rate: 44_100,
                channels: 2,
                pcm: vec![9, 0, 8, 0],
            }],
            end: true,
            damaged: 3,
            unreadable_bytes: 8192,
        };
        let b = pack_slab(&slab);
        assert_eq!(b[0], 1);
        assert_eq!(u32::from_le_bytes(b[1..5].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(b[5..9].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(b[9..13].try_into().unwrap()), 3);
        assert_eq!(u64::from_le_bytes(b[13..21].try_into().unwrap()), 8192);
        // The picture: time, width, height, pixels.
        assert_eq!(i64::from_le_bytes(b[21..29].try_into().unwrap()), 40_000);
        assert_eq!(u32::from_le_bytes(b[29..33].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(b[33..37].try_into().unwrap()), 1);
        assert_eq!(&b[37..43], &[1, 2, 3, 4, 5, 6]);
        // The sound: time, rate, channels, length, samples.
        assert_eq!(u32::from_le_bytes(b[51..55].try_into().unwrap()), 44_100);
        assert_eq!(b[55], 2);
        assert_eq!(u32::from_le_bytes(b[56..60].try_into().unwrap()), 4);
        assert_eq!(&b[60..], &[9, 0, 8, 0]);
        assert_eq!(b.len(), 60 + 4);
    }
}
