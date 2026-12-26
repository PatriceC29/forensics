The video engine, bundled as the app's `media/` resource.

`lib/` holds `libforensics_media` (FFmpeg, LGPL decode-only, static inside it,
plus the small shim of `scripts/media/forensics_media.c`), with FFmpeg's
`COPYING.LGPLv2.1` and `FFMPEG-VERSION.txt` beside it. They are build
artefacts, staged by `scripts/media/build-ffmpeg-unix.sh` (macOS, Linux) before
`tauri build`; the helper (`forensics-media-helper`) is staged by
`scripts/build-media-helper.sh`. Without them a video simply shows no picture.
