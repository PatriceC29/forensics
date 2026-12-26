# HEVC test streams

- `p1_*.hevc`, `p2_default.hevc`: one intra picture each, encoded for this
  project with x265 (through ffmpeg) from a photo: `p1_*` without in-loop
  filters (`p1_wpp`: wavefront parallel processing; `p1_10bit`: Main 10;
  `p1_tskip`: transform skip, no sign hiding), `p2_default` with x265's
  defaults (deblocking, SAO, adaptive QP).
- `apple.heic`: the same kind of photo encoded by macOS (`sips -s format
  heic`), 558 x 700 -- a real HEIF/HEVC still picture with a conformance
  window.
- `*.yuv.md5`: MD5 of ffmpeg's decoding of each (raw planes; 10 bits as
  16-bit little-endian), which the decoder must reproduce exactly. For
  `apple.heic`, of its HEVC stream extracted as is (`-c copy -f hevc`):
  ffmpeg reading the HEIC itself also applies the container's crop.
