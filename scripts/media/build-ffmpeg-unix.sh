#!/bin/sh
# Builds the video engine of `forensics-media-helper` on macOS and Linux:
# FFmpeg (LGPL, **decoding only**, static, no network, no device, no encoder,
# no muxer, no filter, no program) wrapped in `forensics_media.c` into one
# shared library, `libforensics_media.{dylib,so}`, that the helper loads at
# run time (the way the OCR helper loads Tesseract: the Rust build has no C
# dependency, and the engine ships apart).
#
#   scripts/media/build-ffmpeg-unix.sh [--out <dir>]
#
# The engine lands in `src-tauri/media/lib/` (git-ignored; Tauri bundles
# `media/` as a resource). Needs a C compiler, `make`, `curl`, `tar`, and --
# on x86-64 -- `nasm`. The FFmpeg source is downloaded once and checked
# against the hash below. FFmpeg is LGPL: no `--enable-gpl`, no `--enable-nonfree`,
# nothing that would make the result GPL-only (the application is GPL-3.0-or-later
# anyway; LGPL keeps the engine replaceable).
#
# Cross build (Linux, from another architecture): `FORENSICS_MEDIA_CROSS_PREFIX`
# (`x86_64-linux-gnu-`), `FORENSICS_MEDIA_CROSS_ARCH` (`x86_64`) and, for the
# target's headers and libraries, `FORENSICS_MEDIA_SYSROOT`; give `--out` and
# `FORENSICS_MEDIA_WORK` of their own so the native engine is not overwritten.
set -eu

FFMPEG_VERSION=9.0.1
FFMPEG_SHA256=cf38e0e28c7e5605942c4a77755349b0145804a397af37eb1fb4c77cb237f635
URL="https://ffmpeg.org/releases/ffmpeg-$FFMPEG_VERSION.tar.xz"
# AV1 is decoded by dav1d (BSD 2-clause), built here from source and linked statically.
DAV1D_VERSION=1.5.1
DAV1D_SHA256=401813f1f89fa8fd4295805aa5284d9aed9bc7fc1fdbe554af4292f64cbabe21
DAV1D_URL="https://downloads.videolan.org/pub/videolan/dav1d/$DAV1D_VERSION/dav1d-$DAV1D_VERSION.tar.xz"

here="$(cd "$(dirname "$0")/../.." && pwd)"
out="$here/src-tauri/media"
work="${FORENSICS_MEDIA_WORK:-$here/target/ffmpeg-build}"
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
mkdir -p "$work" "$out/lib"

# --- the source, checked ----------------------------------------------------
tarball="$work/ffmpeg-$FFMPEG_VERSION.tar.xz"
if [ ! -f "$tarball" ]; then
  curl -fsSL -o "$tarball" "$URL"
fi
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$tarball" | cut -d' ' -f1)"
else
  got="$(shasum -a 256 "$tarball" | cut -d' ' -f1)"
fi
if [ "$got" != "$FFMPEG_SHA256" ]; then
  echo "FFmpeg source: wrong hash ($got)" >&2
  exit 1
fi
src="$work/ffmpeg-$FFMPEG_VERSION"
[ -d "$src" ] || tar -C "$work" -xf "$tarball"

# --- what is built ---------------------------------------------------------
# Only what a recording can be in: the containers, codecs and parsers listed,
# everything else off (a smaller engine is a smaller surface for hostile files).
DEMUXERS="mov,matroska,avi,dhav,asf,flv,mpegts,mpegps,mpegvideo,ogg,wav,mp3,aac,flac,ac3,eac3,dts,amr,gif,m4v,h264,hevc,ivf,obu,rm,swf,nut,caf,aiff,au,wv,ape,tta,dv,mxf,yuv4mpegpipe,image2,gxf,vc1,mjpeg,rawvideo"
DECODERS="h264,hevc,mpeg4,mpeg2video,mpeg1video,msmpeg4v1,msmpeg4v2,msmpeg4v3,wmv1,wmv2,wmv3,vc1,vp8,vp9,mjpeg,mjpegb,theora,h263,h263p,flv,svq1,svq3,prores,dvvideo,cinepak,indeo2,indeo3,indeo4,indeo5,rv10,rv20,rv30,rv40,gif,png,bmp,tiff,rawvideo,aac,aac_latm,mp3,mp3float,mp2,mp2float,ac3,eac3,flac,vorbis,opus,alac,wmav1,wmav2,wmapro,pcm_s16le,pcm_s16be,pcm_s24le,pcm_s32le,pcm_u8,pcm_f32le,pcm_alaw,pcm_mulaw,adpcm_ima_wav,adpcm_ms,amrnb,amrwb,dca,truehd,mlp,wavpack,ape,tta,cook,ra_144,ra_288,qdm2,gsm,gsm_ms,libdav1d,ffv1,ffvhuff,huffyuv,utvideo,lagarith,dnxhd,vp5,vp6,vp6f,vp6a,tscc,tscc2,msrle,msvideo1,cscd,zmbv,qtrle,rpza,smc,8bps,mszh,flashsv,flashsv2,nellymoser,adpcm_swf,adpcm_ima_qt,adpcm_g722,adpcm_g726,pcm_s8,pcm_s24be,pcm_s32be,pcm_f32be,pcm_f64le,pcm_s16le_planar"
PARSERS="av1,h264,hevc,mpeg4video,mpegvideo,mpegaudio,aac,aac_latm,ac3,vp8,vp9,mjpeg,h263,vc1,flac,vorbis,opus,dca,gsm,rv30,rv40,cavsvideo,dvdsub,dvbsub"

# The cross build's tools (empty for a native one).
cross="${FORENSICS_MEDIA_CROSS_PREFIX:-}"
target_arch="${FORENSICS_MEDIA_CROSS_ARCH:-$(uname -m)}"
sysroot="${FORENSICS_MEDIA_SYSROOT:-}"
cc_cmd="${cross}gcc"
[ -n "$cross" ] || cc_cmd=cc
[ -z "$sysroot" ] || cc_cmd="$cc_cmd --sysroot=$sysroot"
cross_configure=""
if [ -n "$cross" ]; then
  cross_configure="--enable-cross-compile --arch=$target_arch --target-os=linux --cross-prefix=$cross ${sysroot:+--sysroot=$sysroot}"
fi

# FFmpeg itself is built once (`FORENSICS_MEDIA_REBUILD=1` builds it again);
# the wrapper below is rebuilt every time.
if [ -f "$work/install/lib/libavformat.a" ] && [ -z "${FORENSICS_MEDIA_REBUILD:-}" ]; then
  echo "FFmpeg already built in $work/install"
else
# macOS: the engine must run where the application does.
min_os=""
[ "$(uname -s)" = Darwin ] && min_os="-mmacosx-version-min=11.0"
# x86-64: FFmpeg's assembly needs nasm (without it configure stops, or the
# decoders run several times slower with `--disable-x86asm`).
case "$target_arch" in
  x86_64|amd64)
    if ! command -v nasm >/dev/null 2>&1; then
      echo "nasm is needed to build FFmpeg on x86-64 (apt install nasm / brew install nasm)" >&2
      exit 1
    fi ;;
esac
# --- dav1d (AV1), static, from the source checked against its published hash ---
# meson and ninja come from the PATH, or from `target/media-tools` (a venv: python3 -m
# venv target/media-tools && target/media-tools/bin/pip install meson ninja).
PATH="$here/target/media-tools/bin:$PATH"
for tool in meson ninja; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$tool is needed to build dav1d (see the comment above)" >&2; exit 1; }
done
dav1d_tar="$work/dav1d-$DAV1D_VERSION.tar.xz"
[ -f "$dav1d_tar" ] || curl -fsSL -o "$dav1d_tar" "$DAV1D_URL"
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$dav1d_tar" | cut -d' ' -f1)"
else
  got="$(shasum -a 256 "$dav1d_tar" | cut -d' ' -f1)"
fi
if [ "$got" != "$DAV1D_SHA256" ]; then
  echo "dav1d source: wrong hash ($got)" >&2
  exit 1
fi
[ -d "$work/dav1d-$DAV1D_VERSION" ] || tar -C "$work" -xf "$dav1d_tar"
dav1d_cross=""
if [ -n "$cross" ]; then
  cat > "$work/dav1d-cross.ini" <<EOF
[binaries]
c = ['${cross}gcc'${sysroot:+, '--sysroot=$sysroot'}]
ar = '${cross}ar'
strip = '${cross}strip'
[host_machine]
system = 'linux'
cpu_family = '$target_arch'
cpu = '$target_arch'
endian = 'little'
EOF
  dav1d_cross="--cross-file $work/dav1d-cross.ini"
fi
rm -rf "$work/dav1d-build"
meson setup "$work/dav1d-build" "$work/dav1d-$DAV1D_VERSION" \
  --prefix="$work/install" --libdir=lib --buildtype=release \
  --default-library=static -Denable_tools=false -Denable_tests=false \
  -Dc_args="-fvisibility=hidden $min_os" $dav1d_cross
ninja -C "$work/dav1d-build" install
# FFmpeg's configure finds libraries through pkg-config, which this machine may not
# have: this stand-in answers for dav1d only.
cat > "$work/pkg-config" <<EOF
#!/bin/sh
mode=
for a in "\$@"; do
  case "\$a" in
    --version) echo 0.29.2; exit 0 ;;
    --cflags) mode=cflags ;;
    --libs) mode=libs ;;
    --modversion) mode=ver ;;
  esac
done
case "\$mode" in
  cflags) echo "-I$work/install/include" ;;
  libs) echo "-L$work/install/lib -ldav1d -lpthread -lm" ;;
  ver) echo "$DAV1D_VERSION" ;;
esac
exit 0
EOF
chmod +x "$work/pkg-config"
cd "$work"
rm -rf build && mkdir build && cd build
"$src/configure" \
  --prefix="$work/install" \
  $cross_configure \
  --enable-static --disable-shared --enable-pic \
  --disable-everything --disable-autodetect \
  --disable-programs --disable-doc --disable-debug \
  --disable-avdevice --disable-avfilter --disable-network \
  --disable-iconv --disable-bzlib --disable-lzma \
  --enable-zlib --enable-libdav1d --pkg-config="$work/pkg-config" \
  --enable-avcodec --enable-avformat --enable-avutil --enable-swscale --enable-swresample \
  --enable-demuxer="$DEMUXERS" \
  --enable-decoder="$DECODERS" \
  --enable-parser="$PARSERS" \
  --enable-bsf=aac_adtstoasc,h264_mp4toannexb,hevc_mp4toannexb,extract_extradata,av1_frame_merge \
  --extra-cflags="-O2 -fvisibility=hidden $min_os" \
  ${FORENSICS_MEDIA_EXTRA_CONFIGURE:-}
make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
make install >/dev/null
fi

# --- the library the helper loads ----------------------------------------------
case "$(uname -s)" in
  Darwin)
    lib="libforensics_media.dylib"
    printf '_fm_*\n' > "$work/exports.txt"
    link="-dynamiclib -Wl,-exported_symbols_list,$work/exports.txt -Wl,-dead_strip -mmacosx-version-min=11.0"
    ;;
  *)
    lib="libforensics_media.so"
    printf '{ global: fm_*; local: *; };\n' > "$work/exports.map"
    link="-shared -Wl,--version-script=$work/exports.map -Wl,--gc-sections -Wl,-Bsymbolic"
    ;;
esac
$cc_cmd -O2 -fPIC -std=c11 -Wall -Wextra -fvisibility=hidden \
  -I"$work/install/include" \
  "$here/scripts/media/forensics_media.c" \
  "$work/install/lib/libavformat.a" "$work/install/lib/libavcodec.a" \
  "$work/install/lib/libswscale.a" "$work/install/lib/libswresample.a" \
  "$work/install/lib/libavutil.a" "$work/install/lib/libdav1d.a" -lz -lm -lpthread \
  $link -o "$out/lib/$lib"
cp "$src/COPYING.LGPLv2.1" "$out/COPYING.LGPLv2.1"
cp "$work/dav1d-$DAV1D_VERSION/COPYING" "$out/COPYING.dav1d"
printf 'FFmpeg %s, LGPL 2.1 or later, decoding only; dav1d %s (AV1), BSD 2-clause (COPYING.dav1d). Sources: %s %s\n' "$FFMPEG_VERSION" "$DAV1D_VERSION" "$URL" "$DAV1D_URL" > "$out/FFMPEG-VERSION.txt"
echo "built $out/lib/$lib"
