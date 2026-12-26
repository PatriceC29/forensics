#!/bin/sh
# Builds the OCR engine for Linux from source: Tesseract and Leptonica, static
# libstdc++, no OpenMP and none of the optional libraries (no image codec, no
# libcurl, no libarchive: the helper hands the engine grey pixels, nothing else),
# so the one `libtesseract.so` imports nothing but the C library. It runs on any
# distribution with the same glibc or newer, with no `libtesseract5` installed.
#
#   scripts/prepare-ocr-linux.sh [--out <dir>] [languages: deu spa...]
#
# The engine lands in `src-tauri/ocr/{lib,tessdata}` (git-ignored; Tauri bundles
# `ocr/` as a resource), with English, orientation data and French from the
# project's `tessdata_fast`. Needs a C++ compiler, `make`, `cmake`, `curl`, `tar`.
#
# Cross build (from another architecture): `FORENSICS_OCR_CROSS_PREFIX`
# (`x86_64-linux-gnu-`), `FORENSICS_OCR_CROSS_ARCH` (`x86_64`) and, for the
# target's headers and libraries, `FORENSICS_OCR_SYSROOT`; give `--out` and
# `FORENSICS_OCR_WORK` of their own so the native engine is not overwritten.
set -eu

TESSERACT_VERSION=5.5.3
TESSERACT_SHA256=9218e62793116d42a9f6d14cd9348518b27f382096eea3d0f2d1a24616bb5884
LEPTONICA_VERSION=1.87.0
LEPTONICA_SHA256=fa2b40c5caea96d1bb93a97486262aed8731b69ce25a84a6bf5d25323e33f631

here="$(cd "$(dirname "$0")/.." && pwd)"
out="$here/src-tauri/ocr"
work="${FORENSICS_OCR_WORK:-$here/target/ocr-build}"
cross="${FORENSICS_OCR_CROSS_PREFIX:-}"
arch="${FORENSICS_OCR_CROSS_ARCH:-$(uname -m)}"
sysroot="${FORENSICS_OCR_SYSROOT:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    -*) echo "unknown argument $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
mkdir -p "$work" "$out/lib" "$out/tessdata"
jobs="$(nproc 2>/dev/null || echo 4)"

fetch() { # url sha256 file
  [ -f "$work/$3" ] || curl -fsSL -o "$work/$3" "$1"
  [ "$(sha256sum "$work/$3" | cut -d' ' -f1)" = "$2" ] || { echo "$3: wrong hash" >&2; exit 1; }
}
fetch "https://github.com/DanBloomberg/leptonica/archive/refs/tags/$LEPTONICA_VERSION.tar.gz" \
  "$LEPTONICA_SHA256" "leptonica-$LEPTONICA_VERSION.tar.gz"
fetch "https://github.com/tesseract-ocr/tesseract/archive/refs/tags/$TESSERACT_VERSION.tar.gz" \
  "$TESSERACT_SHA256" "tesseract-$TESSERACT_VERSION.tar.gz"
[ -d "$work/leptonica-$LEPTONICA_VERSION" ] || tar -C "$work" -xf "$work/leptonica-$LEPTONICA_VERSION.tar.gz"
[ -d "$work/tesseract-$TESSERACT_VERSION" ] || tar -C "$work" -xf "$work/tesseract-$TESSERACT_VERSION.tar.gz"

# The compilers: the cross ones when asked, with their sysroot.
toolchain="$work/toolchain.cmake"
{
  echo "set(CMAKE_SYSTEM_NAME Linux)"
  echo "set(CMAKE_SYSTEM_PROCESSOR $arch)"
  echo "set(CMAKE_C_COMPILER ${cross}gcc)"
  echo "set(CMAKE_CXX_COMPILER ${cross}g++)"
  if [ -n "$sysroot" ]; then
    echo "set(CMAKE_SYSROOT $sysroot)"
    echo "set(CMAKE_FIND_ROOT_PATH $sysroot $work/prefix)"
    echo "set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)"
    echo "set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)"
    echo "set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)"
    echo "set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)"
  fi
} > "$toolchain"
prefix="$work/prefix"

# Leptonica: static, every optional codec off (they are what drags libraries in).
cmake -S "$work/leptonica-$LEPTONICA_VERSION" -B "$work/leptonica-build" \
  -DCMAKE_TOOLCHAIN_FILE="$toolchain" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_PROG=OFF -DSW_BUILD=OFF \
  -DENABLE_ZLIB=OFF -DENABLE_PNG=OFF -DENABLE_JPEG=OFF -DENABLE_TIFF=OFF \
  -DENABLE_GIF=OFF -DENABLE_WEBP=OFF -DENABLE_OPENJPEG=OFF
cmake --build "$work/leptonica-build" -j "$jobs" --target install

# Tesseract: one shared library, Leptonica and libstdc++ inside it, nothing else
# (`LEPT_TIFF_RESULT`: the probe of Leptonica's TIFF support cannot run when
# cross building, and there is none).
cmake -S "$work/tesseract-$TESSERACT_VERSION" -B "$work/tesseract-build" \
  -DCMAKE_TOOLCHAIN_FILE="$toolchain" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_PREFIX_PATH="$prefix" \
  -DBUILD_SHARED_LIBS=ON -DBUILD_TRAINING_TOOLS=OFF -DBUILD_TESTS=OFF -DSW_BUILD=OFF \
  -DDISABLE_ARCHIVE=ON -DDISABLE_CURL=ON -DOPENMP_BUILD=OFF -DGRAPHICS_DISABLED=ON \
  -DLEPT_TIFF_RESULT=1 \
  -DCMAKE_SHARED_LINKER_FLAGS="-static-libstdc++ -static-libgcc -Wl,--exclude-libs,ALL"
cmake --build "$work/tesseract-build" -j "$jobs" --target libtesseract

rm -f "$out"/lib/libtesseract*
lib="$(find "$work/tesseract-build" -name 'libtesseract.so.*' -type f | head -1)"
[ -n "$lib" ] || { echo "libtesseract.so not built" >&2; exit 1; }
cp "$lib" "$out/lib/$(basename "$lib")"
cp "$work/tesseract-$TESSERACT_VERSION/LICENSE" "$out/COPYING.Tesseract-Apache-2.0"
cp "$work/leptonica-$LEPTONICA_VERSION/leptonica-license.txt" "$out/COPYING.Leptonica"

for lang in eng osd fra "$@"; do
  [ -f "$out/tessdata/$lang.traineddata" ] && continue
  curl -fsSL -o "$out/tessdata/$lang.traineddata" \
    "https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/main/$lang.traineddata"
done
echo "OCR engine ready in: $out"
ls "$out/lib" "$out/tessdata"
