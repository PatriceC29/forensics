#!/bin/sh
# Prepares the OCR engine's folder on macOS: Tesseract's library and every
# non-system library it needs, copied from Homebrew (`brew install tesseract`)
# and made relocatable (install names `@loader_path/...`, signed ad hoc), plus
# the language data (English and orientation data from Homebrew's, French and
# any other from the project's `tessdata_fast`).
#
# By default into `src-tauri/ocr`, which `tauri build` bundles as the app's
# `Resources/ocr`; for use without bundling, give another destination (the
# application looks in `~/Library/Application Support/com.forensics.desktop/ocr`
# and in `$FORENSICS_OCR_ROOT`). The helper itself is built apart
# (`scripts/build-ocr-helper.sh`).
#
# Usage: scripts/prepare-ocr-macos.sh [destination] [more languages: deu spa...]
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:-$here/src-tauri/ocr}"
[ $# -gt 0 ] && shift
prefix="$(brew --prefix tesseract)"
mkdir -p "$dest/lib" "$dest/tessdata"
rm -f "$dest"/lib/*.dylib "$dest"/COPYING.*

# The file a dependency name stands for, when it is one to copy (Homebrew's,
# by path or through an `@rpath` the library resolves beside itself).
resolve() {
  case "$2" in
    /opt/homebrew/*|/usr/local/*) realpath "$2" ;;
    @rpath/*)
      for d in "$(dirname "$1")" /opt/homebrew/lib; do
        [ -f "$d/${2#@rpath/}" ] && { realpath "$d/${2#@rpath/}"; return 0; }
      done
      return 1 ;;
    *) return 1 ;;
  esac
}

# The licence of a Homebrew package, which goes with its library. Leptonica's
# and LZ4's texts are only at the top of their headers.
licence() (
  cd "$1"
  set -- LICENSE*
  [ -f "$1" ] || set -- COPYING COPYING.0BSD
  cat "$@" 2>/dev/null || true
  for header in include/leptonica/allheaders.h include/lz4.h; do
    if [ -f "$header" ]; then sed '/\*\//q' "$header"; fi
  done
)

# The closure of the library's non-system dependencies.
queue="$(realpath "$prefix/lib/libtesseract.dylib")"
done_list=""
while [ -n "$queue" ]; do
  lib="${queue%%
*}"
  case "$queue" in *"
"*) queue="${queue#*
}" ;; *) queue="" ;; esac
  name="$(basename "$lib")"
  case " $done_list " in *" $name "*) continue ;; esac
  done_list="$done_list $name"
  cp -L "$lib" "$dest/lib/$name"
  chmod u+w "$dest/lib/$name"
  home="${lib%/lib/*}"
  licence "$home" > "$dest/COPYING.$(basename "$(dirname "$home")")"
  for dep in $(otool -L "$lib" | tail -n +2 | awk '{print $1}'); do
    real="$(resolve "$lib" "$dep")" || continue
    queue="${queue:+$queue
}$real"
  done
done

# Relocatable: every reference to a copied library points beside it.
for lib in "$dest"/lib/*.dylib; do
  name="$(basename "$lib")"
  install_name_tool -id "@loader_path/$name" "$lib" 2>/dev/null
  for dep in $(otool -L "$lib" | tail -n +2 | awk '{print $1}'); do
    real="$(resolve "$lib" "$dep")" || continue
    install_name_tool -change "$dep" "@loader_path/$(basename "$real")" "$lib" 2>/dev/null
  done
  codesign --force --sign - "$lib" >/dev/null 2>&1
done
# The name the helper looks for.
ln -sf "$(basename "$(realpath "$prefix/lib/libtesseract.dylib")")" "$dest/lib/libtesseract.dylib"

cp "$prefix/share/tessdata/eng.traineddata" "$prefix/share/tessdata/osd.traineddata" "$dest/tessdata/"
for lang in fra "$@"; do
  [ -f "$dest/tessdata/$lang.traineddata" ] && continue
  curl -fsSL -o "$dest/tessdata/$lang.traineddata" \
    "https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/main/$lang.traineddata"
done
echo "OCR engine ready in: $dest"
if otool -L "$dest"/lib/*.dylib | grep -E '/opt/homebrew|/usr/local|@rpath' ; then
  echo "WARNING: a library still points outside the folder" >&2
  exit 1
fi
ls "$dest/lib" "$dest/tessdata"
