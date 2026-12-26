#!/bin/sh
# Builds `forensics-media-helper` and stages it for Tauri's `externalBin`
# (`src-tauri/binaries/forensics-media-helper-<host triple>`), beside the device
# helper's. Extra arguments go to `cargo build` (`--release`).
#
# For `npm run tauri dev` the helper must also sit next to the running program
# (`target/debug`), which a plain `cargo build -p forensics-media-helper` does.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"
cargo build -p forensics-media-helper "$@"
profile=debug
for a in "$@"; do [ "$a" = "--release" ] && profile=release; done
triple="$(rustc -vV | sed -n 's/^host: //p')"
mkdir -p src-tauri/binaries
cp "target/$profile/forensics-media-helper" "src-tauri/binaries/forensics-media-helper-$triple"
echo "staged src-tauri/binaries/forensics-media-helper-$triple"
