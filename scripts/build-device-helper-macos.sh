#!/bin/bash
# macOS replacement for `cargo build -p forensics-device-helper`: builds,
# then re-signs with the stable local identity created by
# create-dev-codesign-identity-macos.sh (run that once first). Does NOT
# make "Accès complet au disque" (Full Disk Access) survive rebuilds --
# see that script's own comment for the corrected explanation. Re-check
# the Full Disk Access box in System Settings after running this.
#
# Also stages the binary for Tauri's `externalBin` (`tauri.conf.json`'s
# `bundle.externalBin`), so a bundled `npm run tauri build`/`-- --debug`
# embeds it at `Forensics.app/Contents/MacOS/forensics-device-helper`
# automatically -- without this, only the raw workspace `target/<profile>/`
# copy exists, which `resolve_helper_path`'s sibling-of-the-running-exe
# lookup can't see once the running exe is the *bundled* one instead of
# `target/debug/forensics-desktop` directly (only `tauri dev`, unbundled,
# resolves there). Run this *before* `npm run tauri build` so the bundler
# has something to embed; run it again *after* if a bundle already exists,
# to re-sign that embedded copy too -- `tauri build`'s own final signing
# pass (ad-hoc, no identity configured in `tauri.conf.json`) always
# overwrites whatever was staged, so re-checking Full Disk Access is still
# needed post-build regardless of this script.
set -euo pipefail

IDENTITY_NAME="Forensics Dev Codesign"
cd "$(dirname "$0")/.."

if ! security find-identity -v -p codesigning | grep -q "$IDENTITY_NAME"; then
    echo "error: no '$IDENTITY_NAME' identity in the login keychain." >&2
    echo "Run scripts/create-dev-codesign-identity-macos.sh once first." >&2
    exit 1
fi

cargo build -p forensics-device-helper "$@"
# The profile built: `--release` builds (and stages) the release helper --
# until 2026-12-08 the debug one was signed and staged whatever was asked.
PROFILE=debug
for arg in "$@"; do
    [ "$arg" = "--release" ] && PROFILE=release
done
BUILT="target/$PROFILE/forensics-device-helper"
codesign -s "$IDENTITY_NAME" -f "$BUILT"
echo "Signed $BUILT with '$IDENTITY_NAME'."

TRIPLE=$(rustc -vV | awk '/^host/ {print $2}')
mkdir -p src-tauri/binaries
cp "$BUILT" "src-tauri/binaries/forensics-device-helper-$TRIPLE"
echo "Staged src-tauri/binaries/forensics-device-helper-$TRIPLE for Tauri's externalBin."

# The bundle of the same profile gets this helper (a bundle built before held
# whatever was staged then), signed again: `tauri build`'s own ad-hoc pass
# overwrote the signature.
app="target/$PROFILE/bundle/macos/Forensics.app"
helper="$app/Contents/MacOS/forensics-device-helper"
if [ -f "$helper" ]; then
    cp "$BUILT" "$helper"
    codesign -s "$IDENTITY_NAME" -f "$helper"
    echo "Replaced and re-signed $helper with '$IDENTITY_NAME'."
    # Then the bundle itself, ad hoc: `tauri build` leaves the linker's own
    # signature, which seals no resources -- once downloaded, macOS calls such
    # an app "damaged" instead of offering "Open anyway".
    codesign -s - -f "$app"
    codesign --verify --deep --strict "$app"
    echo "Signed $app (ad hoc) and verified it."
fi
