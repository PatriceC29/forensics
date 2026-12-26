#!/bin/bash
# One-time setup, macOS only: creates a local, self-signed code-signing
# identity ("Forensics Dev Codesign") in the login keychain, trusted for
# code signing.
#
# Why this exists: `forensics-device-helper` needs "Accès complet au
# disque" (Full Disk Access) granted in System Settings > Privacy &
# Security, and Cargo's default build only produces an ad-hoc signature.
#
# IMPORTANT, corrected 2026-08-20 after re-observing the grant get lost
# again with this identity in place: signing with a *stable* self-signed
# identity does NOT, contrary to what this comment used to claim, make the
# Full Disk Access grant survive rebuilds. macOS's TCC keys a
# non-Apple-notarized binary's grant to its exact code hash (CDHash), not
# to the signing identity's name -- a self-signed certificate has no
# anchor to Apple's own trust chain, so TCC falls back to CDHash matching
# regardless of how consistent the *identity* is. Since a debug rebuild is
# never byte-identical even with no source change, its CDHash changes
# every time, and the grant is lost every time -- this script does not fix
# that. Only a real Apple Developer ID certificate (Apple Developer
# Program membership required) gives TCC a hash-independent identity to
# key on. Kept anyway for a stable `Authority=` in `codesign -dv` output
# and to avoid ad-hoc-signature quirks -- see CLAUDE.md for the current,
# accurate expectation (re-check the Full Disk Access box after every
# helper rebuild; no scriptable workaround).
#
# Run once per machine. After this, use
# scripts/build-device-helper-macos.sh instead of a bare
# `cargo build -p forensics-device-helper` -- see CLAUDE.md.
set -euo pipefail

IDENTITY_NAME="Forensics Dev Codesign"

if security find-identity -v -p codesigning | grep -q "$IDENTITY_NAME"; then
    echo "Identity '$IDENTITY_NAME' already exists in the login keychain -- nothing to do."
    exit 0
fi

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT

openssl req -x509 -newkey rsa:2048 -keyout "$workdir/key.pem" -out "$workdir/cert.pem" \
    -days 3650 -nodes -subj "/CN=$IDENTITY_NAME" \
    -addext "basicConstraints=critical,CA:false" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=critical,codeSigning"

# `-legacy`: OpenSSL 3.x defaults to an encryption mode for PKCS12 that
# macOS's own PKCS12 parser (used by `security import`) rejects with
# "MAC verification failed" -- the legacy (RC2/3DES) encoding is what it
# expects.
openssl pkcs12 -export -out "$workdir/cert.p12" -inkey "$workdir/key.pem" \
    -in "$workdir/cert.pem" -passout pass:temp -legacy

security import "$workdir/cert.p12" -k ~/Library/Keychains/login.keychain-db \
    -P temp -T /usr/bin/codesign -A

# Trusted only for the codeSign policy, only in this user's login keychain
# -- not added to the system/admin trust store, no sudo needed.
security add-trusted-cert -r trustRoot -p codeSign \
    -k ~/Library/Keychains/login.keychain-db "$workdir/cert.pem"

echo "Created and trusted '$IDENTITY_NAME'."
security find-identity -v -p codesigning
