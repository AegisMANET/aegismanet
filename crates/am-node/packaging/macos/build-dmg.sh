#!/usr/bin/env bash
# Build the am-node disk image for macOS.
#
# Usage: build-dmg.sh [--native]
#
#   --native   build for this Mac's architecture only (default: universal binary,
#              arm64 + x86_64; the script adds the missing Rust target with rustup).
#
# Signing is optional and driven by the environment:
#   AM_CODESIGN_IDENTITY  "Developer ID Application: …" to sign the binary and image.
#                         Without it the binary is ad-hoc signed (fine for local tests;
#                         Gatekeeper will block it on other Macs).
#   AM_NOTARY_PROFILE     a `xcrun notarytool store-credentials` profile name; when set
#                         (with an identity), the image is notarized and stapled.
#
# The image lands in target/packages/.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../../.." && pwd)"
cd "$root"

native=0
[[ "${1:-}" == "--native" ]] && native=1

version="$(cargo metadata --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"]=="am-node"))')"

stage="target/packages/dmg-stage"
rm -rf "$stage"
mkdir -p "$stage"

if [[ $native == 1 ]]; then
  cargo build --release -p am-node
  cp target/release/am-node "$stage/am-node"
  arch="$(uname -m)"
else
  for t in aarch64-apple-darwin x86_64-apple-darwin; do
    rustup target add "$t" >/dev/null
    cargo build --release -p am-node --target "$t"
  done
  lipo -create -output "$stage/am-node" \
    target/aarch64-apple-darwin/release/am-node \
    target/x86_64-apple-darwin/release/am-node
  arch="universal"
fi

cp crates/am-node/packaging/launchd/org.aegismanet.node.plist "$stage/"
cp "$here/install.command" "$here/uninstall.command" "$stage/"
cp "$here/README.txt" "$stage/"
cp crates/am-host/am-node.example.toml "$stage/am-node.example.toml"
chmod 755 "$stage/am-node" "$stage/install.command" "$stage/uninstall.command"

if [[ -n "${AM_CODESIGN_IDENTITY:-}" ]]; then
  codesign --force --options runtime --timestamp --sign "$AM_CODESIGN_IDENTITY" "$stage/am-node"
else
  codesign --force --sign - "$stage/am-node"
fi

dmg="target/packages/am-node-${version}-macos-${arch}.dmg"
rm -f "$dmg"
hdiutil create -quiet -volname "AegisMANET Node ${version}" -srcfolder "$stage" \
  -fs HFS+ -format UDZO -ov "$dmg"

if [[ -n "${AM_CODESIGN_IDENTITY:-}" ]]; then
  codesign --force --sign "$AM_CODESIGN_IDENTITY" --timestamp "$dmg"
  if [[ -n "${AM_NOTARY_PROFILE:-}" ]]; then
    xcrun notarytool submit "$dmg" --keychain-profile "$AM_NOTARY_PROFILE" --wait
    xcrun stapler staple "$dmg"
  fi
fi

rm -rf "$stage"
echo "$dmg"
