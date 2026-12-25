#!/usr/bin/env bash
# Build the am-node disk image for macOS.
#
# Usage: build-dmg.sh [--native] [--compile-only]
#
#   --native         build for this Mac's architecture only (default: universal binary,
#                    arm64 + x86_64; the script adds the missing Rust target with rustup).
#   --compile-only   stop after compiling. CI does this before it unlocks the signing
#                    key, so that no build script runs while the key is available.
#
# Signing is optional and driven by the environment:
#   AM_CODESIGN_IDENTITY  "Developer ID Application: …" to sign the binary and image.
#                         Without it the binary is ad-hoc signed (fine for local tests;
#                         Gatekeeper will block it on other Macs).
#   AM_NOTARY_PROFILE     a `xcrun notarytool store-credentials` profile name; when set
#                         (with an identity), the image is notarized and stapled.
#   AM_NOTARY_KEYCHAIN    the keychain file that holds the profile, if it is not in the
#                         default keychain.
#
# The image lands in target/packages/.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../../.." && pwd)"
cd "$root"

native=0
compile_only=0
for arg in "$@"; do
  case "$arg" in
    --native) native=1 ;;
    --compile-only) compile_only=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

version="$(cargo metadata --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"]=="am-node"))')"

if [[ $native == 1 ]]; then
  cargo build --release -p am-node
else
  for t in aarch64-apple-darwin x86_64-apple-darwin; do
    rustup target add "$t" >/dev/null
    cargo build --release -p am-node --target "$t"
  done
fi
[[ $compile_only == 1 ]] && exit 0

stage="target/packages/dmg-stage"
rm -rf "$stage"
mkdir -p "$stage"

if [[ $native == 1 ]]; then
  cp target/release/am-node "$stage/am-node"
  arch="$(uname -m)"
else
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
  codesign --force --options runtime --timestamp --entitlements "$here/am-node.entitlements" \
    --sign "$AM_CODESIGN_IDENTITY" "$stage/am-node"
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
    notary=(--keychain-profile "$AM_NOTARY_PROFILE")
    [[ -n "${AM_NOTARY_KEYCHAIN:-}" ]] && notary+=(--keychain "$AM_NOTARY_KEYCHAIN")
    # Check the status ourselves instead of relying on notarytool's exit code, and show
    # Apple's log, which names the file at fault.
    result="$(xcrun notarytool submit "$dmg" "${notary[@]}" --wait --timeout 1h --output-format json)" || true
    echo "$result" >&2
    field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get(sys.argv[2], ""))' "$result" "$1" 2>/dev/null || true; }
    if [[ "$(field status)" != "Accepted" ]]; then
      echo "Apple did not accept $dmg for notarization." >&2
      id="$(field id)"
      [[ -n "$id" ]] && xcrun notarytool log "$id" "${notary[@]}" >&2 || true
      exit 1
    fi
    xcrun stapler staple "$dmg"
    # The check Gatekeeper makes when someone opens a downloaded image.
    spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"
  fi
fi

rm -rf "$stage"
echo "$dmg"
