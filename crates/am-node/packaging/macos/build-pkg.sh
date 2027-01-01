#!/usr/bin/env bash
# Build the macOS installer package: AegisMANET.app with am-node and am-pass, the service
# and its Bluetooth helper.
#
# Usage: build-pkg.sh [--native] [--compile-only]
#
#   --native         build for this Mac's architecture only (default: universal binaries,
#                    arm64 + x86_64; the script adds the missing Rust target with rustup).
#   --compile-only   stop after compiling. CI does this before it unlocks the signing
#                    key, so that no build script runs while the key is available.
#
# Signing is optional and driven by the environment:
#   AM_CODESIGN_IDENTITY   "Developer ID Application: …" to sign the app. Without it the app
#                          is ad-hoc signed (fine for local tests).
#   AM_INSTALLER_IDENTITY  "Developer ID Installer: …" to sign the package. Without it
#                          Gatekeeper blocks the package on other Macs.
#   AM_NOTARY_PROFILE      a `xcrun notarytool store-credentials` profile name; when set
#                          (with both identities), the package is notarized and stapled.
#   AM_NOTARY_KEYCHAIN     the keychain file that holds the profile, if it is not in the
#                          default keychain.
#
# The package lands in target/packages/.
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
  cargo build --release -p am-node -p am-pass
else
  for t in aarch64-apple-darwin x86_64-apple-darwin; do
    rustup target add "$t" >/dev/null
    cargo build --release -p am-node -p am-pass --target "$t"
  done
fi
[[ $compile_only == 1 ]] && exit 0

stage="target/packages/pkg-stage"
rm -rf "$stage"
root_dir="$stage/root"
app="$root_dir/Applications/AegisMANET.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources" "$root_dir/Library/LaunchDaemons" "$root_dir/Library/LaunchAgents"

for bin in am-node am-pass; do
  if [[ $native == 1 ]]; then
    cp "target/release/$bin" "$app/MacOS/$bin"
    arch="$(uname -m)"
  else
    lipo -create -output "$app/MacOS/$bin" \
      "target/aarch64-apple-darwin/release/$bin" \
      "target/x86_64-apple-darwin/release/$bin"
    arch="universal"
  fi
done

sed "s/@VERSION@/${version%%[-+]*}/" "$here/App-Info.plist" > "$app/Info.plist"
plutil -lint "$app/Info.plist" "$here"/org.aegismanet.*.plist
sips -z 256 256 "$here/../windows/Assets/Square150x150Logo.png" --out "$stage/icon.png" > /dev/null
sips -s format icns "$stage/icon.png" --out "$app/Resources/AegisMANET.icns" > /dev/null
cp crates/am-host/am-node.example.toml LICENSE-MIT LICENSE-APACHE THIRD-PARTY-LICENSES.md "$app/Resources/"
install -m 755 "$here/uninstall.sh" "$app/Resources/uninstall.sh"
install -m 644 "$here/org.aegismanet.node.plist" "$root_dir/Library/LaunchDaemons/"
install -m 644 "$here/org.aegismanet.bluetooth.plist" "$root_dir/Library/LaunchAgents/"

sign=(--force --options runtime --sign "${AM_CODESIGN_IDENTITY:--}")
[[ -n "${AM_CODESIGN_IDENTITY:-}" ]] && sign+=(--timestamp)
codesign "${sign[@]}" "$app/MacOS/am-pass"
codesign "${sign[@]}" --entitlements "$here/am-node.entitlements" "$root_dir/Applications/AegisMANET.app"
codesign --verify --strict --verbose=2 "$root_dir/Applications/AegisMANET.app"

# Install over the app in /Applications, never over a copy that macOS found elsewhere.
pkgbuild --analyze --root "$root_dir" "$stage/components.plist" > /dev/null
plutil -replace 0.BundleIsRelocatable -bool NO "$stage/components.plist"
pkgbuild --quiet --root "$root_dir" --component-plist "$stage/components.plist" \
  --identifier org.aegismanet.node --version "${version%%[-+]*}" --ownership recommended \
  --scripts "$here/scripts" "$stage/node.pkg"
cat > "$stage/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="1">
  <title>AegisMANET ${version}</title>
  <options customize="never" require-scripts="false" hostArchitectures="arm64,x86_64"/>
  <domains enable_localSystem="true"/>
  <volume-check><allowed-os-versions><os-version min="11.0"/></allowed-os-versions></volume-check>
  <choices-outline><line choice="node"/></choices-outline>
  <choice id="node" title="AegisMANET"><pkg-ref id="org.aegismanet.node"/></choice>
  <pkg-ref id="org.aegismanet.node">node.pkg</pkg-ref>
</installer-gui-script>
XML

pkg="target/packages/am-node-${version}-macos-${arch}.pkg"
rm -f "$pkg"
package=(--distribution "$stage/distribution.xml" --package-path "$stage")
[[ -n "${AM_INSTALLER_IDENTITY:-}" ]] && package+=(--sign "$AM_INSTALLER_IDENTITY" --timestamp)
productbuild --quiet "${package[@]}" "$pkg"

if [[ -n "${AM_INSTALLER_IDENTITY:-}" ]]; then
  pkgutil --check-signature "$pkg"
  if [[ -n "${AM_CODESIGN_IDENTITY:-}" && -n "${AM_NOTARY_PROFILE:-}" ]]; then
    notary=(--keychain-profile "$AM_NOTARY_PROFILE")
    [[ -n "${AM_NOTARY_KEYCHAIN:-}" ]] && notary+=(--keychain "$AM_NOTARY_KEYCHAIN")
    # Check the status ourselves instead of relying on notarytool's exit code, and show
    # Apple's log, which names the file at fault.
    result="$(xcrun notarytool submit "$pkg" "${notary[@]}" --wait --timeout 1h --output-format json)" || true
    echo "$result" >&2
    field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get(sys.argv[2], ""))' "$result" "$1" 2>/dev/null || true; }
    if [[ "$(field status)" != "Accepted" ]]; then
      echo "Apple did not accept $pkg for notarization." >&2
      id="$(field id)"
      [[ -n "$id" ]] && xcrun notarytool log "$id" "${notary[@]}" >&2 || true
      exit 1
    fi
    xcrun stapler staple "$pkg"
    # The check Gatekeeper makes when someone opens a downloaded package.
    spctl --assess --type install --verbose=2 "$pkg"
  fi
fi

rm -rf "$stage"
echo "$pkg"
