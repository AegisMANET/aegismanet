#!/usr/bin/env bash
# Build the am-node .deb package, which also holds am-pass.
#
# Usage: build-deb.sh [--target <triple>] [extra cargo-deb args]
#
# Needs cargo-deb (`cargo install cargo-deb --locked`). Run it on Debian or Ubuntu so
# that `depends = "$auto"` can resolve shared-library dependencies; elsewhere pass
# `--target` with a cross toolchain (for example cargo-zigbuild) and expect a package
# without computed dependencies.
# The package lands in target/packages/.
set -euo pipefail

root="$(cd "$(dirname "$0")/../../../.." && pwd)"
cd "$root"
mkdir -p target/packages
# cargo-deb builds only the package's own program, so build both first.
target=()
previous=""
for arg in "$@"; do
  [[ "$previous" == --target ]] && target=(--target "$arg")
  previous="$arg"
done
cargo build --release -p am-node -p am-pass "${target[@]}"
cargo deb --no-build -p am-node --output target/packages "$@"
ls -1 target/packages/*.deb
