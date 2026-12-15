#!/usr/bin/env bash
# Build the am-node .deb package.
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
cargo deb -p am-node --output target/packages "$@"
ls -1 target/packages/*.deb
