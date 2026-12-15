#!/bin/sh
# Build the shared Rust core (crates/am-phone) for the phone apps and generate the Swift
# and Kotlin bindings.
#
#   apps/build-core.sh ios       -> apps/ios/Generated/ (Swift) + apps/ios/AmPhone.xcframework
#   apps/build-core.sh android   -> apps/android/app/src/main/{java,jniLibs}/
#   apps/build-core.sh           -> both
#
# Needs: rustup targets aarch64-apple-ios aarch64-apple-ios-sim (iOS),
# aarch64-linux-android x86_64-linux-android and cargo-ndk with ANDROID_NDK_HOME or an
# NDK under $ANDROID_HOME/ndk (Android).
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
what=${1:-all}

bindgen() {
  (cd apps/uniffi-bindgen && cargo build -q --release)
  # Library mode reads the interface from the compiled crate.
  cargo build -q -p am-phone --release
  lib=target/release/libam_phone.dylib
  [ -f "$lib" ] || lib=target/release/libam_phone.so
  apps/uniffi-bindgen/target/release/uniffi-bindgen generate --library "$lib" "$@"
}

ios() {
  out=apps/ios/Generated
  rm -rf "$out" apps/ios/AmPhone.xcframework
  mkdir -p "$out/include"
  bindgen --language swift --out-dir "$out"
  mv "$out/am_phoneFFI.h" "$out/include/"
  mv "$out/am_phoneFFI.modulemap" "$out/include/module.modulemap"
  for t in aarch64-apple-ios aarch64-apple-ios-sim; do
    IPHONEOS_DEPLOYMENT_TARGET=16.0 cargo build -q -p am-phone --release --target $t
  done
  xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios/release/libam_phone.a -headers "$out/include" \
    -library target/aarch64-apple-ios-sim/release/libam_phone.a -headers "$out/include" \
    -output apps/ios/AmPhone.xcframework >/dev/null
  echo "iOS core: apps/ios/AmPhone.xcframework, Swift bindings in $out"
}

android() {
  app=apps/android/app/src/main
  bindgen --language kotlin --out-dir "$app/java"
  if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    ANDROID_NDK_HOME=$(ls -d "${ANDROID_HOME:-$HOME/Library/Android/sdk}"/ndk/* | sort -V | tail -1)
    export ANDROID_NDK_HOME
  fi
  cargo ndk -t arm64-v8a -t x86_64 -o "$app/jniLibs" build -q -p am-phone --release
  echo "Android core: $app/jniLibs, Kotlin bindings in $app/java/uniffi"
}

case $what in
  ios) ios ;;
  android) android ;;
  all) ios; android ;;
  *) echo "usage: $0 [ios|android]" >&2; exit 2 ;;
esac
