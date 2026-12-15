# Phone apps

The iOS and Android leaf apps. Both are thin native shells (UI, Bluetooth, key storage)
on the shared Rust core in `crates/am-phone`; see `docs/design/phone-app.md`.

## Build the core

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk
apps/build-core.sh          # or: apps/build-core.sh ios | android
```

This builds `apps/uniffi-bindgen` (UniFFI's generator, kept outside the workspace),
generates the Swift and Kotlin bindings, and builds the static XCFramework and the
Android `.so` files. None of the outputs are committed.

## iOS

```sh
brew install xcodegen
cd apps/ios && xcodegen && open AegisLeaf.xcodeproj
```

Set your development team on the AegisLeaf target to run on a phone. The simulator has
no Bluetooth, so the app only shows "Looking for a node" there.

## Android

```sh
cd apps/android
echo "sdk.dir=$HOME/Library/Android/sdk" > local.properties
JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home" ./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Or open `apps/android` in Android Studio.

## Try it against a node

Run `am-node` with the `ble` driver enabled (macOS or Linux) and open the app on a phone
near it. The app connects to the first node it hears, shows its id, and sends what is in
the outbox. Send to the node's own id to see the message in its web UI inbox.
