# Running am-node as a service

`am-node` is a per-user daemon: it keeps its state (node id, the archives of people
who sign in by name, messages) in the user's application data folder and listens on localhost only.

```sh
am-node init "Clinic north"  # writes am-node.toml into the state folder
am-node token             # how the node admin signs in: name, address, password
am-node                   # runs; open http://127.0.0.1:8470/
```

| OS | State folder | Service |
| --- | --- | --- |
| macOS | `~/Library/Application Support/AegisMANET` | `launchd/org.aegismanet.node.plist` → `~/Library/LaunchAgents/`, then `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.aegismanet.node.plist` |
| Linux | `$XDG_STATE_HOME/aegismanet` (`~/.local/state/aegismanet`) | `systemd/am-node.service` → `~/.config/systemd/user/`, then `systemctl --user enable --now am-node` |
| Windows | `%LOCALAPPDATA%\AegisMANET` | Task Scheduler, "At log on", action `am-node.exe run`. A native Windows service needs the Service Control Manager handshake (the `windows-service` crate, MIT/Apache-2.0); not done yet |

Bluetooth and serial-port access: on macOS the first BLE use prompts for Bluetooth
permission. The binary embeds an Info.plist with `NSBluetoothAlwaysUsageDescription`
(`packaging/macos/Info.plist`, linked in by `build.rs`). macOS asks on behalf of the
*responsible* process: under launchd that is `am-node` itself, but when started from a
terminal or another app it is that app, and if that app has no Bluetooth usage
description macOS kills `am-node` (SIGABRT, a TCC crash report) as soon as the `ble`
driver starts. Terminal.app and iTerm2 are fine; run it as the launchd agent otherwise. On
Linux add the user to `dialout` (serial); the `ble` driver talks to BlueZ over the system D-Bus, which current BlueZ allows for any local user (older policies want the `bluetooth` group), and the adapter must be powered (`bluetoothctl power on`); on Windows no extra
setup is expected.

Sound inputs, for the receive volume of a radio: macOS asks for microphone permission, on
behalf of the same responsible process, when an input is first chosen. The signed binary
runs under the hardened runtime, which also needs the audio-input entitlement
(`packaging/macos/am-node.entitlements`). On Linux the node runs `arecord` and `amixer`
from `alsa-utils`, and its user may need the `audio` group.

## Installer packages

Building installers is optional and separate from the normal build. Each script
leaves its package in `target/packages/`.

| Package | Build on | Command | Installs |
| --- | --- | --- | --- |
| `.deb` | Debian or Ubuntu, with `cargo install cargo-deb --locked` | `crates/am-node/packaging/linux/build-deb.sh` | `/usr/bin/am-node` and the per-user unit `/usr/lib/systemd/user/am-node.service` |
| `.dmg` | macOS with Xcode command-line tools | `crates/am-node/packaging/macos/build-dmg.sh` (`--native` for this Mac's architecture only) | A disk image with a universal binary and `install.command`, which copies it to `/usr/local/bin` and loads the launchd agent |
| `.msix` | Windows with the Windows SDK | `crates\am-node\packaging\windows\build-msix.ps1` (`-Target aarch64-pc-windows-msvc` for Arm) | `am-node.exe` on PATH (app execution alias), a log-on startup task that is off by default, and a firewall rule for UDP 4717 on private networks |
| Container image | Any Docker host (amd64 or arm64), from the repository root | `docker build -f crates/am-node/packaging/docker/Dockerfile -t am-node .` | `am-node` for a gateway in the cloud, running as an unprivileged user with its state in the volume `/var/lib/aegismanet`; start it with `docker/compose.yaml` |

For another architecture, pass a Rust target and a linker, for example
`build-deb.sh --target armv7-unknown-linux-gnueabihf` with
`CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc` for 32-bit
Raspberry Pi OS.

The `Packages` GitHub workflow builds all of them. It runs when started by hand, on
`v*` tags, and on pull requests that change this folder. It builds the `.deb` for
amd64, arm64 and armhf in a Debian 12 (bookworm) container, so the packages install on
Raspberry Pi OS (Bookworm, 64-bit and 32-bit) and on newer Debian and Ubuntu. The armhf
build targets ARMv7: Pi 2 and later and the Zero 2 W, not the Pi 1 or the original Zero.
It installs each `.deb` and the x64 `.msix` on the runner and runs them (the armhf
binary under qemu). On a `v*` tag it puts every package and a `SHA256SUMS` file on a
draft GitHub Release, which a maintainer publishes by hand.

It also builds and tests the container image on amd64 and arm64 machines, and only on a
`v*` tag pushes it to Docker Hub, as `aegismanet/am-node` unless the repository variable
`DOCKERHUB_IMAGE` names another. That needs the variable `DOCKERHUB_USERNAME` and the
secret `DOCKERHUB_TOKEN` (a Docker Hub access token with read and write permission).
Unlike the draft release, a pushed image is public at once.

Signing:

- **macOS.** Set `AM_CODESIGN_IDENTITY` to a Developer ID Application identity, and
  optionally `AM_NOTARY_PROFILE` to a `notarytool` keychain profile. Without them the
  binary is only ad-hoc signed, and Gatekeeper blocks it on other Macs. In CI, set these
  five secrets, all or none; without them CI builds the unsigned image and warns:

  | Secret | Value |
  | --- | --- |
  | `MACOS_P12_BASE64` | The Developer ID Application certificate with its private key, exported as a `.p12` file, in base64 (`base64 -i certificate.p12`) |
  | `MACOS_P12_PASSWORD` | The password chosen for that export |
  | `MACOS_NOTARY_KEY` | The text of the `.p8` file of an App Store Connect API team key, including the `BEGIN` and `END` lines |
  | `MACOS_NOTARY_KEY_ID` | The key ID of that key |
  | `MACOS_NOTARY_ISSUER_ID` | The issuer ID shown above the list of team keys |

  The certificate and the key must belong to the same Apple developer team. The name on
  the certificate is public: it is in the signature, and macOS can show it for the
  background item. `install.command` is a script, which Apple can't notarize, so
  macOS may still ask for "Open Anyway" when it is double-clicked.
- **Windows.** Windows installs only signed MSIX packages. For a local test, build with
  `-DevCert`, which signs with a self-signed certificate. Publicly trusted signing keys
  must be kept in hardware or a cloud service, so a new certificate does not come as a
  `.pfx` file. CI signs with [Azure Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/),
  and only on `main` and `v*` tags. Set these six repository variables, all or none;
  without them CI uses a throwaway self-signed certificate and warns. None is a secret:

  | Variable | Value |
  | --- | --- |
  | `MSIX_PUBLISHER` | The complete subject of the certificate, exactly as the certificate profile shows it (`CN=…, O=…, …`) |
  | `AZURE_TENANT_ID` | Directory (tenant) ID of the Microsoft Entra app registration that CI signs in as |
  | `AZURE_CLIENT_ID` | Application (client) ID of that app registration |
  | `ARTIFACT_SIGNING_ENDPOINT` | The endpoint for the account's region, such as `https://weu.codesigning.azure.net` |
  | `ARTIFACT_SIGNING_ACCOUNT` | Name of the Artifact Signing account |
  | `ARTIFACT_SIGNING_PROFILE` | Name of its Public Trust certificate profile |

  The app registration needs the role "Artifact Signing Certificate Profile Signer" on
  that profile, and a federated credential for this repository's `windows-signing`
  environment. It needs no client secret. The credential's subject must equal the one
  GitHub sends, which holds the owner's and repository's numeric IDs:
  `repo:OWNER@OWNER_ID/REPO@REPO_ID:environment:windows-signing`. In the repository's
  settings, let only `main` and `v*` tags use that environment.

  Don't change `MSIX_PUBLISHER` once a release is out. Windows derives the package's
  identity from it, so a new value makes a different app: it does not update the old
  one or see its data. The name on the certificate is public, and Windows shows it.
  SmartScreen can still warn about new downloads until they have built up a reputation.
- **Debian.** The package is not signed. Sign it if it goes into an apt repository.

Packaged behaviour to know about:

- **Windows.** Packaged desktop apps get their `%LOCALAPPDATA%` redirected into the
  package. The MSIX build therefore keeps its state under
  `%LOCALAPPDATA%\Packages\AegisMANET.Node_…\LocalCache\Local\AegisMANET`, and
  uninstalling the package deletes it. The startup task runs `am-node` in a console
  window. A windowless service needs the native Windows service work above.
- **Logos.** The MSIX logos in `windows/Assets` are placeholders.
