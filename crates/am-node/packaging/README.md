# Running am-node as a service

`am-node` is a daemon. It keeps its state (node id, the archives of people who sign in by
name, messages) in one folder and listens on localhost only.

## As the installers set it up

On Linux and Windows the packages run the node as a system service, which starts with the
computer, before anyone logs in, under an account with few rights:

| OS | State folder | Service | Account |
| --- | --- | --- | --- |
| Linux | `/var/lib/aegismanet` | `am-node.service` (`linux/am-node.service`) | `aegismanet`, in the groups for serial ports, sound and Bluetooth |
| Windows | `%ProgramData%\AegisMANET` | `AegisMANETNode`, in the MSIX manifest | Local Service |

The service runs `am-node run --service`, which makes a new node, named after the computer,
if the folder has none. Only administrators and the service can read the folder.

A new node has no owner. `am-node open`, which the menu entry runs, makes a one-time code
and opens the page where the owner names the node and chooses a password (see
`crates/am-host/src/setup.rs`). Only the code's hash goes to the node, into its state
folder, so this needs an administrator: the system asks with its own window. Over SSH,
`sudo am-node open` prints the address instead.

`test-first-run.sh` goes through those steps without a browser. CI runs it after installing
the packages.

## By hand, as your own user

For development, and on macOS for now:

```sh
am-node init "Clinic north"  # writes am-node.toml into the state folder
am-node token             # how the node admin signs in: name, address, password
am-node                   # runs; open http://127.0.0.1:8470/
```

| OS | State folder | Service |
| --- | --- | --- |
| macOS | `~/Library/Application Support/AegisMANET` | `launchd/org.aegismanet.node.plist` → `~/Library/LaunchAgents/`, then `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.aegismanet.node.plist` |
| Linux | `$XDG_STATE_HOME/aegismanet` (`~/.local/state/aegismanet`) | `systemd/am-node.service` → `~/.config/systemd/user/`, then `systemctl --user enable --now am-node` |
| Windows | `%LOCALAPPDATA%\AegisMANET` | none |

The commands use your own node if you have one, and otherwise the installed one. Two nodes
on one computer need different ports.

Bluetooth and serial-port access: on macOS the first BLE use prompts for Bluetooth
permission. The binary embeds an Info.plist with `NSBluetoothAlwaysUsageDescription`
(`packaging/macos/Info.plist`, linked in by `build.rs`). macOS asks on behalf of the
*responsible* process: under launchd that is `am-node` itself, but when started from a
terminal or another app it is that app, and if that app has no Bluetooth usage
description macOS kills `am-node` (SIGABRT, a TCC crash report) as soon as the `ble`
driver starts. Terminal.app and iTerm2 are fine; run it as the launchd agent otherwise.
The installed node gets Bluetooth from a helper, see [below](#installer-packages). On
Linux add your user to `dialout` (serial; the package does this for its own user); the `ble` driver talks to BlueZ over the system D-Bus, which current BlueZ allows for any local user (older policies want the `bluetooth` group), and the adapter must be powered (`bluetoothctl power on`); on Windows no extra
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
| `.deb` | Debian or Ubuntu, with `cargo install cargo-deb --locked` | `crates/am-node/packaging/linux/build-deb.sh` | `am-node` and `am-pass` in `/usr/bin`, the system service, its user and a menu entry. A node that one user ran with 0.3 or earlier moves into the service |
| `.pkg` | macOS with Xcode command-line tools | `crates/am-node/packaging/macos/build-pkg.sh` (`--native` for this Mac's architecture only) | `AegisMANET.app` with `am-node` and `am-pass`, links to both in `/usr/local/bin`, the system service, its user `_aegismanet` and the Bluetooth helper. A node that the installer of 0.3 or earlier set up moves into the service |
| `.msix` | Windows with the Windows SDK | `crates\am-node\packaging\windows\build-msix.ps1` (`-Target aarch64-pc-windows-msvc` for Arm) | `am-node.exe` and `am-pass.exe` on PATH (app execution aliases), the service, a Start menu entry, and a firewall rule for UDP 4717 on private networks |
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
It installs each `.deb`, the `.pkg` and the x64 `.msix` on the runner and runs them (the
armhf binary under qemu). On amd64, arm64, macOS and Windows x64 it also checks that the service runs and
sets the node up as its owner would. On a `v*` tag it puts every package and a `SHA256SUMS` file on a
draft GitHub Release, which a maintainer publishes by hand.

It also builds and tests the container image on amd64 and arm64 machines, and only on a
`v*` tag pushes it to Docker Hub, as `aegismanet/am-node` unless the repository variable
`DOCKERHUB_IMAGE` names another. That needs the variable `DOCKERHUB_USERNAME` and the
secret `DOCKERHUB_TOKEN` (a Docker Hub access token with read and write permission).
Unlike the draft release, a pushed image is public at once.

Signing:

- **macOS.** Set `AM_CODESIGN_IDENTITY` to a Developer ID Application identity,
  `AM_INSTALLER_IDENTITY` to a Developer ID Installer identity, and optionally
  `AM_NOTARY_PROFILE` to a `notarytool` keychain profile. Without them the app is only
  ad-hoc signed, and Gatekeeper blocks the package on other Macs. In CI, set these
  five secrets, all or none; without them CI builds an unsigned package and warns:

  | Secret | Value |
  | --- | --- |
  | `MACOS_P12_BASE64` | The Developer ID Application and Developer ID Installer certificates with their private keys, exported together as one `.p12` file, in base64 (`base64 -i certificate.p12`) |
  | `MACOS_P12_PASSWORD` | The password chosen for that export |
  | `MACOS_NOTARY_KEY` | The text of the `.p8` file of an App Store Connect API team key, including the `BEGIN` and `END` lines |
  | `MACOS_NOTARY_KEY_ID` | The key ID of that key |
  | `MACOS_NOTARY_ISSUER_ID` | The issuer ID shown above the list of team keys |

  The certificates and the key must belong to the same Apple developer team. The name on
  the certificate is public: it is in the signature, and macOS can show it for the
  background item.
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

- **Windows.** The state folder is outside the package, so it stays when the package is
  uninstalled. Up to 0.3 the node ran in a user's own session, with its state in
  `%LOCALAPPDATA%\Packages\AegisMANET.Node_…\LocalCache\Local\AegisMANET`. That one is not
  moved into the service. To keep it, stop the service, copy that folder's contents over
  `%ProgramData%\AegisMANET` as an administrator, delete the file `first-run` there, and
  start the service.
- **Windows.** The service writes its log to `am-node.log` in the state folder, anew at each
  start.
- **macOS.** The service's state is in `/Library/Application Support/AegisMANET/node`, and
  its log in `/Library/Logs/AegisMANET`. macOS allows Bluetooth and the microphone only in
  the session of someone who is logged in. So `am-node bluetooth-helper` runs there as a
  launchd agent, and passes Bluetooth events to the service over a Unix socket. The node
  starts without it, and uses Bluetooth once someone logs in. The service can't show the
  receive volume of a radio or start Direwolf: start Direwolf yourself.
- **macOS.** `sudo /Applications/AegisMANET.app/Contents/Resources/uninstall.sh` removes
  everything but the data, and with `--purge` the data too.
- **Linux.** A rule for polkit (`linux/60-aegismanet.rules`) lets the service change Wi-Fi
  networks, for the ad-hoc Wi-Fi driver.
- **Logos.** The MSIX logos in `windows/Assets` are placeholders.
