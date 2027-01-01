# Building from source

This page is for people who want to change AegisMANET, or who need it on a system that has
no download. To only use it, install the latest release: see the
[quick start](quick-start.md).

## What you need

For the desktop node, the simulator and the tests:

| System | Install |
| --- | --- |
| Debian, Ubuntu, Raspberry Pi OS | `sudo apt install git curl gcc libc6-dev` |
| macOS | The Xcode command-line tools: `xcode-select --install` |
| Windows | [Git](https://git-scm.com/downloads/win), and the Visual Studio Build Tools with the "Desktop development with C++" workload |

Then install Rust with rustup, by following the instructions at <https://rustup.rs>. You
don't need to choose a version. The first `cargo` command in the repository reads
[rust-toolchain.toml](../rust-toolchain.toml) and downloads what it names: stable Rust,
`rustfmt`, `clippy` and two microcontroller targets. If you already have stable Rust, run
`rustup update stable` first: `am-node` needs Rust 1.91 or later.

Leave about 3 GB of disk space free for a release build, and more to run the tests.

Everything else is in the repository. The web page and its map are built into the program,
so you don't need Node.js or any extra files.

## Get the code and build it

```sh
git clone https://github.com/AegisMANET/aegismanet.git
cd aegismanet
cargo build --release --locked -p am-node
```

This takes about 4 minutes on a 4-core machine. The program is `target/release/am-node`
(`target\release\am-node.exe` on Windows).

## Run it

Set up a node and start it:

```sh
target/release/am-node init "Test node"
target/release/am-node token
target/release/am-node
```

`token` shows the password for the name `admin`. The page is at <http://127.0.0.1:8470/>.

A node you build uses the same folder as one you installed, except on Windows. So it finds
that node's settings and identity, and both can't run at once. To keep them apart, give the
one you build its own configuration file with `-c`, and set `state_dir` and the `[api]` and
`[mail]` addresses in it. The files in
[step 2 of the quick start](quick-start.md#with-the-installed-program) are examples: you
can follow that step with your own build by typing the path of the program instead of
`am-node`.

To see more of what a node does, set the environment variable `RUST_LOG` to `debug`.

## Check a change

These are the checks to run before a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo build --target thumbv8m.main-none-eabihf -p dtn-core -p am-wire -p am-crypto
```

`cargo deny` checks the licenses of dependencies. Install it once with
`cargo install cargo-deny --locked`.

To run an older and a newer `am-node` together, over simulated radio, a local network and
the backbone: `tools/two-versions.py OLD_AM_NODE NEW_AM_NODE`. It takes about three minutes,
on Linux. CI does this with the latest release, because nodes of different versions have to
understand each other.

To test one crate, name it: `cargo test -p am-router`. See
[Architecture](architecture.md#crates) for what each crate does.

Every commit needs a sign-off (`git commit -s`). [CONTRIBUTING.md](../CONTRIBUTING.md) has
the rest of the rules.

## Run the simulator

The simulator runs the routing engine in disaster scenarios, which are in
[crates/am-scenarios/scenarios](../crates/am-scenarios/scenarios):

```sh
cargo run --release -p disaster-sim -- crates/am-scenarios/scenarios/smoke-200.toml
```

It writes its results to the `results` folder.

## Build the installers

You only need this to change the packaging. Each command leaves its package in
`target/packages`.

| Package | Also needed | Command |
| --- | --- | --- |
| `.deb` | Debian or Ubuntu, and `cargo install cargo-deb --locked` | `crates/am-node/packaging/linux/build-deb.sh` |
| `.pkg` | macOS | `crates/am-node/packaging/macos/build-pkg.sh` |
| `.msix` | Windows, and the Windows SDK | `crates\am-node\packaging\windows\build-msix.ps1 -DevCert` |

A `.deb` needs a system at least as new as the one it was built on. Without a signing
certificate, the `.pkg` and `.msix` are only good for tests on your own computer. The
[packaging notes](../crates/am-node/packaging/README.md) explain signing, building for
other processors, and how releases are made.

For the container image you need Docker, but no Rust:

```sh
docker build -f crates/am-node/packaging/docker/Dockerfile -t am-node .
```

## Build the phone apps

The apps are early tests. Besides Rust, they need:

- **Android:** the Android SDK with platform 36, the Android NDK, JDK 17 or later, and
  `cargo-ndk`.
- **iPhone:** a Mac with Xcode, and XcodeGen.

[apps/README.md](../apps/README.md) has the commands.
