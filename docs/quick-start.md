# Quick start

Build AegisMANET, run two nodes on one computer, and watch a message wait for a node that
is switched off. You need no radio, no license and no account. Allow about 20 minutes,
most of it for downloading and compiling.

After that, you can [join two computers](#5-join-two-computers) on your own network.

> **Before you start.** This is early research software.
>
> - Don't rely on it for anyone's safety, and don't send test messages as `SOS`.
> - **Messages are signed, but not encrypted yet.** Any node that carries a message can
>   read it, so don't send anything private.

## What has been checked

| Step | State |
| --- | --- |
| Build, two nodes on one computer (steps 1 to 4) | Run on Ubuntu 24.04 (x86-64) from a clean checkout of commit `0367c20` |
| Two computers with automatic discovery (step 5) | Run between two virtual computers on Linux, over IPv4 only. Not yet run for this guide on two real computers, over Wi-Fi or over IPv6 |
| macOS and Windows | Commands taken from the project's build files. Not yet run for this guide |
| Any radio (step 6) | **Not covered yet** |

If you run a step on something this table doesn't list, please
[tell us how it went](#tell-us-how-it-went).

## 1. Install the tools

You need Git, a C compiler (used for linking) and [Rust through rustup](https://rustup.rs).
Leave about 3 GB of disk space free.

- **Ubuntu, Debian, Raspberry Pi OS:** `sudo apt install git curl gcc libc6-dev`
- **macOS:** `xcode-select --install`
- **Windows:** the Visual Studio Build Tools with the "Desktop development with C++"
  workload

Then install Rust by following the instructions at <https://rustup.rs>.

## 2. Build

```sh
git clone https://github.com/AegisMANET/aegismanet.git
cd aegismanet
cargo build --release --locked -p am-node
```

This took about 4 minutes on a 4-core machine. The first run also downloads the Rust
toolchain that the project asks for. The program is `target/release/am-node`
(`target\release\am-node.exe` on Windows).

Make a separate folder for the test, next to the repository:

```sh
mkdir ../aegis-try
cd ../aegis-try
../aegismanet/target/release/am-node --version
```

## 3. Run two nodes on one computer

Save this file in `aegis-try` as `alice.toml`:

```toml
[node]
name = "Alice"
state_dir = "alice-state"

[api]
listen = "127.0.0.1:8471"

[mail]
enabled = false

[components.forwarder]
kind = "dtn"

[[drivers]]
name = "lan"
kind = "lan-udp"
enabled = true
config = { bind = "127.0.0.1", port = 4801, discovery = false, ipv6 = false, peers = ["127.0.0.1:4802"] }
```

And this one as `bob.toml`:

```toml
[node]
name = "Bob"
state_dir = "bob-state"

[api]
listen = "127.0.0.1:8472"

[mail]
enabled = false

[components.forwarder]
kind = "dtn"

[[drivers]]
name = "lan"
kind = "lan-udp"
enabled = true
config = { bind = "127.0.0.1", port = 4802, discovery = false, ipv6 = false, peers = ["127.0.0.1:4801"] }
```

Everything stays on your computer: both nodes listen only on `127.0.0.1`.

Get the sign-in details of each node. They differ, so keep both passwords:

```sh
../aegismanet/target/release/am-node -c alice.toml token
../aegismanet/target/release/am-node -c bob.toml token
```

Now start the nodes, each in its own terminal window, in the `aegis-try` folder:

```sh
../aegismanet/target/release/am-node -c alice.toml
```

```sh
../aegismanet/target/release/am-node -c bob.toml
```

Within a few seconds, each one logs `contact open`.

Open Alice's page at <http://127.0.0.1:8471/> and Bob's at <http://127.0.0.1:8472/>. Use
two different browsers, or a private window for one of them. Sign in to each with the
name `admin` and that node's password.

On Alice's page, open **Network**. Under **Nodes in contact** you see Bob, with the state
`open`.

## 4. Send messages

1. On **Bob's** page, open **Network** and copy the **Node id** (32 characters).
2. On **Alice's** page, open **Messages**. Leave "To" at **a node**, paste Bob's node id,
   leave the class at **Chat**, write a message and press **Send**.
3. Alice's **Sent** list shows the message as `delivered`. Bob's **Inbox** shows it as
   `received`.

Now the part that ordinary chat programs don't do:

4. Stop Bob: press Ctrl+C in Bob's terminal.
5. Send Bob another message from Alice's page. It shows as `queued`: Alice is holding it.
6. Start Bob again with the same command as before.
7. The message arrives in Bob's Inbox, and Alice's list changes to `delivered`.

**Step 7 can take up to about a minute and a half.** If Bob was off for less time than
that, Alice first has to notice that the old contact is gone. If Bob was off for longer,
the message arrives within a few seconds.

A chat message waits for up to 24 hours, then it expires.

With more nodes, the same thing works through others: a node keeps a message for someone
it can't reach, and passes it on when it meets a node that can take it further.

When you're done, stop both nodes and delete the `aegis-try` folder.

## 5. Join two computers

Both computers need the program from step 2 and must be on the same network. Do this on
**each** of them, in the `aegismanet` folder:

```sh
target/release/am-node init "Kitchen laptop"   # use a different name on each computer
target/release/am-node token                   # note the password
target/release/am-node                         # leave this running
```

1. Open <http://127.0.0.1:8470/> on that computer and sign in as `admin`.
2. Open **Node setup**, then **Drivers**. All drivers are off at first.
3. Tick **Enabled** for `lan` and press **Apply and Save**. The state changes to
   `running`, and the detail ends in `discovering`.

When both computers are done, each lists the other under **Network**, **Nodes in
contact**, within about 10 seconds. Send messages as in step 4.

**On Wi-Fi,** open the configuration file, change `kind = "ethernet"` to `kind = "wifi"`,
and set `enabled = true` for `lan`. A running node picks up the change by itself.

`init` prints where the configuration file is. By default it is `am-node.toml` in:

| System | Folder |
| --- | --- |
| Linux | `~/.local/state/aegismanet` |
| macOS | `~/Library/Application Support/AegisMANET` |
| Windows | `%LOCALAPPDATA%\AegisMANET` |

**Apply and Save** rewrites this file without its comments. The commented original is
[am-node.example.toml](../crates/am-host/am-node.example.toml).

The web page has no encryption (TLS) yet, so leave it on `127.0.0.1`. To run a node in the
background or build an installer, see the
[packaging notes](../crates/am-node/packaging/README.md).

### If the computers don't see each other

- **The detail says "waiting: no Ethernet interface with an address".** The node found no
  wired network card. Use `wifi`, or name the card yourself, which virtual machines often
  need: `config = { port = 4717, interface = "eth0" }`. The command
  `am-node interfaces` lists the names.
- **A firewall blocks UDP port 4717.** On Ubuntu with ufw: `sudo ufw allow 4717/udp`. On
  macOS and Windows, allow the connection when the system asks.
- **The network keeps its devices apart.** Hotel, office and guest Wi-Fi often do. Try a
  home router or a phone hotspot.
- **They are on different networks,** or connected by a VPN. Discovery doesn't cross
  routers. Under **Node setup**, **Drivers**, add the other computer by IP address under
  **Peers by address**.

For more detail in the log, start the node with `RUST_LOG=debug`.

## 6. Add a radio

> **To be written.** This guide doesn't yet name a radio that is known to work, or give a
> tested setup or range. Don't read the driver names in the program as a list of tested
> hardware.
>
> <!-- TODO(maintainers): radio model, how it connects, driver configuration, frequency
> and mode, the distance reached and the date. -->

Drivers for attached radios exist and are off by default. Before you connect a
transmitter, read [Radio licensing](design/radio-licensing.md). You are responsible for
operating legally where you are.

## Tell us how it went

First-time reports are among the most useful things you can contribute, above all when a
step failed. [Open an issue](https://github.com/AegisMANET/aegismanet/issues/new) with:

- your operating system and computer;
- the step you reached;
- what you expected and what happened, with the last lines of the log.

Remove passwords from anything you paste. Report security problems privately, as described
in [SECURITY.md](../SECURITY.md).

Next: [Architecture](architecture.md) and [Contributing](../CONTRIBUTING.md).
