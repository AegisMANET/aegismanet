# Quick start

Install AegisMANET, run two nodes on one computer, and watch a message wait for a node
that is switched off. You need no radio, no license, no account and no development tools.

After that, you can [join two computers](#4-join-two-computers) on your own network.

> **Before you start.** This is early research software.
>
> - Don't rely on it for anyone's safety, and don't send test messages as `SOS`.
> - **Messages are signed, but not encrypted.** Any node that carries a message can
>   read it, so don't send anything private.

## 1. Install

Download the file for your computer from the
[latest release](https://github.com/AegisMANET/aegismanet/releases/latest), or use Docker.

| Computer | Use |
| --- | --- |
| Mac, Apple silicon or Intel | the file ending in `-macos-universal.pkg` |
| Windows 10 (version 2004 or later) or 11, Intel or AMD | the file ending in `-windows-x64.msix` |
| Windows on Arm | the file ending in `-windows-arm64.msix` |
| Debian 12 or later, Ubuntu 24.04 or later, Intel or AMD | the file ending in `_amd64.deb` |
| Raspberry Pi 3, 4 or 5 with 64-bit Raspberry Pi OS (Bookworm or later), and other 64-bit Arm computers | the file ending in `_arm64.deb` |
| Raspberry Pi 2 or later, or Zero 2 W, with 32-bit Raspberry Pi OS (Bookworm or later) | the file ending in `_armhf.deb` |
| Anything that runs Docker, Intel, AMD or 64-bit Arm | the image `aegismanet/am-node:latest` |

For another system, or to change the code, [build it from source](building.md).

### Mac

Double-click the file and follow the steps. macOS asks for your password, because the node
runs as a service: it starts with the Mac, before anyone logs in. At the end your browser
opens the page to [set up the node](#set-up-the-node). You can also open it later with
**AegisMANET** in **Applications**.

Allow the local network and Bluetooth if macOS asks. Nodes nearby find each other on the
local network, and Bluetooth is for phone apps. It works only while someone is logged in to
the Mac.

With FileVault on, a Mac that restarts can't read its disk until someone enters their
password, so the node starts only then. Turn FileVault off on a Mac that must come back by
itself, such as a relay.

### Windows

Double-click the file and choose **Install**. Windows asks for an administrator, because the
node runs as a service: it starts with the computer, before anyone logs in. Then open
**AegisMANET** from the Start menu to [set up the node](#set-up-the-node).

### Debian, Ubuntu and Raspberry Pi OS

In the folder with the download, using the name of your file:

```sh
sudo apt install ./am-node_*_amd64.deb
```

The node starts at once, and from then on with the computer, before anyone logs in. Then
open **AegisMANET** from the applications menu to [set up the node](#set-up-the-node). On a
computer without a screen, `sudo am-node open` shows the address to open, and how to reach
it over SSH.

### Set up the node

On Windows and Linux, a page opens in your browser the first time, after the computer has
asked for an administrator's password. Fill in your name, a password and a name for the
node, and press **Set up**. That is all: you are signed in, and the page shows:

- **your address**, which you give to other people;
- **your recovery code**: write it down, because it is shown only once;
- **what to type into your mail program** to use the node like a mailbox. See
  [Use a mail client](#use-a-mail-client).

On a Mac, the installer has already asked for the node's name, and you sign in as `admin`.

Later, open **AegisMANET** from the menu again, or <http://127.0.0.1:8470/> in the browser.
If you forget your password, `sudo am-node token` shows how to sign in as `admin`, the
node's own administrator. On Windows, run `am-node token` in a terminal opened with **Run as
administrator**.

The installers for Windows and Linux also add the command `am-pass`, which prints
[boarding passes](#boarding-passes).

### Check the installation

Open a new terminal window:

```sh
am-node --version
```

To check a download first, compare its SHA-256 checksum with the one in the `SHA256SUMS`
file of the release.

## 2. Run two nodes on one computer

This is a test with two extra nodes, called Alice and Bob. They are separate from the node
that the Mac installer starts, and from any node you set up later.

With Docker, go to [the Docker version](#with-docker) of this step.

### With the installed program

Make a folder called `aegis-try`, and open a terminal in it:

```sh
mkdir aegis-try
cd aegis-try
```

Save this file there as `alice.toml`:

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
am-node -c alice.toml token
am-node -c bob.toml token
```

Now start the nodes, each in its own terminal window, in the `aegis-try` folder:

```sh
am-node -c alice.toml
```

```sh
am-node -c bob.toml
```

Within a few seconds, each one logs `contact open`. Go on with
[the two pages](#open-the-two-pages).

### With Docker

You need Docker Compose 2.23.1 or later, which `docker compose version` shows. Make a folder
called `aegis-try`, and save this file there as `compose.yaml`:

```yaml
services:
  alice:
    image: aegismanet/am-node:latest
    ports: ["127.0.0.1:8471:8470"]
    volumes: ["alice:/var/lib/aegismanet"]
    configs:
      - source: alice
        target: /var/lib/aegismanet/am-node.toml
  bob:
    image: aegismanet/am-node:latest
    ports: ["127.0.0.1:8472:8470"]
    volumes: ["bob:/var/lib/aegismanet"]
    configs:
      - source: bob
        target: /var/lib/aegismanet/am-node.toml

volumes:
  alice:
  bob:

configs:
  alice:
    content: |
      [node]
      name = "Alice"
      [api]
      listen = "0.0.0.0:8470"
      allow_remote = true
      [mail]
      enabled = false
      [components.forwarder]
      kind = "dtn"
      [[drivers]]
      name = "lan"
      kind = "lan-udp"
      enabled = true
  bob:
    content: |
      [node]
      name = "Bob"
      [api]
      listen = "0.0.0.0:8470"
      allow_remote = true
      [mail]
      enabled = false
      [components.forwarder]
      kind = "dtn"
      [[drivers]]
      name = "lan"
      kind = "lan-udp"
      enabled = true
```

The pages of both nodes can be opened only from your own computer.

In that folder, start the nodes and get the sign-in details of each. They differ, so keep
both passwords:

```sh
docker compose up -d
docker compose exec alice am-node token
docker compose exec bob am-node token
```

Within about 10 seconds, `docker compose logs` shows `contact open` for each node.

### Open the two pages

Open Alice's page at <http://127.0.0.1:8471/> and Bob's at <http://127.0.0.1:8472/>. Use
two different browsers, or a private window for one of them. Sign in to each with the
name `admin` and that node's password.

On Alice's page, open **Network**. Under **Nodes in contact** you see Bob, with the state
`open`.

## 3. Send messages

1. On **Bob's** page, open **Network** and copy the **Node id** (32 characters).
2. On **Alice's** page, open **Messages**. Leave "To" at **a node**, paste Bob's node id,
   leave the class at **Chat**, write a message and press **Send**.
3. Alice's **Sent** list shows the message as `delivered`. Bob's **Inbox** shows it as
   `received`.

Now the part that ordinary chat programs don't do:

4. Stop Bob: press Ctrl+C in Bob's terminal. With Docker, run `docker compose stop bob`.
5. Send Bob another message from Alice's page. It shows as `queued`: Alice is holding it.
6. Start Bob again with the same command as before. With Docker, run
   `docker compose start bob`.
7. Within a few seconds, the message arrives in Bob's Inbox, and Alice's list changes to
   `delivered`.

A chat message to one node waits for up to a week, then it expires.

With more nodes, the same thing works through others: a node keeps a message for someone
it can't reach, and passes it on when it meets a node that can take it further.

When you're done, stop both nodes and delete the `aegis-try` folder. With Docker, run
`docker compose down -v` in the folder first: it removes the two nodes and their data.

## 4. Join two computers

Both computers must be on the same network and need the installed program from step 1.
Docker isn't suited to this step: a container normally can't discover other computers on
your network.

First start a node on **each** computer:

The installer has started it already. [Set it up](#set-up-the-node) if you haven't yet, with
a different name on each computer.
`sudo journalctl -u am-node` shows the log on Linux. On a Mac it is
`/Library/Logs/AegisMANET/am-node.log`, and on Windows `am-node.log` in the folder below.

Then, on each computer:

1. Open <http://127.0.0.1:8470/> on that computer and sign in.
2. Open **Network**. Under **Nodes in contact**, each computer lists the other within about
   10 seconds. Send messages as in step 3.

There is nothing to switch on. Under **Communications**, **Drivers**, the driver `lan` is
set to **Auto**: it runs, and looks for nodes on every network the computer is on, wired or
Wi-Fi. Its detail names them and ends in `discovering`. To keep a node off the local
network, choose **Off** and press **Apply and Save**.

If you set up this node with version 0.2.0 or earlier, `lan` keeps its old settings. Open
the configuration file, and set `kind = "lan-udp"` and `enabled = "auto"` for `lan`. A
running node picks up the change by itself.

**Nodes elsewhere.** On a computer with internet, the driver `backbone` is on **Auto** too.
It finds other nodes and connects to them, and sends a message straight to a node far away
when both are online. For this it uses the public BitTorrent lookup network (the DHT), where
it stores this node's current address under the node's key. A computer with a public IPv4
address that others can reach is also listed there for everyone. To stop that, set
`dht_announce = false` for `backbone` in the configuration file. To stay off the internet,
choose **Off** for `backbone`.

If the other node is off, or both nodes are behind home routers and can't connect to each
other, the message waits at a node that others can reach from outside. Each node picks up to
three of these by itself and collects its mail there. A node that others can reach holds
mail for other nodes in the same way, and keeps the list of everyone who chose to be listed,
so that any node can look people up. To stop both, set `hold_mail = false` for `backbone`.

**If a node finds nobody.** A new node asks the DHT, and the neighbours that it reaches on
its local network or by radio. If that doesn't work, for example because the
network blocks the DHT, use an invitation. On a node that is already in the mesh, open
**Gateways**, press **Show invitation**, and send the text or show the QR code. On the new
node, paste the text under **Invitations** on the same page and press **Join**. On a computer
without a browser, use `am-node invite` and `am-node join <text or file>`. An invitation
names the addresses of a few nodes, so give it only to people who should join.

**Nodes with a radio.** A node with a long-range radio and internet can pass messages
between its area and the rest of the mesh, as an internet gateway. It starts by itself once
it knows where it is: open **Gateways**, enter latitude and longitude or a Maidenhead locator
under **This node's place**, and press **Save place**, then **Save to file** to
keep it after a restart. Everyone in the mesh can then see the place, to about 17 km, next to the
node's internet addresses. To never be a gateway, set `gateway = false` under
`[components.forwarder.config]`.

A node without internet, or with `backbone` off, gets mail from far away too, if a node on
its local network or in direct radio range has internet. That node collects the mail and
passes it on.

The driver also asks your home router to open UDP port 7400, so that other nodes can
connect to this one. `port_mapping = false` stops that.

The configuration file is `am-node.toml` in this folder. Only an administrator
can open it.

| System | Folder |
| --- | --- |
| Linux | `/var/lib/aegismanet` |
| Mac | `/Library/Application Support/AegisMANET/node` |
| Windows | `C:\ProgramData\AegisMANET` |

**Apply and Save** rewrites this file without its comments. The commented original is
[am-node.example.toml](../crates/am-host/am-node.example.toml).

The web page has no encryption (TLS), so leave it on `127.0.0.1`.

### If the computers don't see each other

- **The detail of `lan` says "waiting: no network interface has an address".** The computer
  isn't connected to a network. The node goes on by itself once it is.
- **A firewall blocks UDP port 4717.** Nodes use both IPv4 and IPv6, so open the port for
  both. On Ubuntu with ufw, `sudo ufw allow 4717/udp` does that. To allow only your own
  network, add two rules, with your network's addresses in the first:

  ```sh
  sudo ufw allow from 192.168.1.0/24 to any port 4717 proto udp
  sudo ufw allow from fe80::/10 to any port 4717 proto udp
  ```

  On a Mac, allow the connection when the system asks. On Windows, the package opens the port
  on private networks only, so set your network to **Private**.
- **The network keeps its devices apart.** Hotel, office and guest Wi-Fi often do. Try a
  home router or a phone hotspot.
- **They are on different networks,** or connected by a VPN. Discovery doesn't cross
  routers. Under **Communications**, **Drivers**, add the other computer by IP address under
  **Peers by address**.

For more detail in the log, set the environment variable `RUST_LOG` to `debug` for the
node. On Linux, run `sudo systemctl edit am-node`, add the two lines `[Service]` and
`Environment=RUST_LOG=debug`, and then run `sudo systemctl restart am-node`.

### Use a mail client

A mail client on the same computer can send and read messages too. Add an account with these
settings. **My identity** shows them with your own address filled in, and the steps for
each program:

| Setting | Value |
| --- | --- |
| Email address | yours, such as `ana-123456@user.aegis.mesh` |
| User name | the same address, or `admin` for the node's administrator |
| Password | The one for the web page |
| Incoming mail | IMAP, server `127.0.0.1`, port 1143 |
| Outgoing mail | SMTP, server `127.0.0.1`, port 2525, with the same user name and password |
| Connection security | None, for both |
| Authentication | Normal password |

- **Thunderbird** warns that the servers don't use encryption. That is fine here, because the
  mail never leaves the computer on its way to the node.
- **Outlook:** use classic Outlook. The new Outlook for Windows fetches mail through
  Microsoft's servers, so it can't reach a mail server on your own computer.

Thunderbird 140 was tested. Apple Mail and Outlook were not tested yet.

Formatted mail (HTML), pictures and attachments are refused, also a picture in your
signature. Set the mail client to write plain text:

- **Thunderbird** needs no change: it sends plain text unless you format something.
- **Apple Mail:** **Settings**, **Composing**, **Message format**: **Plain Text**.
- **Classic Outlook:** **File**, **Options**, **Mail**, **Compose messages in this format**:
  **Plain Text**.

**Inbox** and **Sent** show the node's messages. Deleting one there hides it in your mail
client and moves a copy to **Trash**; the message itself stays on the node and on the web page
until it expires. **Drafts**, **Archive** and folders that you make are kept on this node only.

The address says who gets the message:

| To | Address |
| --- | --- |
| A person listed in the directory | `ana-123456@user.aegis.mesh` |
| A node | its node id, `@aegis.mesh` |
| A node's administrator | `admin@`, its node id, `.aegis.mesh` |
| A channel | `village@channel.aegis.mesh` |
| A role | `medical@role.aegis.mesh` |
| A role, about one area | `medical+8539540bfffffff@role.aegis.mesh`, with the area's [H3 cell](https://h3geo.org/) |
| Nodes nearby | `2@hops.aegis.mesh`, for up to 2 hops away |

Mail to a channel or a role goes to every node, where everyone can read it. The role and
the area mark who it concerns, and people can set alerts for them.

To choose the kind of message, start the subject with it in brackets, such as
`[status] Water at noon`. Without a tag it is a chat message. The kinds are `sos`,
`triage`, `reunification`, `status`, `chat` and `experiment`, and for people with a
responder credential also `bulletin`, `responder-ops` and `sos-ack`. **`[sos]` sends a real
emergency message.**

Mail can have up to 16 recipients. If it can't be sent to one of them, it goes to nobody,
and the mail client shows why. Each recipient gets a separate message, which takes its own
time on a radio link.

Everyone sees who is in To and Cc, so **Reply all** works. People in Bcc stay hidden from
the others. The list counts towards the size limit of the message, and is left out if the
mail would become too long with it. Like the text, it can be read by every node that
carries the mail.

A chat message holds 1024 bytes. Mail clients put the mail you answer below your text, so
after a few answers it can get too long: then remove the older text.

### Boarding passes

A boarding pass is a printed page that, with a short password, signs a person in at any
node, for people without a phone. `am-pass` makes one from a person's archive, the `.aegis`
file that **My identity** lets them download:

```sh
am-pass print ana.garcia-123456.aegis
```

`am-pass --help` lists the rest: showing, revoking and checking passes.

## 5. Add a radio

[Tested radios and TNCs](radios/index.md) lists the hardware that has been used on the air,
with the settings for each and what is still untested. Don't read the driver names in the
program as a list of tested hardware.

Drivers for attached radios exist and are off by default. Before you connect a
transmitter, read [Radio licensing](design/radio-licensing.md). You are responsible for
operating legally where you are.

### Let the node start the TNC program

A radio on a sound card needs a program that turns messages into sound and back, called a
software TNC. On **Communications**, **Drivers**, each radio has a **TNC type**:

| Type | What it is |
| --- | --- |
| Manual | A program you start yourself, or a TNC on the network. You give its address |
| Direwolf | The node starts [Direwolf](https://github.com/wb2osz/direwolf), which you install first |
| Graywolf | The node starts [Graywolf](https://github.com/chrissnell/graywolf), which you install first and set up on its own page |
| Hardware TNC | A TNC box, or one built into the radio, on a serial or USB port |

For Direwolf, choose the sound card and the push-to-talk line. The node makes a settings
file for it in its data folder when it first starts it, and changes only the marked lines in
it after that. If you edit those lines too, the node leaves the whole file alone. The
**Startup command** can name a file of your own instead. Any administrator of the node can
change that command, and it runs with the node's rights.

Except on Windows, the node reaches Direwolf in a way that other computers cannot. A
Direwolf that you start yourself, or any on Windows, accepts connections from the whole
network on its KISS port: block that port in the computer's firewall.

When **Apply** or **Apply and Save** would take a radio from silent to transmitting, the page
asks first. Check the radio's settings and antenna, then press **READY**, or **CANCEL** to go
back without changing anything.

What the program prints is in the **Event log**, kept in memory only. That includes the
packets it hears from other stations.

### Set the receive volume

A radio connected through a sound interface needs its volume set by hand each time it is
turned on. On **Communications**, **Drivers**, choose the radio's **Sound card** and press
**Apply**. Then turn the radio's volume until the marker under **Receive volume** is in the
green range. With the squelch open, the hiss of an empty channel is enough to set it by. The
numbers are those of Direwolf's `audio level`, and 30 to 70 is the range to aim for. The node
only measures the volume: it does not keep or send the sound. For a hardware TNC there is no
sound card to choose, because it hears the radio itself.

**Input gain** is the computer's own setting for that input, and the modem program hears
the change too. **Adjust the gain automatically** changes it a little at a time, every few
seconds, while something is heard. It makes up for a volume knob that is somewhat off, not
for a radio that overloads the input at the lowest gain.

- **Mac:** the installed node can't show the volume, because macOS keeps sound inputs from
  programs that run before anyone logs in. Use the numbers that Direwolf prints.
- **Windows:** the volume is shown, but the gain can only be set in the Windows sound
  settings.
- **Linux:** needs the package `alsa-utils`. A sound card opened in the usual way serves one
  program at a time, so have Direwolf share its input. The settings file that the node
  makes does this. In a `direwolf.conf` of your own, with your card's name from
  `arecord -l` in place of `Device`:

  ```
  ADEVICE dsnoop:CARD=Device,DEV=0 plughw:CARD=Device,DEV=0
  ARATE 48000
  ```

  Run Direwolf and the node as the same user: let the node start it, or run it as the user
  `aegismanet`. This has not been tried with a radio on Linux
  yet.

## Run a relay on a server

The Docker image is also meant for a relay on the internet, which connects groups of nodes
that are far apart. See the
[Compose file](../crates/am-node/packaging/docker/compose.yaml) and the
[packaging notes](../crates/am-node/packaging/README.md).

## Remove it

- **Mac:** run this in Terminal. Your data stays in the folder listed in step 4. Add
  `--purge` to delete it too.

  ```sh
  sudo /Applications/AegisMANET.app/Contents/Resources/uninstall.sh
  ```

- **Windows:** uninstall **AegisMANET Node** in **Settings**, **Apps**. Your data stays in
  the folder listed in step 4.
- **Debian, Ubuntu and Raspberry Pi OS:** `sudo apt remove am-node`. Your data stays in the
  folder listed in step 4. `sudo apt purge am-node` deletes it too.

## What has been checked

| Part | State |
| --- | --- |
| Steps 2 and 3 with the installed program | Run on Ubuntu 24.04 (Intel/AMD) with a `.deb` built from this repository, sending through the REST API |
| Steps 2 and 3 with Docker | Run on the same computer, with a locally made image that holds the same program, sending through the REST API |
| Step 4 | Run between two virtual computers on Linux with a program built from source, over IPv4 only. Not yet run for this guide on two real computers, over Wi-Fi or over IPv6 |
| Installing on a Mac or on Windows | Written from the installers' own scripts. Not yet tried for this guide |
| A radio (step 5) | Short messages between two Macs on 2 m, with Direwolf and a Digirig Mobile at each. Range not tested yet. See [what has been tested](radios/index.md#what-has-been-tested) |

If you try something that this table doesn't list, please
[tell us how it went](#tell-us-how-it-went).

## Tell us how it went

First-time reports are among the most useful things you can contribute, above all when a
step failed. [Open an issue](https://github.com/AegisMANET/aegismanet/issues/new) with:

- your operating system and computer, and the file you installed;
- the step you reached;
- what you expected and what happened, with the last lines of the log.

Remove passwords from anything you paste. Report security problems privately, as described
in [SECURITY.md](../SECURITY.md).

Next: [Architecture](architecture.md), [Building from source](building.md) and
[Contributing](../CONTRIBUTING.md).
