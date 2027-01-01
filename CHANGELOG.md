# Changelog

## Not released yet

- **The node starts with the computer on Windows and Linux,** before anyone logs in, as a
  system service with an account of its own. On Windows this needs version 2004 or later.
- **Setting up a node takes one page.** Open AegisMANET from the menu, and fill in your
  name, a password and the node's name. There is no token to copy. The page then shows what
  to type into a mail program, and **My identity** shows it again later.
- The packages for Windows and Linux now also install `am-pass`, which prints boarding
  passes.
- **Updating on Linux:** the node you ran as a user moves into the service by itself, if
  only one user of the computer had one. Its data is then in `/var/lib/aegismanet`. An
  absolute path to a file in your home folder, such as a Direwolf configuration, may no
  longer be readable for it.
- **Updating on Windows:** the service starts with a new node. To keep your old one, see the
  [packaging notes](crates/am-node/packaging/README.md#installer-packages).

## 0.3.0

Mail now works much like ordinary email: Reply all, several recipients, and mail that waits
for someone whose node is off. Nodes with internet find each other without any setup.

Nodes with 0.2.0 and 0.3.0 work together, but several changes need 0.3.0 on both sides, so
update all your nodes. 0.1.x nodes still don't work with either.

### Before you update

- **Nodes that you already have keep their drivers as they were.** To get the new
  automatic behaviour, change the settings file (`am-node init` prints its path):
  - Local network: set `kind = "lan-udp"` and `enabled = "auto"` for `lan`, and remove
    `interface` from its settings if it is there.
  - Internet: if there is no `backbone` driver, add one:

    ```toml
    [[drivers]]
    name = "backbone"
    kind = "backbone"
    enabled = "auto"
    ```

- **If you already use `backbone`,** two things start by themselves when others can reach
  your node from outside. It holds mail for other nodes, and, if it has a public IPv4
  address, it is listed on the public BitTorrent lookup network (the DHT), where anyone can
  see that address. To stop them, set `hold_mail = false` and `dht_announce = false` for
  `backbone`.
- **If you use `wifi-adhoc`,** update all nodes that use it together, and allow UDP port
  4718 in the firewall. It no longer shares port 4717 with `lan`.
- **Subjects that start with a message kind** now set it. Mail from a mail client with the
  subject `[sos] ...` sends a real emergency message.

### Mail

- **Mail waits for a node that is off.** A node that others can reach from outside holds
  mail for nodes that are switched off or behind a home router. Each node picks up to three
  such nodes and collects its mail there when it connects. This also carries messages
  between two nodes behind home routers that can't connect to each other. At least one node
  in the mesh must be reachable from outside.
- **Reply all works:** mail to several recipients shows everyone in To and Cc. A node with
  0.2.0 shows these lists as part of the subject.
- Mail to several recipients goes to all of them, or to nobody if one is refused. Before,
  the rest could be dropped while the mail client said it was sent.
- **Message kinds from a mail client:** start the subject with one, such as
  `[status] Water at noon`. The mail client also shows them on received messages.
- The [quick start](docs/quick-start.md#use-a-mail-client) explains how to set up a mail
  client, and the addresses for people, nodes, channels, roles and nodes nearby.

### Joining the mesh

- **Mail reaches nodes without internet.** A node that has no internet, or has `backbone`
  off, gets mail from far away through a neighbour on its local network or radio that has
  internet. Nothing needs to be set up. The sender, the neighbour and the node that holds
  the mail need this version.

## 0.3.0

Mail now works much like ordinary email: Reply all, several recipients, and mail that waits
for someone whose node is off. Nodes with internet find each other without any setup.

Nodes with 0.2.0 and 0.3.0 work together, but several changes need 0.3.0 on both sides, so
update all your nodes. 0.1.x nodes still don't work with either.

### Before you update

- **Nodes that you already have keep their drivers as they were.** To get the new
  automatic behaviour, change the settings file (`am-node init` prints its path):
  - Local network: set `kind = "lan-udp"` and `enabled = "auto"` for `lan`, and remove
    `interface` from its settings if it is there.
  - Internet: if there is no `backbone` driver, add one:

    ```toml
    [[drivers]]
    name = "backbone"
    kind = "backbone"
    enabled = "auto"
    ```

- **If you already use `backbone`,** two things start by themselves when others can reach
  your node from outside. It holds mail for other nodes, and, if it has a public IPv4
  address, it is listed on the public BitTorrent lookup network (the DHT), where anyone can
  see that address. To stop them, set `hold_mail = false` and `dht_announce = false` for
  `backbone`.
- **If you use `wifi-adhoc`,** update all nodes that use it together, and allow UDP port
  4718 in the firewall. It no longer shares port 4717 with `lan`.
- **Subjects that start with a message kind** now set it. Mail from a mail client with the
  subject `[sos] ...` sends a real emergency message.

### Mail

- **Mail waits for a node that is off.** A node that others can reach from outside holds
  mail for nodes that are switched off or behind a home router. Each node picks up to three
  such nodes and collects its mail there when it connects. This also carries messages
  between two nodes behind home routers that can't connect to each other. At least one node
  in the mesh must be reachable from outside.
- **Reply all works:** mail to several recipients shows everyone in To and Cc. A node with
  0.2.0 shows these lists as part of the subject.
- Mail to several recipients goes to all of them, or to nobody if one is refused. Before,
  the rest could be dropped while the mail client said it was sent.
- **Message kinds from a mail client:** start the subject with one, such as
  `[status] Water at noon`. The mail client also shows them on received messages.
- The [quick start](docs/quick-start.md#use-a-mail-client) explains how to set up a mail
  client, and the addresses for people, nodes, channels, roles and nodes nearby.

### Joining the mesh

- **A node with internet joins the mesh by itself.** A new node has the driver `backbone`
  set to **Auto**. It finds other nodes on the DHT and connects to them. The node need not
  be a gateway. It asks the home router to open UDP port 7400; `port_mapping = false` for
  `backbone` stops that. For nodes to find each other this way, at least one node with
  0.3.0 must be reachable at a public IPv4 address, or you list a peer in the settings.
- **Messages go straight to nodes far away.** When a message waits for a node that is not
  near, this node finds that node's current address and connects to it, if both have
  internet.
- Two nodes connected over the internet that are not both gateways now deliver messages
  addressed to each other over that connection.
- A node that moves to another network updates its address on the DHT within about a minute
  or two, not after half an hour.
- A node can have 512 connections at a time. Before, it was 64.

### Drivers

- **Drivers can choose for themselves.** Each driver on the Drivers page is now set to
  **Auto**, **On** or **Off**. In a new node all are on Auto: the local network, Bluetooth
  and the internet run by themselves, and a radio with a TNC stays off until you switch it
  on. Your own choice always wins.
- **The local network driver uses every network.** `lan-udp` with no interface named finds
  other nodes on wired, Wi-Fi and other interfaces at the same time, and follows them as
  they come and go. Before, a new node used one wired interface.
- **Ad-hoc Wi-Fi leaves your other networks alone.** If you switch the `wifi-adhoc` driver
  on, it waits until a Wi-Fi interface has been off every network for a minute, and gives
  way when the interface joins another network. Before, it took the interface at once.
- On Linux, the Bluetooth driver finds an adapter that is plugged in or switched on later.

### Fixed

- **Local network links that work one way only:** if a firewall lets a node hear another
  but not answer it, the two now use another link, or IPv4 instead of IPv6. Before, they
  kept going back to the broken link and messages waited. The log names a neighbour that
  does not hear this node. Both nodes need 0.3.0.
- A message that gets no answer on a local network or internet link no longer holds up the
  others to that node for up to 10 minutes.
- Security: `zbus` is updated for RUSTSEC-2026-0740 and RUSTSEC-2026-0752. They concern
  Bluetooth on Linux.

### Good to know

- Messages are signed but not encrypted. Every node that carries or holds one can read it.
- Joining over the internet and holding mail were tested on one Linux computer, with
  simulated networks and home routers. They were not yet tested with real routers, the
  public DHT, IPv6 between places, macOS or Windows. Ad-hoc Wi-Fi was not tested on real
  Wi-Fi hardware.

## 0.2.0

> **Breaking change: 0.2.0 does not work with 0.1.x.** Update all your nodes together. A
> mesh with both versions looks connected, but messages from 0.1.x nodes can get stuck,
> and mail to people fails.

### Before you update

- **Update every node**, gateways and Docker containers included. The Docker tag `latest`
  moves to 0.2.0.
- **Change the routing setting.** Settings files made by 0.1.x contain the old routing
  rule, and updating keeps it. In the node's settings file, under
  `[components.forwarder.config]`, replace `policy = "epidemic"` with
  `policy = "spray-and-wait"`. Small meshes can keep `epidemic`.
- **Your data stays.** The node keeps its identity, people, settings and messages. A
  message that a 0.1.x node sent to a 0.2.0 node may stay `queued` in the sent list even
  though it arrived.

### New

- **Mail to a person** at `name-123456@user.aegis.mesh`, from the web page or a mail
  client. The person has to be listed in the directory.
- **Mail follows people who move.** When someone signs in at another node, mail waiting at
  the old one is sent on.
- **Messages say who wrote them**, if that person is listed in the directory.
- **Delivery receipts.** The destination confirms a message, even over several hops, and
  the nodes on the way drop their copies.

### Better delivery

- A message to one node or person starts with eight copies, and gets new ones after 2, 4,
  8 hours and so on until it is confirmed, instead of being copied to everyone.
- Messages wait longer: a week for chat and responder messages to one node or person, and
  for every SOS. Messages to channels keep their shorter times.
- A node on a computer carries up to 8192 messages, not 1024.
- On a shared radio channel, one transmission serves up to four neighbours.
- Mail between regions reaches a gateway more reliably.

### Fixed

- Mail from a mail client to one node or person never crossed amateur radio links.
- Mail that is not in UTF-8 lost its accented letters.
- Security: `zbus` is updated for RUSTSEC-2026-0724.

### Good to know

- Messages are signed but not encrypted. Every node that carries one can read it.
- Anyone who receives the notice of a sign-in can read the person's identity number and
  the node, also for people who are not listed.
- The changes to routing were tested in simulations and between test nodes, not measured
  on air.

## 0.1.1

First public release. See the
[release notes](https://github.com/AegisMANET/aegismanet/releases/tag/v0.1.1).
