# Changelog

## Not released yet

- **A node with internet joins the mesh by itself.** A new node has the driver `backbone`
  set to **Auto**. It finds other nodes on the public BitTorrent lookup network (the DHT)
  and connects to them. There is nothing to set up, and the node need not be a gateway.
- **Messages go straight to nodes far away.** When a message waits for a node that is not
  near, this node finds that node's current address and connects to it, if both have
  internet.
- **Mail waits for a node that is off.** A node that others can reach from outside holds
  mail for nodes that are switched off, or that are behind a home router. Each node picks up
  to three such nodes and collects its mail there when it connects. This happens by itself,
  and it also carries messages between two nodes behind home routers that can't connect to
  each other. At least one node in the mesh must be reachable from outside. To hold no
  mail for others, set `hold_mail = false` for `backbone`. Update all your nodes to get this.
- A node can have 512 connections at a time. Before, it was 64.
- **Nodes that others can reach are listed.** A node with a public IPv4 address that others
  can reach announces itself on the DHT, so anyone can see that address. A node behind a
  home router is not listed. To turn this off, set `dht_announce = false` for `backbone`.
  Before, it was off unless you turned it on.
- A node that moves to another network updates its address on the DHT within about a minute
  or two, not after half an hour.
- **Drivers can choose for themselves.** Each driver on the Drivers page is now set to
  **Auto**, **On** or **Off**. In a new node all are on Auto: the local network and
  Bluetooth run by themselves, and a radio with a TNC stays off until you switch it on.
  Your own choice always wins. A node that you already have keeps its settings, so choose
  Auto there yourself.
- **The local network driver uses every network.** `lan-udp` with no interface named finds
  other nodes on wired, Wi-Fi and other interfaces at the same time, and follows them as
  they come and go. In a new node, `lan` works this way. Before, it used one wired
  interface. To change a node that you already have, set `kind = "lan-udp"` and
  `enabled = "auto"` for `lan`.
- **Ad-hoc Wi-Fi leaves your other networks alone.** If you switch the `wifi-adhoc` driver
  on, it waits until a Wi-Fi interface has been off every network for a minute, and gives
  way when the interface joins another network. Before, it took the interface at once. To
  use ad-hoc Wi-Fi now, disconnect that interface from its network. The driver also has
  its own UDP port, 4718, so that it and `lan` no longer get each other's messages: update
  all nodes that use it, and allow that port in a firewall.
- On Linux, the Bluetooth driver finds an adapter that is plugged in or switched on later.
- **Message kinds from a mail client:** start the subject with one, such as
  `[status] Water at noon`. The mail client also shows them on received messages.
- Mail to several recipients goes to all of them, or to nobody if one is refused. Before,
  the rest could be dropped while the mail client said it was sent.
- **Reply all works:** mail to several recipients shows everyone in To and Cc.
- **Local network links that work one way only:** if a firewall lets a node hear another
  but not answer it, the two now use another link, or IPv4 instead of IPv6. Before, they
  kept going back to the broken link and messages waited. The log names a neighbour that
  does not hear this node. Update both nodes to get this.
- A message that gets no answer on a local network or internet link no longer holds up the
  others to that node for up to 10 minutes.
- Two nodes connected over the internet that are not both gateways now deliver messages
  addressed to each other over that connection.
- The [quick start](docs/quick-start.md#use-a-mail-client) explains how to set up a mail
  client, and the addresses for people, nodes, channels, roles and nodes nearby.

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
