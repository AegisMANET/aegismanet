# Changelog

## 1.0.0

Mail now works much like ordinary email: Reply all, several recipients, and mail that waits
for someone whose node is off. Nodes with internet find each other without any setup.

Nodes with 0.2.0 and this version work together, but several changes need this version on
both sides, so update all your nodes. 0.1.x nodes still don't work with either.

### All 1.x versions work together

**All 1.x versions of AegisMANET work together.** A node with any 1.x version can find
and connect to a node with any other, exchange messages with it, and carry its messages
to others. You can update your nodes one at a time, in any order.

Something new in a later version works between nodes that have that version. Older
nodes in between carry it unchanged.

If a security problem ever forces us to break this, the release notes will say so at the
top.

Versions before 1.0.0 are not included.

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
- **Updating on Linux:** the node you ran as a user moves into the service by itself, if
  only one user of the computer had one. Its data is then in `/var/lib/aegismanet`. An
  absolute path to a file in your home folder, such as a Direwolf configuration, may no
  longer be readable for it.
- **Updating on a Mac:** the node that the old installer set up moves into the service. The
  installed node can't start Direwolf or show a radio's receive volume any more: start
  Direwolf yourself.
- **Updating on Windows:** the service starts with a new node. To keep your old one, see the
  [packaging notes](crates/am-node/packaging/README.md#installer-packages).
- **Subjects that start with a message kind** now set it. Mail from a mail client with the
  subject `[sos] ...` sends a real emergency message.
- **Finding people needs this version everywhere.** Nodes with 0.2.0 and this version don't
  pass the list of people to each other. Someone who was listed before the update is found
  by others once they sign in again.

### Installing

- **The node starts with the computer on all systems,** before anyone logs in, as a system
  service with an account of its own. On Windows this needs version 2004 or later. On a
  Mac, Bluetooth starts when someone logs in.
- **Setting up a node takes one page.** Open AegisMANET from the menu, and fill in your
  name, a password and the node's name. There is no token to copy. The page then shows what
  to type into a mail program, and **My identity** shows it again later.
- **The Mac installer is an ordinary package** (`.pkg`) instead of a script in a disk image.
- The packages now also install `am-pass`, which prints boarding passes.

### Mail

- **Mail waits for a node that is off.** A node that others can reach from outside holds
  mail for nodes that are switched off or behind a home router. Each node picks up to three
  such nodes and collects its mail there when it connects. This also carries messages
  between two nodes behind home routers that can't connect to each other. At least one node
  in the mesh must be reachable from outside.
- **Mail reaches nodes without internet.** A node that has no internet, or has `backbone`
  off, gets mail from far away through a neighbour on its local network or radio that has
  internet. Nothing needs to be set up. The sender, the neighbour and the node that holds
  the mail need this version.
- **Reply all works:** mail to several recipients shows everyone in To and Cc. A node with
  0.2.0 shows these lists as part of the subject.
- Mail to several recipients goes to all of them, or to nobody if one is refused. Before,
  the rest could be dropped while the mail client said it was sent.
- **Message kinds from a mail client:** start the subject with one, such as
  `[status] Water at noon`. The mail client also shows them on received messages.
- **Folders work like in other mail accounts:** mail programs can delete mail, and save
  drafts, archived mail and folders of their own on the node. Before, deleted mail came back.
- Read marks and flags last when the node restarts, and sent mail no longer shows as unread
  or twice.
- Formatted mail is still refused. The set-up steps now say how to make each mail program
  write plain text.
- Long lines and web addresses that the mail program cut in pieces arrive whole.
- Tested with Thunderbird 140. Apple Mail and Outlook were not tested yet. The new Outlook for
  Windows can't be used: it can't reach a mail server on your own computer.
- The [quick start](docs/quick-start.md#use-a-mail-client) explains how to set up a mail
  client, and the addresses for people, nodes, channels, roles and nodes nearby.

### Joining the mesh

- **A node with internet joins the mesh by itself.** A new node has the driver `backbone`
  set to **Auto**. It finds other nodes on the DHT and connects to them. The node need not
  be a gateway. It asks the home router to open UDP port 7400; `port_mapping = false` for
  `backbone` stops that. For nodes to find each other this way, at least one node with
  this version must be reachable at a public IPv4 address, or you list a peer in the settings.
- **Messages go straight to nodes far away.** When a message waits for a node that is not
  near, this node finds that node's current address and connects to it, if both have
  internet.
- Two nodes connected over the internet that are not both gateways now deliver messages
  addressed to each other over that connection.
- A node that moves to another network updates its address on the DHT within about a minute
  or two, not after half an hour.
- A node can have 512 connections at a time. Before, it was 64.
- **Fake entries on the DHT do less harm.** A node that knows nobody yet asks many
  addresses, at random and over many networks, once a minute. Made-up nodes don't push
  nodes that it has been connected to out of its address book.
- **Mail that waits is safer.** A node picks the three that hold its mail in different
  networks, one of them known for at least a week if there is one. The sender leaves the
  message with all three.
- **No single way in.** A new node needs neither DNS nor the DHT if it has a neighbour on
  its local network or radio that is in the mesh: it asks that one for
  addresses. It can also join with an **invitation**, a line of text or QR code that any node
  makes (**Gateways** page, or `am-node invite` and `am-node join`). A node that was off for
  months remembers the 32 nodes that it has known for longest.
- **Nodes with a radio become internet gateways by themselves.** A node with a long-range
  radio, internet and a known place passes messages between its area and the rest of the
  mesh. Enter the place on the **Gateways** page. Everyone in the mesh can then see it, to
  about 17 km. A node that already has `position` in its settings file starts by itself after
  the update; `gateway = false` stops that. `gateway = true` is no longer needed.
- A gateway reaches all regions of the mesh. Before, it was the first 64.
- **You can find people from any node.** Before, this needed gateways. Now every node that
  holds mail for others also keeps the list of people, and any node asks one of those: over
  the internet, over radio, or through a neighbour with internet. Each person's entry is
  signed by them, so no node can make one up for somebody else. A node that keeps the list
  has the names and addresses of everyone who chose to be listed.
- **People are found without internet too.** If no node that keeps the list is near, the node
  where a person is signed in answers a lookup itself. This is only for people who chose to be
  listed.
- **The first nodes of a mesh find each other.** A node that others can reach announces itself
  on the DHT even while it is connected to nobody. Before, two new nodes could wait for each
  other for ever.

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

- **A radio that is allowed to transmit says so at once.** After you turned amateur mode or
  attended operation on, a packet radio could stay silent for about 15 minutes before its
  first transmission, so that no other station knew it was there.
- **Local network links that work one way only:** if a firewall lets a node hear another
  but not answer it, the two now use another link, or IPv4 instead of IPv6. Before, they
  kept going back to the broken link and messages waited. The log names a neighbour that
  does not hear this node. Both nodes need this version.
- A message that gets no answer on a local network or internet link no longer holds up the
  others to that node for up to 10 minutes.
- Security: `zbus` is updated for RUSTSEC-2026-0740 and RUSTSEC-2026-0752. They concern
  Bluetooth on Linux.

### Ready for later versions

- **A node carries messages that only a later version can read.** It passes on a message
  with a kind, destination or field that it doesn't know, unchanged. Before, it refused the
  message, so one older node could stand between two newer ones. A message that is for this
  node, but that it can't deliver, is refused, and the log says that a newer version is
  needed.
- The same goes for what gateways publish about themselves, for radio frames and for the
  link to phones: what a later version adds no longer makes the rest unreadable.

### Good to know

- Messages are signed but not encrypted. Every node that carries or holds one can read it.
  They can no longer be marked as encrypted, because that never hid anything.
- **Joining over the internet** was tried with real nodes: three of them found a relay in a
  cloud on the public DHT, with nothing entered. Holding mail for a node that is off,
  invitations, and joining without the DHT or without internet were tested only with
  simulated networks and radios.
- **The DHT is the only automatic way in from afar for now.** A node can also read a signed
  list of first nodes from DNS, but the project has not published one yet. A later version
  will use it without any setup.
- **Radio** was tried on the air between two stations, with short messages. Three stations,
  long messages and range were not tested yet.
- **The installers** were tested by installing them automatically, but not yet on many real
  computers. Ad-hoc Wi-Fi was not tested on real Wi-Fi hardware.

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
