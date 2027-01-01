# Architecture

AegisMANET is a store-carry-forward mesh, also called a delay-tolerant network. A node
keeps each message until it meets another node that can take it further, so two people can
exchange messages even if there is never a complete path between them.

This page describes what is in this repository today. To try it, see the
[quick start](quick-start.md).

## What runs where

| Part | Code | State |
| --- | --- | --- |
| **Desktop node** for Linux, macOS and Windows: the `am-node` program with a web page, a REST API and local mail access | `crates/am-node` | Works |
| **Simulator** that runs the same routing engine in disaster scenarios | `crates/disaster-sim` | Works |
| **Phone apps**, which connect to a node over Bluetooth LE | `apps`, `crates/am-phone` | Early test apps |
| **Firmware** for standalone relay nodes | not in this repository | The core crates are kept `no_std` for it |

## Inside a node

```mermaid
flowchart TB
    ui["Web page, REST API, mail"] --> host["Host runtime (am-host)"]
    host <--> router["Router (am-router)"]
    router <--> engine["Routing engine (dtn-core)"]
    host --> policy["Legal check for every transmission"]
    policy --> drivers["Drivers: Ethernet, Wi-Fi, Bluetooth LE, radio, internet backbone"]
    drivers -- received frames --> host
```

- **Drivers** bring up links and report what each link can do: its carrier, bit rate,
  frame size and frequency. They never decide what is legal.
- **The host runtime** connects the parts, and stores messages, people and settings.
  Drivers, policy and router can be changed while the node runs.
- **The legal check** compares each transmission with the rules for that link before a
  driver sees it, whatever the router asked for. See
  [Radio licensing](design/radio-licensing.md).
- **The router** speaks the mesh protocol with other nodes.
- **The engine** decides which messages to keep, offer and drop. It does no input or
  output of its own, so the simulator and the desktop node run the same code.

## How a message travels

1. A node announces itself on each link. Two nodes that hear each other open a *contact*.
2. Each sends a compact summary (a Bloom filter) of the messages it holds.
3. Each offers the other what it lacks, most urgent first.
4. The receiver acknowledges every message, hop by hop.
5. A message ends at its destination, when its lifetime runs out, or when its sender
   cancels it. The destination answers with a receipt, which spreads to the nodes that
   still carry copies, so that they drop them, and back to the sender.

On a shared radio channel every station in range hears a frame, whoever it is addressed to.
So a message for up to four neighbours there goes on air once, in a frame that names them
all, and each answers in turn. One that does not answer gets the message again on its own.

A node on a computer carries up to 8192 messages. They are kept on disk, so they survive
a restart: a few megabytes, and at most about 40 MB.

A message for a single node starts with eight copies ("spray-and-wait" routing). A node
that holds several gives half of them to a neighbour that lacks the message, and a node
with one copy left keeps it for the destination. A message that is still under way after
two hours, and again after four, eight and so on, gets eight copies again at the nodes that
hold it, unless a receipt has stopped it. Gateways leave this to the nodes around them. In
the simulator this delivers well both where people walk about and where nodes stay put,
with a fraction of the transmissions of copying everything to everyone ("epidemic"
routing), which small meshes can still choose.

A message can go to one person, one node, a channel, a role, or the nodes nearby. Addressing an area on
the map is planned: the page offers it, but the router refuses it for now.

### Mail for a person

Mail for `name-123456@user.aegis.mesh` goes to the node where that person signed in, or to
the gateway that knows them. It waits there until they come, and only they and the sender
can open it in the app. On the air it names the person by a tag that changes every day, not
by their address.

**The list of people** is kept by the nodes that others can reach over the internet: those
that hold mail for others, and gateways. No server has it, and a mesh needs only one such
node. Each has the whole list. They compare their lists when they connect and every minute.

Signing in sends word of it to up to three of these nodes, signed by the person. A node
without internet sends it over the radio or local network to any gateway or any node with
internet, which passes it on. Lookups go the same way. Without any such node near, as when
there is no internet, the node where a listed person is answers for them. An entry says
whether the person is listed, and which nodes take their mail; only those know the node
where the person is. Nobody else can make or change an entry: the person signs what they
chose, and their node signs the way there. So:

- A node that takes a person's mail sends it on to that person's node.
- A node that the person left sends on the mail it holds for them, as soon as such word
  passes through it. If nobody comes for the mail, it asks who knows them after half an hour,
  and then every six hours.

The mail goes on inside a new message, with the author's signature intact. Each node sends
it to the same place once and keeps its own copy, in case the person comes back.

*Delivered* means that the mail reached the node it was addressed to. It does not say that
the person has read it, or that it has reached the node they moved to.

A message names the person who wrote it, if they are listed in the directory, so that
others can answer them. The node they wrote it at vouches for that, not the person.

### Priority

There are three tiers. **SOS** goes before **Responder**, and Responder goes before
**Civilian**, both for space in the store and for time on a link. The tier follows from the
message class. Bulletins, responder operations and SOS acknowledgements need a credential.

## Identity and protection

- Every node has an Ed25519 key, and its node id is the start of the public key.
- Every message is signed by the node that sent it. Relays can check the signature without
  a directory, and drop messages that fail.
- People have identities of their own, separate from nodes. Credentials for roles, such as
  responder, must lead back to an authority that the node's operator trusts.
- **Message contents are not encrypted.** Every node that carries a message can read it.

## Crates

Dependencies point downwards, towards the core. Crates marked `no_std` also build for
microcontrollers.

| Group | Crates |
| --- | --- |
| Core (`no_std`) | `am-types` shared types; `dtn-core` routing engine; `am-crypto` keys and signatures; `am-geo` map cells |
| Identity and content (`no_std`) | `am-identity` people; `am-trust` credentials; `am-forms` emergency forms; `am-catalog` directory of internet gateways; `am-leaf` phone-to-node protocol |
| Desktop node | `am-node` the program; `am-host` runtime, legal check, store; `am-router` live router; `am-app-api` web page and REST API; `am-mail` SMTP and IMAP; `am-pass` printed boarding passes |
| Links | `am-host-iface` Ethernet, Wi-Fi, Bluetooth LE and backbone drivers; `am-ble` Bluetooth LE per system; `am-backbone` QUIC between gateways; `am-transport-kiss` attached radios; `am-rig` transceiver control; `am-audio` sound inputs, for the receive volume of attached radios |
| Phones | `am-phone` shared core of the iOS and Android apps |
| Tools | `am-cli` command-line tool; `disaster-sim` simulator |
| Placeholders | `am-wire`, `am-platform`, `am-storage-flash`, `am-transport-serial`, `am-transport-udp`, `am-conformance`, `am-scenarios` |

The placeholder crates hold names and little else. In particular, the mesh-wide message
format planned for `am-wire` doesn't exist yet: nodes use the router's own format, in
`crates/am-router/src/wire.rs`, and it will change.
