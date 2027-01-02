# AegisMANET

A robust, secure, delay-tolerant radio mesh for humanitarian disaster response, built to be used every day by communities and experimenters so it's already in place when it matters.

When infrastructure is down, AegisMANET carries data hop-by-hop and device-by-device
(store-carry-forward) for:

- **SOS** alerts with location
- **Medical triage logs**
- **Shelter maps**
- **Family reunification**
- **Messaging** between responders and with and between civilians

On ordinary days the same mesh carries everyday community messages and experiments. That
everyday use is what keeps nodes deployed and the mesh dense enough to work in a disaster.

How effective AegisMANET will be during a crisis depends heavily upon how widely distributed and installed it is before a crisis occurs. We encourage and need your engagment, experimentation, and contributions. Whether or not you have radios, are or are not a licensed radio operator, do please help us build, test, and stress by installing on your computers and phones, by trying different networking interconnections and exchanging messages. Contact us also for more information on the AegisMANET reference hardware for standalone relay nodes.

Written in Rust; the core runs `no_std` on microcontrollers. See
[docs/architecture.md](docs/architecture.md).

## Try it

You can run two nodes on one computer and send messages between them, with no radio and no
license. The [quick start](docs/quick-start.md) uses the
[latest release](https://github.com/AegisMANET/aegismanet/releases/latest) for macOS,
Windows and Linux, or the Docker image. If a step doesn't work for you, please
[tell us](https://github.com/AegisMANET/aegismanet/issues/new).

To connect a radio, see [tested radios and TNCs](docs/radios/index.md): how to attach
each one, and the settings it needs.

To change the code, see [building from source](docs/building.md).

## Status

AegisMANET is young software, and parts of it were tested only in simulations. The
[changelog](CHANGELOG.md) says which. Don't rely on it yet for anyone's safety.

**All 1.x versions of AegisMANET work together.** A node with any 1.x version can find
and connect to a node with any other, exchange messages with it, and carry its messages
to others. You can update your nodes one at a time, in any order.

Something new in a later version works between nodes that have that version. Older
nodes in between carry it unchanged.

If a security problem ever forces us to break this, the release notes will say so at the
top.

Versions before 1.0.0 are not included.

## Plan for failure

A plan with no backup is no plan at all, and that goes for AegisMANET too. The
[PACE planning guide](docs/pace-plan.md) suggests how a local group can combine the mesh
with voice radio and meeting in person, with an example and a plan to fill in.

## Scope

AegisMANET is for humanitarian, community and experimental use. Overtly military use cases or anything deemed potentially export-controlled will be rejected; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Radio use and the law

AegisMANET drives radio transmitters, and radio use is regulated everywhere. **You are
responsible for operating legally where you are.** In particular:

- License-free bands (for example 868 MHz in Europe or 902–928 MHz in the US) have power,
  duty-cycle and bandwidth limits that vary by country.
- Amateur bands need a license. Traffic sent under an amateur license is **never
  encrypted** and carries the operator's callsign, as the rules require; AegisMANET
  enforces both in amateur mode. Amateur bands may not carry business traffic.
- Transmitting hardware, including software-defined radios, may need type approval or a
  license before you use it.

The software ships with defaults meant to be legal without a license, but defaults can't
know your country, your hardware or your license. Nothing in this repository is legal
advice.

## Export control

AegisMANET uses only standard, published cryptography and contains no anti-jamming or
other export-controlled radio techniques. See [EXPORT-CONTROL.md](EXPORT-CONTROL.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions need a DCO sign-off. Please report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md). For anything
else, write to [contact@aegismanet.org](mailto:contact@aegismanet.org).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at
your option. Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion shall be dual licensed as above, without additional terms.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND; see the license texts.
Some dependencies carry their own notice terms; see
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
