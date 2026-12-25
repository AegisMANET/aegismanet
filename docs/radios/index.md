# Tested radios and TNCs

How to set up the radios and TNCs that have been used on the air with AegisMANET. A TNC is
the modem between the computer and the radio. It can be a program or a separate device.

Set up in this order:

1. **The radio.** Its page has the settings to make on the radio itself.
2. **The TNC.** Its page has how to connect it, how to configure `am-node` for it, and how
   to start it.

## TNCs

| TNC | Connects by | Tested with | Tested on |
| --- | --- | --- | --- |
| [Direwolf with a Digirig Mobile](direwolf-digirig.md) | USB | Baofeng UV-5RM Plus | macOS |

## Radios

| Radio | Bands tested | Tested with |
| --- | --- | --- |
| [Baofeng UV-5RM Plus](baofeng-uv-5rm-plus.md) | 2 m | Direwolf with a Digirig Mobile |

## What has been tested

In December 2026, two nodes exchanged short messages by radio. Each ran on a Mac, with a
Digirig Mobile, a handheld radio on 2 m and a Direwolf that the node started. On one of them,
every other link was switched off. The messages arrived, and the confirmations came back by
radio. At least one message was sent several times before its confirmation arrived.

Not tested yet:

- messages too long for one packet of 240 bytes, which the node splits;
- range;
- more than two nodes on one channel;
- reconnecting after a radio is restarted: a problem was found there, and is being fixed;
- the CHIRP file for the UV-5RM Plus, on a real radio.

`am-node` can also use other TNCs that speak the KISS protocol, over TCP or a serial port.
They get a page here once someone has used them on the air. If you do,
[tell us](https://github.com/AegisMANET/aegismanet/issues/new) the model, the settings and
what worked.

Before you connect a transmitter, read [Radio licensing](../design/radio-licensing.md).
You are responsible for operating legally where you are.
