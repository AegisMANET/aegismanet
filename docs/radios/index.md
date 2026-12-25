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

Only sending short packets, in December 2026. The node's own packets went out on the air,
and three test packets of about 20 characters, sent through Direwolf, were decoded from the
sound of a second radio.

Not tested yet:

- receiving a packet through these radios (only the hiss of an empty channel was heard);
- long packets (the node sends up to 240 bytes in one);
- messages between two nodes over the radio;
- range;
- the CHIRP file for the UV-5RM Plus, on a real radio.

`am-node` can also use other TNCs that speak the KISS protocol, over TCP or a serial port.
They get a page here once someone has used them on the air. If you do,
[tell us](https://github.com/AegisMANET/aegismanet/issues/new) the model, the settings and
what worked.

Before you connect a transmitter, read [Radio licensing](../design/radio-licensing.md).
You are responsible for operating legally where you are.
