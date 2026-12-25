# Baofeng UV-5RM Plus

A 2 m and 70 cm FM handheld. It has no rig control, so the node can't tune it or check its
frequency: you set everything on the keypad. Tested on 2 m with
[Direwolf and a Digirig Mobile](direwolf-digirig.md). See
[what has been tested](index.md#what-has-been-tested).

## Settings for every band and TNC

Make these before you plug in the TNC's cable. Press **VFO/MR** until the display shows VFO:
in channel mode, several of these settings have no effect.

For each one, press **MENU**, type the number, press **MENU**, choose the value with the
arrow keys, press **MENU** to save, and **EXIT** to leave.

| Menu | Set to | Why |
| --- | --- | --- |
| 0 SQL | 0 | Squelch open, so that the start of a packet isn't cut off |
| 1 STEP | 6.25K | Lets the radio take the channel's frequency exactly |
| 2 TXP | LOW | What was tested, and enough for a test nearby |
| 3 SAVE | OFF | A sleeping receiver misses the start of packets |
| 4 VOX | OFF | The TNC keys the radio, not the sound |
| 5 WN | NARR | Narrow FM, as in the channel plan |
| 7 TDR | OFF | Dual watch would leave the channel to listen elsewhere |
| 8 BEEP | OFF | Keeps key beeps out of the sound |
| 9 TOT | 60 | Stops a stuck transmitter after 60 seconds |
| 10 R-CTCS, 11 R-DCS, 12 T-CTCS, 13 T-DCS | OFF | No tones: a receive tone would silence other stations' packets |
| 17 VOICE | OFF | No voice prompts |
| 22 PTT-ID | OFF | Sends nothing extra with a packet |
| 26 BCL | OFF | With the squelch open, the radio could take the channel as always busy |
| 28 SFT-D | OFF | Sends and receives on the same frequency |
| 33 STE, 34 RP-STE, 35 RPT-RL | OFF | No squelch-tail signals after a packet |
| 36 ROGER | OFF | No beep after a packet |
| 41 VOICEPRI | OFF | No frequency hopping |
| 45 SCRAMBLE | OFF | Scrambled sound can't be decoded |

The numbers are those of the
[EU manual](https://baofeng.s3.amazonaws.com/BAOFENG_UV_5RM_PLUS_User_Manual_EU.pdf). If
your radio's menu differs, go by the names.

## Settings by band

### 2 m

1. Press **A/B** if needed, so that the line you set is the one marked **MAIN**.
2. In VFO mode, type `144937`. The display must read **144.93750**.

This is the AFSK mesh channel, 144.9375 MHz: the one 2 m channel of the plan that this
radio can use. Listen first, and check that your national band plan allows it.

### 70 cm

Not usable with the built-in channel plan: its 70 cm channels need a LoRa radio, or a
radio with a data (flat audio) port, which this one doesn't have.

## Settings by TNC

### Direwolf with a Digirig Mobile

- **Cable:** the Digirig audio cable for Baofeng radios (two-pin Kenwood K1 plug), from the
  Digirig's **audio** socket to the radio's accessory jack. Push the plug fully in.
- **Volume:** start with the knob well below a third. A third was far too loud in the test.
  Then set it by the receive level, as in
  [Set the receive volume](direwolf-digirig.md#6-set-the-receive-volume). Set it again each
  time you turn the radio on.
- **Computer's input volume:** the lowest setting. Higher ones overloaded the input, and
  small turns of the knob then made big jumps.

## Check before each use

- The antenna is on. Never transmit without one.
- The display reads the right frequency, power is as you want it, and VOX is off.
- The frequency is clear.
