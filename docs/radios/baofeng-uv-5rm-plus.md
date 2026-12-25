# Baofeng UV-5RM Plus

A 2 m and 70 cm FM handheld. It has no rig control, so the node can't tune it or check its
frequency: you set it on the radio, or store the channel from a computer. Tested on 2 m with
[Direwolf and a Digirig Mobile](direwolf-digirig.md). See
[what has been tested](index.md#what-has-been-tested).

## Settings for every band and TNC

Make these before you plug in the TNC's cable. Press **VFO/MR** until the display shows VFO:
in channel mode, several of these settings have no effect. If you would rather store the
mesh channel in the radio's memory from a computer, see
[Program the channel with CHIRP](#program-the-channel-with-chirp).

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

Or [store it as a channel with CHIRP](#program-the-channel-with-chirp).

This is the AFSK mesh channel, 144.9375 MHz: the one 2 m channel of the plan that this
radio can use. Listen first, and check that your national band plan allows it.

### 70 cm

Not usable with the built-in channel plan: its 70 cm channels need a LoRa radio, or a
radio with a data (flat audio) port, which this one doesn't have.

## Program the channel with CHIRP

Instead of typing the frequency in VFO mode, you can store the 2 m channel in the radio's
memory with [CHIRP](https://chirpmyradio.com), a free program for programming radios. The
file is [baofeng-uv-5rm-plus.csv](baofeng-uv-5rm-plus.csv). On GitHub, open it and press
**Download raw file**.

**Not tried on a real radio yet.** The file was only checked against CHIRP's own code for
this radio, in December 2026. If you try it,
[tell us](https://github.com/AegisMANET/aegismanet/issues/new) how it went.

You need a USB programming cable for Baofeng radios (two-pin Kenwood K1 plug), and a CHIRP
build from April 2026 or later: older ones don't list the UV-5RM Plus.

### Edit the file first, if you need to

Use a text editor or a spreadsheet, and keep it a CSV file. You can also make these changes
in CHIRP after importing.

| Column | In the file | Change it if |
| --- | --- | --- |
| Location | 100 | You already use channel 100. This is the channel number, 1 to 999, and importing overwrites the channel that has it |
| Name | AEGIS 2M | You want another name, of up to 12 characters |
| Power | 1.0W | You need more than low power. CHIRP picks the nearest of the levels it knows for this radio: 1 W (low), 5 W (medium) and 8 W (high) |
| Skip | S | You want the channel included when the radio scans. If so, leave it empty |

Leave the other columns alone. They set 144.9375 MHz, narrow FM, simplex and no tones,
which must match the other stations. The tone columns hold CHIRP's defaults and are not
used, because **Tone** is empty.

### Import it

1. Unplug the TNC's cable, connect the programming cable to the same jack, and turn the
   radio on.
2. In CHIRP, choose **Radio**, **Download from radio**, with **Baofeng** and
   **UV-5RM Plus**. Always start from what is in your own radio.
3. Save that as a file, so that you can go back to it.
4. Choose **File**, **Import from file**, and pick the CSV file. CHIRP warns that importing
   replaces all your channels, but this file has one channel and replaces only that one.
   Press **Import**. If CHIRP says that it will overwrite a channel you want to keep,
   answer **No** and change **Location** in the file.
5. Check the new line, then choose **Radio**, **Upload to radio**.

### Use the channel

1. Press **VFO/MR** until the display shows a channel number instead of VFO, and type the
   channel number as three digits: `100`.
2. To see the frequency instead of the name, set menu **24 MDF-A** to **FREQ** (**25 MDF-B**
   for the lower line). It must read **144.93750**.
3. Set the rest by hand, below.

In channel mode the radio takes some settings from the stored channel and ignores the menu
for them. The imported channel has the right values for these: 2 TXP, 5 WN, 10 to 13
(tones), 22 PTT-ID, 26 BCL and 28 SFT-D. 1 STEP doesn't matter for a stored channel.

A CSV file can't hold the radio's other settings. Set these in the menu, as in
[the table above](#settings-for-every-band-and-tnc): **0 SQL, 3 SAVE, 4 VOX, 7 TDR, 8 BEEP,
9 TOT, 17 VOICE, 33 STE, 34 RP-STE, 35 RPT-RL, 36 ROGER, 41 VOICEPRI and 45 SCRAMBLE**.

If you go back to VFO mode, the radio uses the menu settings again, so make all the
settings in the table.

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
