# Direwolf with a Digirig Mobile

[Direwolf](https://github.com/wb2osz/direwolf) is a TNC in software. The
[Digirig Mobile](https://digirig.net/) connects it to the radio: it is a USB sound card
with a serial port that keys the transmitter.

```
radio --audio cable-- Digirig --USB-- computer: Direwolf --KISS, TCP port 8001-- am-node
```

Tested on macOS with Direwolf 1.8.1 and a
[Baofeng UV-5RM Plus](baofeng-uv-5rm-plus.md). See
[what has been tested](index.md#what-has-been-tested), and [Linux](#linux) for what differs
there.

You need an administrator's sign-in on the node, and an amateur radio licence to transmit.

## 1. Attach it

1. Set up the radio first, from [its page](index.md#radios), and fit its antenna.
2. Connect the Digirig to the computer by USB. If the computer now plays its own sound
   through **USB Audio Device**, choose your usual speakers and microphone again, or that
   sound could go out on the air.
3. Connect the Digirig's **audio** socket to the radio, with the cable for that radio. The
   **serial** socket isn't needed for a radio without rig control.
4. Find the serial port that keys the transmitter:

   ```sh
   ls /dev/cu.usbserial*
   ```

   The name can change when you use another USB socket.
5. In **System Settings**, **Sound**, choose **USB Audio Device** and set its **output**
   volume to about half and its **input** volume to the lowest. These are the tested levels.

The node can also start Direwolf for you, which replaces steps 2 to 4 and part of step 5:
see [Let the node start Direwolf](#let-the-node-start-direwolf). **That way has not been on
the air yet.** The steps below, with Direwolf started by hand, are the tested ones.

## 2. Install and configure Direwolf

With [Homebrew](https://brew.sh/):

```sh
brew install direwolf
```

Save this as `direwolf.conf` in your home folder, with your own callsign and the port name
from step 1:

```
ADEVICE "USB Audio Device" "USB Audio Device"
ARATE 48000
ACHANNELS 1
CHANNEL 0
MYCALL W1ABC
MODEM 1200
PTT /dev/cu.usbserial-XXXX RTS
TXDELAY 40
TXTAIL 10
SLOTTIME 40
KISSPORT 8001
AGWPORT 0
DNSSD 0
```

- `MYCALL` takes the plain callsign, without a prefix such as `EA/`. The node puts the
  callsign on its own packets.
- `PTT ... RTS` keys the radio. To try receiving first, without any chance of transmitting,
  put a `#` in front of that line and remove it later. VOX must be off on the radio.
- `TXDELAY 40` waits 400 ms after keying, because handhelds are slow to start sending.
- `SLOTTIME 40` listens for 400 ms between tries for a free channel. Direwolf's own 100 ms is
  shorter than a handheld takes to be heard, so two stations often start at once and neither
  gets through. If you change `TXDELAY`, keep `SLOTTIME` at least as long.
- Don't add beacon, digipeater or internet gateway lines (`PBEACON`, `DIGIPEAT`,
  `IGSERVER`): only the node should send.

## 3. Keep the network off the modem port

Direwolf accepts connections from your whole network, so another device could key your
radio. Block that before you start it:

```sh
echo "block drop in quick on ! lo0 proto tcp from any to any port 8001" | sudo pfctl -a com.apple/aegis -f - ; sudo pfctl -E
```

Warnings about `-f` and ALTQ are normal. **The block is lost at every restart of the
computer**, so run it again each time. To check that it is loaded:

```sh
sudo pfctl -a com.apple/aegis -s rules
```

It should print a `block drop in quick` line for port 8001.

## 4. Start Direwolf

In a terminal window that stays open:

```sh
direwolf -c ~/direwolf.conf
```

Wait for `Ready to accept KISS TCP client application 0 on port 8001`.

The first time, macOS asks whether the terminal may use the microphone, because it counts
every sound input as one. Choose **Allow**: until then, Direwolf stops after its list of
sound devices. The microphone indicator stays on while Direwolf runs.

## 5. Configure am-node

On the node's web page, <http://127.0.0.1:8470/>:

1. **My identity:** enter your callsign and press **Save**. Include a country prefix if you
   need one, such as `EA/W1ABC`. If you have several radios on the air under one callsign,
   also choose an **SSID on this node**, a different one for each. For example, use 1 on one
   node and 2 on the other. With a single radio, leave it at **None**.
2. **Communications**, **Radio Policy:** under **Amateur mode**, tick the declaration and
   press **Turn amateur mode on**. If the orange bar at the top says that changes are not
   saved, press **Save to file**.
3. **Communications**, **Drivers:** a new node lists the driver `tnc`, switched off. Set
   **Enabled** to **On** and press **Apply and Save**. The state changes to `running`.

   If there is no `tnc`, go to **Add a driver** on the same page. Press **Find what is
   plugged in** and then **Use** beside **KISS over TCP (Direwolf's default port)**, and
   **Apply and Save**. Don't use an entry called **USB serial adapter (Silicon Labs)**:
   that is the Digirig's transmit switch, not a TNC.
4. **Communications**, **Frequencies:** for `tnc`, set **Radio type** to **VHF/UHF**, choose
   the channel your radio is tuned to, and press **Apply and Save**. For 2 m that is
   144.9375 MHz, **AFSK mesh**.

On **Drivers**, leave the **TNC type** of `tnc` at **Manual**: that is a TNC you start
yourself.

The node now has this in `am-node.toml`, which you can also write by hand:

```toml
[[drivers]]
name = "tnc"
kind = "kiss"
enabled = true

[drivers.config]
link = { type = "tcp", address = "127.0.0.1:8001" }
profile = "amateur-tnc"
radio_type = "vhf-uhf"
frequency_hz = 144937500
signal_hz = [-6000, 6000]
bitrate_bps = 1200
# ssid = 1        # only if you chose one
```

Don't give the driver a `callsign`. It uses the one from amateur mode. `ssid` is the SSID
from My identity. If the node had no `tnc` in step 1, the SSID can be chosen there now.
After changing it, press **Save to file** in the orange bar, or it is lost when the node
restarts.

## 6. Set the receive volume

Do this each time you turn the radio on, with its squelch open. The hiss of an empty
channel is enough.

On **Communications**, **Drivers**, choose **USB Audio Device** as the **Sound card** of `tnc`
and press **Apply and Save**. Turn the radio's volume slowly until the marker under **Receive
volume** is in the green range, 30 to 70. macOS may ask for the microphone once more, for the
node. This bar is new and has not been compared with a real radio yet.

Direwolf shows the same number. Stop it with Ctrl-C, then start it with:

```sh
direwolf -a 3 -c ~/direwolf.conf
```

It prints `receive audio level` every 3 seconds. If the level jumps between very low and
nearly 200 at the slightest turn, the computer's input volume is too high: set it to the
lowest.

## 7. Go on the air

**From here on, the node transmits by itself.** Stay near the radio. If its transmit light
stays on for more than a few seconds, switch the radio off.

1. Check the antenna, the frequency, the power, and that the channel is clear.
2. On **Radio Policy**, press **Attended Operation**, and **Save to file** if the bar
   appears.
3. On **Frequencies**, the table under your radios should say **yes** under **May transmit
   now** for `tnc`. If not, it says why.
4. When the node transmits, Direwolf prints the packet, from your callsign to `AEGIS`, and
   the radio's transmit light comes on briefly.

With no other station around, the node sends a short packet about every 15 minutes. A
callsign with a prefix or suffix doesn't fit in the packet's address. The packets then carry
the plain callsign, and the node also sends the full one as text, such as `DE EA/W1ABC`.

### Stop transmitting

Any one of these is enough:

- Switch the radio off.
- Press **Unattended Operation** on **Radio Policy**. This stops transmission while the
  setting for unattended operation is **Off: does not transmit**, as it is at first.
- Press Ctrl-C in the Direwolf window.

## After a restart of the computer

These steps are for a Direwolf that you start by hand.

`tnc` stays enabled. If the node is in attended operation, the radio can transmit as soon
as Direwolf and the node are both running.

1. Check the radio, and set its volume again if it was off.
2. Load the [network block](#3-keep-the-network-off-the-modem-port) again.
3. [Start Direwolf](#4-start-direwolf).
4. Start the node, if it isn't running: the Mac installer starts it when you log in. If you
   start it yourself, the command is `am-node`.

Direwolf prints `Attached to KISS TCP client application` when the node connects.

## Let the node start Direwolf

**Not tested on the air yet, and not tried on a Mac.** It has run on Linux with the real
Direwolf, but without a sound card or radio.

The node then starts Direwolf, stops it when the node stops, and starts it again if it ends.
On macOS and Linux, Direwolf opens no network port this way, so step 3 isn't needed.

1. Do [step 1](#1-attach-it), and install Direwolf with `brew install direwolf`. You don't
   need a `direwolf.conf`.
2. If Direwolf is already running in a terminal, stop it with Ctrl-C.
3. Do parts 1 and 2 of [step 5](#5-configure-am-node), for your callsign and amateur mode.
4. On **Communications**, **Drivers**, under **Radios and their TNCs**, set the following
   for `tnc`. If there is no `tnc`, press **Add a radio with a TNC** further down and then
   **Apply**.
   - **TNC type:** **Direwolf**.
   - **Sound card:** **USB Audio Device**. The receive volume below it uses the same choice.
   - **Push-to-talk:** the entry that starts with **Likely a Digirig**. If several start
     with **Could be a Digirig**, unplug the Digirig and reload the page: its entry is the
     one that is gone. To try receiving first, without any chance of transmitting, choose
     **None**. VOX must be off on the radio.
5. Set **Enabled** to **On** for `tnc` and press **Apply and Save**. Allow the microphone if macOS
   asks. What Direwolf prints is in the **Event log**.
6. Go on with part 4 of step 5, then [step 6](#6-set-the-receive-volume).

The node writes the settings file and shows where it is on the same page. You can add your
own lines to it, or change the **Startup command** to use a file of your own. The
[quick start](../quick-start.md#let-the-node-start-the-tnc-program) has the details.

After a restart of the computer, the node starts Direwolf as well, so if the node is in
attended operation the radio can transmit without any further step. To stop it, set
**Enabled** to **Off** and press **Apply and Save**, or switch the radio off.

## If something is wrong

| Problem | What to do |
| --- | --- |
| Direwolf can't open the PTT port | Run `ls /dev/cu.usbserial*` and correct the `PTT` line. |
| Direwolf stops after its list of sound devices | Allow the microphone for your terminal in **System Settings**, **Privacy & Security**, **Microphone**. |
| Port 8001 is already in use | Direwolf is probably already running: `pgrep -fl direwolf`. |
| `tnc` stays at `starting` on the Drivers page | The node can't reach Direwolf. Start Direwolf. The node tries again by itself, at least every 30 seconds. |
| Direwolf shows a packet, but the radio's transmit light stays off | Check the audio cable at both ends, and the `PTT` line. |
| The level is far above 70 | Set the input volume of **USB Audio Device** to the lowest, then turn the radio down. |

## Linux

**Not tested yet.** The steps are the same, with these differences:

- Install Direwolf from your distribution: `sudo apt install direwolf alsa-utils`. Your
  user must be in the groups `audio` and `dialout`.
- Find the serial port with `ls -l /dev/serial/by-id/` and use that whole path in the `PTT`
  line. It stays the same after a restart.
- Find the sound card's name with `arecord -l`, often `Device`. Use this line in place of
  `ADEVICE`, so that the node can measure the volume while Direwolf listens:

  ```
  ADEVICE dsnoop:CARD=Device,DEV=0 plughw:CARD=Device,DEV=0
  ```

- Set the levels with `alsamixer`, and turn **Auto Gain Control** off.
- Block port 8001 with your firewall. The `pfctl` command is for macOS only.
