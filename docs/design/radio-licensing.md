# Radio licensing

This page describes how the software keeps a node within the rules for radio use, and what
it leaves to you. It isn't legal advice. **The operator is responsible for every
transmission.**

## The check before each transmission

A frame leaves on a link only if all of these allow it:

1. **The hardware.** What the link reports: its type of carrier, whether it can transmit,
   and whether the radio is type-approved.
2. **The mode profile.** The rules for each type of carrier in the current mode.
3. **The license.** Amateur links need a callsign and a license declaration.
4. **The operator.** In unattended operation, each amateur link does what the operator
   chose for it.
5. **The frequency table.** An attached radio's configured frequency must be in a range
   that is switched on for the current mode.

If any of them says no, the frame isn't sent, and the node shows the reason on its page.
Where something is unknown, the stricter reading applies. The code is in
[`crates/am-host/src/policy.rs`](../../crates/am-host/src/policy.rs), and it runs for every
driver and every router.

A radio that isn't type-approved, such as a software-defined or home-built transmitter, may
transmit only on amateur links.

## Mode profiles

| Profile | Name in the web UI | Amateur links | Other links |
| --- | --- | --- | --- |
| `unlicensed` (default) | Licence-free | Off | Allowed |
| `licensed` | Amateur | Allowed, unencrypted, no public bulletins | Allowed |
| `emergency` | Licence-free emergency | Off | Allowed |
| `licensed-emergency` | Amateur emergency | Allowed, unencrypted, public bulletins allowed | Allowed |

Declaring an emergency changes which messages go first. It does **not** unlock more power,
other bands or encryption on amateur links. The one legal rule it changes is that amateur
links may carry public bulletins, which amateur rules allow in emergencies (in the US, 47
CFR 97.113(b) and 97.403).

Profiles are data files, in
[`crates/am-host/profiles`](../../crates/am-host/profiles), so a deployment can add its own.
A changed profile can also be wrong, so have someone who knows the local rules check it.

## Amateur mode

Amateur mode is off until the operator turns it on, under **Communications**,
**Radio Policy**, and accepts this declaration:

> I hold a valid amateur radio licence for this callsign. I will operate this station only
> within the privileges of that licence and the rules of the country where it transmits,
> and I am responsible for its transmissions.

The software can't check a license. It records that the declaration was made, and when.

**The callsign is entered in one place,** each person's **My identity** page. It labels that
person's messages. The administrator who turns amateur mode on is the station's operator,
and the station sends their callsign on air. When they change it, it changes on air too. If
they remove it, amateur mode turns off, because the station can't identify itself. Another
administrator can put their own callsign on air from the **Radio Policy** page.

**An SSID can be set next to the callsign** on the operator's **My identity** page, for each
packet radio of the node. It is a number from 1 to 15 at the end of the callsign in every
packet (`W1ABC-1`), and tells apart several radios on the air under one callsign, on separate
nodes or on one computer. It is optional, and nodes recognise each other without it. It is
kept on the node, not with the person.

On amateur links:

- **Nothing encrypted is sent.** Messages are signed, which leaves the text readable.
- **The station identifies itself** with the operator's callsign. Where the link's own
  address field can't hold the full callsign, the node sends it as plain text before the
  first transmission, at least every 10 minutes while transmitting, and after 30 seconds
  of quiet.
- **Messages for people without a licence** go only when the operator's setting allows it.
  See the next section.
- **Attended or unattended is the operator's choice,** made with two buttons on the **Radio
  Policy** page. Nothing changes it by itself. In unattended operation, each amateur link is
  off, answers only stations that call it, or stays fully on. The default is off; the
  operator chooses what stays on, link by link.
- **The frequency can be read back from the radio** before each frame, through Hamlib
  `rigctld` or FLRig. The frame is held if the radio is outside the ranges in use. This is
  optional. Without this read-back, the node trusts the frequency you configured and can't
  tell where the radio really is.

## Messages for people without a license

Amateur rules call a message carried for someone else *third-party traffic*. The ITU Radio
Regulations (No. 25.3) allow it between countries only in emergencies and disaster relief.
Within a country it varies: the US allows it (47 CFR 97.115), others only in emergencies.

**The node where a message is written labels it.** The label is signed with the message, and
costs two bytes. A message is one of:

| Label | When |
| --- | --- |
| Amateur | The person has entered a callsign on their **My identity** page, or in the phone app. |
| Emergency | It was written at a node in emergency mode, or on a phone connected to one. |
| None | Neither, or it comes from an older version. |

A distress call, its answer and a casualty record count as emergency traffic without a label.
Posts to a channel are labelled in the same way. The recipient isn't labelled, because the
sender often can't know whether they hold a license. A callsign is the person's own
declaration, and nobody checks it.

**Each node applies its own operator's setting** to its amateur links, under **Carry messages
for people without a licence** on the **Radio Policy** page:

| Setting | Amateur links carry |
| --- | --- |
| Only in an emergency (default) | Messages labelled amateur or emergency. While this node is in emergency mode, everything. |
| Always | Everything. |
| Never | Only messages labelled amateur, even in an emergency. |

A message that can't use an amateur link isn't dropped. It waits for another kind of link
until it expires. The setting doesn't affect what nodes send to run the network, such as
identification, greetings, and directory and gateway records.

## Frequency tables

Each mode profile has a table of the ranges that attached radios may use, on the
**Frequencies** page under **Communications**. It covers amateur and license-free radios;
Wi-Fi and Bluetooth manage their own channels.

- **Aegis rows** come from the project's frequency plan, in
  [`crates/am-host/frequency-plan.toml`](../../crates/am-host/frequency-plan.toml). You can
  only switch them on or off.
- **User rows** are yours to add, change and remove, and any range is accepted. To change an
  Aegis row, switch it off and add your own.
- **Unattended** marks the ranges that amateur links may use in unattended operation.
- **Power limits are for your reference.** The node can't read or set a radio's power. An
  empty limit means that the plan gives none, not that there is none.

### Channels

Two stations hear each other only when frequency, modulation, bandwidth and coding all match.
Each range therefore holds channels with those settings. The range itself is a limit: a radio
transmits only when its whole signal is inside a range that is switched on.

- **Aegis channels** are in
  [`crates/am-host/channel-plan.toml`](../../crates/am-host/channel-plan.toml). They are the
  same on every node with the same plan version, so you can only switch them on or off. A
  range can have none yet. "To be confirmed" marks a channel that has a setting still to be
  chosen, or that some countries do not allow, and says which.
- **Your own ranges** hold channels that you define. Anyone you want to reach needs the same
  ones.
- **A calling channel** is where nodes listen for others.
- **Switching a channel off** stops the page offering it for your radios. It does not stop a
  radio that is already on that frequency. To do that, switch the range off.

### Setting a radio to a channel

Under **Your radios**, choose what each radio is. The page then lists the channels it can use.

- **Without rig control,** such as a handheld, the page says what to tune the radio to. Tick
  the channel you set, so that the node knows where the radio is. The node can't check it.
- **With rig control,** through Hamlib `rigctld` or FLRig, choose a channel and the node tunes
  the radio and sets its mode. It reads both back before it transmits.
- **The modem is always yours to set,** for example in Direwolf.
  The HF channels need a modem that offers codec2 `datac3` over KISS, such as freedvtnc2. Nobody
  has tried that with this software yet. Direwolf covers the AFSK and G3RUH channels.

A radio whose driver settings list their own `allowed` or `allowed_unattended` segments uses
those instead of the table. If a radio has no configured frequency, the node can't check it
against the table.

**The region** at the top of the page is a group of countries with similar rules. It decides
which Aegis rows start switched on, and which amateur rows unattended operation may use:

| Region | License-free below 1 GHz | Amateur rows that differ from Europe |
| --- | --- | --- |
| Europe (CEPT) | 433, 868 and 869 MHz | |
| United States, Canada, Mexico | 902-928 MHz | 6 m to 54 MHz, 2 m to 148 MHz, 33 cm. Unattended also on 7.100-7.105, 10.140-10.150 and 50.6-50.8 MHz |
| Argentina, Chile, Colombia, Ecuador, Peru | 915-928 MHz | 6 m to 54 MHz, 2 m to 148 MHz. Unattended also on 7.047-7.050 and 50.6-50.8 MHz |
| Brazil | 902-907.5 and 915-928 MHz | 6 m to 54 MHz, 2 m to 148 MHz, 33 cm. Unattended also on 50.6-50.8 MHz |
| Australia, New Zealand | 433 and 915-928 MHz | 6 m to 54 MHz, 2 m to 148 MHz |
| Indonesia, Malaysia, Singapore, Thailand, Vietnam | 920-923 MHz | |
| Japan | none: 920.5-922.3 MHz starts off, because it needs a radio that listens before it sends | Rows of its own on 80 m, 6 m, 2 m and 70 cm |
| Taiwan | 920-925 MHz | No unattended operation on HF |
| India | none: 865-868 MHz starts off, because it needs power control | 70 cm is 434-435 MHz only |
| Other Asia-Pacific | none | |

The worldwide 2.4 GHz band is on everywhere. Until you choose a region, it's the only
license-free band that is, so an attached radio on another one doesn't transmit. Changing the
region doesn't touch user rows or the rows that you switched yourself. The page lists the rows
of other regions when you ask for them. Countries within a region can differ, so check the rows
against your national rules.

## License-free bands

For attached radios whose configured frequency is between 863 and 870 MHz, the node limits its
transmitting time in any hour, following the sub-bands of CEPT ERC Recommendation 70-03, Annex 1:

| Frequency | Share of each hour |
| --- | --- |
| 865 to 868.6 MHz | 1% |
| 869.4 to 869.65 MHz | 10% |
| 869.7 to 870 MHz | 1% |
| The rest of 863 to 870 MHz | 0.1% |

## What the software does not check

- **Your country.** The region only chooses where the table starts, for a group of countries.
- **Transmit power and antenna gain,** on any band.
- **Duty cycle or dwell time outside 863 to 870 MHz,** for example the 1% of each hour in
  South-East Asia's 920 to 923 MHz band, unless the driver's configuration sets a limit.
- **Your license class** and the bands, modes and power that it allows.
- **Whether a person who enters a callsign holds a license.**
- **What a message says.** For example, amateur bands may not carry business traffic.
- **The settings of the radio itself.** If you change its frequency or power by hand, the
  node may not know.

Check these yourself, for your country and your equipment, before you transmit.

## Changing these rules

Changes that relax a limit need a cited rule. See
[CONTRIBUTING.md](../../CONTRIBUTING.md#radio-law).
