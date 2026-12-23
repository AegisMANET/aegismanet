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
4. **The operator.** Amateur links also depend on whether somebody is present.

If any of them says no, the frame isn't sent, and the node shows the reason on its page.
Where something is unknown, the stricter reading applies. The code is in
[`crates/am-host/src/policy.rs`](../../crates/am-host/src/policy.rs), and it runs for every
driver and every router.

A radio that isn't type-approved, such as a software-defined or home-built transmitter, may
transmit only on amateur links.

## Mode profiles

| Profile | Amateur links | Other links |
| --- | --- | --- |
| `unlicensed` (default) | Off | Allowed |
| `licensed` | Allowed, unencrypted, no public bulletins | Allowed |
| `emergency` | Off | Allowed |
| `licensed-emergency` | Allowed, unencrypted, public bulletins allowed | Allowed |

Declaring an emergency changes which messages go first. It does **not** unlock more power,
other bands or encryption on amateur links. The one legal rule it changes is that amateur
links may carry public bulletins, which amateur rules allow in emergencies (in the US, 47
CFR 97.113(b) and 97.403).

Profiles are data files, in
[`crates/am-host/profiles`](../../crates/am-host/profiles), so a deployment can add its own.
A changed profile can also be wrong, so have someone who knows the local rules check it.

## Amateur mode

Amateur mode is off until the operator turns it on, under **Node setup**, **Mode and
licence**. The operator enters a callsign and accepts this declaration:

> I hold a valid amateur radio licence for this callsign. I will operate this station only
> within the privileges of that licence and the rules of the country where it transmits,
> and I am responsible for its transmissions.

The software can't check a license. It records that the declaration was made, and when.
Changing the callsign clears it.

On amateur links:

- **Nothing encrypted is sent.** Messages are signed, which leaves the text readable.
- **The station identifies itself** with the operator's callsign. Where the link's own
  address field can't hold the full callsign, the node sends it as plain text before the
  first transmission, at least every 10 minutes while transmitting, and after 30 seconds
  of quiet.
- **Somebody must be present.** Presence lapses four hours after the operator last did
  something at the node (you can change the time). After that, the link stops transmitting.
  Two other settings exist, for operators whose rules allow automatic stations:
  `respond-only`, which only answers stations that call, and `full`.
- **The frequency can be read back from the radio** before each frame, through Hamlib
  `rigctld` or FLRig. The frame is held if the radio is outside the allowed segments. This
  is optional. On HF, the operator must list the allowed segments. Without this read-back,
  the node trusts the frequency you configured and can't tell where the radio really is.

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

- **Your country.** There are no regional tables yet. A crate for them (`am-regulatory`) is
  planned.
- **Transmit power and antenna gain,** on any band.
- **Duty cycle or dwell time outside 863 to 870 MHz,** for example in the US 902 to 928 MHz
  band, unless the driver's configuration sets a limit.
- **Your license class** and the bands, modes and power that it allows.
- **What a message says.** For example, amateur bands may not carry business traffic.
- **The settings of the radio itself.** If you change its frequency or power by hand, the
  node may not know.

Check these yourself, for your country and your equipment, before you transmit.

## Changing these rules

Changes that relax a limit need a cited rule. See
[CONTRIBUTING.md](../../CONTRIBUTING.md#radio-law).
