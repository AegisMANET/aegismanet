# Making a PACE plan

*A plan with no backup is no plan at all.*

A PACE plan lists four ways for your group to stay in touch, in the order you try them:
**Primary**, **Alternate**, **Contingency** and **Emergency**. Many emergency services and
amateur radio groups already use one.

This page suggests how AegisMANET can fit into such a plan. The example is a starting
point: your radios, distances and people are different, so change whatever doesn't fit.

> **Where this stands.** AegisMANET is early software: add it beside what your group already
> uses, and don't rely on it for anyone's safety.
>
> <!-- Update this line when more is tested, such as range. -->
> **Step A below works in a first test:** a short message has crossed from one node to another
> by radio, and its confirmation came back the same way. Range has not been tested yet. See
> [what has been tested](radios/index.md#what-has-been-tested).

## What the node does, and what people do

A node uses every link it has at the same time. If the internet goes down while a radio link
is up, messages take the radio, and nobody has to announce a change. If no link is up, the
node keeps each message until one returns or the message expires.

The plan covers what software can't do: who sets up which radio, when people start listening
elsewhere, and what they do if the node itself is down.

## Example: a neighborhood group

| Step | How you stay in touch | Move on when |
| --- | --- | --- |
| **P**rimary | AegisMANET over the internet and local Wi-Fi | The internet or the power goes out |
| **A**lternate | AegisMANET over local radio, amateur or license-free | You have heard no other node for an hour |
| **C**ontingency | Voice, on an agreed channel at fixed times, such as every hour on the hour | Nobody answers at two check-ins in a row |
| **E**mergency | On foot: a runner, a noticeboard and a meeting point | |

**Moving on doesn't mean switching off.** Leave the node running at every step. It delivers
what it holds when a link returns.

**Why an hour in step A?** On slow packet radio, nodes save airtime by announcing themselves
as rarely as every 15 minutes or so. A shorter silence may mean nothing. You can see when
each node was last heard under **Network**, **Nodes in contact**.

## Get step A ready beforehand

If a radio link is already running, step A starts by itself. These points are easy to miss:

- **Set up and test the radio now.** [Tested radios and TNCs](radios/index.md) has the
  settings for the hardware we have used. Every station needs the same channel settings.
- **Decide what the radio does when nobody is there.** Amateur links don't transmit in
  unattended operation until the operator allows it, under **Communications**,
  **Radio Policy**.
- **Decide whose messages amateur links carry.** By default, messages from people without a
  license wait for another kind of link, apart from emergency traffic. Declaring an emergency
  on the node, or changing the setting on the same page, lets them through. See
  [Radio licensing](design/radio-licensing.md#messages-for-people-without-a-license).
- **Keep messages short.** Everyone in range shares the channel, and the slowest radio links
  hold long messages back for a faster link.
- **Know how long messages wait.** By default, a chat message to one node expires after 24
  hours, one to a channel after 6 hours, and an SOS after 72 hours. If it still matters, send
  it again or use the next step.

You are responsible for operating legally where you are.

## Advice for any plan

- **Don't let two steps share a weak point.** Home internet and mobile data often fail
  together, so count them as one. A repeater may need the same mains power as your router, so
  agree on a direct channel too. If the radio in step A is wired to a computer, use another
  one for voice.
- **Don't make every step AegisMANET.** If our software fails, C and E must still work.
- **Plan for power.** Write down what runs each step without mains, and for how long.
- **Agree on the triggers and times beforehand.** You can't arrange them once you have lost
  contact.
- **Choose steps everyone can use.** Not everyone has a license, a radio or a smartphone, or
  can walk far.
- **Put a time and a sender on every message.** One passed on by voice or on paper may also
  arrive later through the mesh.
- **Print the plan.** Give everyone a paper copy.
- **Practice the lower steps,** for example every three months. Turn off the internet and see
  what still works, then change the plan.

## Your plan

Copy this, fill it in and print it.

| | How | Who sets it up | Power without mains | Move on when |
| --- | --- | --- | --- | --- |
| **P** | | | | |
| **A** | | | | |
| **C** | | | | |
| **E** | | | | |

- **Radio channels** (frequency, mode, settings):
- **Voice check-in times:**
- **Noticeboard and meeting point:**
- **Who checks on people who can't be reached:**
- **Next practice:**

## Read more

The US agency CISA publishes a short general guide,
[Leveraging the PACE Plan into the Emergency Communications Ecosystem](https://www.cisa.gov/resources-tools/resources/leveraging-pace-plan-emergency-communications-ecosystem).

If you try a plan like this, please tell us what worked and what didn't: [open an
issue](https://github.com/AegisMANET/aegismanet/issues/new) or write to
[contact@aegismanet.org](mailto:contact@aegismanet.org).
