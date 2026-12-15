# Security policy

AegisMANET may carry SOS alerts, medical information and the locations of vulnerable
people. We take reports seriously and are grateful for them.

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub:
**Security → Report a vulnerability** on this repository
([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).

If you can't use GitHub's form, email **[contact@aegismanet.org](mailto:contact@aegismanet.org)**
instead, with "security" in the subject.

Please don't open a public issue, discussion or pull request for a vulnerability.

A useful report says what is affected (crate, version or commit), how to reproduce it,
and what an attacker could do with it. Proof-of-concept code is welcome.

## What to expect

AegisMANET is maintained by volunteers, so these are aims rather than guarantees:

- acknowledgement within 7 days;
- a first assessment within 30 days;
- a fix or mitigation, then a GitHub security advisory crediting you (unless you prefer
  not to be named). We ask for up to 90 days before public disclosure, and will agree a
  date with you.

## Scope

In scope: everything in this repository, including the protocol and wire format, the
trust and key model, the host daemon (`am-node`) and its REST API and web UI, mail
gateways, firmware, and the radio legality controls (for example, a way to make a node
encrypt on amateur bands or transmit outside its licence profile).

Out of scope: radio jamming of the physical channel, which no protocol can prevent, and
issues in third-party dependencies that are already public (please report those
upstream; we track them through RustSec).

## Supported versions

AegisMANET is pre-release. Only the latest commit on `main` gets security fixes.
