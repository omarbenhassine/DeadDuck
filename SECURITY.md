# Security policy

DeadDuck handles hostile files, so flaws in it can put analysts at risk.

## Reporting a flaw

Do not open a public issue. Use **Report a vulnerability** on this repository's Security tab, or contact the repository owner privately if that button is not available.

Describe the effect and how to reproduce it. Do not attach live malware. Give its SHA-256 instead, or describe a harmless file that triggers the problem.

## What happens next

One person maintains DeadDuck, in their spare time. The aim is this, counted from your report:

| Step | Within |
|---|---|
| You get an answer that your report was read | 5 days |
| You hear if it is a flaw, and how serious | 14 days |
| A serious flaw is fixed, or users are told how to stay safe until it is | 30 days |
| The flaw is described in public, with thanks to you if you want that | 90 days |

If a step will take longer, you are told why and given a new date. If you hear nothing for 14 days, write again. After 90 days you are free to publish what you found. Nobody is paid for a report.

## What matters most

The [threat model](docs/threat-model.md) says what each wall is for, and which test checks it.

- A sample running code outside its isolated worker or sandbox
- A worker or sandbox reaching a network it should not
- Samples, hashes or case data leaving the computer without approval
- A sample altering a result, a finding's evidence or an AI permission

## Supported versions

| Version | Gets fixes |
|---|---|
| The newest one on the [releases page](https://github.com/omarbenhassine/deadduck/releases) | Yes |
| Every older one | No. Install the newest one |

A fix comes as a new version, because a published one cannot be changed. DeadDuck does not look for updates by itself. To hear of new versions, choose **Watch, Custom, Releases** on the [repository's page](https://github.com/omarbenhassine/deadduck).

If a version is harmful, a [security advisory](https://github.com/omarbenhassine/deadduck/security/advisories) says so. [How to check a download](docs/verify.md), and [how to go back](docs/quick-start.md#go-back-after-a-bad-update).
