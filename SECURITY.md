# Security policy

DeadDuck handles hostile files, so flaws in it can put analysts at risk.

## Reporting a flaw

Do not open a public issue. Use **Report a vulnerability** on this repository's Security tab, or contact the repository owner privately if that button is not available.

Describe the effect and how to reproduce it. Do not attach live malware. Give its SHA-256 instead, or describe a harmless file that triggers the problem.

## What matters most

- A sample running code outside its isolated worker or sandbox
- A worker or sandbox reaching a network it should not
- Samples, hashes or case data leaving the computer without approval
- A sample altering a verdict, a finding's evidence or an AI permission

## Supported versions

There is no release yet. Fixes go to the main branch.
