# 5. Share the installer together with its source code

Status: accepted. Date: 2026-12-27.

## Decision

- The offline installer with its ready-made analysis tools may be published. Whether and when that happens is a later decision, and nothing is published because of this page.
- A file with the source code goes on the same page as the installer, and stays there as long as the installer does. `tools/make_sources.py` makes it.
- The firmware check is not in the installer, and is off unless the user turns it on.
- Every analysis tool holds the licence texts of what it is made of.

## Why

- All analysis tools share a Debian base with programs under the GPL. That licence lets anyone pass copies on, if they offer the source code too.
- The other way is that every user builds the tools. That takes a network, Node.js and several minutes, and fails when one of about ten download sites is down.
- Firmware analysis is off in the beta, as [decision 4](0004-launch-goals.md) says, so its tool would only make the download larger.

## Cost

- Each release needs a second, large file.
- When a tool gets a new version, the list in `tools/make_sources.py` has to follow. A test compares some of the versions.

## Consequences

- Ghidra and jadx come without a few libraries that DeadDuck does not use, and the packed Python without Tk and Berkeley DB. That avoids more source code to offer.
- Libraries built into larger ones were not all checked. The list of components that is planned for each release has to show them before the first one is published. Done on 2026-12-29: `tools/make_components.py` makes that list, and stops if a licence is not known.
- Nobody with legal training has read this.
