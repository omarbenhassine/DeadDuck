# Change log

What changed for the people who use DeadDuck. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Before 1.0, any new version can change commands and files. This page then says so, and says whether you can go back.

## [0.1.0b2] - 2027-01-01

The first public beta. Version 0.1.0b1 was signed but never published, because the command for checking the download did not work. It is for blue teams who want to try DeadDuck, first on harmless files.

**Read the [known problems](docs/known-problems.md) before you rely on anything.** Detection has not been measured on real malware. DeadDuck shows evidence and gives no verdict.

### What it does

- Takes a suspicious file apart on your own computer, without a network: emails, archives, documents, scripts, programs and more. [The list](docs/file-types.md) says what is looked at in each, and what is not read.
- Shows what stands out, with the exact bytes, line or event behind each finding. It also lists what it could not check.
- Runs every analysis tool in a container of its own, with gVisor inside it and no network.
- Works in the terminal and in a local web interface, and writes a report.

### Added since the test version 0.0.1

- A ready-made installer. It is signed, and [you can check that](docs/verify.md) before you unpack it.
- [A practice case](docs/practice.md): a harmless, invented email that leads you through DeadDuck in about five minutes. Run `deadduck practice`, or use the button on the empty case list.
- [A way back](docs/quick-start.md#go-back-after-a-bad-update) after a bad update, with `go-back.sh`.
- [Complete removal](docs/quick-start.md#remove-deadduck), with `remove.sh`. Your cases stay, unless you ask for more.
- [A start page for all guides](docs/README.md), a guide to [the web interface](docs/web-interface.md), and a page for [when something does not work](docs/troubleshooting.md).
- [A page about privacy](docs/privacy.md), which says what is stored, where, and what can leave your computer.
- A list of every part of the installer with its licence, and the source code of those parts whose licence asks for it.

### Changed

- The guides are in the folder `docs` of the installation now.
- A library in the file type check no longer tries to report on its use to Microsoft. It never could, because the tools run without a network.

### Off in the beta

- The check for firmware, which is not in the installer
- The [team server](docs/team.md), and a database on PostgreSQL

Sandbox, AI and several kinds of files are [experimental](docs/testing.md).

### Before you update

- **From 0.0.1:** your cases stay. There is no way back to 0.0.1, so [save a copy](docs/backup.md) first. [What 0.0.1 leaves behind](docs/quick-start.md#from-version-001) has to be deleted by hand.
- **From this version on:** you can go back once, to the version from just before the last update. If the update changed the layout of the database, cases from after the update are lost by going back. Deleting a case can remove the way back.

[0.1.0b2]: https://github.com/omarbenhassine/deadduck/releases/tag/v0.1.0b2
