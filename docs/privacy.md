# Privacy

**In short:** DeadDuck works on your computer and sends nothing by itself. It has no account, no telemetry and no search for updates. A case leaves the computer only if you do something that sends it. Two things need care: the case database is not encrypted, and the key of the samples lies beside them.

This page describes the software, as read from its code on 2026-12-29. It is not legal advice. Your organisation decides whether and how you may keep other people's files. For questions about this page, open an [issue](https://github.com/omarbenhassine/deadduck/issues). Never put case data there.

## What stays on your computer

These are the usual places. With `--prefix` the program is elsewhere, and with `DEADDUCK_HOME` the cases are.

| Where | What it is | Encrypted | What removes it |
|---|---|---|---|
| `~/.local/share/deadduck/samples/` | Every file that you scanned, and every file found inside one | Yes, with the key below | `deadduck purge`, if no other case has the file |
| `~/.local/share/deadduck/key` | The key of the samples | **No** | You, by deleting the folder |
| `~/.local/share/deadduck/cases.db` | The cases: file names, findings, addresses found, pieces of text and code, notes, who judged what. Beside it are short-lived files that begin with the same name | **No** | `deadduck purge` removes one case. The record of [approvals](safe-handling.md#approvals) stays, with the hash of the file and no name |
| `~/.local/share/deadduck/case-*.lock` | Empty. Keeps two programs from working on the same case | Nothing to encrypt | You, by deleting the folder |
| `~/.local/share/deadduck/cases.db.v*.bak` | Only after an update that changed the database: a copy of all cases from before | **No** | `deadduck purge` of any case |
| `~/.local/share/deadduck/*.toml` | Only if you made one: the settings of your sandbox, model or team database. Can hold a password | **No** | You |
| `deadduck-case-*` | Only if you ask: reports and exports, in the folder where you were | Samples from `export` are in an archive with the well-known password `infected`. **Nothing else is** | You |
| `~/.local/lib/deadduck/` | The program, and one earlier version after an update | No | `remove.sh` |
| `~/.local/bin/deadduck` | The start command | No | `remove.sh` |
| `/etc/apparmor.d/deadduck-worker-*` | Only on Ubuntu, Debian and others with AppArmor: the rules of the isolation layer | No | `remove.sh` |

The analysis tools are images in Docker, with names that begin with `deadduck-`. They hold no case data, and `remove.sh` removes them. A container gets one sample, works without writing to the disk, and is deleted after the check.

`remove.sh` leaves your cases alone, unless you ask for more. [Quick start](quick-start.md) says how.

**Who can read it.** Only your account can open the files with your cases, and so can an administrator of the computer. The program itself can be read by anyone, and holds nothing of yours. Reports and exports get the usual rights of your system, which may let others on the computer read them.

## What this does not protect

- **The case database is not encrypted.** Whoever can read your files can read names, findings and addresses. Encrypt the drive.
- **The key lies beside the samples.** Encryption keeps you from starting a sample by accident, and antivirus from deleting it. It does not stop anybody who uses your account, or who has a copy of the whole folder.
- **Purging a case does not reach copies.** DeadDuck overwrites the case in its database, and the start of the encrypted sample. Backups, reports, exports and the history of your terminal stay. So can old copies on a modern drive.
- **The browser** keeps the address of the web interface in its history, without the secret part that opens it.

## What can leave, and only if you act

| You do this | What is sent | To whom | How to stop it |
|---|---|---|---|
| Approve a run in [a sandbox](sandbox.md) | The file with its name | The sandbox in your settings. DeadDuck refuses addresses on the internet. If you approve `live`, the running file can reach the internet from there | Do not approve, or delete `sandbox.toml` |
| Share a case with [an AI program](ai.md) | What the program asks for: names, findings, some bytes, code. Never a whole sample | The program that you connected, and most send it on to the company that runs the model | `deadduck unshare`. **What it has read, it may keep** |
| Ask a model with `deadduck explain` | The strongest findings, recorded events and code | The model in your settings. For one that is not on this computer, you must share the case first | Delete `ai.toml` |
| Use [a team server](team.md), which is off in the beta | Everything that a colleague may see | The colleague's browser, and your PostgreSQL server if you set one up | Stop the server |
| Pass on a report or an export | What is in it. Read it first: it names files and addresses | Whoever gets it | |

## Around DeadDuck

- **Downloading** DeadDuck from GitHub shows GitHub your network address. GitHub counts the downloads of each file, and everybody can see that number.
- **[Checking a download](verify.md)** with a network asks GitHub and Sigstore for the keys that they trust. It tells them nothing about your file.
- **Installing and removing** use `sudo` on Ubuntu and Debian. If your computer does not know its own name, `sudo` asks your network's name server for it, as with every other command. Ubuntu usually keeps that name in `/etc/hosts`.
- **Building from the source code** downloads parts from about ten sites. Installing a finished installer needs no network.

## Inside the analysis tools

DeadDuck contains programs that other people wrote. One of them tries to report on its use: onnxruntime from Microsoft, which the [file type check](file-types.md) needs. DeadDuck switches this off. It could not have worked before either, because every analysis tool runs in a container without a network. The [threat model](https://github.com/omarbenhassine/deadduck/blob/main/docs/threat-model.md#1-between-a-sample-and-the-computer) names the tests for that.

## How this page was checked

GitHub's checks install DeadDuck from nothing on Ubuntu 24.04. Then they scan a file, open the practice case, use the web interface, write a report and purge a case. Two tests watch this:

- One records every attempt to reach another computer, also an attempt that fails. There was none, on a computer that knows its own name.
- The other looks for every file that appeared on the disk, and compares it with the table above. It also fails if the table names a place that stays empty.

**Not tested:** what a browser sends by itself, what Docker sends by itself, and other systems than Ubuntu 24.04.
