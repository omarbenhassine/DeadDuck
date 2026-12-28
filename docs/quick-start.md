# Quick start

From nothing to a first case, on a computer that may be disconnected.

## What you need

- A 64-bit Linux computer (x86-64), or Windows with WSL2 and Docker Engine inside it. Docker Desktop, macOS and ARM are untested.
- [Docker Engine](https://docs.docker.com/engine/install/), and a user who may use it
- 8 GB of memory and 15 GB of free disk space. Building used 9 GB on one computer and 11 GB on another

Use a dedicated, isolated computer for real malware, and read [Handling samples safely](safe-handling.md) first.

### On Windows

DeadDuck runs inside Ubuntu, which Windows runs through WSL2. This was done once on a real computer, with Ubuntu 24.04.

1. Install Ubuntu 24.04 as [Microsoft's guide](https://learn.microsoft.com/windows/wsl/install) says.
2. Inside Ubuntu, install Docker Engine as [Docker's guide for Ubuntu](https://docs.docker.com/engine/install/ubuntu/) says. Then [allow your user to run it](https://docs.docker.com/engine/install/linux-postinstall/).
3. Run every command on this page inside Ubuntu. If no browser opens later, copy the address from the terminal into a browser on Windows.

## 1. Build the installer

Do this once, on a computer with a network, Docker, Git, [uv](https://docs.astral.sh/uv/) and [Node.js](https://nodejs.org/) 22 or newer:

```sh
git clone https://github.com/omarbenhassine/DeadDuck.git
cd DeadDuck
uv sync
uv run python tools/make_bundle.py
```

This writes `dist/deadduck-VERSION-linux-x86_64.tar` and prints its SHA-256. Write the SHA-256 down.

## 2. Install it

Copy the file to the other computer, for example on a USB drive. Compare its SHA-256 first, so you know that it is the file you built:

```sh
sha256sum deadduck-*-linux-x86_64.tar
tar -xf deadduck-*-linux-x86_64.tar
cd deadduck-*-linux-x86_64
./install.sh
```

The installer needs no network. On Ubuntu and Debian it asks for `sudo` once, to allow DeadDuck's isolation layer. It ends with a check of the computer, which you can repeat with `deadduck doctor`.

## 3. Scan a harmless test file

This makes the EICAR test file, which exists to test security tools:

```sh
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.txt
deadduck scan eicar.txt
```

DeadDuck answers "1 finding to check", and names the rule that matched. Look at the bytes behind it with the command after `NEXT`.

## 4. Open the web interface

```sh
deadduck gui
```

A browser opens. If none does, copy the address from the terminal. Then:

1. Drop files on the page. Each becomes a case of its own, unless you choose to keep them together.
2. Watch the findings appear. Quick checks answer first, and slower ones may add more.
3. Click a finding to see the bytes behind it.
4. Open **Report** to write notes, choose the findings, and save the result as HTML, PDF, JSON or STIX.

Only this computer can reach the page, and only with the address from the terminal. Keep that address to yourself. Press Ctrl-C in the terminal to stop.

If DeadDuck runs on another computer, for example an isolated one, reach it through SSH: start `deadduck gui --no-browser --port 8765` there, run `ssh -L 8765:127.0.0.1:8765 THAT-COMPUTER` here, and open the address that it printed.

## 5. Work with a case in the terminal

| To do this | Run |
|---|---|
| See the result again | `deadduck case 1` |
| See which file came out of which | `deadduck tree 1` |
| Open a finding with its evidence | `deadduck show F-1` |
| List addresses and hashes to search for | `deadduck iocs 1` |
| Open a locked archive | `deadduck add-password 1` |
| Find earlier cases that are related | `deadduck compare 1` |
| Find a name, address or hash in every case | `deadduck search bad.example` |
| Turn a program back into readable code | `deadduck decompile 3fa85f` |
| [Draft a rule](draft-rules.md) that finds similar files | `deadduck draft-yara 3fa85f` |
| Draft rules from what a sandbox saw | `deadduck draft-sigma 1` |
| Write a report | `deadduck report 1` |
| Run a file in [your own sandbox](sandbox.md) | `deadduck detonate 3fa85f` |
| Ask [your AI model](ai.md) what a case means | `deadduck explain 1` |
| Let [an AI program](ai.md) read a case | `deadduck share 1` |
| Delete a case and its samples | `deadduck purge 1` |

The [command line guide](https://github.com/omarbenhassine/DeadDuck/blob/main/docs/cli.md) explains every command and option, with examples and a chapter on scripts.

[What DeadDuck can read](https://github.com/omarbenhassine/DeadDuck/blob/main/docs/file-types.md) lists the kinds of files and what is looked at in each. [What DeadDuck tells you about a case](https://github.com/omarbenhassine/DeadDuck/blob/main/docs/verdicts.md) explains the result. "Nothing stands out" never means that a file is safe.

## Update or remove DeadDuck

To update, build a new installer and run it. Your cases stay.

To remove the program, delete `~/.local/lib/deadduck` and `~/.local/bin/deadduck`. Your cases and samples are in `~/.local/share/deadduck`. Deleting that folder removes them for good. The file `key` in it opens the samples, so [back up the whole folder](backup.md). If the key is missing, DeadDuck stops and says so. `docker image ls 'deadduck-*'` lists the analysis tools, which `docker image rm` deletes.
