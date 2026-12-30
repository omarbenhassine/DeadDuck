# Quick start

From nothing to a first case, on a computer that may be disconnected.

## What you need

- A 64-bit Linux computer (x86-64), or Windows with WSL2 and Docker Engine inside it. Docker Desktop, macOS and ARM are untested.
- [Docker Engine](https://docs.docker.com/engine/install/), and a user who may use it
- 8 GB of memory and 10 GB of free disk space

Use a dedicated, isolated computer for real malware, and read [Handling samples safely](safe-handling.md) first.

### On Windows

DeadDuck runs inside Ubuntu, which Windows runs through WSL2. This was done once on a real computer, with Ubuntu 24.04.

1. Install Ubuntu 24.04 as [Microsoft's guide](https://learn.microsoft.com/windows/wsl/install) says.
2. Inside Ubuntu, install Docker Engine as [Docker's guide for Ubuntu](https://docs.docker.com/engine/install/ubuntu/) says. Then [allow your user to run it](https://docs.docker.com/engine/install/linux-postinstall/).
3. Run every command on this page inside Ubuntu. If no browser opens later, copy the address from the terminal into a browser on Windows.

## 1. Download and check

From the [releases](https://github.com/omarbenhassine/deadduck/releases), get the installer, `deadduck-0.1.0b1-linux-x86_64.tar`, and its signature, `deadduck-0.1.0b1.sigstore.json`. If there is none on that page, the beta is not out yet. For another version, change the number in the commands below.

**[Check the download](verify.md) before you unpack it.** That takes about a minute. The page also says how to do it on a computer without a network.

If DeadDuck goes on another computer, copy the files there, for example on a USB drive.

You can also [build the installer yourself](#build-it-yourself).

## 2. Install it

```sh
tar -xf deadduck-0.1.0b1-linux-x86_64.tar
deadduck-0.1.0b1-linux-x86_64/install.sh
```

The installer needs no network. It first checks your computer, the free space and its own files, and changes nothing if something is missing. On Ubuntu and Debian it asks for `sudo` once, to allow DeadDuck's isolation layer. It ends with a check of the computer, which you can repeat with `deadduck doctor`.

DeadDuck goes into `~/.local`. For another folder, use `install.sh --prefix FOLDER`. If the installer is stopped, run it again.

If the shell does not find `deadduck` afterwards, open a new terminal, or add `~/.local/bin` to your `PATH`.

## 3. Open the practice case

```sh
deadduck practice
```

It is an invented email with a locked archive, and harmless. DeadDuck answers "2 findings to check". [The guide](practice.md) leads you from there in about five minutes.

To see how DeadDuck takes a file of yours, make the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/), which exists to test security tools. Your antivirus may react to it too:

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

The [guide to the web interface](web-interface.md) leads through every page.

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
| Find other cases that are related | `deadduck compare 1` |
| Find a name, address or hash in every case | `deadduck search bad.example` |
| Turn a program back into readable code | `deadduck decompile 3fa85f` |
| [Draft a rule](draft-rules.md) that finds similar files | `deadduck draft-yara 3fa85f` |
| Draft rules from what a sandbox saw | `deadduck draft-sigma 1` |
| Write a report | `deadduck report 1` |
| Run a file in [your own sandbox](sandbox.md) | `deadduck detonate 3fa85f` |
| Ask [your AI model](ai.md) what a case means | `deadduck explain 1` |
| Let [an AI program](ai.md) read a case | `deadduck share 1` |
| Delete a case and its samples | `deadduck purge 1` |

The [command line guide](cli.md) explains every command and option, with examples and a chapter on scripts. If something does not work, see [Troubleshooting](troubleshooting.md). The installer puts a copy of [these pages](README.md) into `~/.local/lib/deadduck/current/docs`.

[What DeadDuck can read](file-types.md) lists the kinds of files and what is looked at in each. [What DeadDuck tells you about a case](verdicts.md) explains the result. "Nothing stands out" never means that a file is safe.

[Known problems](known-problems.md) says what does not work and what was never tried. DeadDuck sends nothing by itself. [Privacy](privacy.md) says what stays on your computer, where, and what can leave it.

## Update

Read the [change log](../CHANGELOG.md) of the new version first. It says whether you can go back. [Check the download](verify.md), close DeadDuck, and run the new installer. Your cases stay. If the update is stopped in the middle, one complete version still works, and running the installer again finishes the work.

An update keeps one earlier version: its program, its exact analysis tools and its security profile. If the update changes the layout of the case database, a copy of the database from before stays too. At the end, the installer says how much space the earlier version takes. To free it:

```sh
~/.local/lib/deadduck/remove.sh --earlier
```

## Go back after a bad update

```sh
~/.local/lib/deadduck/go-back.sh
```

It works without a network, and also if the new version does not start. It asks before it changes anything. You can go back once, and only to the version from just before the last update. The newer version is then deleted.

If the update changed the layout of the case database, the earlier version cannot open it. Then `go-back.sh` puts back the copy from before the update. **Cases, notes and results since the update are not in that copy.** It lists those cases first. The newer database stays in the same folder, under a name such as `cases.db.v12.set-aside-20261229-101500.bak`.

Two things to know:

- **Purging a case deletes these copies**, because the case is in them too. After a purge there may be no way back, and `go-back.sh` then says so. If you purge a case after you went back, the newer database with its newer cases is deleted as well.
- Samples from cases that only the newer database has stay in the folder `samples`, encrypted. Purging another case does not delete them.

If you keep cases in another folder, name it with `--home FOLDER`.

## Remove DeadDuck

```sh
~/.local/lib/deadduck/remove.sh
```

This removes the program, the start command, the analysis tools of this installation, the earlier version and the security profile. It uses `sudo` if there is a security profile. **Your cases stay**, and it prints where they are. Docker, other images and other installations of DeadDuck are not touched. It also works if DeadDuck is broken. If the script itself is gone, start `remove.sh` from the unpacked installer. The file that you downloaded, its unpacked folder, and your reports and exports are yours to delete.

To delete the cases, samples and key as well:

```sh
~/.local/lib/deadduck/remove.sh --cases
```

It names the folder and the number of cases, and asks you to type a word. Nobody can bring them back afterwards. A drive can keep old copies of deleted data, and so can your [backups](backup.md).

### From version 0.0.1

That version did not record its analysis tools. So there is no way back to it after an update, and nothing deletes its tools for you. `docker image ls 'deadduck-*'` lists every image. Those of 0.0.1 have a plain version such as `1.0.0` as their tag, and so do images that you built from the source code. `docker image rm NAME:TAG` deletes one. Its security profile is `/etc/apparmor.d/deadduck-worker`.

## Build it yourself

You need Git, [uv](https://docs.astral.sh/uv/), [Node.js](https://nodejs.org/) 22 or newer, Docker, a network and 15 GB of free disk space. Building used 9 GB on one computer and 11 GB on another.

```sh
git clone https://github.com/omarbenhassine/deadduck.git
cd deadduck
uv sync
uv run python tools/make_bundle.py
```

This downloads the analysis tools and writes `dist/deadduck-VERSION-linux-x86_64.tar`. It took minutes on a fast connection, and over an hour on a slow one. Nobody signs this file, so write down the SHA-256 that it prints, and compare it with `sha256sum` after you copied the file.
