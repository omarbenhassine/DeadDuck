# Known problems

> **Detection has not been measured on real malware.** Nobody knows how much DeadDuck misses. "Nothing stands out" never means that a file is safe.

This page is for version 0.1.0b2, the public beta. The most serious problems come first. "Since 0.0.1" means that it was never different. Versions 0.0.1 and 0.1.0b1 were never published.

Is something missing here? [Open an issue](https://github.com/omarbenhassine/deadduck/issues). If it could put analysts at risk, follow the [security policy](../SECURITY.md) instead.

## Safety

### Nobody outside the project has tested the isolation

- **What happens:** DeadDuck's own [trial](trials/2026-12-isolation.md) tried common ways out of a worker, and all failed. No outside person has tried. An unknown flaw in gVisor, Docker or the Linux kernel could still let a sample out.
- **Who:** everybody who opens real malware
- **Meanwhile:** use a separate computer that holds nothing you care about, and follow [Handling samples safely](safe-handling.md).
- **Since:** 0.0.1

### Whoever may use Docker has the power of an administrator

- **What happens:** DeadDuck needs a user who may run `docker`. Such a user, and every program that this user starts, can take over the computer. This is how [Docker works](https://docs.docker.com/engine/security/#docker-daemon-attack-surface).
- **Who:** everybody, above all on a shared computer
- **Meanwhile:** install DeadDuck on a computer of its own.
- **Since:** 0.0.1

### The analysis tools have known flaws

- **What happens:** on 29 December 2026, a scan of the 26 images found 143 publicly known flaws in their parts. 3 are critical and 39 high. Most have no repair yet. For most of the serious ones, no way was found for a sample to reach them. For three of them, that could not be ruled out.
- **Who:** everybody who opens files from attackers
- **Meanwhile:** a sample that uses one of these flaws still has to break the walls around its worker. Install new versions of DeadDuck, because only they bring repaired tools.
- **Since:** 0.0.1. [What the scan found, and what it cannot see](testing.md#known-flaws-in-the-images)

### One person maintains DeadDuck

- **What happens:** nobody else has to approve a change. Whoever takes over the maintainer's GitHub account could release a harmful version with a valid signature.
- **Who:** everybody
- **Meanwhile:** the signature proves which commit a file was built from, so you can read that code. [What a signature proves](verify.md)
- **Since:** 0.0.1

### The case database is not encrypted

- **What happens:** samples are encrypted, but file names, findings, addresses and notes are not. Other users of the computer cannot read them. Somebody who has the disk can.
- **Who:** everybody whose cases are confidential
- **Meanwhile:** use an encrypted disk. [What is stored, and where](privacy.md)
- **Since:** 0.0.1

## Results

### False alarms are known only in part

- **What happens:** none of 346 harmless files raised an alarm in December 2026. They came from open-source projects. Office mail, signed installers and commercial software may do worse.
- **Who:** everybody
- **Meanwhile:** look at the evidence of each finding before you act on it. [What was tried](testing.md#false-alarms)
- **Since:** 0.0.1

### A sample can make a tool keep silent

- **What happens:** a sample that takes over an analysis tool can stop it from reporting anything, or make it say something false about that sample. It cannot change the results of other checks.
- **Who:** everybody who opens files from attackers
- **Meanwhile:** never take a check without findings as proof. [What stays possible](threat-model.md#2-between-a-workers-answer-and-deadduck)
- **Since:** 0.0.1

### Behaviour that shows only when a program runs is not seen

- **What happens:** DeadDuck reads files and does not run them. A program that loads its harmful part later can look ordinary.
- **Who:** everybody
- **Meanwhile:** use a sandbox of your own for files that matter, and give DeadDuck its [report](file-types.md#reports-from-a-sandbox).
- **Since:** 0.0.1

### Some files are recognised, but not opened

- **What happens:** examples are installers made with Inno Setup, encoded scripts (`.vbe`, `.jse`), ARM code inside Android apps, and locked files without their password.
- **Who:** everybody who gets such files
- **Meanwhile:** read the list of what was not checked, which every case has. [The whole list](file-types.md#what-is-not-read-yet)
- **Since:** 0.0.1

### No check reads the recovered code of .NET programs

- **What happens:** DeadDuck recovers the code, but no check looks at it. So "Nothing stands out" says even less for a .NET program than for other files.
- **Who:** everybody who opens .NET programs
- **Meanwhile:** read the recovered code yourself, with `deadduck decompile`.
- **Since:** 0.0.1

### RAR archives have no automated test

- **What happens:** 7-Zip opens them, but no test would notice if that broke.
- **Who:** everybody who gets RAR archives
- **Meanwhile:** check with `deadduck tree` that the files inside appear.
- **Since:** 0.0.1

### Large programs take long

- **What happens:** the check for a program's abilities, and turning a program back into code, can take up to 15 minutes for each file. Then they are stopped, and listed as not checked.
- **Who:** everybody who opens large programs
- **Meanwhile:** quick results appear first. `--quick` leaves the slow checks out.
- **Since:** 0.0.1

### Raised limits are not remembered

- **What happens:** if you raised a limit for `deadduck scan`, `deadduck resume` starts with the usual limits again.
- **Who:** everybody who changes limits
- **Meanwhile:** give the limit again with `resume`. [Work options](cli.md#work-options)
- **Since:** 0.0.1

## Updating, going back and deleting

### Going back can cost you cases

- **What happens:** if an update changed the layout of the database, going back brings back the copy from before the update. Cases, notes and results since then are not in it. You can go back only once.
- **Who:** everybody who goes back after such an update
- **Meanwhile:** save the reports that you need first. `go-back.sh` lists the cases before it changes anything. [Go back after a bad update](quick-start.md#go-back-after-a-bad-update)
- **Since:** 0.1.0b2. Version 0.0.1 had no way back at all

### Deleting a case can remove the way back

- **What happens:** older copies of the database hold the deleted case too, so they are deleted with it. This is on purpose.
- **Who:** everybody who deletes a case soon after an update
- **Meanwhile:** see that the new version works before you delete a case.
- **Since:** 0.1.0b2

### Deleted data can stay on the drive

- **What happens:** drives and backups can keep old copies of deleted files. No test checks a real drive for them. Records of approved sandbox runs also stay, on purpose. [What deleting does not reach](privacy.md#what-this-does-not-protect)
- **Who:** everybody who has to prove that something is gone
- **Meanwhile:** use an encrypted disk, and delete old backups too.
- **Since:** 0.0.1

## Never tried

None of this was ever tested. It may work, fail, or give wrong results.

| Never tried | Who is affected | Meanwhile | Since |
|---|---|---|---|
| Real malware | Everybody | Do not rely on DeadDuck alone | 0.0.1 |
| Installing on a clean computer. This version was tested only on cloud computers, which had Docker and developer tools already | Everybody | Open the [practice case](practice.md) first. If something fails, look at [Troubleshooting](troubleshooting.md) | 0.1.0b2 |
| A real CAPE sandbox. Everything ran against an imitation | Everybody who connects one | Compare the case with CAPE's own report | 0.0.1 |
| A real AI model or AI program | Everybody who connects one | Check each suggestion against its evidence | 0.0.1 |
| Docker Desktop and Podman | Users of those | Use Docker Engine | 0.0.1 |
| ARM processors and macOS. There is no installer for them | Users of those | Use Linux on x86-64 | 0.0.1 |
| Linux distributions other than Ubuntu 24.04 | Users of those | Use Ubuntu 24.04, or open the [practice case](practice.md) first | 0.0.1 |
| Installing this version on Windows with WSL2, updating it, going back and removing it. Only 0.0.1 was installed there | Users of Windows | [Back up](backup.md) your cases first | 0.1.0b2 |
| Browsers other than Chromium, and screen readers | Users of those | Use the terminal, which offers the same results | 0.0.1 |
| The memory of an infected computer | Users of Volatility | Read Volatility's own output too | 0.0.1 |
| A team in daily use | Nobody, unless you turned it on | Leave the team server off | 0.0.1 |

The kinds of files that are [called experimental](testing.md#kinds-of-files-called-experimental) were tried only on few files, or on files made for the tests.

## Functions that are off or experimental

### An AI program with a terminal can approve its own requests

- **What happens:** DeadDuck asks in the terminal before a sample goes to a sandbox. An AI program that can type in your terminal can answer there itself. The warning about texts that try to give an AI orders also misses many of them.
- **Who:** everybody who connects an AI program
- **Meanwhile:** give no AI program a terminal on the computer that holds your samples. [AI and MCP](ai.md)
- **Since:** 0.0.1

### A shared case leaves the computer

- **What happens:** if the AI does not run on your computer, the case that you share goes to the company behind it. Nothing in the web interface shows which cases are shared.
- **Who:** everybody who uses `deadduck share` or `deadduck explain`
- **Meanwhile:** use a model on your own computer. `deadduck unshare` ends sharing, but takes nothing back.
- **Since:** 0.0.1

### Firmware and the team server are off

- **What happens:** the installer has no firmware check. The team server is off, has no second factor at sign-in, and [gives colleagues three small hints](team.md#what-others-can-still-notice) about cases that are not theirs.
- **Who:** everybody who needs one of them
- **Meanwhile:** if you turn the team server on, keep it inside your own network.
- **Since:** 0.0.1
