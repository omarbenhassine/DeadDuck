<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-on-dark.png">
  <img src="docs/images/logo-on-light.png" width="400" alt="DeadDuck. Malware analysis tool. The logo is a cartoon duck lying flat, with a report about a bug and a magnifier behind it.">
</picture>

# DeadDuck: malware analysis tool

DeadDuck takes a suspicious file apart on your own computer, and shows blue teams what stands out, with the evidence behind every finding.

[![Licence: MIT](docs/images/badge-licence.svg)](LICENSE)
![Platform: Linux x86-64, Windows through WSL2](docs/images/badge-platform.svg)
[![Status: public beta](docs/images/badge-status.svg)](docs/known-problems.md)

[Quick start](#quick-start) · [What it reads](#what-it-can-analyse) · [Safety](#safety) · [Limits](#limits-and-known-problems) · [Guides](#guides)

</div>

> [!WARNING]
> **Public beta. DeadDuck gives no verdict.** It shows evidence, and you decide. **Detection has not been measured on real malware.** Read the [known problems](docs/known-problems.md) first.
>
> **Never use real malware on an everyday computer.** Read [Safety](#safety) first.

![A DeadDuck case in the web interface. The email invoice.eml has four findings to check, and a note says that DeadDuck gives no verdict. Below are the files found inside it, the findings, and the line of the script that one finding points to.](docs/images/case.png)

*A case made from a harmless, made-up email. Selecting a finding shows the bytes behind it.*

## Why DeadDuck

- **You can check every finding.** It points to exact bytes, a line, a function or an event. DeadDuck refuses a finding whose evidence is not in the file.
- **It follows what is hidden inside.** An email can lead to an archive, a script and a decoded command. Each one is checked in the same case.
- **It says what it did not see.** Failed and missing checks are listed in every case.
- **It works offline.** Neither installing nor scanning needs a network. A sample goes to a sandbox only after you approve that run.
- **AI is optional and experimental.** An AI can suggest findings in cases that you share with it. [It cannot add or change a finding](docs/ai.md).

Use it from the command line, in a local web GUI, or from an AI program through its MCP server.

## Quick start

**You need**

- Linux on x86-64, or Windows with Ubuntu in WSL2. Ubuntu 24.04 was tested. Docker Desktop, macOS and ARM were not.
- [Docker Engine](https://docs.docker.com/engine/install/), and a user who may run `docker`
- 8 GB of memory and 10 GB of free disk space

On Windows, run every command inside Ubuntu.

### 1. Install

Get the installer and its signature from the [releases](https://github.com/omarbenhassine/deadduck/releases). If there is none on that page, the beta is not out yet. **[Check the download](docs/verify.md) before you unpack it.** Then:

```sh
tar -xf deadduck-0.1.0b1-linux-x86_64.tar
deadduck-0.1.0b1-linux-x86_64/install.sh
```

It needs no network. On Ubuntu and Debian, it asks for `sudo` once, to allow the isolation layer. It ends with a check of your computer:

```text
  ✓ Analysis tools   25 of 25 ready
  ✓ Isolation        a worker ran in gVisor

DeadDuck is ready.
```

If the shell does not find `deadduck` afterwards, open a new terminal, or add `~/.local/bin` to your `PATH`.

### 2. Open the practice case

A harmless, invented email shows you how DeadDuck works. It is part of the program.

```sh
deadduck practice
```

```text
Case 0001   Practice case   5 files   5 s

NOTE    This is DeadDuck's practice case. Everything in it is invented, so do not put
        its addresses or hashes on a block list. It says nothing about how much
        malware DeadDuck finds.

RESULT  ▲ 2 findings to check
        Look at the evidence below and decide.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
  + Starts PowerShell with an encoded command, which hides what it does       F-5     high
  + The receiving server could not confirm the sender (DMARC, SPF failed)     F-2     medium

NEXT  deadduck show F-5
```

[The guide](docs/practice.md) leads you through it in about five minutes. [Pictures](docs/demo.md) show the same in the web interface.

### 3. Open the web interface

```sh
deadduck gui
```

Your browser opens with the case in the list. If it does not, copy the address from the terminal. Only this computer can reach the page. Press Ctrl-C to stop.

The [full quick start](docs/quick-start.md) covers Windows, computers without a network, updating, going back and removing.

## What it can analyse

"Tested" means tried on real, **harmless** files, to look for false alarms. Nothing here was tested on real malware.

| Files | State |
|---|---|
| Scripts and web pages | Tested |
| Office documents, PDF and email | Tested, with few PDF files |
| Windows programs | Tested, on small programs |
| Linux programs | Tested, on 14 programs |
| ZIP and other archives | Tested. RAR has no automated test |
| .NET programs | Experimental. No check reads their recovered source code |
| Windows shortcuts and installers | Experimental |
| Android apps and macOS programs | Experimental |
| Disk images | Experimental |
| Firmware | Experimental, and [off unless you turn it on](docs/file-types.md#firmware-is-off) |
| Network captures | Experimental |
| CAPE, Tracee and Volatility results | Experimental |

[What DeadDuck can read](docs/file-types.md) lists what is looked at in each kind, and what is not read yet.

## How it works

```mermaid
flowchart TD
    A[Suspicious file] --> B[DeadDuck stores it encrypted<br/>and never interprets it]
    B --> C[Isolated worker<br/>one tool, one file, no network]
    C -- files found inside --> B
    C --> D[Findings with evidence]
    D --> E[Fixed rules]
    E --> F[Findings to check<br/>and what was not checked]
```

The rules are few, so you can [check them by hand](docs/verdicts.md). Slow tools run after the quick ones and may add findings.

DeadDuck does not run samples itself. It can [send one to your own CAPEv2 sandbox](docs/sandbox.md) on another machine, after you approve it. So far this was tried only against an imitation of CAPE.

## Safety

**Never handle real malware on an everyday computer.** Use a separate, isolated one that holds nothing you care about. Read [Handling samples safely](docs/safe-handling.md) first.

**What isolation does.** Each tool runs in a throwaway container with gVisor inside it. It has no network, no administrator rights, a read-only system, and limits on time and memory. A [trial](docs/trials/2026-12-isolation.md) tried common ways out, and all failed.

**What it does not promise.** An unknown flaw in gVisor, Docker or the Linux kernel could still let a sample out. Also, a user who may run `docker` has [the same power as an administrator](https://docs.docker.com/engine/security/#docker-daemon-attack-surface). Consider that before you install DeadDuck on a shared computer.

**Found a vulnerability?** Do not open a public issue. Follow the [security policy](SECURITY.md).

## Limits and known problems

**Detection has not been measured on real malware.** Missed malware is likely. "Nothing stands out" never means that a file is safe.

The [known problems](docs/known-problems.md) say what else can go wrong, who is affected and what to do meanwhile. Nobody outside the project has tested the isolation yet, and a real sandbox and a real AI model were never tried. [What was tested](docs/testing.md) has the results.

**Passing the installer on has conditions.** Some tools in it ask you to offer their source code too. [Read the licences](docs/licences.md) first.

## Guides

**[Start here](docs/README.md)** if you are new: it gives the pages in a good order, and explains the words that they use.

| To do this | Read |
|---|---|
| Install, update, go back or remove DeadDuck | [Quick start](docs/quick-start.md) |
| Check that a download is genuine | [Check a download](docs/verify.md) |
| Learn how DeadDuck works, on a harmless example | [Practice case](docs/practice.md) and [pictures](docs/demo.md) |
| See what does not work, and what was never tried | [Known problems](docs/known-problems.md) |
| See what changed between versions | [Change log](CHANGELOG.md) |
| Work in the browser | [Web interface](docs/web-interface.md) |
| Look up a command, or call it from a script | [Command line guide](docs/cli.md) |
| Solve a problem | [Troubleshooting](docs/troubleshooting.md) |
| Back up your cases, and restore them | [Back up and restore](docs/backup.md) |
| Understand a result | [What DeadDuck tells you](docs/verdicts.md) and [file types](docs/file-types.md) |
| Run samples in a sandbox | [Sandbox](docs/sandbox.md) and [lab setup](docs/lab.md) |
| Connect an AI program or model | [AI and MCP](docs/ai.md) |
| Share cases with colleagues (off in the beta) | [Team server](docs/team.md) |
| Write detection rules | [Draft rules](docs/draft-rules.md) and [rule bundles](docs/rule-bundles.md) |
| See what stays on your computer, and what can leave it | [Privacy](docs/privacy.md) |
| See what DeadDuck protects, and what no test covers | [Threat model](docs/threat-model.md) |
| Add a screen, or review the interface | [Interface design](docs/design.md) |
| Add support for a file type | [Writing a plugin](docs/writing-plugins.md) |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the rules and the checks to run. [Design decisions](docs/decisions) explain why things are the way they are. [How a release is made](docs/releasing.md) is for the owner.

To run the tests, you need Git, [uv](https://docs.astral.sh/uv/) and Python 3.13, which uv can get:

```sh
uv sync
uv run pytest
```

Never add live malware, not even in an encrypted archive. DeadDuck is defensive, so changes that create or improve malware are not accepted.

## Licence and credits

DeadDuck is under the [MIT licence](LICENSE). It builds on capa, FLOSS, YARA-X, Ghidra, ILSpy, jadx, Magika, LIEF, 7-Zip, gVisor and others. [Licences of the components](docs/licences.md) lists them all.
