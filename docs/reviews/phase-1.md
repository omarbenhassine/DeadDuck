# Phase 1 review

Measured on 25 December 2026 with DeadDuck 0.0.1, on a Linux computer with 4 processor cores and 16 GB of memory.

**In short:** phase 1 does what it set out to do, and false alarms look rare on the harmless files tried. **How much malware it catches has not been measured.** That needs real samples in an isolated lab, and should happen before anyone relies on a verdict.

## Was the goal met?

| Goal | Result |
|---|---|
| A nested archive goes from intake to verdict offline | Yes. One test scans a nested archive from start to verdict, and another installs and scans with the network cut |
| Isolation tests pass | Yes, on Ubuntu 24.04. A trial of the isolation layer alone also passed on Windows with WSL2 |
| Every finding opens its evidence | Yes. A finding without evidence inside the file is refused |

## False alarms on harmless files

The programs come from well-known Python packages for Windows. The scripts come from Ansible, Node.js packages and build tools.

| Files | Checks | Called suspicious or malicious |
|---|---|---|
| 277 scripts, mostly PowerShell and JavaScript | all | 0 |
| 20 Windows programs, first round | all | 1 |
| 30 other Windows programs, after a fix | all | 0 |
| 100 Windows programs | quick ones only | 0 |
| 6 archives | quick ones only | 0 |

- The one false alarm was a Python module for Windows services. FLOSS took ordinary joined text for hidden text. DeadDuck now ignores such text if parts of it can be read in the file. The second round used different files, so that the fix was not tested on the file it was made for. Those 30 programs are also among the 100 that had the quick checks.
- **Thirty files without a false alarm cannot prove a low rate.** The true rate could still be close to 10%. Phase 2 aims for under 1%, and showing that takes at least 300 varied files.
- The programs are small, below 500 KB for the full checks, and nearly all are Python extensions. Installers, games and signed commercial software may do worse.

## Speed

| | Typical | Slowest |
|---|---|---|
| First verdict, script or program | 3 s | 26 s, for a script with 11 hidden parts |
| First verdict, archive of 11 to 99 files | 24 s | 101 s |
| Final verdict, program below 500 KB | 22 to 25 s | 141 s |

Two or three files were scanned at once, so a single scan may be a little faster. Larger programs take capa much longer, up to its limit of 15 minutes.

## What is not known

- **Detection of real malware.** `tools/measure.py --label malicious FOLDER --output result.json` measures it. The result holds hashes and verdicts, but no names or contents
- The behaviour on Docker Desktop, macOS and ARM
- RAR archives, which have no automated test

## What is missing on purpose

- Office, PDF, email, shortcuts and .NET. DeadDuck says "unknown" for these, and that no detailed check exists
- Microsoft's encoded scripts (`.vbe`, `.jse`), which are reported but not decoded
- Running samples, which phase 3 adds through a separate sandbox
- A digital signature for the installer

## Recommendation

1. Measure detection in an isolated lab, on at least 100 samples of different kinds. This decides whether the thresholds in [How DeadDuck reaches a verdict](../verdicts.md) are right.
2. Then start phase 2 with Office, PDF, email and shortcut files, because they carry many attacks and DeadDuck cannot judge them yet. Build the local web interface after that.
