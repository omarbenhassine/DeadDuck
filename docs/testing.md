# What was tested

This page brings together the results of the five phase reviews, so that you can judge how far to trust DeadDuck. All results are from December 2026 and version 0.0.1.

**In short:** the parts work together, and false alarms look rare on the harmless files tried. **How much real malware DeadDuck catches is unknown.**

## Never tried

- Real malware. The tests use harmless files made to look like attacks
- A real CAPE sandbox. Everything ran against an imitation of CAPE and made-up reports
- A real AI model. The client for Claude was tested against a server of the test
- The memory of an infected computer
- Docker Desktop, Podman, macOS, ARM processors, and Linux distributions other than Ubuntu 24.04
- A team in daily use

## False alarms

DeadDuck shows no verdict until detection is measured. It still works one out inside, and these tests counted it.

| Harmless files | Number | Suspicious or malicious | Unknown |
|---|---|---|---|
| Documents, messages, web pages and scripts | 284 | 0 | 19 |
| Windows programs | 36 | 0 | 0 |
| .NET programs | 12 | 0 | 12 |
| Linux programs | 14 | 0 | 0 |
| **Together** | **346** | **0** | **31** |

With no alarm in 346 files, the true rate for files like these is below 0.9% with 95% confidence. That holds for the whole set, not for each kind. Only 54 were email messages and 14 were PDF files. All came from open-source projects, so real office mail, signed installers and commercial software may do worse.

An earlier round on other files, in phase 1, had one false alarm among 20 Windows programs. It was fixed, and 30 other programs then gave none.

## Kinds of files called experimental

| Kind | What it was tried on |
|---|---|
| .NET programs | 12 real, harmless programs. All ended as "Unknown", because no check reads the recovered source code |
| Windows shortcuts | Made-up files only |
| Installers | Files made for the tests. The reviews name no real, commercial installer |
| Android apps | Four real, harmless apps, and small ones made for the tests |
| macOS programs | Nine real, harmless programs. All macOS installers were made for the tests |
| Firmware | Images made with the original Linux tools, and one real UEFI firmware. No real router or camera |
| Network captures | Made-up, damaged and random captures. The reviews name no real one |
| CAPE reports | Made-up reports, in the format read from CAPE's source code |
| Tracee recordings | One real recording of a harmless script. All others were made up |
| Volatility results | One public capture of a harmless Windows 10 computer |

## Isolation

A test program inside a worker tried to reach a network, change files, see other processes, gain rights and use up the computer. It failed each time, on Ubuntu 24.04 and on Windows through WSL2. See the [isolation trial](trials/2026-12-isolation.md). This shows that ordinary attempts fail. It does not prove that gVisor, Docker or the Linux kernel has no unknown flaw.

## The reviews

Each one says what was tried, what is not known, and what differs from the plan.

- [Phase 1](reviews/phase-1.md): command line, archives, scripts and Windows programs
- [Phase 2](reviews/phase-2.md): documents, email, .NET, Linux programs and the web interface
- [Phase 3](reviews/phase-3.md): sandbox, behaviour and network captures
- [Phase 4](reviews/phase-4.md): code view, memory, draft rules and AI
- [Phase 5](reviews/phase-5.md): teams, Android, macOS and firmware

## Measure it yourself

In an isolated lab, `tools/measure.py` scans a folder of samples and counts the verdicts that DeadDuck works out inside:

```sh
uv run python tools/measure.py --label malicious FOLDER --output result.json
```

The result holds hashes and verdicts, but no names or contents.
