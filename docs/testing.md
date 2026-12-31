# What was tested

This page brings together the results of the five phase reviews, so that you can judge how far to trust DeadDuck. All results are from December 2026. They are for version 0.0.1, or for the code that became 0.1.0b1. Version 0.1.0b2 has the same program, with other guides.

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

See also the [threat model](threat-model.md).

## Known flaws in the images

`tools/scan_images.py` compares what is in every image with the public list of known flaws. It runs every week on GitHub.

**On 29 December 2026** the 26 images of version 0.1.0b1 had 143 known flaws: 3 critical, 39 high, and 11 that nobody has rated yet. 8 of the 143 have a fix.

On 27 December 2026 the images moved from Debian 12 to Debian 13:

| | Debian 12 | Debian 13 |
|---|---|---|
| Known flaws in 26 images | 222 | 139 |
| Critical | 6 | 3 |
| High | 53 | 39 |
| With a fix | 14 | 8 |

Every fix that Debian 13 offered that day is installed. The 8 flaws with a fix sit in other parts. 6 are in the Go library inside gVisor, whose newest version (26 December 2026) still has the old library. 2 are one flaw in Guava, a Java library that Ghidra and jadx bring along.

The same flaw counts once for each package version that has it. So the 3 critical and 39 high ones are 33 different flaws. This is where they sit, and what a sample would need to use them. It was checked by searching the images and DeadDuck's code, not by attacking them.

| Part | Critical and high | Could a sample reach it? |
|---|---|---|
| Perl | 5 | No way found. The modules with the flaws are not in the images, and no analyser starts Perl |
| SQLite | 8 | No way found. No analyser uses Python's SQLite |
| glibc | 6 | No way found. They need another flaw first, the program `ldd`, a language setting that DeadDuck fixes, or C's search patterns, which no analysis tool uses |
| util-linux, PAM, acl, attr, ncurses | 10 | No way found. They are in tools for administrators, which no analyser starts |
| OpenSSL | 1 | No way found. It is in the check of a certificate chain, which no analyser does with this library |
| C++ library (GCC) | 2 | Not ruled out. Some tools use this library, and whether they use the parts with the flaws is unknown |
| Guava | 1 | Not ruled out. It needs a stored Java object from the sample. Whether Ghidra or jadx ever reads one is unknown |

A sample that uses one of them still has to break the walls around its worker.

The scan does not see tools that are plain files: gVisor's own code, 7-Zip, Ghidra, ILSpy, and the Java and .NET runtimes. It also misses libraries that a tool has built in, such as the SQLite 3.53.1 inside ONNX Runtime, which the `identify` image uses. Their new versions have to be watched by hand.

## When something breaks

Each of these was caused on purpose, on Ubuntu 24.04 in December 2026. "Good" means that the case opened afterwards, `deadduck resume` finished it, and no worker was left.

| Fault | What happened |
|---|---|
| The disk fills up during a scan, with six different amounts of room left | Good. DeadDuck says that the disk is full, and how to carry on. If there was no room for the new case, there is no half of it either |
| Docker stops during a scan | Good. DeadDuck says how to start Docker, and does not blame the file |
| The power goes off while an update changes the database, at 64 different moments | Good. Every copy of the disk opened, with all cases and samples, and the update went on where it was |
| DeadDuck is killed during a scan | Good |

The power cuts were imitated: the disk was copied while the update was held, without what Linux had not written yet. No real plug was pulled. A drive that loses data which it reported as written can still damage the database, so [keep a backup](backup.md). The [guide for that](backup.md) is followed word for word by a test.

## Installing, updating, going back and removing

GitHub's checks do this with two real installers, on Ubuntu 24.04. The second one is made for the test: another version, every analysis tool changed, another security profile, and one more step in the layout of the database. `tests/installer` holds the tests.

| What | Result |
|---|---|
| Install, scan, update, scan, go back | The earlier program runs its own tools again, and opens its cases and samples |
| The same after purging a case | Refused with the reason. The purged case does not return |
| The update is killed at 8 different steps, and going back at 7 | One version always worked, and running the script again finished the work |
| Remove, also with a broken program and after an installation that was killed | Only the cases are left. The folders, Docker's images and `/etc/apparmor.d` are compared before and after |
| A folder with spaces and quotes in its name, and two installations side by side | Good |

**Not tested:** Windows, a computer that was not set up by GitHub, and a power cut during an update of the program. The database was tested for that, see above.

## Privacy

GitHub's checks compare [the privacy page](privacy.md) with a fresh installation: every attempt to reach another computer during an ordinary day, and every file that appears on the disk. No attempt was seen, and no file that the page does not name. A second run makes three attempts on purpose, to show that they would be seen.

## The files of a release

The release workflow tests exactly the files that it signs later. It also runs [the guide for checking a download](verify.md) on two signed files, one from another project and one from DeadDuck 0.1.0b1. After the signing, it follows the guide with the new files too.

| What | Result |
|---|---|
| The right file, with a network | Accepted |
| The right file, with no network and no GitHub account | Accepted |
| The same file with one changed byte | Refused |
| Signed by another repository, by another workflow, or for another version | Refused |
| Every file in the installer belongs to a part in the list of components, or is named as an exception | Yes, for version 0.1.0b1 on 2026-12-29: 939 parts, each with a licence |

The workflow ran whole on GitHub for the first time on 2026-12-30, as a rehearsal: it built and tested everything, and signed nothing.

Version 0.1.0b1 was the first one to be signed, on 2026-12-31. The signature was good, but the command in the guide refused it, because it wrote the name of the repository in small letters. So 0.1.0b1 was not published. The guide now accepts its files, also without a network.

## The practice case

GitHub's checks follow [the guide](practice.md) with the real analysis tools and compare what they print. They also open the case from a fresh installation without a network, once by command and once as the button does.

On 2026-12-29, ClamAV 1.5.5 with its database 28210 of 2026-12-13 read the unpacked installer of version 0.0.1 in a cloud computer, the packed images included. It reported nothing. Other antivirus programs were not tested.

This shows that the example works. It says nothing about how much malware DeadDuck finds.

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
