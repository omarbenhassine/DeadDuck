# Command line guide

`deadduck` takes suspicious files apart on your own computer, keeps them in numbered cases, and links every finding to its evidence. **It gives evidence and no verdict**: it never says that a file is malicious or safe, and "Nothing stands out" does not mean safe.

This page covers every command of version 0.1.0b1. The commands were run, and the output below them is real. It is shortened only where you see `...`. [What was not tested](#what-was-not-tested) lists the rest.

> [!WARNING]
> Never use real malware on an everyday computer. Read [Handling samples safely](safe-handling.md) first.

## Contents

- [Your first scan](#your-first-scan)
- [Quick reference](#quick-reference)
- [How things are named](#how-things-are-named)
- [Global options](#global-options) and [environment variables](#environment-variables)
- [Work options](#work-options), which seven commands share
- Commands: [analyse](#analyse), [read results](#read-results), [take things out](#take-things-out), [sandbox](#sandbox), [AI](#ai), [manage](#manage), [team](#team-server)
- [Recipes](#recipes)
- [Scripting](#scripting)
- [Troubleshooting](#troubleshooting)
- [What was not tested](#what-was-not-tested)
- [Make the example files](#make-the-example-files)

## Your first scan

You need an installed DeadDuck. If you have none, follow the [quick start](quick-start.md).

1. Check that this computer is ready. The last line must say `DeadDuck is ready.`

   ```sh
   deadduck doctor
   ```

2. Make a harmless test file. This is EICAR, which exists to test security tools. Your antivirus may react to it.

   ```sh
   printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.txt
   ```

3. Scan it. DeadDuck makes a case and says what to look at.

   ```sh
   deadduck scan eicar.txt
   ```

4. Look at the evidence. The number is in the line that begins with `NEXT`.

   ```sh
   deadduck show F-1
   ```

5. Write a report that you can pass on.

   ```sh
   deadduck report 1
   ```

Step 3 prints this:

```text
Case 0001   eicar.txt   1 file   1 s

RESULT  ▲ 1 finding to check
        Look at the evidence below and decide.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
  + EICAR test file: harmless, and made to test security tools                F-1     high

NEXT  deadduck show F-1
```

Read it from top to bottom: the case and its files, how many findings stand out, each finding with its number and severity, and the command that helps most now. If something was not checked, a part called `NOT CHECKED` says what and why.

## Quick reference

"Optional" means that you have to set something up first, and that nothing happens until you do.

| Command | Purpose | Needs |
|---|---|---|
| **Analyse** | | |
| [`scan`](#scan) | Analyse files in a new case | Docker |
| [`practice`](#practice) | Try DeadDuck with a harmless example | Docker |
| [`resume`](#resume) | Finish a case, or raise its limits | Docker |
| [`add-password`](#add-password) | Open the locked files of a case | Docker |
| **Read results** | | |
| [`case`](#case) | List all cases, or show one | |
| [`show`](#show) | Show a finding with its evidence, a file, or a case | |
| [`tree`](#tree) | Show which file came out of which | |
| [`iocs`](#iocs) | List addresses, paths and hashes | |
| [`compare`](#compare) | Find related cases | |
| [`search`](#search) | Find a text in every case | |
| **Take things out** | | |
| [`report`](#report) | Write a report as HTML or JSON | |
| [`export`](#export) | Write a sample to a locked ZIP | |
| [`decompile`](#decompile) | Turn a program back into readable code | Docker |
| [`draft-yara`](#draft-yara) | Draft a YARA rule for a file | Docker |
| [`draft-sigma`](#draft-sigma) | Draft Sigma rules from recorded behaviour | A case with a sandbox record |
| **Sandbox** | | Optional |
| [`detonate`](#detonate) | Ask to run a file, approve it, and fetch the results | Docker, your CAPE sandbox |
| [`collect`](#collect) | Fetch results that were not ready before | Docker, your CAPE sandbox |
| [`approvals`](#approvals) | List every request to run a file | |
| [`approve`](#approve) | Approve a request and carry it out | Docker, your CAPE sandbox |
| [`refuse`](#refuse) | Turn a request down | |
| **AI** | | Optional, experimental |
| [`share`](#share) | Let AI programs read a case | |
| [`unshare`](#unshare) | Stop that | |
| [`suggestions`](#suggestions) | Read and judge what an AI claimed | |
| [`explain`](#explain) | Ask your AI model about a case | An AI model |
| [`mcp`](#mcp) | Serve shared cases to an AI program | An AI program |
| **Manage** | | |
| [`gui`](#gui) | Open the web interface | A browser |
| [`doctor`](#doctor) | Check this computer | |
| [`plugins`](#plugins) | List the analysis plugins | |
| [`purge`](#purge) | Delete a case for good | |
| **Team** | | Off in the beta |
| [`team`](#team) | Manage accounts and the team server | `DEADDUCK_OPTIONAL=team`, also for all below |
| [`team add`](#team-add) | Make an account | |
| [`team list`](#team-list) | List the accounts | |
| [`team reset`](#team-reset) | Give somebody a new code | |
| [`team off`](#team-off) | Stop letting somebody in | |
| [`team on`](#team-on) | Let somebody in again | |
| [`team give`](#team-give) | Give somebody access to cases | |
| [`team take`](#team-take) | Take that access away | |
| [`team postgres`](#team-postgres) | Move the cases into PostgreSQL | An empty database |
| [`team serve`](#team-serve) | Start the team server | A certificate, or a proxy |
| [`team journal`](#team-journal) | Show who did what | |

`deadduck COMMAND --help` prints the options of a command.

## How things are named

| Thing | Looks like | You may write |
|---|---|---|
| **Case** | `0002` | `2` or `0002`. A number is never used again, also after you delete the case |
| **Finding** | `F-12` | `F-12`, `f-12`, `F12` or `f12` |
| **File** | The start of its SHA-256, such as `d18a2fb8adb7` | At least 6 characters, in capitals or not |
| **Request** to run a file | `3` | The number that [`approvals`](#approvals) shows |
| **Suggestion** from an AI | `1` | The number that [`suggestions`](#suggestions) shows |

A SHA-256 is a fingerprint of a file's contents. `case`, `tree` and `show` print its first 12 characters, which you can copy.

**If two files match what you typed**, DeadDuck does nothing and asks for more. These two example files begin with the same six characters:

```sh
deadduck show b3083d
```

```text
deadduck: b3083d fits more than one file. Give more of its SHA-256
```

One more character is enough here: `deadduck show b3083dc`.

- **`show` takes all three.** Up to five digits are a case number there. Six or more characters are the start of a SHA-256.
- **Finding numbers belong to the file, not to the case.** The same file in two cases has the same finding with the same number, because DeadDuck uses its earlier work again. So the numbers in a case can have gaps.
- **If a file is in several cases**, `show`, `decompile` and `detonate` use the newest one.

## Global options

These stand **before** the command: `deadduck --home ~/customer-a case`. After the command, DeadDuck does not understand them.

| Option | Default | Meaning |
|---|---|---|
| `--home FOLDER` | `DEADDUCK_HOME`, see below | The folder for cases, samples, the key and settings. DeadDuck makes it if it is missing |
| `--version` | | Print the version and stop |

`--home` is what keeps [separate workspaces](#keep-separate-workspaces) apart. Check the spelling: a wrong name is no error. DeadDuck then says `Made a new, empty workspace in ...` on standard error, once.

Two options stand **after** the command:

- `-h`, `--help` prints the help. Every command has it
- `--json` prints data for programs. Every command has it except [`mcp`](#mcp). See [Scripting](#scripting)

`deadduck` without a command prints the help.

### Environment variables

| Variable | Meaning |
|---|---|
| `DEADDUCK_HOME` | The folder for cases and samples. `--home` wins over it. If neither is set, it is `$XDG_DATA_HOME/deadduck`, or else `~/.local/share/deadduck` |
| `DEADDUCK_OPTIONAL` | Turns on parts that are off by default, with commas between the names. There are two: `team` for the [team functions](#team-server), and `firmware` for a check that [has to be built first](file-types.md#firmware-is-off). Any other name is an error |
| `NO_COLOR` | If it is set to anything, there is no colour. In a pipe or a file there never is |
| `ANTHROPIC_API_KEY` | Your key for Claude, only for [`explain`](#explain) |
| `DEADDUCK_ALLOW_ROOT` | Only for `install.sh`: set it to `1` to install as root, which is not advised |
| `DEADDUCK_BUILD_OPTIONS` | Only for `tools/make_bundle.py`: more options for `docker build`, for example behind a proxy |

You may see `DEADDUCK_SAMPLE_SIZE`, `DEADDUCK_REQUEST_SIZE` and `DEADDUCK_SECONDS` in a list of processes. DeadDuck sets these itself for its workers.

## Work options

Seven commands start checks: `scan`, `practice`, `resume`, `add-password`, `detonate`, `collect` and `approve`. They share these options.

| Option | Default | Meaning |
|---|---|---|
| `--quick` | off | Leave out the slower checks, which are capa, FLOSS and ILSpy. `resume` runs them later |
| `--depth LEVELS` | `10` | How deep to follow files inside files |
| `--files COUNT` | `5000` | How many files a case may have before the rest is left alone |
| `--megabytes MB` | `2048` | How large all files of a case may be together. A file that you scan must fit too |
| `--minutes MINUTES` | `15` | When to stop starting new checks. Quick and slower checks each get this time, and a check that runs may finish. So the whole command can take longer |

- Each number must be from 1 to 999999.
- **What is over a limit is listed** under `NOT CHECKED`, and stays in the case.
- **Limits are not remembered.** Every command starts with the defaults again. If you raised a limit, give it again with the next `resume`.

## Analyse

### `scan`

Puts one or more files into a new case, and checks them and everything inside them.

```text
deadduck scan [--title TITLE] [--password PASSWORD] [WORK OPTIONS] [--json] PATH [PATH ...]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `PATH` | required | A file, or `-` for standard input. Pack a folder into an archive first |
| `--title TITLE` | the first file's name | The name of the case |
| `--password PASSWORD` | none | A password for locked archives, Office documents and PDF files. Repeat it to try several. [It can leak](#open-a-locked-file) |
| `--quick`, `--depth LEVELS`, `--files COUNT`, `--megabytes MB`, `--minutes MINUTES` | off, 10, 5000, 2048, 15 | [Work options](#work-options): leave out slower checks, or change the limits |
| `--json` | off | Print [the whole case](#what---json-prints) |

**Basic example**

```sh
deadduck scan eicar.txt
```

**Realistic example:** an email with a locked archive. DeadDuck finds the password in the text of the email and opens the archive with it.

```sh
deadduck scan invoice.eml
```

```text
Case 0002   invoice.eml   5 files   6 s

RESULT  ▲ 2 findings to check
        Look at the evidence below and decide.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
  + Starts PowerShell with an encoded command, which hides what it does       F-4     high
  + Hides its window                                                          F-6     medium

NEXT  deadduck show F-4
```

- **Writes:** a new case, with an encrypted copy of every file. Your file stays where it is, unchanged. If one of several files cannot be read, there is no case.
- **Common errors:** [`is not an ordinary file`](#troubleshooting) for a folder, `larger than the limit` for a file above `--megabytes`, and `Docker is not running`.
- **Related:** [`resume`](#resume), [`show`](#show), [`add-password`](#add-password)

### `practice`

Opens a harmless example as a case, and checks it like any other file. [The practice case](practice.md) leads through it in about five minutes.

```text
deadduck practice [WORK OPTIONS] [--json]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--quick`, `--depth LEVELS`, `--files COUNT`, `--megabytes MB`, `--minutes MINUTES` | off, 10, 5000, 2048, 15 | [Work options](#work-options): leave out slower checks, or change the limits |
| `--json` | off | Print [the whole case](#what---json-prints) |

**Basic example**

```sh
deadduck practice
```

```text
Case 0001   Practice case   5 files   5 s

NOTE    This is DeadDuck's practice case. Everything in it is invented, so do not put
        its addresses or hashes on a block list. It says nothing about how much
        malware DeadDuck finds.
...
```

**Realistic example:** run it again. It leads to the case that is there, and finishes it if it was stopped.

```text
Case 0001 is your practice case already. To start afresh: deadduck purge 0001, then deadduck practice
...
```

- **Writes:** a new case with the title "Practice case", or nothing if there is one.
- **Common errors:** `Docker is not running`.
- **Related:** [`show`](#show), [`purge`](#purge)

### `resume`

Carries on with a case: checks that did not run, failed, ran out of time or were over a limit.

```text
deadduck resume [WORK OPTIONS] [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--quick`, `--depth LEVELS`, `--files COUNT`, `--megabytes MB`, `--minutes MINUTES` | off, 10, 5000, 2048, 15 | [Work options](#work-options): leave out slower checks, or change the limits |
| `--json` | off | Print [the whole case](#what---json-prints) |

**Basic example**

```sh
deadduck resume 4
```

**Realistic example:** a scan stopped at two levels of archives, and now goes on with ten.

```sh
deadduck scan nested.zip --depth 2
```

```text
...
RESULT  ? Nothing stands out
        But not everything was checked, see below.
...
NOT CHECKED
  ! level4.zip: identify has not run (more than 2 levels deep)

NEXT  deadduck resume 0007 with higher limits, see deadduck resume --help
```

```sh
deadduck resume 7 --depth 10
```

```text
Case 0007   nested.zip   5 files   1 s

RESULT  ? Nothing stands out
        Every check that applies ran to the end. Malware can still pass them all.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
```

- **Changes:** adds results and files to the case. Checks that are done do not run again.
- **Common errors:** `there is no case`, `another DeadDuck is already working on this case`.
- **Related:** [`scan`](#scan), [`case`](#case)

### `add-password`

Tries a password on the locked files of a case, and checks what comes out.

> [!WARNING]
> A password that you type as an argument can stay in the history of your shell. **Leave it out, and DeadDuck asks for it** without showing what you type. It then appears on no command line either. [Other places still hold it](#open-a-locked-file).

```text
deadduck add-password [WORK OPTIONS] [--json] CASE [PASSWORD]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `PASSWORD` | DeadDuck asks | One password |
| `--quick`, `--depth LEVELS`, `--files COUNT`, `--megabytes MB`, `--minutes MINUTES` | off, 10, 5000, 2048, 15 | [Work options](#work-options): leave out slower checks, or change the limits |
| `--json` | off | Print [the whole case](#what---json-prints) |

**Basic example**

```sh
deadduck add-password 3
```

**Realistic example:** the scan of an archive says that no password fits.

```sh
deadduck scan locked.zip
```

```text
Case 0003   locked.zip   1 file   1 s

RESULT  ? Nothing stands out
        But not everything was checked, see below.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.

NOT CHECKED
  ! locked.zip: archive saw only a part: 1 of 1 files are password-protected, and no password fits

NEXT  deadduck add-password 0003
```

DeadDuck asks, and opens it:

```sh
deadduck add-password 3
```

```text
Password:
Case 0003   locked.zip   3 files   3 s

RESULT  ▲ 2 findings to check
        Look at the evidence below and decide.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
  + Starts PowerShell with an encoded command, which hides what it does       F-10    high
  + Hides its window                                                          F-12    medium

NEXT  deadduck show F-10
```

- **Changes:** adds the files and their results to the case. The password is kept in the case database, and in what `--json` prints.
- **Common errors:** if the password is wrong, there is no error. The same line stays under `NOT CHECKED`, and the exit code is 30.
- **Related:** [`scan --password`](#scan), [the recipe](#open-a-locked-file)

## Read results

These commands change nothing, and do not need Docker.

### `case`

Lists all cases, or shows one.

```text
deadduck case [--json] [CASE]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | all cases | The case's number |
| `--json` | off | A list with `id`, `title`, `created` and `to_check` for each case. With a number, [the whole case](#what---json-prints) |

**Basic example**

```sh
deadduck case
```

```text
0001  2026-12-28  1 finding to check    eicar.txt
0002  2026-12-28  2 findings to check   invoice.eml
0003  2026-12-28  2 findings to check   locked.zip
0004  2026-12-28  Nothing stands out    hello
0005  2026-12-28  1 finding to check    Two files
0006  2026-12-28  Nothing stands out    From a pipe
0007  2026-12-28  Nothing stands out    nested.zip
0008  2026-12-28  Nothing stands out    Twins
```

**Realistic example:** see a result again. The exit code is 30 if something in this case was not checked.

```sh
deadduck case 3
```

```text
Case 0003   locked.zip   3 files

RESULT  ▲ 2 findings to check
        Look at the evidence below and decide.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
  + Starts PowerShell with an encoded command, which hides what it does       F-10    high
  + Hides its window                                                          F-12    medium

NEXT  deadduck show F-10
```

- **Common errors:** `there is no case`. If the workspace is empty, it says `There is no case yet`.
- **Related:** [`show`](#show), [`search`](#search)

### `show`

Shows a finding with its evidence, a file with all its results, or a case with all its findings.

```text
deadduck show [--json] WHAT
```

| Argument or option | Default | Meaning |
|---|---|---|
| `WHAT` | required | `F-12`, a case number, or at least 6 characters of a SHA-256 |
| `--json` | off | One finding, [the whole case](#what---json-prints), or one file with its `case`, `runs` and `findings` |

**Basic example:** the bytes that a finding rests on.

```sh
deadduck show F-4
```

```text
F-4   Starts PowerShell with an encoded command, which hides what it does [deadduck-core/powershell_encoded_command]

severity    high
confidence  medium
ATT&CK      T1059.001, T1027.010
found by    yara
in          invoice.js  d18a2fb8adb7

EVIDENCE  offset 0x3b, 91 bytes
  0000003b  70 6f 77 65 72 73 68 65 6c 6c 2e 65 78 65 20 2d  powershell.exe -
  0000004b  57 69 6e 64 6f 77 53 74 79 6c 65 20 48 69 64 64  WindowStyle Hidd
  0000005b  65 6e 20 2d 45 6e 63 6f 64 65 64 43 6f 6d 6d 61  en -EncodedComma
  0000006b  6e 64 20 56 77 42 79 41 47 6b 41 64 41 42 6c 41  nd VwByAGkAdABlA
  0000007b  43 30 41 54 77 42 31 41 48 51 41 63 41 42 31 41  C0ATwB1AHQAcAB1A
  0000008b  48 51 41 49 41 41 69 41 45 45 41                 HQAIAAiAEEA
```

**Realistic example:** everything about the file in the line `in` above.

```sh
deadduck show d18a2fb8adb7
```

```text
sha256  d18a2fb8adb770d6490d06e371c3b7cbe6d78a612fd4dc3965da3ba9c85e5bf6
size    353 bytes
type    script/javascript
name    invoice.js  extracted from 281ca582d3a8

CHECKS
  identify         ok           0.9 s
  script           ok           0.5 s
  yara             ok           0.5 s

FINDINGS
  F-4     high    Starts PowerShell with an encoded command, which hides what it does  (invoice.js)
  F-6     medium  Hides its window  (invoice.js)
  F-5     low     Starts another program  (invoice.js)
  F-7     low     Hides text as base64  (invoice.js)

...
```

`show 5` prints the same as `case 5`, and then all findings, also the weak ones:

```sh
deadduck show 5
```

```text
Case 0005   Two files   2 files

RESULT  ▲ 1 finding to check
...
ALL FINDINGS
  F-1     high    EICAR test file: harmless, and made to test security tools  (eicar.txt)
```

- **Good to know:** at most 256 bytes of each piece of evidence are shown. "Severity" says how bad it would be, and "confidence" how sure the tool is. [What DeadDuck tells you](verdicts.md) explains which findings come first.
- **Common errors:** `there is no finding`, `there is no file`, `fits more than one file`.
- **Related:** [`tree`](#tree), [`export`](#export)

### `tree`

Shows which file came out of which, with type, size and SHA-256.

```text
deadduck tree [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--json` | off | A list of files. `found` says where each one turned up |

**Basic example**

```sh
deadduck tree 3
```

**Realistic example:** an email, the archive in it, a script in that, and the command that the script hides.

```sh
deadduck tree 2
```

```text
invoice.eml  email/eml  993 bytes  0018b443540f
├─ invoice.zip  archive/zip  450 bytes  281ca582d3a8
│  └─ invoice.js  script/javascript  353 bytes  d18a2fb8adb7
│     └─ decoded-1.txt  script/powershell  176 bytes  8fb2eeb6fb2f decoded
└─ body.txt  text/plain  49 bytes  67cc0e4c28ef
```

A word such as `decoded` at the end says how a file came to be, if it was not simply unpacked.

- **Common errors:** `there is no case`.
- **Related:** [`show`](#show), [`export`](#export)

### `iocs`

Lists the addresses, paths and other indicators in a case, and the SHA-256 of every file. An indicator is something that you can search for on other computers.

```text
deadduck iocs [--raw] [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--raw` | off | Leave addresses clickable |
| `--json` | off | A list with `kind`, `value` and `seen`. **Addresses in it are always clickable** |

> [!WARNING]
> `--raw` and `--json` print working addresses. One click can open a site of the attacker and tell them about you. Do not paste them into chats or tickets.

**Basic example**

```sh
deadduck iocs 2
```

```text
email         alice[@]example[.]org
email         billing[@]example[.]com
url           hxxp://files[.]example[.]com/readme.txt
sha256        0018b443540f20dcb4fa77f8abff0fee8e17b9b355496cb21ecd2dfc7a446d9f
...
```

**Realistic example:** the same with `--raw`, for a tool that needs real addresses.

```sh
deadduck iocs 2 --raw
```

```text
email         alice@example.org
email         billing@example.com
url           http://files.example.com/readme.txt
sha256        0018b443540f20dcb4fa77f8abff0fee8e17b9b355496cb21ecd2dfc7a446d9f
...
```

- **Read the list first.** It holds everything that looks like an address, also harmless ones. Here, two are the people who wrote to each other.
- **Common errors:** `there is no case`.
- **Related:** [`search`](#search), [the recipe for a blocklist](#get-indicators-for-a-blocklist)

### `compare`

Finds other cases that have something in common with this one, the closest first. They can be older or newer.

```text
deadduck compare [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--json` | off | A list of cases with all their `links` |

**Basic example**

```sh
deadduck compare 2
```

**Realistic example:** two files that were scanned before, on their own.

```sh
deadduck compare 5
```

```text
Case 0007   nested.zip   Nothing stands out   moderate link
  moderate  notes.txt: the same file

Case 0006   From a pipe   Nothing stands out   moderate link
  moderate  notes.txt: the same file

Case 0001   eicar.txt   1 finding to check   moderate link
  moderate  eicar.txt: the same file
```

- **Good to know:** links are strong, moderate or weak. The screen shows 12 for each case, and `--json` shows all. At most 50 cases are listed.
- **Common errors:** `there is no case`. "No other case has anything in common with this one." is an answer, not an error.
- **Related:** [`search`](#search)

### `search`

Finds a text in every case: in titles, file names, indicators and findings, and at the start of SHA-256 values.

```text
deadduck search [--json] TEXT
```

| Argument or option | Default | Meaning |
|---|---|---|
| `TEXT` | required | At least 3 characters, in capitals or not |
| `--json` | off | `found`, a list with `kind`, `value`, `file` and `case`, and `more`, which is true if there were over 200 |

**Basic example**

```sh
deadduck search invoice
```

**Realistic example:** paste an address as a colleague sent it. Forms such as `hxxp` and `[.]` are understood.

```sh
deadduck search 'hxxp://files[.]example[.]com'
```

```text
Case 0003
  url           hxxp://files[.]example[.]com/second.txt  2ab23495eda3

Case 0002
  url           hxxp://files[.]example[.]com/readme.txt  8fb2eeb6fb2f
```

- **Good to know:** it does not search inside the files.
- **Common errors:** `search for at least 3 characters`. "Nothing found." ends with exit code 0.
- **Related:** [`compare`](#compare), [`iocs`](#iocs)

## Take things out

None of these commands overwrites a file. If the name is taken, they stop.

### `report`

Writes a case as one file that opens without a network.

```text
deadduck report [--json] CASE [TARGET]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `TARGET` | `deadduck-case-NUMBER.html` in this folder | A new file. Its ending chooses the format: `.html`, `.htm` or `.json` |
| `--json` | off | Print `case`, `report` (the file's name), `left_out` and `notes`. **It does not change the format of the report** |

**Basic example**

```sh
deadduck report 1
```

```text
Wrote deadduck-case-0001.html
```

**Realistic example:** the same case for a person, and for a program. One finding was left out in the web interface before.

```sh
deadduck report 2 invoice-report.html
```

```text
Wrote invoice-report.html
It has your notes.
It leaves out 1 finding, as you chose in the web interface.
```

```sh
deadduck report 2 invoice-report.json
```

```text
Wrote invoice-report.json
It has your notes.
It leaves out 1 finding, as you chose in the web interface.
```

- **Read it before you pass it on.** It holds file names, texts and a few bytes of the samples, any password that opened a file, and maybe a victim's data.
- **It follows what you chose in the web interface:** your notes are in it, and the findings that you left out are not. It says so, as above. Suggestions of an AI are in it only if you accepted them.
- **HTML** has no scripts, and its addresses cannot be clicked. **JSON** holds the same data as `case CASE --json`, with clickable addresses, your `notes`, and the number of findings `left_out`. For every finding, use `case CASE --json`.
- **Only the web interface** can write notes, choose what to leave out, and save PDF or STIX. See [`gui`](#gui).
- **Common errors:** `exists already`, `the report's name must end in .html or .json`.
- **Related:** [`case`](#case), [`export`](#export)

### `export`

Writes a sample to a new, locked ZIP file.

> [!WARNING]
> This takes a sample out of DeadDuck's store, and it may be live malware. The password is always `infected`. Everybody knows it, so it prevents accidents and keeps nothing secret. Unpack it only in an isolated lab.

```text
deadduck export [--json] FILE TARGET
```

| Argument or option | Default | Meaning |
|---|---|---|
| `FILE` | required | At least 6 characters of the SHA-256 |
| `TARGET` | required | The new ZIP file |
| `--json` | off | Print `sha256`, `target` and `password` |

**Basic example**

```sh
deadduck export d18a2f invoice-js.zip
```

```text
Wrote invoice-js.zip. This may be live malware. The password is: infected
```

**Realistic example:** check the ZIP without unpacking it. This needs [7-Zip](https://www.7-zip.org/).

```sh
7zz t -pinfected invoice-js.zip
```

```text
...
Everything is Ok
...
```

- **Writes:** one ZIP. The file in it is named after its SHA-256, so that nothing runs by a double-click on a known name.
- **Common errors:** `exists already`. The usual `unzip` says `unsupported compression method 99`, because it cannot open this kind of encryption. Use 7-Zip.
- **Related:** [`tree`](#tree), [`purge`](#purge)

### `decompile`

Turns a program back into readable code. This can take many minutes. It reads the program and does not run it.

```text
deadduck decompile [--json] FILE [TARGET]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `FILE` | required | At least 6 characters of the SHA-256 of a Windows, Linux or macOS program or an Android app |
| `TARGET` | none | Also write the code to this new file |
| `--json` | off | Print `case`, `file`, `code` (the SHA-256 of the code), `functions`, `outcome` and `message` |

**Basic example**

```sh
deadduck decompile 92852b28f8a3
```

**Realistic example:** save the code, and read the end of it.

```sh
deadduck decompile 92852b28f8a3 hello-code.c
```

```text
Took apart 8 functions. The code is a file of the case now: a577db122683
Wrote hello-code.c
```

```sh
tail -12 hello-code.c
```

```text
  puts("It prints three lines and stops");
  puts("Nobody needs to be afraid of this duck");
  return 0;
}

// 00101188  _fini
void _fini(void)

{
  return;
}
```

- **Changes:** adds the code to the newest case that has the program. It does not add findings.
- **Good to know:** without `TARGET`, read the code in the [web interface](#gui). The [work options](#work-options) do not apply here.
- **Common errors:** `only programs can be taken apart`, `exists already`. If no code came out, the exit code is 1.
- **Related:** [`show`](#show), [`gui`](#gui)

### `draft-yara`

Drafts a YARA rule for one file, and tries it on harmless files. YARA is a common format for rules that recognise files.

```text
deadduck draft-yara [--harmless FOLDER] [--json] FILE [TARGET]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `FILE` | required | At least 6 characters of the SHA-256 |
| `TARGET` | the screen | Write the rule to this new file |
| `--harmless FOLDER` | only DeadDuck's own harmless files | Also try the rule on every file in this folder. Repeat it for more folders. Only you can say that they are harmless |
| `--json` | off | Print `rule`, `texts`, `harmless_files`, `matched`, `caution` and more |

**Basic example**

```sh
deadduck draft-yara 92852b28f8a3
```

**Realistic example:** try it on some programs that came with Linux too, and keep the rule.

```sh
deadduck draft-yara 92852b28f8a3 hello.yar --harmless clean-programs
```

```text
Harmless files tried: 4552. Matched: 0
Left out 1 text that harmless files also have
Wrote hello.yar. It is a draft: read it first
```

```sh
cat hello.yar
```

```text
rule draft_92852b28f8a3
{
    meta:
        description = "Draft by DeadDuck. Read it, and try it, before you use it"
        sha256 = "92852b28f8a3f14d4f2c3bdd30a8f32a7cb68a703f36e09d7a37d8174bf3d2fb"
        date = "2026-12-28"
        matched = "0 of 4552 harmless files"
    strings:
        $s1 = "Harmless example program for the DeadDuck guide" ascii
        $s2 = "It prints three lines and stops" ascii
        $s3 = "Nobody needs to be afraid of this duck" ascii
        $s4 = "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0" ascii
        $s5 = "completed.0" ascii
        $s6 = "__do_global_dtors_aux_fini_array_entry" ascii
        $s7 = "__libc_start_main@GLIBC_2.34" ascii
        $s8 = "puts@GLIBC_2.2.5" ascii
        $s9 = "__cxa_finalize@GLIBC_2.2.5" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 46KB and 6 of them
}
```

**Read the rule before you use it.** This one shows why: the first texts are special to the program, but those with `GCC` and `GLIBC` only say how it was built.

- **Writes:** nothing except `TARGET`. DeadDuck never installs a rule.
- **Good to know:** files over 64 MB and links in `FOLDER` are left out. If fewer than 100 harmless files were of the same kind, a line that begins with `!` says so.
- **Common errors:** `the file has too few telling texts`, `harmless files have nearly all of its texts too`, `there is no folder`. There is no rule then.
- **Related:** [Draft detection rules](draft-rules.md), [`draft-sigma`](#draft-sigma)

### `draft-sigma`

Drafts Sigma rules from what a sample did while it ran. Sigma is a common format for rules that search logs.

```text
deadduck draft-sigma [--harmless CASE] [--json] CASE [TARGET]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | A case that holds a [sandbox](#sandbox) record |
| `TARGET` | the screen | Write the rules to this new file |
| `--harmless CASE` | none | Leave out what the harmless programs in this other case do too. Repeat it for more cases |
| `--json` | off | Print `case`, `rules`, `harmless_events`, `dropped_selections` and `caution` |

**Basic example**

```sh
deadduck draft-sigma 2
```

**Realistic example:** the record behind this is made up, see [Sandbox](#sandbox).

```sh
deadduck draft-sigma 2 rules.yml
```

```text
Rules: 1. Tried on 0 events of harmless programs
  ! not tried on the activity of a harmless program. To add one: --harmless CASE
Wrote rules.yml. It is a draft: read it first
```

```sh
cat rules.yml
```

```text
title: 'Registry values in DeadDuck case 2'
id: e366359c-8c20-58d3-b470-ef76663ffdb1
status: experimental
description: 'Draft by DeadDuck, not tried on harmless activity. Read it before you use it.'
...
logsource:
    category: registry_set
    product: windows
detection:
    selection_1:
        TargetObject|endswith:
            - '\Software\Microsoft\Windows\CurrentVersion\Run\Updater'
    condition: selection_1
falsepositives:
    - Unknown
level: high
```

- **Writes:** nothing except `TARGET`, and that only if there is a rule.
- **Common errors:** `Nothing to draft from`, with exit code 1, if no finding points to recorded behaviour. `a case cannot be its own harmless example`.
- **Related:** [Draft detection rules](draft-rules.md), [`detonate`](#detonate)

## Sandbox

**Optional, and off until you set it up.** A sandbox runs a file on a separate machine and records what it does. DeadDuck uses your own [CAPE](https://github.com/kevoreilly/CAPEv2), and [this guide](sandbox.md) says how to connect it.

> [!NOTE]
> **Not tested with a real sandbox.** The commands below ran against the imitation of CAPE from DeadDuck's own tests, which runs nothing. The behaviour in the output is made up.

DeadDuck asks a person before each run. `detonate` and `approve` work only in a terminal, and there is no option to skip the question.

### `detonate`

Shows a plan for running a file, asks you, sends the file to the sandbox, waits, and puts the results into the case.

> [!WARNING]
> This runs the sample on your sandbox machine. With `--network live` it reaches the real internet: its owner can notice you, and it can attack others from your line. You then have to type `live` instead of `yes`.

```text
deadduck detonate [--network MODE] [--seconds SECONDS] [--machine MACHINE] [WORK OPTIONS] [--json] FILE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `FILE` | required | At least 6 characters of the SHA-256 |
| `--network MODE` | `simulated` | `simulated` is a pretended internet, `off` is no network, and `live` is the real internet. `live` works only if `sandbox.toml` has a route for it |
| `--seconds SECONDS` | `200` | How long to watch, from 30 to 1800 |
| `--machine MACHINE` | the sandbox chooses | The name of one of the sandbox's machines |
| `--quick`, `--depth LEVELS`, `--files COUNT`, `--megabytes MB`, `--minutes MINUTES` | off, 10, 5000, 2048, 15 | [Work options](#work-options): leave out slower checks, or change the limits |
| `--json` | off | Print [the whole case](#what---json-prints). The plan and the question go to standard error |

**Basic example**

```sh
deadduck detonate d18a2f
```

**Realistic example:** watch for one minute, and do not wait for the end. Ctrl-C stops only the waiting.

```sh
deadduck detonate d18a2f --seconds 60
```

```text
REQUEST 1   detonate   waiting

case        0002
file        d18a2fb8adb770d6490d06e371c3b7cbe6d78a612fd4dc3965da3ba9c85e5bf6
name        invoice.js
sandbox     http://127.0.0.1:36399
network     simulated
route       inetsim
seconds     60

2026-12-28 00:49 UTC  asked     analyst (command line)
Type yes to approve: yes
The sandbox carries on. To fetch the results: deadduck collect 0002
Stopped. Finished work is kept.
```

- **Changes:** records a request with your answer, and later adds the results to the case. Any answer other than the word that is asked for refuses the request, with exit code 1.
- **Common errors:** `no sandbox is set up`, `has no route for the network mode "live"`, `a run takes from 30 to 1800 seconds`, `only a person can approve this`.
- **Related:** [`collect`](#collect), [`approvals`](#approvals)

### `collect`

Fetches the results of runs that you did not wait for. It waits if they are not done.

```text
deadduck collect [WORK OPTIONS] [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--quick`, `--depth LEVELS`, `--files COUNT`, `--megabytes MB`, `--minutes MINUTES` | off, 10, 5000, 2048, 15 | [Work options](#work-options): leave out slower checks, or change the limits |
| `--json` | off | Print [the whole case](#what---json-prints) |

**Basic example**

```sh
deadduck collect 2
```

**Realistic example:** the run from above, a minute later. The first lines name what the sandbox did not have.

```sh
deadduck collect 2
```

```text
The sandbox gave no network.pcap
The sandbox gave no payloads.zip
The sandbox gave no dropped-files.zip
Case 0002   invoice.eml   6 files   1 s

RESULT  ▲ 3 findings to check
        Look at the evidence below and decide.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
        Experimental, hardly tried so far: Sandbox reports
  + Starts PowerShell with an encoded command, which hides what it does       F-4     high
  + Hides its window                                                          F-6     medium
  + CAPE: Installs itself for autorun                                         F-15    high

SANDBOX
  d18a2fb8adb7  60 s, network simulated, finished

NEXT  deadduck show F-4
```

- **Changes:** adds the report and the files of the sandbox to the case, and checks them.
- **Common errors:** `no sandbox run of case 2 is waiting`, `the sandbox cannot be reached`.
- **Related:** [`detonate`](#detonate), [`draft-sigma`](#draft-sigma)

### `approvals`

Lists every request to run a file, the newest first, with who asked, who answered and when.

```text
deadduck approvals [--json]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--json` | off | A list with `id`, `case`, `file`, `plan`, `steps` and `state` |

**Basic example**

```sh
deadduck approvals
```

**Realistic example:** an AI program asked for a run, and nobody has answered yet.

```sh
deadduck approvals
```

```text
   3  waiting   detonate d18a2fb8adb7
      case 0002, sandbox http://127.0.0.1:36399, network simulated, route inetsim, seconds 200
      2026-12-28 00:49 UTC  asked     an AI program (MCP)

   2  waiting   detonate d18a2fb8adb7
      case 0002, sandbox http://127.0.0.1:36399, network simulated, route inetsim, seconds 200
      2026-12-28 00:49 UTC  asked     an AI program (MCP)

   1  used      detonate d18a2fb8adb7
      case 0002, sandbox http://127.0.0.1:36399, network simulated, route inetsim, seconds 60
      2026-12-28 00:49 UTC  asked     analyst (command line)
      2026-12-28 00:49 UTC  approved  analyst (command line)
      2026-12-28 00:49 UTC  used      analyst (command line)
```

A request is `waiting`, `approved`, `refused`, `used` or `expired`. It expires after a day without an answer. The list stays when you delete the case.

- **Common errors:** none. "Nobody has asked to run a file." means that the list is empty.
- **Related:** [`approve`](#approve), [`refuse`](#refuse)

### `approve`

Shows a waiting request, asks you, and carries it out. This is how you answer an AI program that asked for a run.

> [!WARNING]
> If you agree, this runs the sample, like [`detonate`](#detonate). Read the lines `file`, `network` and `asked` first.

```text
deadduck approve [WORK OPTIONS] [--json] REQUEST
```

| Argument or option | Default | Meaning |
|---|---|---|
| `REQUEST` | required | The number from `approvals` |
| `--quick`, `--depth LEVELS`, `--files COUNT`, `--megabytes MB`, `--minutes MINUTES` | off, 10, 5000, 2048, 15 | [Work options](#work-options): leave out slower checks, or change the limits |
| `--json` | off | Print [the whole case](#what---json-prints). The request and the question go to standard error |

**Basic example**

```sh
deadduck approve 3
```

**Realistic example:** read, then type `yes`.

```sh
deadduck approve 3
```

```text
REQUEST 3   detonate   waiting

case        0002
file        d18a2fb8adb770d6490d06e371c3b7cbe6d78a612fd4dc3965da3ba9c85e5bf6
name        invoice.js
sandbox     http://127.0.0.1:36399
network     simulated
route       inetsim
seconds     200

2026-12-28 00:49 UTC  asked     an AI program (MCP)
Type yes to approve: yes
...
Case 0002   invoice.eml   6 files   0 s

RESULT  ▲ 3 findings to check
...
SANDBOX
  d18a2fb8adb7  60 s, network simulated, finished
  d18a2fb8adb7  200 s, network simulated, finished

NEXT  deadduck show F-4
```

- **Changes:** uses up the approval, which is good for one run, and adds the results to the case. If you do not agree, the request keeps waiting. Use [`refuse`](#refuse) to end it.
- **Common errors:** `there is no request`, `no longer waits for an answer`, `only a person can approve this`.
- **Related:** [Approvals](safe-handling.md#approvals)

### `refuse`

Turns a waiting request down.

```text
deadduck refuse [--json] REQUEST
```

| Argument or option | Default | Meaning |
|---|---|---|
| `REQUEST` | required | The number from `approvals` |
| `--json` | off | Print `id` and `state` |

**Basic example**

```sh
deadduck refuse 2
```

```text
Request 2 is refused.
```

**Realistic example:** find the requests that wait, then refuse one of them. This needs `jq`.

```sh
deadduck approvals --json | jq '.[] | select(.state == "waiting") | .id'
```

- **Changes:** the request is refused for good. It does not ask you to confirm.
- **Common errors:** `there is no request`, `no longer waits for an answer`.
- **Related:** [`approvals`](#approvals)

## AI

**Experimental, optional, and off until you share a case or set up a model.** DeadDuck works in full without an AI. [Using DeadDuck with an AI](ai.md) says how to set it up, and what an AI can and cannot do.

> [!NOTE]
> **Not tested with a real AI model or AI program.** `explain` ran against a small imitation of a model, and `mcp` against a small test client. The claim in the output is made up.

### `share`

Lets AI programs read one case, until you take that back.

> [!WARNING]
> An AI program may send what it reads to the company that runs the AI: findings, file names, texts from the samples and code. It never gets the samples. Do not share a case that must stay private.

```text
deadduck share [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--json` | off | Print `case` and `shared`. The question goes to standard error |

**Basic example**

```sh
deadduck share 2
```

**Realistic example:** DeadDuck says what will be read, and asks.

```sh
deadduck share 2
```

```text
Case 0002  invoice.eml
An AI program will read its findings, file names, texts from the samples and code.
It may send them to the company that runs the AI. It never gets the samples themselves.
Share this case? Type yes: yes
Case 0002 is shared. To stop: deadduck unshare 0002
```

- **Changes:** the case is open to [`mcp`](#mcp), and to [`explain`](#explain) with a model on another computer. Nothing is sent at this moment.
- **Common errors:** `only a person can approve this` outside a terminal. Any answer but `yes` shares nothing, with exit code 1.
- **Related:** [`unshare`](#unshare)

### `unshare`

Stops letting AI programs read a case. It works at once, also for a program that is running.

```text
deadduck unshare [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--json` | off | Print `case` and `shared` |

**Basic example**

```sh
deadduck unshare 2
```

```text
Case 0002 is not shared. What an AI has read, it may have kept.
```

**Realistic example:** stop sharing every case.

```sh
deadduck case --json | jq '.[].id' | xargs -n 1 deadduck unshare
```

- **Changes:** only the permission. It cannot call back what an AI has read.
- **Common errors:** `there is no case`. A case that was never shared is no error.
- **Related:** [`share`](#share)

### `suggestions`

Lists what an AI claimed about a case, and lets you judge it.

```text
deadduck suggestions [--accept NUMBER] [--dismiss NUMBER] [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--accept NUMBER` | none | Agree with a claim. Repeat it for more |
| `--dismiss NUMBER` | none | Reject a claim. Repeat it for more |
| `--json` | off | A list with `id`, `claim`, `cites`, `source`, `state` and `decided_by` |

**Basic example**

```sh
deadduck suggestions 2
```

**Realistic example:** agree with the first claim, after you looked at the findings that it rests on.

```sh
deadduck suggestions 2 --accept 1
```

```text
   1  AI suggestion, accepted by analyst (command line)
      The script hides a PowerShell command that downloads a text file.
      rests on F-4, F-15, from example-model at 127.0.0.1:11434
```

- **Changes:** your answer is saved with your name. An accepted claim goes into the report, marked as what it is. It never becomes a finding.
- **Common errors:** `case 2 has no suggestion 77`. To judge, you need a terminal. To read, you do not.
- **Related:** [`explain`](#explain), [`report`](#report)

### `explain`

Sends the strongest findings, events and code of a case to your AI model, and keeps its answers as suggestions.

> [!WARNING]
> If the model runs on another computer, the case leaves this one. DeadDuck allows that only for cases that you [shared](#share). With a model on this computer, no sharing is needed and DeadDuck sends nothing elsewhere. Asking Claude costs money.

```text
deadduck explain [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--json` | off | Print `suggestions`, `thrown_away`, `not_shown_to_the_model` and `orders_to_an_ai` |

**Basic example**

```sh
deadduck explain 2
```

**Realistic example:** one claim was kept. Another one was thrown away, because its evidence does not exist.

```sh
deadduck explain 2
```

```text
   1  AI suggestion, unconfirmed
      The script hides a PowerShell command that downloads a text file.
      rests on F-4, F-15, from example-model at 127.0.0.1:11434
To judge them: deadduck suggestions 2 --accept NUMBER --dismiss NUMBER
Claims thrown away: 1, for example: not in this case: F-99999
```

- **Changes:** adds suggestions, which wait for your judgement.
- **Common errors:** `no AI model is set up`, `this would send the case to ...`, `the case has no findings that an AI could explain`. If no claim can be kept, the exit code is 1.
- **Related:** [Set up a model](ai.md#ask-a-model-yourself), [`suggestions`](#suggestions)

### `mcp`

Serves the shared cases to an AI program, over the Model Context Protocol (MCP). The AI program starts this command. You do not type it yourself.

> [!WARNING]
> Whatever program starts this command can read every case that you shared, start checks, and ask for sandbox runs. It cannot approve them, download samples or delete anything. [This list](ai.md#what-an-ai-can-do) has the details.

```text
deadduck mcp [--harmless FOLDER]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--harmless FOLDER` | only DeadDuck's own harmless files | Try drafted YARA rules on every file in this folder too. Repeat it for more folders |

**Basic example:** the settings of many AI programs take this.

```json
{"mcpServers": {"deadduck": {"command": "deadduck", "args": ["mcp"]}}}
```

**Realistic example:** another workspace, and a folder of clean programs. Write whole paths, because `~` may not work there.

```json
{"mcpServers": {"deadduck": {
  "command": "/home/analyst/.local/bin/deadduck",
  "args": ["--home", "/home/analyst/customer-a", "mcp", "--harmless", "/home/analyst/clean-programs"]
}}}
```

- **Changes:** nothing by itself. It opens no network port. It ends when the AI program closes it.
- **Common errors:** `there is no folder`. A case that you did not share looks to the AI as if it did not exist.
- **Related:** [`share`](#share), [`approve`](#approve)

## Manage

### `gui`

Opens the web interface, until you press Ctrl-C. Only this computer can reach it.

```text
deadduck gui [--port PORT] [--no-browser] [--json]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--port PORT` | `0`, which means any that is free | The port, up to 65535 |
| `--no-browser` | off | Only print the address |
| `--json` | off | Print the `address` as data |

**Basic example**

```sh
deadduck gui
```

**Realistic example:** a fixed port, for [a tunnel through SSH](quick-start.md#4-open-the-web-interface).

```sh
deadduck gui --no-browser --port 8765
```

```text
DeadDuck is open at http://127.0.0.1:8765/#token=THE-TOKEN

That address lets anyone on this computer in, so keep it to yourself.
Press Ctrl-C here to stop.
...
```

- **Keep the address to yourself.** The part after `#token=` lets anyone on this computer in. It changes at each start.
- **Common errors:** `Address already in use`. Choose another port, or leave `--port` out.
- **Related:** [`team serve`](#team-serve), for several people

### `doctor`

Checks whether this computer can run DeadDuck, and says how to fix what is wrong.

```text
deadduck doctor [--json]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--json` | off | Print `ready`, and `checks` with `name`, `ok`, `detail`, `fix` and `required` |

**Basic example**

```sh
deadduck doctor
```

```text
  ✓ Linux            Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39
  ✓ Disk space       46 GB free
  ✓ Memory           16 GB
  ✓ Docker           29.10.2
  ✓ Analysis tools   25 of 25 ready
  ✓ Isolation        a worker ran in gVisor

DeadDuck is ready.
```

**Realistic example:** in a script, go on only if the computer is ready.

```sh
deadduck doctor > /dev/null && deadduck scan eicar.txt
```

- **Signs:** `✓` is good, `×` must be fixed, and `!` is only advice.
- **Changes:** nothing. It starts one worker for a moment, as a test.
- **Common errors:** `DeadDuck cannot analyse files yet.` ends with exit code 1. The line below each problem says what to do.
- **Related:** [Troubleshooting](#troubleshooting)

### `plugins`

Lists the analysis plugins, which are the checks, with their versions and the kinds of files that they read.

```text
deadduck plugins [--json]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--json` | off | A list with `name`, `version`, `accepts`, `slow`, `on_request` and `licence` |

**Basic example**

```sh
deadduck plugins
```

```text
android          1.0.0    android/apk, android/dex
archive          1.1.0    archive/*, windows/msix, linux/deb, linux/rpm, macos/dmg, macos/pkg
capa             1.2.0    windows/exe, windows/dll, windows/driver, linux/elf  (slower check)
cape             1.0.0    sandbox/cape
dotnet           1.0.0    windows/exe, windows/dll
email            1.1.0    email/*, web/mht
floss            1.0.0    windows/exe, windows/dll  (slower check)
ghidra           1.1.0    windows/exe, windows/dll, windows/driver, linux/elf, macos/macho  (only when asked)
...
```

**Realistic example:** the names of the slower checks, which `--quick` leaves out. This needs `jq`.

```sh
deadduck plugins --json | jq -r '.[] | select(.slow and (.on_request | not)) | .name'
```

"Only when asked" means that [`decompile`](#decompile) starts it.

- **Common errors:** none. It lists plugins even if their tools are not installed. [`doctor`](#doctor) checks that.
- **Related:** [What DeadDuck can read](file-types.md)

### `purge`

Deletes a case, and every sample that no other case has.

> [!WARNING]
> **This cannot be undone.** With `--yes` it does not even ask. It also deletes DeadDuck's own copies of the database [from an update](quick-start.md#update), and from [going back after one](quick-start.md#go-back-after-a-bad-update). With such a copy there, the question says so.

```text
deadduck purge [--yes] [--json] CASE
```

| Argument or option | Default | Meaning |
|---|---|---|
| `CASE` | required | The case's number |
| `--yes` | off | Do not ask. Without a terminal, you must give it |
| `--json` | off | Print `case` and `samples_deleted`. A question goes to standard error |

**Basic example**

```sh
deadduck purge 6
```

```text
Case 0006  From a pipe
Delete this case and its samples for good? Type yes: yes
Case 0006 is gone, with 0 files that no other case has.
```

Nothing was deleted from the store here, because another case has the same file.

**Realistic example:** delete without a question, in a script.

```sh
deadduck purge 7 --yes --json
```

- **What stays:** requests in [`approvals`](#approvals), entries in the journal, reports and ZIP files that you wrote, your [backups](backup.md), and what an AI has read.
- **Common errors:** `purge cannot be undone. Add --yes to confirm`, `another DeadDuck is already working on this case`. Any answer but `yes` deletes nothing, with exit code 1.
- **Related:** [`export`](#export), [Back up and restore](backup.md)

## Team server

> [!NOTE]
> **Off in the beta.** `deadduck --help` does not list `team`, and its actions stop with an error until you turn them on:
>
> ```sh
> export DEADDUCK_OPTIONAL=team
> ```

Several people share one DeadDuck through their browsers. [Working as a team](team.md) explains the roles, the server and PostgreSQL.

These commands work without the server too. Whoever can run them on this computer can read every case, with or without an account. In the output below, codes are replaced by `THE-CODE`.

### `team`

Holds the ten actions below. It does nothing on its own.

```text
deadduck team [--json] ACTION ...
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--json` | off | Print data. It may stand before or after the action |

**Basic example**

```sh
deadduck team --help
```

**Realistic example:** both of these do the same.

```sh
deadduck team --json list
deadduck team list --json
```

- **Common errors:** without an action: `the following arguments are required: ACTION`, with exit code 2. `team functions are off in the beta`: set `DEADDUCK_OPTIONAL` as above.
- **Related:** [`gui`](#gui), for one person

### `team add`

Makes an account, and a code to choose its password with.

```text
deadduck team add [--reader] [--json] NAME
```

| Argument or option | Default | Meaning |
|---|---|---|
| `NAME` | required | Up to 32 letters from a to z, digits, dots, `-` and `_`. Capitals become small |
| `--reader` | off, so an analyst | The account may only read cases, and open none |
| `--json` | off | Print `name` and `code` |

**Basic example**

```sh
deadduck team add alice
```

```text
Made the account alice (analyst).

Code to choose a password with, for one day and one time:

    THE-CODE

Give it to them in a way that nobody else can read.
```

**Realistic example:** somebody who should only read.

```sh
deadduck team add bob --reader
```

- **The code is a secret.** Whoever has it can choose the password. It works once, for one day.
- **Changes:** adds the account for good. It can be [switched off](#team-off), but not deleted.
- **Common errors:** `there is a user alice already`, `a name has up to 32 letters`.
- **Related:** [`team give`](#team-give), because a new account sees no case

### `team list`

Lists the accounts, with role and number of cases.

```text
deadduck team list [--json]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--json` | off | A list with `name`, `role`, `active`, `ready` and `cases` |

**Basic example**

```sh
deadduck team list
```

```text
alice                            analyst      2 cases  has not chosen a password yet
bob                              reader       0 cases  has not chosen a password yet
```

**Realistic example:** who has not chosen a password yet? This needs `jq`.

```sh
deadduck team list --json | jq -r '.[] | select(.ready | not) | .name'
```

- **Common errors:** none. "Nobody has an account." means that the list is empty.
- **Related:** [`team add`](#team-add)

### `team reset`

Gives somebody a new code. Their old password and their sessions end now.

```text
deadduck team reset [--json] NAME
```

| Argument or option | Default | Meaning |
|---|---|---|
| `NAME` | required | The account |
| `--json` | off | Print `name` and `code` |

**Basic example**

```sh
deadduck team reset bob
```

```text
Gave bob a new code.

Code to choose a password with, for one day and one time:

    THE-CODE

Give it to them in a way that nobody else can read.
```

**Realistic example:** a password may be known to others. End it first, and look at what happened after.

```sh
deadduck team reset bob
deadduck team journal --last 50
```

- **Changes:** the account needs a new password. Its cases stay.
- **Common errors:** `there is no user`, `is switched off`.
- **Related:** [`team off`](#team-off)

### `team off`

Stops letting somebody in, now. Their open sessions end too.

```text
deadduck team off [--json] NAME
```

| Argument or option | Default | Meaning |
|---|---|---|
| `NAME` | required | The account |
| `--json` | off | Print `name` |

**Basic example**

```sh
deadduck team off bob
```

```text
Switched bob off.
```

**Realistic example:** somebody leaves the team. Give their only case to somebody else as well, so that it has an owner who can sign in.

```sh
deadduck team give alice 2 --as owner
deadduck team off bob
```

- **Changes:** only whether they can sign in. Their rights and their entries in the journal stay.
- **Common errors:** `there is no user`.
- **Related:** [`team on`](#team-on), [`team take`](#team-take)

### `team on`

Lets somebody in again who was switched off.

```text
deadduck team on [--json] NAME
```

| Argument or option | Default | Meaning |
|---|---|---|
| `NAME` | required | The account |
| `--json` | off | Print `name` |

**Basic example**

```sh
deadduck team on bob
```

```text
Switched bob on.
```

**Realistic example:** let somebody in again, but with a new password.

```sh
deadduck team on bob
deadduck team reset bob
```

- **Changes:** the account works again, with the rights that it had.
- **Common errors:** `there is no user`.
- **Related:** [`team off`](#team-off)

### `team give`

Lets somebody work on one or more cases, or changes what they may do with them.

```text
deadduck team give [--as ACCESS] [--json] NAME CASE [CASE ...]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `NAME` | required | The account |
| `CASE` | required | One or more case numbers |
| `--as ACCESS` | `editor` | `reader` may read, `editor` may also work on the case, and `owner` may also share and delete it. [The whole table](team.md#share-a-case) |
| `--json` | off | Print `name` and `cases` |

**Basic example**

```sh
deadduck team give alice 1
```

**Realistic example:** hand over two cases.

```sh
deadduck team give alice 1 2 --as owner
```

```text
Case 0001: alice is now owner.
Case 0002: alice is now owner.
```

- **Changes:** the rights of this person. Those of others stay.
- **Common errors:** `is a reader, and can only read cases`: use `--as reader` for such an account. `is the only owner. Make somebody else an owner first`.
- **Related:** [`team take`](#team-take)

### `team take`

Stops letting somebody see one or more cases.

```text
deadduck team take [--json] NAME CASE [CASE ...]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `NAME` | required | The account |
| `CASE` | required | One or more case numbers |
| `--json` | off | Print `name` and `cases` |

**Basic example**

```sh
deadduck team take bob 2
```

```text
Case 0002: bob no longer sees it.
```

**Realistic example:** take several cases at once.

```sh
deadduck team take bob 1 2 3
```

- **Changes:** the case looks to them as if it did not exist.
- **Common errors:** `is the only owner. Make somebody else an owner first`.
- **Related:** [`team give`](#team-give), [`team off`](#team-off)

### `team postgres`

Moves the cases into a PostgreSQL database, and uses that from now on. Most teams do not need it.

> [!WARNING]
> **No command moves the cases back.** [Make a backup](backup.md) first, and stop every other DeadDuck. Do not write a password into the address, because other programs can see it there. Use `~/.pgpass`.

```text
deadduck team postgres [--json] ADDRESS
```

| Argument or option | Default | Meaning |
|---|---|---|
| `ADDRESS` | required | Such as `postgresql://deadduck@db.example/deadduck`. The database must be empty |
| `--json` | off | Print `cases`, the number of them, and `old_file` |

**Basic example:** this ran with PostgreSQL 16 on the same computer.

```sh
deadduck team postgres postgresql://deadduck@127.0.0.1/deadduck
```

```text
Moved 1 case. DeadDuck uses PostgreSQL from now on.
Start every DeadDuck that is still running again, or it will not see new cases.
...
```

**Realistic example:** a database on another computer, with a certificate from a public authority. Not tested.

```sh
deadduck team postgres "postgresql://deadduck@db.example/deadduck?sslrootcert=system"
```

- **Changes:** writes `database.toml` into DeadDuck's folder, and keeps the old file as `cases-before-postgres.db`. Samples stay where they are.
- **Common errors:** `PostgreSQL needs one more package`: DeadDuck's installer does not bring that package. The test above ran from the source folder, where `uv run --extra postgres deadduck` starts a DeadDuck that has it. `the cases are in PostgreSQL already`.
- **Related:** [Use PostgreSQL](team.md#use-postgresql)

### `team serve`

Starts the team server, until you press Ctrl-C.

> [!WARNING]
> **This opens your cases to the network.** By default it listens on every network address of this computer. Keep it inside your own network or VPN: it has no second factor for signing in, and it holds malware. It never starts without encryption, by itself or by a proxy.

```text
deadduck team serve --name NAME --certificate FILE --key FILE [--listen ADDRESS:PORT] [--json]
deadduck team serve --name NAME --behind-proxy [--listen ADDRESS:PORT] [--json]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--name NAME` | required | What people type after `https://`, such as `deadduck.example` |
| `--certificate FILE` | none | The certificate with its chain, as PEM |
| `--key FILE` | none | Its key, as PEM and without a password |
| `--behind-proxy` | off | A proxy on this computer does the encryption |
| `--listen ADDRESS:PORT` | `0.0.0.0:443`, or `127.0.0.1:8080` with `--behind-proxy` | Where to listen, such as `192.0.2.1:8443` or `[::]:8443` |
| `--json` | off | Print the `address` as data |

**Basic example**

```sh
deadduck team serve --name deadduck.example --certificate cert.pem --key key.pem --listen 192.0.2.1:8443
```

**Realistic example:** behind a proxy such as nginx or Caddy.

```sh
deadduck team serve --name deadduck.example --behind-proxy
```

```text
DeadDuck is open at https://deadduck.example/ for everybody with an account.
Cases that belong to nobody: 6. To give one: deadduck team give NAME CASE
Press Ctrl-C here to stop.
...
```

- **Good to know:** give either `--certificate` and `--key`, or `--behind-proxy`. If it says that cases belong to nobody, no colleague can see those. `deadduck` in this terminal and `deadduck gui` can.
- **Common errors:** `port 443: Permission denied` if your user may not use that port: choose one above 1023 with `--listen`. `No such file or directory` names the certificate or key that is not there.
- **Related:** [Start the server](team.md#start-the-server), [`team add`](#team-add)

### `team journal`

Shows who did what, the newest last. Failed attempts to sign in are listed too.

```text
deadduck team journal [--last LINES] [--json]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--last LINES` | `100` | How many entries |
| `--json` | off | A list with `at`, `who`, `what` and `case` |

**Basic example**

```sh
deadduck team journal --last 3
```

```text
2026-12-28T00:49:31  analyst (command line)  switched bob off
2026-12-28T00:49:32  analyst (command line)  switched bob on
2026-12-28T00:49:32  analyst (command line)  gave bob a new code
```

**Realistic example:** only the failed attempts to sign in.

```sh
deadduck team journal --last 1000 | grep "could not sign in"
```

- **Good to know:** times are in UTC.
- **Common errors:** none. "Nothing has happened yet." means that it is empty.
- **Related:** [`approvals`](#approvals)

## Recipes

The examples use harmless files that you can [make yourself](#make-the-example-files). Your case and finding numbers will differ if you ran other commands before.

### Scan one file, several files, or standard input

```sh
deadduck scan eicar.txt
deadduck scan notes.txt eicar.txt --title 'Two files'
cat notes.txt | deadduck scan - --title 'From a pipe'
```

The second command puts both files into one case. For a case each, scan them one by one:

```sh
for file in notes.txt eicar.txt; do deadduck scan --quick "$file"; done
```

For a whole folder, make an archive first: `tar -cf evidence.tar FOLDER`, and then `deadduck scan evidence.tar`.

### Open a locked file

DeadDuck first tries some common passwords such as `infected`, and passwords that it finds in an email of the same case.

If none fits, scan first and give the password after. DeadDuck then asks for it:

```sh
deadduck scan locked.zip
deadduck add-password 3
```

You can also give it during the scan, which suits a password that is no secret:

```sh
deadduck scan locked.zip --password GreenLantern9
```

**Where a password can show up:**

| Place | How to avoid it |
|---|---|
| The history of your shell | Leave the password out, and let DeadDuck ask |
| The list of processes, which other users of this computer can read | Leave the password out here too. DeadDuck itself never puts one there |
| The case database, `--json` and reports | Treat them like the sample |

So use this only for passwords of samples, and never for one that you use elsewhere.

### Do a quick scan first, then the slower checks

```sh
deadduck scan --quick hello
```

```text
Case 0004   hello   1 file   2 s

RESULT  ? Nothing stands out
        But not everything was checked, see below.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.

NOT CHECKED
  ! hello: capa has not run (a slower check)

NEXT  deadduck resume 0004
```

The slower checks run when you ask for them:

```sh
deadduck resume 4
```

```text
Case 0004: Nothing stands out so far. The slower checks are running, and Ctrl-C keeps what is finished.
Case 0004   hello   1 file   12 s

RESULT  ? Nothing stands out
        Every check that applies ran to the end. Malware can still pass them all.
        DeadDuck gives no verdict, because nobody has measured how much malware it finds.
```

### Raise or lower the limits, and finish a case

```sh
deadduck scan nested.zip --depth 2 --files 100 --megabytes 50 --minutes 5
```

The line under `NOT CHECKED` names the limit that was reached. Raise it, and the case goes on from there:

```sh
deadduck resume 7 --depth 10
```

The same command finishes a scan that you stopped with Ctrl-C. Remember that [limits are not remembered](#work-options).

### Go from a finding to its evidence and its file

```sh
deadduck case 2
deadduck show F-4
deadduck show d18a2fb8adb7
deadduck tree 2
```

`case` lists the findings. `show F-4` prints the bytes, and names the file in the line `in`. `show` with that SHA-256 prints all about the file, and `tree` shows where it came from.

### Get indicators for a blocklist

> [!WARNING]
> The result holds working addresses. Read every line before you block it: samples also name harmless sites.

This needs `jq`.

```sh
deadduck iocs 2 --json | jq -r '.[] | select(.kind == "url" or .kind == "domain") | .value' | tee blocklist.txt
```

```text
bad.example.com
http://bad.example.com/a.ps1
http://files.example.com/readme.txt
```

To find other cases with the same traces:

```sh
deadduck compare 2
deadduck search files.example.com
```

### Hand a case to a colleague

```sh
deadduck report 2 invoice-report.html
```

Read the report first. It can hold a victim's data. If your colleague needs a sample as well, [export](#export) it, and agree on a safe way to send it.

### Draft a YARA rule and test it on harmless files

```sh
deadduck draft-yara 92852b28f8a3 hello.yar --harmless clean-programs
```

1. Take a folder of clean files of the same kind, and as many as you can.
2. Read the texts in the rule. Delete those that only describe the compiler or an installer.
3. After a change, test the rule again with YARA itself. DeadDuck does not test a rule that you changed.

### Run a file in the sandbox, from request to results

> [!WARNING]
> This runs the sample. Set up [an isolated lab](lab.md) first.

```sh
deadduck detonate d18a2f --seconds 60
deadduck collect 2
deadduck case 2
deadduck draft-sigma 2 rules.yml
```

`detonate` asks you, and waits for the results. You need `collect` only if you pressed Ctrl-C. Not tested with a real sandbox.

### Let an AI program read one case, then stop it

> [!WARNING]
> What an AI reads may leave your computer, and `unshare` cannot call it back.

1. Set your AI program up to start [`deadduck mcp`](#mcp).
2. Share one case: `deadduck share 2`
3. Let the AI work. Then read what it claimed, and judge it: `deadduck suggestions 2`
4. Stop sharing: `deadduck unshare 2`

### Keep separate workspaces

Each folder has its own cases, samples and key. Case numbers start at 1 in each.

```sh
deadduck --home ~/customer-a scan notes.txt
deadduck --home ~/customer-a case
```

For a whole terminal session:

```sh
export DEADDUCK_HOME=~/customer-a
deadduck case
```

### Delete a case

> [!WARNING]
> This cannot be undone.

```sh
deadduck report 6 before-deleting.html
deadduck purge 6
```

## Scripting

### Exit codes

| Code | Meaning | What to do |
|---|---|---|
| `0` | Done. **It does not mean that the file is harmless.** The number of findings is in the output, not in the code | Read `summary.to_check` |
| `1` | It did not work, or a person said no, or nothing could be drafted. The reason is on standard error, or on the screen | Read the message |
| `2` | DeadDuck did not understand the command line | Fix the script |
| `30` | Done, but **something in the case was not checked**: a locked file, a limit, a failed check, or a slower check that has not run | Read `summary.not_checked` |
| `130` | Stopped with Ctrl-C. Finished work is kept | `deadduck resume` |

Only commands that print a case can end with 30: `scan`, `resume`, `add-password`, `collect`, `detonate`, `approve`, and `case` and `show` with a case number. `report` and `iocs` end with 0 for the same case.

### What `--json` prints

`scan`, `resume`, `add-password`, `collect`, `case CASE` and `show CASE` print one object. `report CASE file.json` writes the same, but [as you want to report it](#report).

| Key | What it holds |
|---|---|
| `format` | `2`. It goes up when something is renamed or removed, not when something is added |
| `deadduck` | The version |
| `case` | `id`, `title`, `created` |
| `summary` | `to_check` and `reassuring` are lists of finding numbers. `not_checked` is a list of texts. `next` is `password`, `continue`, `read`, `limits`, `retry`, `manual` or `none` |
| `no_verdict`, `experimental` | Texts to show with the result |
| `files` | Each file with `sha256`, `size`, `type` and `found`, which says where it turned up |
| `findings` | Each finding with `id`, `file`, `claim`, `severity`, `confidence`, `attack` and `evidence` |
| `indicators` | `kind`, `value`, `seen` |
| `runs` | Each check with its `outcome`, `message`, `seconds` and `facts` |
| `suggestions`, `detonations`, `behaviour` | From an AI, and from a sandbox |

- **Data goes to standard output, messages to standard error.** If the code is 1 or 2, there is usually no JSON.
- **Questions go to standard error** with `--json`, so that they do not mix with the data.
- **Addresses are clickable, and passwords are included.** Keep the output as safe as the sample.
- **Names and texts come from samples.** DeadDuck prints them in a safe form, but `jq -r` turns them back into raw text, which can disturb a terminal. Leave out `-r` when you print names or titles.
- **Write options out in full.** Shortened ones such as `--pass` work today, but a new option can break them.
- **Put `--` before file names** that may begin with `-`: `deadduck scan --json -- "$file"`.
- **These need a person at a terminal:** `detonate`, `approve`, `share`, and `suggestions` with `--accept` or `--dismiss`. `purge` needs `--yes` without one.

### A script that handles every exit code

This needs `jq`. It was run once for each code. Save it as `triage.sh`:

```sh
#!/bin/sh
# Scans files and handles every exit code.
# Usage: sh triage.sh FILE...   Options of "deadduck scan" work too.
result=$(mktemp) || exit 1
trap 'rm -f "$result"' EXIT
trap : INT # so that Ctrl-C ends the scan, and this script can still say so

deadduck scan --json "$@" > "$result"
code=$?

case $code in
    0) echo "Every check that applies ran. That does not make the file harmless." ;;
    30)
        echo "Something was not checked:"
        jq -r '.summary.not_checked[]' "$result"
        ;;
    1) echo "DeadDuck could not do this. The reason is above." >&2 && exit 1 ;;
    2) echo "DeadDuck did not understand the options." >&2 && exit 2 ;;
    130) echo "Stopped with Ctrl-C. What was finished is in the case." >&2 && exit 130 ;;
    *) echo "Unexpected exit code: $code" >&2 && exit "$code" ;;
esac
jq -r '"Case \(.case.id) has \(.summary.to_check | length) findings to check."' "$result"
exit "$code"
```

```sh
sh triage.sh --quick hello
```

```text
Something was not checked:
hello: capa has not run (a slower check)
Case 11 has 0 findings to check.
```

It then ends with exit code 30.

## Troubleshooting

Messages begin with `deadduck:`. Start with `deadduck doctor`, which finds most problems of the computer. For the installer, Docker and Windows, see [Troubleshooting](troubleshooting.md).

| Message | Cause | Fix |
|---|---|---|
| `Docker is not running` | Docker is stopped | `sudo systemctl start docker` |
| `the ... plugin is not ready` | An analysis tool is missing, or `DEADDUCK_OPTIONAL` names one that you did not build | Run the installer again, or unset the variable |
| `... No such file or directory` | A wrong path | Check the path |
| `... is not an ordinary file. Pack a folder into a ZIP first` | You gave a folder or a device | Make an archive, and scan that |
| `larger than the limit of ... bytes` | The files are larger than `--megabytes` | Raise it: `--megabytes 4096` |
| `there is no case 9` | A wrong number, or another workspace | `deadduck case`. Check `--home` and `DEADDUCK_HOME` |
| `there is no file 275a. Give at least 6 letters of its SHA-256` | Too short, or not in any case | Copy the 12 characters from `deadduck tree` |
| `b3083d fits more than one file` | Two files begin like that | Give more characters |
| `password-protected, and no password fits` | A locked file | [`add-password`](#add-password) |
| `... has not run (a slower check)` | You used `--quick`, or stopped the scan | `deadduck resume` |
| `... has not run (more than 2 levels deep)` | A limit was reached | `deadduck resume` with [a higher limit](#work-options) |
| `no detailed check exists for this kind of file` | DeadDuck knows the type, but has no special check for it | Look at the file by hand. [What it can read](file-types.md) |
| `another DeadDuck is already working on this case` | A scan or the web interface is busy with it | Wait, or stop the other one |
| `... exists already` | DeadDuck does not overwrite | Choose another name |
| `argument --depth: must be a number from 1 to 999999` | A number that is too small, too large or no number | Correct it |
| `DEADDUCK_OPTIONAL names ..., but there is only: firmware, team` | A name in that variable is wrong | Correct it, or unset the variable |
| `team functions are off in the beta` | `DEADDUCK_OPTIONAL` does not name `team` | [Turn them on](#team-server) |
| `unrecognized arguments: --home ...` | `--home` stands after the command | Put it before: `deadduck --home FOLDER case` |
| `only a person can ... Run it in a terminal, without a pipe` | The command asks a question, and was started by a script or in a pipe | Run it yourself in a terminal |
| `no sandbox is set up`, `no AI model is set up` | An optional part is not set up | [Sandbox](sandbox.md), [AI](ai.md) |
| `.../key can be read by other users` | The file's rights are too open | Run the `chmod` command in the message |
| `The key ... is missing` | The key of the samples is gone | [Put it back from a backup](backup.md#if-something-is-wrong). Without it, the samples are lost |
| `The disk is full` | No room is left | Make room, then `deadduck resume` |

No answer never means yes. If you press Ctrl-D at a question, nothing is changed.

## What was not tested

Everything else on this page ran in December 2026, with DeadDuck 0.0.1 on Ubuntu 24.04, after a real installation. [What was tested](testing.md) covers the analysis itself.

| Not tested | What was done instead |
|---|---|
| `detonate`, `collect`, `approve` with a real CAPE sandbox | They ran against an imitation. No sample was ever run |
| `explain` with a real AI model, on this computer or Claude | It ran against an imitation of a local model |
| `mcp` with a real AI program | A small client started it, read a case and asked for a run |
| `team serve` with real colleagues, a public certificate or a real proxy | It started in both ways, and gave its page over HTTPS with a certificate made for the test |
| `team postgres` with a database on another computer | It moved a case into PostgreSQL 16 on the same computer |
| `gui` with a browser that opens by itself | It ran with `--no-browser` |
| `DEADDUCK_OPTIONAL=firmware` with the firmware check built | Only the message without it was seen |
| "The disk is full" | [The fault tests](testing.md#when-something-breaks) cover it. It was not caused again here |
| Real malware, Windows with WSL2, macOS, Docker Desktop | Nothing |

## Make the example files

All of these files are harmless. The two scripts would only print a text and fetch a page from `example.com`, but do not run them. You need `zip` and `gcc`. On Ubuntu: `sudo apt install zip gcc jq`.

```sh
mkdir -p ~/duck-examples && cd ~/duck-examples

# The EICAR test file, which exists to test security tools
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.txt
echo 'Meeting notes. Nothing special here.' > notes.txt

# Two scripts that would print a text and fetch a page from example.com. Do not run them
make_script() {
    code=$(printf 'Write-Output "%s"; Invoke-WebRequest http://files.example.com/%s' "$1" "$2" |
        iconv -t UTF-16LE | base64 -w 0)
    echo 'var shell = new ActiveXObject("WScript.Shell");'
    echo "shell.Run(\"powershell.exe -WindowStyle Hidden -EncodedCommand $code\", 0);"
}
make_script 'A harmless example' readme.txt > invoice.js
make_script 'Another harmless example' second.txt > reminder.js
zip -q -P BlueHarbor7 invoice.zip invoice.js
zip -q -P GreenLantern9 locked.zip reminder.js

# An email that carries the first archive and names its password
cat > invoice.eml <<END
From: Billing <billing@example.com>
To: alice@example.org
Subject: Your invoice
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="part"

--part
Content-Type: text/plain

Your invoice is attached.
Password: BlueHarbor7

--part
Content-Type: application/zip; name="invoice.zip"
Content-Disposition: attachment; filename="invoice.zip"
Content-Transfer-Encoding: base64

$(base64 invoice.zip)
--part--
END

# Archives inside archives
zip -q level4.zip notes.txt && zip -q level3.zip level4.zip
zip -q level2.zip level3.zip && zip -q nested.zip level2.zip

# Two files whose SHA-256 values begin with the same six characters
echo 'Collision example 6221' > twin-a.txt
echo 'Collision example 8937' > twin-b.txt

# A small program, and some programs that came with Linux
cat > hello.c <<'END'
#include <stdio.h>
int main(void) {
    puts("Harmless example program for the DeadDuck guide");
    puts("It prints three lines and stops");
    puts("Nobody needs to be afraid of this duck");
    return 0;
}
END
gcc -o hello hello.c
mkdir -p clean-programs && cp /usr/bin/ls /usr/bin/cat /usr/bin/date clean-programs

rm invoice.js invoice.zip reminder.js level?.zip hello.c
```

The archives and the email get other SHA-256 values each time, and `hello` depends on your compiler. `deadduck tree` shows yours. To get the same case numbers as on this page, use a new workspace and scan in this order:

```sh
export DEADDUCK_HOME=~/duck-workspace
deadduck scan eicar.txt
deadduck scan invoice.eml
deadduck scan locked.zip
deadduck scan --quick hello
deadduck scan notes.txt eicar.txt --title 'Two files'
cat notes.txt | deadduck scan - --title 'From a pipe'
deadduck scan nested.zip --depth 2
deadduck scan twin-a.txt twin-b.txt --title Twins
```
