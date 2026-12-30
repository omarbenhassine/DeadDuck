# DeadDuck documentation

DeadDuck takes a suspicious file apart on your own computer, and shows what stands out, with the evidence behind every finding. These pages say how to install it, use it and judge what it tells you.

> **DeadDuck gives no verdict.** Detection has not been measured on real malware. "Nothing stands out" never means that a file is safe. Read [Handling samples safely](safe-handling.md) before you open a file that somebody sent you.

## New here?

Follow these in order. You need no malware for any of them.

1. [Quick start](quick-start.md): install DeadDuck and check your computer.
2. [The practice case](practice.md): learn how it works on a harmless example, in about five minutes.
3. [Web interface](web-interface.md) or [command line](cli.md): choose the one that you like better. Both work on the same cases.
4. [What DeadDuck tells you](verdicts.md): learn what a result means, and what it does not mean.
5. [Handling samples safely](safe-handling.md) and [known problems](known-problems.md): read both before your first real sample.

## Find a page

### Install and look after it

| You want to | Read |
|---|---|
| Install, update, go back or remove DeadDuck | [Quick start](quick-start.md) |
| Check that a download is genuine | [Check a download](verify.md) |
| Solve a problem | [Troubleshooting](troubleshooting.md) |
| Back up your cases, or move them to another computer | [Back up and restore](backup.md) |
| See what changed between versions | [Change log](../CHANGELOG.md) |

### Analyse files

| You want to | Read |
|---|---|
| Work in the browser | [Web interface](web-interface.md) |
| Work in the terminal, or write a script | [Command line guide](cli.md) |
| Know which files DeadDuck reads, and what it looks at | [What DeadDuck can read](file-types.md) |
| Understand a result | [What DeadDuck tells you](verdicts.md) |
| Look at a copy of a computer's memory | [Memory captures](memory.md) |
| Write a YARA or Sigma rule from a case | [Draft detection rules](draft-rules.md) |
| Add your own YARA rules | [Rule bundles](rule-bundles.md) |

### Connect other tools

All of these are off until you set them up.

| You want to | Read |
|---|---|
| Run a file in your own CAPE sandbox | [Sandbox](sandbox.md), after [setting up the lab](lab.md) |
| Let an AI program read a case, or ask a model | [AI and MCP](ai.md). Experimental |
| Share cases with colleagues | [Team server](team.md). Off in the beta |

### Decide how far to trust it

| You want to | Read |
|---|---|
| Know what does not work, and what was never tried | [Known problems](known-problems.md) |
| See what was tested, and how it went | [What was tested](testing.md) |
| See what stays on your computer, and what can leave it | [Privacy](privacy.md) |
| Know what the isolation protects | [Threat model](threat-model.md) |
| Report a flaw | [Security policy](../SECURITY.md) |
| Pass the installer on to somebody | [Licences](licences.md) |

### Work on DeadDuck itself

These pages are only on GitHub, and not in an installation.

| You want to | Read |
|---|---|
| Make a change | [Contributing](https://github.com/omarbenhassine/deadduck/blob/main/CONTRIBUTING.md) |
| Add support for a kind of file | [Writing a plugin](https://github.com/omarbenhassine/deadduck/blob/main/docs/writing-plugins.md) |
| Add a screen | [Interface design](https://github.com/omarbenhassine/deadduck/blob/main/docs/design.md) |
| Know why things are the way they are | [Design decisions](https://github.com/omarbenhassine/deadduck/tree/main/docs/decisions) |
| Make a release | [Releasing](https://github.com/omarbenhassine/deadduck/blob/main/docs/releasing.md) |

## Words that these pages use

| Word | Meaning |
|---|---|
| **Sample** | A file that you give to DeadDuck because you do not trust it |
| **Case** | One or more samples, everything found inside them, the results and your notes. It has a number, such as `0007` |
| **Check** | One tool that looks at one file. `deadduck plugins` lists them. Quick checks run first, slower ones after them |
| **Finding** | One thing that a check noticed, such as "Hides its window". It has a number, such as `F-12` |
| **Evidence** | What a finding rests on: exact bytes, a function, an event, or the file as a whole |
| **Severity** | How bad it would be if the finding means what it seems to mean |
| **Confidence** | How sure the check is of the finding |
| **Finding to check** | A finding that is strong enough to look at first. [The rules](verdicts.md#which-findings-come-first) |
| **Gap** | Something that was not checked: a locked file, a failed check, or a limit that was reached |
| **Indicator** | An address, path or hash that you can search for on other computers |
| **ATT&CK** | A public list of what attackers do. `T1059.001`, for example, is the use of PowerShell |
| **SHA-256** | A fingerprint of a file's contents. The same contents always have the same one |
| **Worker** | The closed-off container in which one check looks at one file, without a network |
