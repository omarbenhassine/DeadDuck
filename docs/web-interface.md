# Web interface

How to use DeadDuck in the browser, from dropping a file to saving the report.

- **It runs on your computer.** Your files are not uploaded to a website, and the page needs no network.
- **It shares its cases with the terminal.** What you begin in one, you can finish in the other.
- **Words in bold** are buttons, tabs and titles that you see on the screen.

New to DeadDuck? Open it, and choose **Open the practice case** on the empty list. [The guide](practice.md) leads you through that harmless example.

| Go to | For |
|---|---|
| [Open and close it](#open-and-close-it) | Starting, stopping and the secret address |
| [Give it files](#give-it-files) | Dropping files, passwords, limits |
| [Find a case again](#find-a-case-again) | Filters, sorting and search |
| [Read a case](#read-a-case) | The result, the evidence and the next step |
| [Look inside a file](#look-inside-a-file) | Bytes, text and code |
| [Write the report](#write-the-report) | Notes, preview and saving |
| [Stop, repeat or delete](#stop-repeat-or-delete) | Managing a case |
| [Only in the terminal](#only-in-the-terminal) | What the browser cannot do |

## Open and close it

```sh
deadduck gui
```

Your browser opens. If it does not, copy the whole address from the terminal into a browser on this computer.

- **Keep the address to yourself.** It holds a key that lets anyone on this computer in.
- **Use the newest address.** The key changes each time you start `deadduck gui`, so a bookmark does not work. Without the right key, the page says **Open DeadDuck from the terminal**.
- **To stop,** press Ctrl-C in the terminal. Checks that run are stopped, and what was finished is kept. Closing only the browser tab stops nothing.

To use a DeadDuck that runs on another computer, [go through SSH](quick-start.md#4-open-the-web-interface).

**This computer**, at the top of every page, says whether DeadDuck can work and how to fix what is wrong. It makes the same checks as `deadduck doctor`.

## Give it files

Drop files on the box at the top of **Cases**, or press **Choose files**. DeadDuck keeps an encrypted copy and never runs it.

![The case list. On top is a box with the words "Drop suspicious files here" and a button "Choose files". Below it are filters, and a list of cases with their results.](images/design/cases.webp)

Set these options **before** you drop the files:

| Option | When to use it |
|---|---|
| **Put files dropped together in one case** | The files belong together, such as a program and its sandbox report. Otherwise each file becomes a case of its own |
| **Leave out the slower checks** | You want a first look soon. **Continue** runs the slower ones later |
| **Password, if a file is locked** | You know the password of an archive or a document |

- **Folders:** pack a folder into a ZIP first.
- **Limits:** the files of one case may have 2048 MB together, and 200 files fit in one case at once. For more megabytes, use [`deadduck scan --megabytes`](cli.md#work-options).
- **Several cases:** they wait in line. The quick checks of every case run before the slower checks of any case.

## Find a case again

The list shows each case with its result, its gaps, the number of files and the date. While you wait, it shows how far the checks are.

- **Filter:** **All**, **To check**, **Nothing stands out** or **Not finished**.
- **Sort by:** **Newest first**, **Most to check first**, **Most gaps first** or **Name**.
- **Search,** at the top of every page, looks through all cases for a name, address, hash or finding. Write at least 3 characters. Both `http://bad.example` and the safe form `hxxp://bad[.]example` work.

## Read a case

Click a case to open it. The page begins with the answer to three questions.

![A case. A yellow block says "3 findings to check". Beside it are "What this does not tell" and "What to do next". Below are the files on the left, the email, the findings to check, and the marked bytes behind one finding.](images/design/case-to-check.webp)

*A harmless, made-up email.*

1. **What stands out?** The large block says how many findings to check there are, or **Nothing stands out**. [Neither is a verdict](verdicts.md).
2. **What this does not tell:** the limits of the result, and whether there are gaps.
3. **What to do next:** the one step that helps most now.

| What to do next | What it means |
|---|---|
| **Write the report** | There are findings. Check each against its evidence first |
| **Give the password of the locked file** | Type it and press **Open it**. It is often in the message that came with the file |
| **Wait for the checks to finish** | You can leave the page, and the checks go on |
| **Finish the checks** | Some checks have not run. Press **Continue the checks** |
| **Run the failed checks again** | If they fail again, look at **This computer** |
| **Raise the limits of this case** | Files were left out. Only the terminal can change that, with [`deadduck resume`](cli.md#resume) |
| **Look at the files yourself** | DeadDuck has no detailed check for some of the files |
| **Nothing more to check here** | No finding stands out and there is no gap. If you still doubt the file, look at its bytes, or run it in [your sandbox](sandbox.md) |

### Judge a finding

1. Choose a finding under **Findings to check**. Its evidence appears beside it, with the exact place marked.
2. If it rests on several places, **Next place** shows them one by one.
3. **Open the file here** shows the same place in the whole file.
4. Decide for yourself: would an honest file do this too? The severity says how bad it would be. The confidence says how sure the check is.

Then read **What was not checked** below. A finding under **What looks ordinary**, such as a valid signature, proves nothing.

**Files, from outside in**, on the left, shows what came out of what. The bars beside a file show its most severe finding.

### The tabs

| Tab | What you find there |
|---|---|
| **To check** | The findings that stand out, their evidence and the gaps. For an email also its sender, and where its links lead |
| **Findings** | Every finding, also the weak ones. You can filter them by severity |
| **Behaviour** | What a sample did when it ran in a sandbox. Choose a process to see only its events |
| **Addresses** | Addresses, paths and other traces to search for. **Copy all, with file hashes** takes them along in the safe form. Ordinary software has such traces too, so check one before you block it |
| **AI suggestions** | What [an AI](ai.md) claimed. You **Accept** or **Dismiss** each one. None is a finding |
| **Related cases** | Your other cases with something in common, such as the same file, address or signer |
| **Checks** | Each check, the file it looked at, how it ended and how long it took |
| **Report** | Your notes, and the finished report |

**Behaviour** and **AI suggestions** are there only if the case has any.

## Look inside a file

Click a file on the left. DeadDuck only shows its contents, and never runs or renders them.

![One file of a case. In the middle are its bytes, with the evidence marked in orange. On the right are its type, size and hash, a button to save it, and its findings.](images/design/case-file.webp)

- **Text** and **Bytes** change how the contents are shown. **Earlier** and **Later** turn the pages.
- **Find next** searches in the file:

  | You type | It finds |
  |---|---|
  | `powershell` | That text |
  | `hex:4d 5a` | Those bytes |
  | `@0x400` | That position |

- **Came from** and **Contained** lead to the files around this one.
- **What the plugins noted** opens everything that the checks wrote down, also what is no finding.
- **Save as a ZIP with the password “infected”** takes the sample out of DeadDuck. **It is the real file.** Unpack it only on a computer that is meant for that. [Handling samples safely](safe-handling.md)

### Read a program as code

For a program, **Take it apart** turns it back into readable code. This can take up to 15 minutes, and does not run the program. You then get a list of its functions, those with findings first. For Android apps it is a list of classes.

The code is a tool's best guess, and not the original source. [Which programs this works for](file-types.md#reading-a-programs-code)

## Write the report

1. Open the **Report** tab.
2. Write what you concluded under **Notes, which come first in the report**.
3. Untick findings that you do not want in it. The report says how many were left out.
4. Press **Preview**. This also saves your notes.
5. Save it:

| Button | Use it for |
|---|---|
| **Print, or save as PDF** | People who want a document. It is above the preview |
| **Save HTML** | A page that opens in any browser, without DeadDuck and without a network |
| **Save JSON** | Programs. [What is in it](cli.md#what---json-prints) |
| **Save STIX** | Threat intelligence platforms |

**Notes are not saved while you type.** As long as the tab says "not saved", press **Save notes**. They wait while you look at other pages of DeadDuck, but not after you close the tab.

A report names files, addresses and passages from the sample. Read it before you pass it on.

## Stop, repeat or delete

| Button | What it does |
|---|---|
| **Stop** | Stops the checks of this case. What was finished is kept |
| **Continue** | Runs the checks that are still missing |
| **Check again** | Tries again what failed. Checks that are done do not run again |
| **Delete case** | Deletes the case, its notes, and its samples unless another case has them. DeadDuck asks first, and **nobody can bring it back** |

Reports and ZIP files that you saved are yours to delete. [What deleting does not reach](privacy.md#what-this-does-not-protect)

## Only in the terminal

These steps are left out of the browser. Some of them because [a person at the terminal has to agree](safe-handling.md#approvals).

| To do this | Run |
|---|---|
| Run a file in your sandbox, and approve that | [`deadduck detonate`](cli.md#detonate) |
| Share a case with an AI program, and stop that | [`deadduck share`](cli.md#share), [`deadduck unshare`](cli.md#unshare) |
| Ask an AI model about a case | [`deadduck explain`](cli.md#explain) |
| Draft a detection rule | [`deadduck draft-yara`](cli.md#draft-yara), [`deadduck draft-sigma`](cli.md#draft-sigma) |
| Change the limits of a case | [`deadduck resume`](cli.md#resume) |

## If something does not work

| The page says | Do this |
|---|---|
| **Open DeadDuck from the terminal** | Copy the whole address again from the terminal where `deadduck gui` runs now |
| "DeadDuck does not answer. Is it still running?" | Start `deadduck gui` again, and open the new address |
| "DeadDuck cannot analyse files yet" | Open **This computer**, and do what it says below each problem |
| "Pack a folder into a ZIP first, then drop that." | Do that, or drop the files themselves |
| "larger than the limit of 2048 MB" | Scan it in the terminal, with [a higher limit](cli.md#work-options) |
| "this case is being worked on. Stop that first" | Wait, or press **Stop** |
| "The browser did not allow copying." | Run [`deadduck iocs`](cli.md#iocs) in the terminal |

[Troubleshooting](troubleshooting.md) has more.

## Browsers and accessibility

DeadDuck follows the light or dark setting of your system. You can use it with the keyboard, and each state has a word beside its colour. Only Chromium was tested. Firefox, Safari and screen readers were not.
