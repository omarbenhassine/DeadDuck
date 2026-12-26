# Phase 2 review

Measured on 26 December 2026 with DeadDuck 0.0.1, on a Linux computer with 4 processor cores and 16 GB of memory.

**In short:** phase 2 does what it set out to do. None of 346 harmless files was called suspicious or malicious. **How much malware it catches has still not been measured**, so do not rely on a verdict yet.

## Was the goal met?

| Goal | Result |
|---|---|
| The email-to-shortcut part of the example case works in the web interface | Yes. A test sends a message with a locked archive through the web server, and opens the evidence inside the shortcut that comes out. The test uses the server directly. The pages themselves are tested in a browser with made-up results |
| Clean-file false alarms are under 1% | Yes for the kinds of files tried, but only just: with no alarm in 346 files, the true rate is below 0.9% with 95% confidence |

## False alarms on harmless files

None of these files was used while the rules were written. All checks ran, including the slow ones.

| Files | Number | Suspicious or malicious | Unknown |
|---|---|---|---|
| Documents, messages, web pages and scripts | 284 | 0 | 19 |
| Windows programs | 36 | 0 | 0 |
| .NET programs | 12 | 0 | 12 |
| Linux programs | 14 | 0 | 0 |

- The files come from open-source projects and their test collections. **They are not what an office receives in a day.** Real mail, invoices, signed installers and commercial software may do worse.
- Only 54 email messages and 14 PDF files were tried, and no real Windows shortcut. The 1% holds for the whole set, not for each kind of file.
- **DeadDuck answers "unknown" for .NET programs.** capa sees only part of them, and nothing checks the recovered source code yet. Bad signs in them are still reported.
- The other unknown files were mostly damaged, protected by a password, or of a kind without a detailed check.

The review found and fixed these faults. The numbers above are from before the fixes, which affect only which files are "unknown":

- Two chains without an end: a message part taken for a message again and again, and a batch file that grew each time it was made readable
- The parts of a saved web page (`.mht`) were not checked
- A second `deadduck gui` on the same port ended with a technical error

After a check hung once on GitHub with an empty file, a worker now knows the size of its file and no longer waits for the end of the input. The hang could not be repeated, so this is the likely cause, not a proven one.

## Speed

| | Typical | 95% of files within | Slowest |
|---|---|---|---|
| First verdict, document, message or script | 2.5 s | 5.9 s | 24 s |
| First verdict, program | 3 s | 3.4 s | 3.9 s |
| Final verdict, program below 500 KB | 26 s | 93 s | 126 s |

Comparing a case with 300 earlier ones, 6,000 files in all, takes 0.15 s.

## What is not known

- **Detection of real malware.** The tests use harmless files made to look like attacks
- The false alarm rate on ordinary office mail and commercial software
- The behaviour on Docker Desktop, macOS and ARM

## What is missing on purpose

- Unpacking Inno Setup installers, and NSIS installers packed with bzip2
- Reading text in pictures, such as a link in a QR code
- A detailed check of source code in C#, and of Android and macOS programs. [What DeadDuck can read](../file-types.md) has the full list
- Running samples, which phase 3 adds through a separate sandbox

## Recommendation

1. Before phase 3, measure detection in an isolated lab with `tools/measure.py --label malicious FOLDER --output result.json`, on at least 100 samples of different kinds. The result holds hashes and verdicts, but no names or contents.
2. Use the web interface on your own harmless files for a week, and note each false alarm.
3. Then start phase 3, beginning with the kinds of malware that DeadDuck missed.
