# DeadDuck in pictures

The [practice case](practice.md) in the web interface, from the email to the report. The email is harmless and invented.

> **Practice case. Detection has not been measured on real malware.** These pictures show how DeadDuck works. They say nothing about how much malware it finds.

Each [release](https://github.com/omarbenhassine/deadduck/releases) has the same as a film of 60 to 90 seconds, without sound and with captions. Its name ends in `-demo.webm`, and most browsers play it.

## 1. Start

`deadduck gui` opens the web interface on your own computer. The empty list offers the practice case.

![The empty list of cases. A field at the top takes files. Below the drawing of a duck are the words "No cases yet" and the button "Open the practice case".](images/demo/start.webp)

## 2. See what stands out

DeadDuck checks the email in a few seconds. It names two findings to check, and gives no verdict.

![The practice case. A box says "2 findings to check". Beside it, "What this does not tell" explains that DeadDuck gives no verdict, and "What to do next" offers to write the report.](images/demo/result.webp)

## 3. Follow the email to the hidden command

The email held a locked archive, and its text gave the password. In the archive was a script, and in the script a command that somebody had encoded.

![A list of files, from outside in: practice-case.eml, invoice.zip, practice-script.js and decoded-1.txt. Beside it are the two findings, and the evidence of the first one.](images/demo/files.webp)

DeadDuck decoded the command and shows it as a file of its own. Here it only prints a sentence.

![The file decoded-1.txt. Its text begins with Write-Output and says "This is DeadDuck's practice case. Nothing was loaded and nothing was changed."](images/demo/command.webp)

## 4. Open a finding and its bytes

Each finding leads to its evidence. This one points to exact bytes of the script, so you can judge it yourself.

![The finding "Starts PowerShell with an encoded command, which hides what it does", with high severity and medium confidence. Beside it, the part of the script that begins with "powershell.exe -NoProfile -NoExit -EncodedCommand" is marked.](images/demo/evidence.webp)

## 5. See what was not checked

Here every check that applies ran to the end. If one had failed or was missing, it would be listed here. That still does not mean that a file is safe: DeadDuck did not run the script, and malware can pass every check.

![The top of the case again. Under "What this does not tell", a line with a tick says "Every check that applies ran to the end."](images/demo/unchecked.webp)

## 6. Save the report

You write notes, choose the findings, and save the report. It opens without DeadDuck and without a network.

![The report page. On the left are a field for notes, a list of findings to include, and buttons to save as HTML, JSON or STIX. On the right is a preview of the report.](images/demo/report.webp)

## How it was made

A script, `gui/demo/record.mjs`, uses an installed DeadDuck and records it, so film and pictures can be made again for each version. Nothing is cut or sped up. Only the typing in the terminal is imitated. These pictures are from version 0.1.0b1, made on 2026-12-29 on Ubuntu 24.04.
