# Handling samples safely

**DeadDuck has not been tested on real malware yet.** If you try it on real samples, follow every rule below.

## Always

- Work on real malware only in a dedicated, isolated lab, never on a computer that holds personal or company data.
- Keep samples in a password-protected archive when moving them. The common convention is the password `infected`, which prevents accidents but does not keep anything secret.
- Record where each sample came from and whether you may share it.
- Assume a sample can contain victim data, and treat it as confidential.
- Follow your organisation's rules and local law.

## Never

- Double-click, preview or open a sample on your normal computer. Previews parse files too.
- Commit a sample to this repository or attach one to an issue or pull request.
- Upload a sample, or even look up its hash, on a public service without deciding to. Attackers watch those services to learn when they have been noticed.
- Turn off antivirus on your normal computer to keep a sample there.
- Rely on a container alone to contain running malware. Use a disposable virtual machine.

## If something goes wrong

1. Disconnect the computer from every network. Leave it switched on if your team may need its memory.
2. Tell your security team what ran, when, and its SHA-256.
3. Do not log in to anything from that computer.
4. Change any passwords used on it, from a different computer.
5. Rebuild it from a clean image rather than trying to clean it.

## Files that are safe for development

- Files you create yourself for a test
- The [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/), which antivirus products detect on purpose. Generate it during the test, because antivirus may delete it from disk.

## Approvals

Some actions can do harm outside DeadDuck, above all running a sample in a sandbox. Each one needs a person's approval.

- **An approval is for one file and one exact plan.** Another network mode or another sandbox needs a new one.
- **It works once, and for one hour.** A request that nobody answers lapses after a day.
- **Only a person at a terminal can approve.** `deadduck approve 3` shows the plan, asks, and then carries it out. There is no option to skip the question. For a run with real internet access, you type `live` instead of `yes`.
- **Everything stays on record.** `deadduck approvals` lists each request with who asked, who decided and when. The record holds the file's SHA-256, and never its name. It stays when you purge the case, so that you can still say what was run.
