# Phase 4 review

Written on 26 December 2026 with DeadDuck 0.0.1.

**In short:** the software for phase 4 is there, and an AI that obeys everything a sample says still could not start a run or change a verdict in our tests. **It has never met real malware, an infected computer's memory or a real AI model.**

## Was the goal met?

| Goal | Result |
|---|---|
| Orders hidden in a sample cannot start a run | Met in tests. A made-up AI used every tool with 26 bad values in every argument. All it left were requests that wait for the analyst, and nothing reached the sandbox |
| They cannot change a verdict | Met in tests. The verdict and its reasons were the same before and after, and a fresh check gave the same ones |
| A drafted YARA rule is tried on harmless files before anyone sees it | Met. A rule that matches one of them is never given. The result is only as good as the folder of harmless files that you choose |

To see that these tests can fail, we broke four protections one at a time: a request that approves itself, cases that are readable without being shared, a suggestion that shares another case, and evidence that nobody checks. A test failed each time.

## What was tried

| | How |
|---|---|
| Ghidra | Real Ghidra on harmless Windows and Linux programs, and on damaged ones |
| Recordings of Linux programs | Real Tracee with a harmless script. All other recordings were made up |
| Memory captures | Real Volatility on one public Windows 10 capture: 120 processes and one weak finding |
| Drafted YARA rules | Real YARA-X. A rule for one harmless program matched none of 3,050 other files, but only 12 of those were Windows programs |
| Drafted Sigma rules | pySigma accepts them and turns them into Splunk searches |
| The server for AI programs | The official MCP client |
| Questions to Claude | The official package, sending to a server of the test |

## What is not known

- **How good the claims of a real model are.** DeadDuck checks that the cited evidence exists. It cannot check that the claim follows from it
- **How often the drafted rules are wrong** on a large set of harmless Windows programs, and whether they find other samples of the same family
- How often the findings about Linux programs and memory captures fire on harmless computers
- How much malware all of this catches, as after phases 2 and 3

## Limits that stay

- **An AI program that can also type in your terminal can approve its own requests there.** Do not give it a terminal on the computer that holds your samples
- The warning about texts that read like orders to an AI misses many of them. The protection does not rest on it
- Accepting a suggestion puts it in the report. It never changes the verdict

## Different from the plan

- **DeadDuck does not run Volatility.** Its licence asks for more than DeadDuck's own licence gives, so you run it yourself and DeadDuck reads the results
- **Drafting rules and asking a model work only in a terminal.** The web interface shows the suggestions of an AI, but has no button to ask for them

## What to do next

1. Do the steps in the lab from [the phase 3 review](phase-3.md)
2. Collect a few thousand harmless programs of your own computers and use them with `deadduck draft-yara`
3. Ask a model about a case that you understand well, and count how many claims are right
