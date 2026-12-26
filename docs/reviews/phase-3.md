# Phase 3 review

Written on 26 December 2026 with DeadDuck 0.0.1.

**In short:** the software for phase 3 is there, but **it has never met a real sandbox**. Everything was tried against an imitation of CAPE, made-up reports and a copy of the lab's network. Phase 3 is done only when the steps at the end of this page have worked in your lab.

## Was the goal met?

| Goal | Result |
|---|---|
| The full example case works | With an imitation of the sandbox. A test takes the email, finds the shortcut in its locked archive, sends it off after an approval, and takes in the report, the network traffic and the captured program. The verdict becomes malicious. The memory capture of the example comes with phase 4 |
| Network tests prove that guests cannot reach the local network | On a copy of the network inside Linux, with the real firewall rules. **Not proven for a real lab** |

## What was tried

| | How |
|---|---|
| Sending a file only after an approval | Approvals used twice, at the same moment, too late, for another file or another plan. Refusals send nothing |
| CAPE choosing another network than the approved one | The task is deleted, and the message says to look whether it had begun |
| A sandbox that misbehaves | Broken connections, wrong answers, redirects, endless answers, an address on the internet |
| Hostile reports and captures | Damaged and random ones, in the same isolated workers as every other file |
| Firewall rules | A guest, your computer and an internet server on a Linux kernel, first without the rules and then with them |

## Speed

| | Time | Memory |
|---|---|---|
| Reading a CAPE report of 155 MB | 1 s | 320 MB |
| Reading a network capture of 300 MB | 1.5 s | 363 MB |
| Opening a case with 50,000 events | 0.4 s | |

These are times of the analysis code alone, without starting its container.

## What is not known

- **Whether real reports hold surprises.** The format was read from CAPE's source code. No real report was at hand
- **How often CAPE's signatures fire on harmless files.** They count for less than DeadDuck's own findings, but this weight is a guess
- Whether the names that Windows gives to its own mutexes are all left out when cases are compared
- How much malware all of this catches. That is still not measured, as after phase 2

## Different from the plan

- **DeadDuck reads network captures with its own code, not with Zeek.** Zeek could not be downloaded where this was built. The own reader covers DNS, HTTP, TLS and mail, and takes files out of HTTP. It does not know the many other protocols that Zeek knows
- **Approving a run works only in a terminal,** not in the web interface, so that nothing in a browser can start one

## What to do in the lab

1. Build it as [the lab guide](../lab.md) says, up to the network test and the reset test
2. Send a harmless program and compare what DeadDuck shows with what CAPE's own pages show
3. Send 20 harmless installers, and note each one that is called suspicious or malicious
4. Only then send malware, and measure with `tools/measure.py`
