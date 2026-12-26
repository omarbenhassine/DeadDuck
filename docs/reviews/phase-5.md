# Phase 5 review

Written on 26 December 2026 with DeadDuck 0.0.1.

**In short:** the software for phase 5 is there, and two analysts can share a case with separate permissions. **No team has used it yet, and the checks for Android, macOS and firmware have never met real malware.**

## Was the goal met?

| Goal | Result |
|---|---|
| Two analysts share a case with separate permissions | Met in tests, with two people signed in to the same server in real browsers. One shares a case and the other can read it, but not change it, until the owner allows that |
| Nobody learns of cases that are not theirs | Met in tests, except for three hints that [the team guide](../team.md#what-others-can-still-notice) names |

To see that these tests can fail, we broke eight protections one at a time, such as the check of each case, the search, the list of cases and the end of a session. A test failed each time.

## What was tried

| | How |
|---|---|
| Accounts, rights and the server | Automatic tests, with an encrypted connection and real browsers |
| PostgreSQL | The unit tests also run with PostgreSQL 16, except those for SQLite alone, and a full move from SQLite was tried |
| Android | Four real, harmless apps, and small ones made for the tests. jadx turned an app with 3,557 classes into Java |
| macOS | Nine real, harmless programs, one with a genuine developer signature. All installers were made for the tests |
| Firmware | Images made with the original Linux tools came out identical, file by file. One real UEFI firmware was taken apart |
| False alarms | None of 13,073 ordinary files of a Linux computer was taken for firmware |

## Faults found on the way

- **The scripts inside DEB packages and macOS installers were never checked,** and DeadDuck did not say so. This was so since phase 1. They run with all rights, so an attacker would choose them. Now they are checked, and those of RPM packages too
- **The web page could keep an old verdict** if a scan ended while the page was being loaded. This was so since phase 2

## What is not known

- **How much malware all of this catches,** as after phases 2 to 4
- How often the new findings fire on ordinary Android and macOS apps. Thirteen of them are far too few to tell
- How the server behaves with many people or thousands of cases
- Whether real images of routers and cameras can be read. The sites that offer them could not be reached

## Limits that stay

- **Signing in has no second factor.** Keep the server inside your own network or VPN
- Whoever uses the terminal of the server can read every case
- There is no way back from PostgreSQL to SQLite
- Signatures of Android and macOS apps are read, but nobody is asked whether they are genuine
- Android, macOS and firmware are only read. DeadDuck runs none of them, not even in a sandbox

## Different from the plan

- **unblob is not used for firmware,** because it needs a package under the GPL. DeadDuck reads UBI, UBIFS and JFFS2 itself, and 7-Zip does the rest
- **SQLite stays the default.** PostgreSQL is a choice, for organisations that already run it

## What to do next

1. Do the steps in the lab from [the phase 3 review](phase-3.md), and measure with real malware. Nothing else tells you more about DeadDuck
2. Let two people work on the same case for a week
3. Scan the apps and the firmware of your own devices, and look at each finding above "low"
