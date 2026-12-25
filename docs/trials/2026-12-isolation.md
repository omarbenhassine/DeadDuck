# Isolation trial, December 2026

**Result: the design works.** Magika, 7-Zip and capa all ran correctly inside gVisor on Linux and on Windows through WSL2, and all 16 containment checks passed on every system. Ubuntu needs one extra setup step.

The trial used harmless files only: two ordinary Windows programs, and a password-protected archive holding one of them.

## Tools

Each time covers starting the container, running the tool and cleaning up. Every tool gave the same result with and without gVisor.

| Tool | Linux, no AppArmor | Ubuntu 24.04 | Windows, WSL2 |
| --- | --- | --- | --- |
| Magika: identify a file | 0.4 s → 0.5 s | 0.5 s → 0.5 s | 1.0 s → 1.2 s |
| 7-Zip: open a protected archive | 0.3 s → 0.4 s | 0.3 s → 0.4 s | 1.0 s → 1.1 s |
| capa: 0.1 MB program | 23.5 s → 28.5 s | 30.9 s → 32.9 s | 32.7 s → 34.9 s |
| capa: 0.6 MB program | 103.8 s → 130.1 s | 130.9 s → 141.1 s | 145.4 s → 158.1 s |

The first time is an ordinary container and the second is gVisor. Each is a single run with two processor cores, on shared machines, so treat them as rough. gVisor made capa 6 to 25% slower. One GitHub Windows machine was much slower: capa took 239 s on the larger program in an ordinary container, and passed the trial's 240 s limit in gVisor. The limit is now 600 s.

## Containment checks

A test program inside the worker tried each of these and failed on every system:

- Reach the internet, look up a name, or reach the computer it runs on
- Change system files or the sample
- See a secret in the outer container, a file on the computer, or other processes
- Mount a filesystem or gain privileges
- Fill the disk, use too much memory, run forever, or start endless processes

Afterwards a new worker started normally and nothing was left running.

## What we learned

1. **Ubuntu blocks gVisor at first.** Docker's default AppArmor profile forbids mounts, and Ubuntu 24.04 restricts user namespaces. DeadDuck's own profile fixes this for its workers only.
2. **capa is slow with or without gVisor.** It must run in a second pass, after a quick first verdict.
3. **capa's output changes between identical runs.** It uses random names and an unstable order, which its plugin must clean up.

## Limits

- These checks show that ordinary escape attempts fail. They do not prove that gVisor has no undiscovered flaw.
- Docker Desktop, Podman, macOS, ARM processors and other Linux distributions were not tested.
- Windows was tested with Docker installed inside Ubuntu 24.04 on WSL2.

## Repeat it

You need Docker and Python 3.12 or later. On Ubuntu, load the profile first.

```sh
sudo apparmor_parser --replace src/deadduck/worker_image/apparmor.profile
python3 tools/isolation_trial/trial.py --report report.md
```

It takes about five minutes. GitHub runs it automatically when the trial files change.
