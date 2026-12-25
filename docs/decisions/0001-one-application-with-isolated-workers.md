# 1. One application with isolated workers

Status: accepted for phase 1. Date: 2026-12-25.

## Decision

DeadDuck is one Python application, laid out in a single repository:

| Path | Contents |
| --- | --- |
| `src/deadduck/core` | Trusted logic: cases, storage, scheduling, policy, verdicts |
| `src/deadduck/cli` | Command-line client |
| `plugins/` | Analysers, each run in its own isolated worker |
| `rules/` | Detection and verdict rules |
| `tests/`, `tools/`, `docs/` | Tests, repository checks, documentation |

Folders appear when they gain contents. The core never parses sample bytes. Plugins do, in disposable containers with gVisor between them and the computer's kernel.

## Why

One developer can run, test and debug a single application. Most malware analysis tools are written in Python, and slow or risky work happens in workers rather than in the core.

## Cost

Processing is limited to one computer until the design changes, and analysts need a container engine.

## Reconsider when

- Planned tools fail or run too slowly under gVisor. Phase 1 tests this before the worker runner is built.
- Several analysts need to share one installation.
