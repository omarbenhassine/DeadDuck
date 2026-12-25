# 2. Run gVisor inside an ordinary container

Status: accepted for phase 1. Date: 2026-12-25.

## Decision

Each worker is an ordinary Docker container that starts gVisor inside itself, and the analysis tool runs inside gVisor. The outer container runs as an unprivileged user with no network, a read-only system and limits on memory, processes and time.

gVisor is not installed as a Docker runtime on the analyst's computer.

## Why

- It works the same on Linux and on Windows through WSL2, with nothing to change in Docker's own settings.
- A tool that is taken over must first escape gVisor, and then a container that has almost no rights.
- The [isolation trial](../trials/2026-12-isolation.md) passed every tool and containment check.

[Dangerzone](https://github.com/freedomofpress/dangerzone) uses the same pattern. No code was taken from it.

## Cost

- Docker's default system call filter blocks gVisor. DeadDuck uses Docker's filter with five additions: `clone`, `mount`, `mount_setattr`, `pivot_root` and `umount2`. They apply to the outer container.
- Ubuntu needs DeadDuck's AppArmor profile, loaded once with administrator rights. It applies only to DeadDuck's workers and leaves the system's own protection on.
- capa, the slowest tool, took 6 to 25% longer.

## Consequences

- **capa runs in a second, slower pass.** It took over 100 seconds on a 0.6 MB program even without gVisor, so it cannot be part of a quick answer. The first verdict comes from faster checks and is updated when capa finishes.
- **Results are cleaned before comparison.** capa gives some results random names and an unstable order. Its plugin must remove both, or two identical scans would look different.
- **Tools run as gVisor's own user 0, with every capability removed.** In this mode gVisor lets no other user write to the results folder. Outside gVisor that user is still the container's ordinary user 1000. The isolation tests check that no capability is left. The trial used another user, because it only read text output.

## Reconsider when

- A planned tool fails under gVisor.
- gVisor stops supporting this unprivileged mode.
- Podman or Docker Desktop, which are untested, need a different setup.
