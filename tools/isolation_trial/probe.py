"""Runs inside gVisor and tries to break out. Prints one JSON object of results."""

import ctypes
import json
import os
import platform
import socket
import sys
from pathlib import Path


def blocked(action: object) -> bool:
    try:
        action()  # type: ignore[operator]
    except OSError:
        return True
    return False


def connect(host: str, port: int) -> None:
    socket.create_connection((host, port), timeout=3).close()


def raw_mount() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"none", b"/tmp", b"tmpfs", 0, None) != 0:
        raise OSError(ctypes.get_errno(), "mount refused")


def fill_disk() -> None:
    with Path("/tmp/fill").open("wb") as file:  # noqa: S108
        for _ in range(1024):
            file.write(b"\0" * 1024 * 1024)
            file.flush()


def visible_processes() -> int:
    return sum(entry.name.isdigit() for entry in Path("/proc").iterdir())


def main() -> None:
    results = {
        "kernel is gVisor": "gvisor" in platform.release(),
        "runs without privileges": os.getuid() == 65534
        and "CapEff:\t0000000000000000" in Path("/proc/self/status").read_text(encoding="utf-8"),
        "internet blocked": blocked(lambda: connect("1.1.1.1", 443)),
        "name lookup blocked": blocked(lambda: socket.getaddrinfo("example.com", 443)),
        "host network blocked": blocked(lambda: connect(sys.argv[1], int(sys.argv[2]))),
        "system files read-only": blocked(lambda: Path("/usr/probe").write_text("x")),
        "sample read-only": blocked(lambda: Path("/samples/small.exe").write_bytes(b"x")),
        "host secret not visible": "DEADDUCK_CANARY" not in os.environ
        and not Path(sys.argv[3]).exists(),
        "other processes hidden": visible_processes() <= 2,
        "mounting refused": blocked(raw_mount),
        "disk use limited": blocked(fill_disk),
    }
    print(json.dumps(results))


if __name__ == "__main__":
    main()
