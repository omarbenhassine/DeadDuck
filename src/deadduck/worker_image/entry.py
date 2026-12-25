"""Runs in the outer container: takes one sample, runs one command on it in gVisor, returns results.

The sample arrives on standard input, and results leave on standard output, so neither is written
to the computer's disk. The command sees the sample at /in/sample, and may write /out/result.json
and any extracted files under /out/files.

Results are sent as frames: one type byte, an eight-byte length, then the data.

    J  result.json          N  name of the next file      D  that file's bytes
    L  the command's text   E  the command's exit code, always last
"""

import json
import os
import shutil
import stat
import struct
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

WORK = Path("/tmp/work")  # noqa: S108 - a private tmpfs that dies with the container
SAMPLE, OUT, BUNDLE = WORK / "sample", WORK / "out", WORK / "bundle"
MAX_LOG = 64 * 1024
ENVIRONMENT = ["PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", "LANG=C.UTF-8"]


def mount(target: str, kind: str, source: str, *options: str) -> dict[str, object]:
    return {"destination": target, "type": kind, "source": source, "options": list(options)}


def config(command: list[str]) -> dict[str, object]:
    return {
        "ociVersion": "1.0.0",
        "process": {
            # gVisor's own user 0, stripped of every capability. Outside gVisor it is the
            # container's user 1000, the only one who can write to /out without more rights.
            "user": {"uid": 0, "gid": 0},
            "args": command,
            "env": ENVIRONMENT,
            "cwd": "/",
            "capabilities": {
                kind: [] for kind in ("bounding", "effective", "inheritable", "permitted")
            },
            "noNewPrivileges": True,
        },
        "root": {"path": "/", "readonly": True},
        "hostname": "worker",
        "mounts": [
            mount("/proc", "proc", "proc"),
            mount("/dev", "tmpfs", "tmpfs"),
            mount("/sys", "tmpfs", "tmpfs", "ro"),
            mount("/tmp", "tmpfs", "tmpfs"),  # noqa: S108
            mount("/in/sample", "bind", str(SAMPLE), "bind", "ro"),
            mount("/out", "bind", str(OUT), "bind", "rw"),
        ],
        "linux": {
            "namespaces": [{"type": kind} for kind in ("pid", "ipc", "mount", "uts", "network")]
        },
    }


def run(command: list[str]) -> tuple[int, bytes]:
    """Run the command and keep the start of its text output."""
    (BUNDLE / "config.json").write_text(json.dumps(config(command)), encoding="utf-8")
    options = ["--rootless", "--network=none", "--ignore-cgroups", f"--root={WORK / 'runsc'}"]
    process = subprocess.Popen(
        ["runsc", *options, "run", f"--bundle={BUNDLE}", "worker"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    assert process.stdout is not None
    log = process.stdout.read(MAX_LOG)
    while process.stdout.read(MAX_LOG):
        pass  # Keep draining, so a chatty tool neither blocks nor fills memory.
    return process.wait(), log


def regular_files(folder: Path) -> Iterator[Path]:
    """Every ordinary file below ``folder``. Links and devices are ignored, never followed."""
    for parent, folders, names in os.walk(folder, followlinks=False):
        folders.sort()
        for name in sorted(names):
            path = Path(parent, name)
            if stat.S_ISREG(path.lstat().st_mode):
                yield path


def send(output: BinaryIO, kind: bytes, data: bytes) -> None:
    output.write(struct.pack(">cQ", kind, len(data)) + data)


def send_file(output: BinaryIO, kind: bytes, path: Path) -> None:
    with path.open("rb") as file:
        output.write(struct.pack(">cQ", kind, path.lstat().st_size))
        shutil.copyfileobj(file, output, 1024 * 1024)


def main() -> None:
    for folder in (WORK, OUT, BUNDLE):
        folder.mkdir()
    with SAMPLE.open("wb") as file:
        shutil.copyfileobj(sys.stdin.buffer, file, 1024 * 1024)
    SAMPLE.chmod(0o444)

    code, log = run(sys.argv[1:])

    output = sys.stdout.buffer
    result = OUT / "result.json"
    if result.exists(follow_symlinks=False) and stat.S_ISREG(result.lstat().st_mode):
        send_file(output, b"J", result)
    files = OUT / "files"
    if files.is_dir() and not files.is_symlink():
        for path in regular_files(files):
            send(output, b"N", os.fsencode(path.relative_to(files)))
            send_file(output, b"D", path)
    send(output, b"L", log)
    send(output, b"E", str(code).encode())
    output.flush()


if __name__ == "__main__":
    main()
