"""Runs in the outer container. Starts one command inside gVisor, or directly for comparison."""

import json
import os
import sys
from pathlib import Path

BUNDLE = Path("/tmp/bundle")  # noqa: S108 - a private tmpfs that dies with the container
ENVIRONMENT = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",  # noqa: S108
    "LANG": "C.UTF-8",
}
NO_CAPABILITIES: dict[str, list[str]] = {
    kind: [] for kind in ("bounding", "effective", "inheritable", "permitted")
}


def mount(target: str, kind: str, *options: str) -> dict[str, object]:
    return {"destination": target, "type": kind, "source": kind, "options": list(options)}


def config(command: list[str]) -> dict[str, object]:
    return {
        "ociVersion": "1.0.0",
        "process": {
            "user": {"uid": 65534, "gid": 65534},
            "args": command,
            "env": [f"{name}={value}" for name, value in ENVIRONMENT.items()],
            "cwd": "/",
            "capabilities": NO_CAPABILITIES,
            "noNewPrivileges": True,
        },
        "root": {"path": "/", "readonly": True},
        "hostname": "worker",
        "mounts": [
            mount("/proc", "proc"),
            mount("/dev", "tmpfs"),
            mount("/sys", "tmpfs", "ro"),
            mount("/tmp", "tmpfs", "size=256m"),  # noqa: S108
        ],
        "linux": {
            "namespaces": [{"type": kind} for kind in ("pid", "ipc", "mount", "uts", "network")]
        },
    }


def main() -> None:
    mode, *command = sys.argv[1:]
    if mode == "plain":
        os.execvpe(command[0], command, ENVIRONMENT)  # noqa: S606
    BUNDLE.mkdir()
    (BUNDLE / "config.json").write_text(json.dumps(config(command)), encoding="utf-8")
    runsc = ["runsc", "--rootless", "--network=none", "--ignore-cgroups", "--root=/tmp/runsc"]
    os.execvp(runsc[0], [*runsc, "run", f"--bundle={BUNDLE}", "worker"])  # noqa: S606


if __name__ == "__main__":
    main()
