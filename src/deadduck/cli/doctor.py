"""Checks that this computer can run DeadDuck, and says how to fix what is missing."""

import os
import platform
import re
import shutil
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from deadduck.core.model import Artefact, Outcome
from deadduck.core.plugin import Manifest
from deadduck.core.worker import Limits, Runner, WorkerError

GB = 1024**3
DISK, MEMORY = 5, 8  # GB
MOUNTS = Path("/proc/self/mounts")


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str
    fix: str = ""
    required: bool = True


def examine(home: Path, plugins: list[Manifest], runner: Runner) -> Iterator[Check]:
    system = platform.system()
    yield Check("Linux", system == "Linux", platform.platform(), "Use Linux, or WSL2 on Windows")
    yield _disk_space(home)
    memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / GB
    yield Check(
        "Memory",
        memory >= MEMORY * 0.9,
        f"{memory:.0f} GB",
        f"{MEMORY} GB or more is better: large programs may not finish with less",
        False,
    )
    try:
        version = runner.version()
    except WorkerError as error:
        yield Check("Docker", False, str(error), "Install and start Docker, then try again")
        return
    yield Check("Docker", True, version)

    missing = []
    for plugin in plugins:
        try:
            runner.image_id(plugin.image)
        except WorkerError:
            missing.append(plugin)
    detail = f"{len(plugins) - len(missing)} of {len(plugins)} ready"
    if missing:
        detail += f", missing: {', '.join(plugin.name for plugin in missing)}"
    yield Check("Analysis tools", not missing, detail, "Install the tools, see the quick start")
    ready = next((plugin for plugin in plugins if plugin not in missing), None)
    if ready is not None:
        yield _isolation(ready, runner)


def _disk_space(home: Path) -> Check:
    """How much can still be written.

    On Windows, Linux keeps its files in one large file on a Windows drive. It believes that it has
    a disk of its own of about 1 TB, however full that drive is.
    """
    free = shutil.disk_usage(home).free / GB
    detail, fix = f"{free:.0f} GB free", f"Free at least {DISK} GB"
    if "microsoft" not in platform.release().lower():
        return Check("Disk space", free >= DISK, detail, fix, False)
    try:
        windows = shutil.disk_usage(_windows_drive()).free / GB
    except OSError:
        detail = f"Linux says {detail}, but the free space of Windows could not be read"
        fix = f"Look in File Explorer whether the drive that holds Linux has {DISK} GB free"
        return Check("Disk space", False, detail, fix, False)
    if windows < free:
        free = windows
        detail = f"{free:.0f} GB free on the Windows drive C:, which normally holds Linux's files"
        fix += " on C:. If you moved Linux to another drive, look at that one"
    return Check("Disk space", free >= DISK, detail, fix, False)


def _windows_drive() -> Path:
    """Where Linux shows the Windows drive C:, on which Windows puts Linux unless told otherwise."""
    for line in MOUNTS.read_text(encoding="utf-8", errors="replace").splitlines():
        source, folder, kind, *_ = line.split(" ")
        # The newer way to share drives does not always name them, but keeps the usual folder.
        shared = kind in ("9p", "virtiofs") and folder.endswith("/c")
        if shared or source.upper().startswith("C:"):
            return Path(re.sub(r"\\([0-7]{3})", lambda code: chr(int(code[1], 8)), folder))
    raise FileNotFoundError("Linux does not show the drive C:")


def _isolation(plugin: Manifest, runner: Runner) -> Check:
    """Start one real worker, with a command that only reports which kernel it sees."""
    command = ["python", "-I", "-c", "import platform; print(platform.version())"]
    try:
        result = runner.run(
            runner.image_id(plugin.image),
            command,
            [b"test"],
            4,
            _refuse,
            Limits(seconds=30, memory_mb=512),
        )
        works = result.outcome is Outcome.OK
        detail = "a worker ran in gVisor" if works else f"{result.message} {result.log[-300:]}"
    except WorkerError as error:
        works, detail = False, str(error)
    fix = "On Ubuntu, load DeadDuck's AppArmor profile, see the quick start"
    return Check("Isolation", works, detail.strip(), fix)


def _refuse(*_: object) -> Artefact:
    raise WorkerError("the test worker returned a file")
