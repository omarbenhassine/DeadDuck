"""Turns the code of an Android app back into Java that a person can read, using jadx."""

import json
import os
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from deadduck_plugin import MB, SAMPLE, Result, request

JAVA = "/opt/java/bin/java"
JADX = "/opt/jadx/jadx.jar"
WORK = Path("/tmp/work")  # noqa: S108 - private to this container
LARGEST = 200 * MB
LONGEST = 50 * MB  # of code
MAX_LISTED = 8_000  # classes
MAX_TEXT = 900_000  # characters of them, because facts end at 1 MB
MAX_NAME = 100
# Parts that most apps have in common. They come last, in case not everything fits.
COMMON = re.compile(
    r"(?:android|androidx|dalvik|java|javax|kotlin|kotlinx|okhttp3|okio|_COROUTINE"
    r"|com\.(?:android|google)|org\.(?:apache|intellij|jetbrains))\."
)


def command(sample: Path, target: Path, memory_mb: int) -> list[str]:
    return [
        JAVA,
        f"-Xmx{memory_mb}m",
        "-Xshare:auto",
        "-Djava.awt.headless=true",
        "-Dfile.encoding=UTF-8",
        f"-Duser.home={WORK}",
        f"-Djava.io.tmpdir={WORK}",
        *("-cp", JADX, "jadx.cli.JadxCLI"),
        *("--config", "none", "--no-res", "--threads-count", "2"),
        # Malware often has a wrong checksum, and a phone does not care either.
        "-Pdex-input.verify-checksum=no",
        *("--output-dir", str(target), str(sample)),
    ]


def take_apart(result: Result) -> None:
    limits = request()["limits"]
    WORK.mkdir(exist_ok=True)
    target, log = WORK / "made", WORK / "log"
    sample = WORK / ("app.dex" if request()["type"] == "android/dex" else "app.apk")
    sample.symlink_to(SAMPLE)  # jadx goes by the ending
    with log.open("wb") as output:
        try:
            subprocess.run(
                command(sample, target, int(limits["memory_mb"] * 0.7)),
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=output,
                timeout=limits["seconds"] * 0.85,
                env=os.environ | {"HOME": str(WORK)},
                check=False,
            )
        except subprocess.TimeoutExpired:
            result.incomplete("jadx ran out of time before it had read every class")
    said = log.read_text(errors="replace")
    if "OutOfMemoryError" in said:
        result.incomplete("jadx ran out of memory")
    elif found := re.search(r"finished with errors, count: (\d+)", said):
        result.incomplete(f"jadx could not read {found[1]} parts of the code")
    classes = sorted((target / "sources").rglob("*.java")) if target.exists() else []
    if classes:
        join(result, target / "sources", classes)
    else:
        result.incomplete("jadx found no code that it can read")


def join(result: Result, folder: Path, classes: Iterable[Path]) -> None:
    """Write all classes into one file, and note where each of them is."""

    def name(path: Path) -> str:
        return ".".join(path.relative_to(folder).with_suffix("").parts)

    ordered = sorted(classes, key=lambda path: (bool(COMMON.match(name(path))), name(path)))
    rows: list[list[Any]] = []  # number, lines, place in the code, length, name
    place, left = 0, MAX_TEXT
    with result.new_file("decompiled.java", "decompiled").open("wb") as output:
        for number, path in enumerate(ordered, 1):
            code = f"// {name(path)}\n".encode(errors="replace") + path.read_bytes() + b"\n"
            if place + len(code) > LONGEST:
                result.incomplete("the code of this app is too long, so only a part was kept")
                break
            output.write(code)
            row = [number, code.count(b"\n"), place, len(code), name(path)[-MAX_NAME:]]
            place += len(code)
            left -= len(json.dumps(row)) + 2
            if left >= 0 and len(rows) < MAX_LISTED:
                rows.append(row)
    result.facts["found"] = len(ordered)
    result.facts["functions"] = rows


def main() -> None:
    result = Result()
    if SAMPLE.stat().st_size > LARGEST:
        result.incomplete(f"apps above {LARGEST // MB} MB take jadx too long")
    else:
        take_apart(result)
    result.save()


if __name__ == "__main__":
    main()
