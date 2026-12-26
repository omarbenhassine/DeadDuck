"""Takes a program apart with Ghidra, and writes every function as readable C code."""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from deadduck_bytes import is_dotnet
from deadduck_plugin import MB, SAMPLE, Result, request

GHIDRA = Path("/opt/ghidra")
JAVA = "/opt/java/bin/java"
WORK = Path("/tmp/work")  # noqa: S108 - private to this container
LARGEST = 30 * MB
LONGEST = 50 * MB  # of code
MAX_LISTED = 8_000  # functions
MAX_TEXT = 900_000  # characters of them, because facts end at 1 MB
MAX_NAME = 60
STOPPED = {
    "analysis": "Ghidra ran out of time before it had seen the whole program",
    "time": "Ghidra ran out of time before it had read every function",
    "size": "the code of this program is too long, so only the first part was kept",
}


def command(sample: Path, seconds: int, largest: int, memory_mb: int) -> list[str]:
    return [
        JAVA,
        f"-Xmx{memory_mb}m",
        "-Xshare:off",
        "-Djava.system.class.loader=ghidra.GhidraClassLoader",
        "-Djava.awt.headless=true",
        "-Dfile.encoding=UTF8",
        "-Duser.language=en",
        "-Duser.country=US",
        f"-Duser.home={WORK}",
        f"-Djava.io.tmpdir={WORK}",
        "-cp",
        str(GHIDRA / "Ghidra/Framework/Utility/lib/Utility.jar"),
        "ghidra.GhidraLauncher",
        "TakeApart",
        *(str(sample), str(WORK), str(seconds), str(largest)),
    ]


def take_apart(result: Result) -> None:
    limits = request()["limits"]
    WORK.mkdir(exist_ok=True)
    seconds = int(limits["seconds"] * 0.85)
    # The decompiler is a program of its own, and needs some of the memory as well.
    asked = command(SAMPLE, seconds, LONGEST, int(limits["memory_mb"] * 0.6))
    with (WORK / "log").open("wb") as log:
        try:
            subprocess.run(
                asked,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                timeout=limits["seconds"] * 0.93,
                env=os.environ | {"HOME": str(WORK)},
                check=False,
            )
        except subprocess.TimeoutExpired:
            result.incomplete(STOPPED["time"])
    code, listed = WORK / "code.c", WORK / "functions.tsv"
    if not code.exists() or not code.stat().st_size:
        result.incomplete(f"Ghidra could not read the program: {reason(WORK / 'log')}"[:300])
        return
    text = listed.read_text(encoding="utf-8", errors="replace") if listed.exists() else ""
    if not collect(result, text, code.stat().st_size):
        result.incomplete(f"Ghidra stopped before the end: {reason(WORK / 'log')}"[:300])
    shutil.move(code, result.new_file("decompiled.c", "decompiled"))


def reason(log: Path) -> str:
    """The line that says why, out of all that Ghidra prints."""
    lines = log.read_text(errors="replace").splitlines()
    if any("OutOfMemoryError" in line for line in lines):
        return "it ran out of memory"
    found = [line for line in lines if "Exception" in line or line.startswith("ERROR")]
    return found[0].strip() if found else "no reason given"


def collect(result: Result, listed: str, written: int) -> bool:
    """Note where the code of each function is. The largest ones, if there are too many.

    ``written`` is how much code there is. Returns False if the list has no end.
    """
    whole = False
    functions: list[list[Any]] = []  # address, size, place in the code, length, name
    failed = 0
    for row in (line.split("\t") for line in listed.split("\n")):
        if row[0] == "end" and len(row) == 6:
            whole = True
            result.facts["found"] = int(row[1])
            result.facts["base"] = int(row[3]) % 2**63
            result.facts["processor"] = row[4]
            if row[2] in STOPPED:
                result.incomplete(STOPPED[row[2]])
        elif len(row) == 6:
            address, place, length, size, state, name = row
            if int(place) + int(length) > written:
                break  # Ghidra was stopped before this one was saved
            failed += state == "failed"
            entry = [int(address, 16) % 2**63, int(size), int(place), int(length), name[:MAX_NAME]]
            functions.append(entry)
    if failed:
        result.incomplete(f"Ghidra could not read {failed} of {len(functions)} functions")
    kept: list[list[Any]] = []
    left = MAX_TEXT
    for entry in sorted(functions, key=lambda entry: -entry[1])[:MAX_LISTED]:
        left -= len(json.dumps(entry)) + 2
        if left < 0:
            break
        kept.append(entry)
    result.facts["functions"] = sorted(kept)
    return whole


def main() -> None:
    result = Result()
    size = SAMPLE.stat().st_size
    if size > LARGEST:
        result.incomplete(f"programs above {LARGEST // MB} MB take Ghidra too long")
    elif is_dotnet(SAMPLE.read_bytes()):
        result.incomplete("this is a .NET program. ILSpy has already written its source code")
    else:
        take_apart(result)
    result.save()


if __name__ == "__main__":
    main()
