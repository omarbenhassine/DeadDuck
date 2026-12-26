"""Turns a .NET program back into C# source code that a person can read, using ILSpy."""

import os
import re
import subprocess
from pathlib import Path

from deadduck_bytes import is_dotnet
from deadduck_plugin import MB, SAMPLE, Result, request

ILSPY = ["/usr/share/dotnet/dotnet", "/opt/ilspy/ilspycmd.dll", "--disable-updatecheck"]
SOURCE = Path("/tmp/source.cs")  # noqa: S108 - private to this container
LARGEST = 20 * MB


def read(result: Result) -> None:
    limits = request()["limits"]
    settings = {
        "HOME": "/tmp",  # noqa: S108
        "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1",
        "DOTNET_EnableDiagnostics": "0",
        "DOTNET_NOLOGO": "1",
        "DOTNET_GCHeapHardLimit": hex(int(limits["memory_mb"] * 0.6) * MB),
    }
    with SOURCE.open("wb") as output:
        try:
            done = subprocess.run(
                [*ILSPY, str(SAMPLE)],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.PIPE,
                timeout=limits["seconds"] * 0.9,
                env=os.environ | settings,
            )
        except subprocess.TimeoutExpired:
            result.incomplete("ILSpy ran out of time")
            return
    source = SOURCE.read_bytes()
    if done.returncode or not source.strip():
        errors = done.stderr.decode(errors="replace")
        if "OutOfMemory" in errors:
            result.incomplete("ILSpy ran out of memory")
            return
        reason = next((line for line in errors.splitlines() if line.strip()), "no reason given")
        result.incomplete(f"ILSpy could not read the program: {reason}"[:300])
        return
    failed = len(
        re.findall(rb"^\s*(?://|/\*)\s*Error decompiling|^//IL_\w+: Unknown", source, re.M)
    )
    if failed:
        result.incomplete(f"ILSpy could not turn {failed} parts back into source code")
    result.facts["lines"] = source.count(b"\n")
    largest = int(limits["output_mb"] * MB * 0.9)
    if len(source) > largest:
        result.incomplete(f"only the first {largest // MB} MB of source code were kept")
    result.new_file("source.cs", "decoded").write_bytes(source[:largest])


def main() -> None:
    result = Result()
    if SAMPLE.stat().st_size > LARGEST:
        with SAMPLE.open("rb") as file:
            if is_dotnet(file.read(4096)):
                result.incomplete(f"programs above {LARGEST // MB} MB take ILSpy too long")
    elif is_dotnet(SAMPLE.read_bytes()):
        read(result)
    result.save()


if __name__ == "__main__":
    main()
