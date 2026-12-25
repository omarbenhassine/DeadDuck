"""Lists what a Windows program is able to do, using capa."""

import json
import subprocess
from pathlib import Path

from deadduck_plugin import SAMPLE, Result, function, offset, request

from deadduck.plugins.capa.report import MB, capabilities, limitations

REPORT = Path("/tmp/report.json")  # noqa: S108 - private to this container
LARGEST = 10 * MB  # above this, capa needs hours


def analyse(result: Result) -> None:
    size = SAMPLE.stat().st_size
    if size > LARGEST:
        result.incomplete(f"programs above {LARGEST // MB} MB take capa too long")
        return
    command = ["capa", "--quiet", "--json", "--rules", "/opt/capa-rules"]
    with REPORT.open("wb") as output:
        try:
            done = subprocess.run(
                [*command, "--signatures", "/opt/capa-sigs", str(SAMPLE)],
                stdout=output,
                stderr=subprocess.PIPE,
                timeout=request()["limits"]["seconds"] * 0.9,
            )
        except subprocess.TimeoutExpired:
            result.incomplete("capa ran out of time")
            return
    try:
        report = json.loads(REPORT.read_bytes())
    except ValueError:
        reason = done.stderr.decode(errors="replace").strip().splitlines()
        result.incomplete(f"capa could not read the program: {reason[-1] if reason else ''}"[:300])
        return

    for limitation in limitations(report):
        result.incomplete(f"capa saw only part of the program ({limitation})")
    found = list(capabilities(report))
    result.facts["functions"] = len(
        report["meta"]["analysis"].get("layout", {}).get("functions", [])
    )
    result.facts["capabilities"] = [
        {"name": item.name, "group": item.namespace, "count": item.count} for item in found
    ]
    for item in found:
        result.finding(
            item.name[0].upper() + item.name[1:],
            item.severity,
            item.confidence,
            [function(place) for place in item.functions] or [offset(0, min(size, 64))],
            item.attack,
            rule=f"capa/{item.namespace}".rstrip("/"),
        )


def main() -> None:
    result = Result()
    analyse(result)
    result.save()


if __name__ == "__main__":
    main()
