"""Finds text that a Windows program hides and puts together only while it runs, using FLOSS.

FLOSS imitates small parts of the program. It never runs the program itself.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

import deadduck_text as text
from deadduck_plugin import SAMPLE, Result, function, request

REPORT = Path("/tmp/report.json")  # noqa: S108 - private to this container
MB = 1024 * 1024
LARGEST = 10 * MB
MAX_TEXTS = 2000
MAX_PLACES = 10


def analyse(result: Result) -> None:
    if SAMPLE.stat().st_size > LARGEST:
        result.incomplete(f"programs above {LARGEST // MB} MB take FLOSS too long")
        return
    with REPORT.open("wb") as output:
        try:
            done = subprocess.run(
                ["floss", "--quiet", "--json", "--no", "static", "--", str(SAMPLE)],
                stdout=output,
                stderr=subprocess.PIPE,
                timeout=request()["limits"]["seconds"] * 0.9,
            )
        except subprocess.TimeoutExpired:
            result.incomplete("FLOSS ran out of time")
            return
    try:
        strings = json.loads(REPORT.read_bytes())["strings"]
    except (ValueError, KeyError):
        reason = done.stderr.decode(errors="replace").strip().splitlines()
        result.incomplete(f"FLOSS could not read the program: {reason[-1] if reason else ''}"[:300])
        return
    report(result, "decoded", strings["decoded_strings"], "decoding_routine")
    report(result, "stack", strings["stack_strings"], "function")
    report(result, "tight", strings["tight_strings"], "function")


CLAIMS = {
    "decoded": ("Decodes {} hidden texts while running", "medium", "medium"),
    # Compilers do this to short texts too, so it means little.
    "stack": ("Builds {} texts piece by piece while running", "info", "medium"),
    "tight": ("Builds and decodes {} texts in tight loops while running", "medium", "medium"),
}


def report(result: Result, kind: str, found: list[dict[str, Any]], place: str) -> None:
    unique = sorted({(item["string"], item[place]) for item in found if item["string"].strip()})
    if len(unique) > MAX_TEXTS:
        result.incomplete(f"only the first {MAX_TEXTS} {kind} texts were kept")
    unique = unique[:MAX_TEXTS]
    result.facts[kind] = [{"text": value[:500], "function": start} for value, start in unique]
    if not unique:
        return
    for value, start in unique:
        for name, indicator in text.indicators(value):
            result.indicator(name, indicator, f"hidden text built at {start:#x}")
    claim, severity, confidence = CLAIMS[kind]
    places = sorted({start for _, start in unique})[:MAX_PLACES]
    result.finding(
        claim.format(len(unique)),
        severity,
        confidence,
        [function(start) for start in places],
        ("T1027",),
    )


def main() -> None:
    result = Result()
    analyse(result)
    result.save()


if __name__ == "__main__":
    main()
