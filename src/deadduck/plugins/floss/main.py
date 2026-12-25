"""Finds text that a Windows program hides and puts together only while it runs, using FLOSS.

FLOSS imitates small parts of the program. It never runs the program itself.
"""

from pathlib import Path
from typing import Any

import deadduck_text as text
from deadduck_plugin import MB, SAMPLE, Result, function, json_from

REPORT = Path("/tmp/report.json")  # noqa: S108 - private to this container
LARGEST = 10 * MB
MAX_TEXTS = 2000
MAX_PLACES = 10


def analyse(result: Result) -> None:
    if SAMPLE.stat().st_size > LARGEST:
        result.incomplete(f"programs above {LARGEST // MB} MB take FLOSS too long")
        return
    command = ["floss", "--quiet", "--json", "--no", "static", "--", str(SAMPLE)]
    found = json_from(result, "FLOSS", command, REPORT)
    if found is None:
        return
    strings = found["strings"]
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
    if kind != "stack":
        # Joining ordinary texts, such as a path and a name, looks like decoding to FLOSS too.
        unique = text.not_in(SAMPLE.read_bytes(), unique)
        if not unique:
            return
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
