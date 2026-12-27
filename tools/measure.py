"""Measures DeadDuck's verdicts and speed on a folder of files that all have the same label.

The verdicts are worked out and saved with each case, but not shown to anyone until this tool has
measured them on real malware.

    uv run python tools/measure.py --label clean FOLDER --output clean.json

Scan malware only in an isolated lab, see docs/safe-handling.md. The result holds hashes, types,
verdicts and times, but no file names or contents, so it can be shared.
"""

import argparse
import hashlib
import json
import statistics
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from deadduck import __version__
from deadduck.core.model import JobState
from deadduck.core.workspace import Workspace

ALARMS = ("suspicious", "malicious")


def scan(path: Path, *, quick: bool) -> dict[str, Any]:
    """Scan one file in a workspace of its own, so that no result is reused."""
    with tempfile.TemporaryDirectory() as folder, Workspace(Path(folder)) as workspace:
        with path.open("rb") as file:
            case = workspace.open_case([(path.name, file)])
        started = time.monotonic()
        verdict = workspace.scan(case, slow=False).verdict
        first = time.monotonic() - started
        if not quick and workspace.db.count_jobs(case.id, JobState.WAITING):
            verdict = workspace.scan(case, slow=True).verdict
        view = workspace.overview(case)
        claims = {finding["id"]: finding["claim"] for finding in view["findings"]}
        return {
            "sha256": view["files"][0]["sha256"],
            "type": view["files"][0]["type"],
            "size": view["files"][0]["size"],
            "files": len(view["files"]),
            "verdict": verdict.result.value,
            "confidence": verdict.confidence.value,
            "reasons": [claims[number] for number in view["summary"]["to_check"]],
            "gaps": len(view["summary"]["not_checked"]),
            "failed": sorted(
                {r["plugin"] for r in view["runs"] if r["outcome"] in ("failed", "timed-out")}
            ),
            "first_verdict_seconds": round(first, 1),
            "seconds": round(time.monotonic() - started, 1),
        }


def summarise(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    def times(key: str) -> dict[str, float]:
        values = sorted(row[key] for row in rows)
        return {
            "median": statistics.median(values),
            "95th percentile": values[min(len(values) - 1, int(len(values) * 0.95))],
            "longest": values[-1],
        }

    return {
        "files": len(rows),
        "verdicts": dict(Counter(row["verdict"] for row in rows).most_common()),
        "suspicious or malicious": sum(row["verdict"] in ALARMS for row in rows),
        "with a failed check": sum(bool(row["failed"]) for row in rows),
        "seconds to first verdict": times("first_verdict_seconds"),
        "seconds to final verdict": times("seconds"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure verdicts and speed on labelled files.")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--label", choices=("clean", "malicious"), required=True)
    parser.add_argument("--output", type=Path, required=True, help="new JSON file")
    parser.add_argument("--quick", action="store_true", help="leave out the slower checks")
    parser.add_argument("--processes", type=int, default=2)
    asked = parser.parse_args()
    unique: dict[str, Path] = {}
    for path in sorted(asked.folder.rglob("*")):
        if path.is_file() and not path.is_symlink():
            with path.open("rb") as file:
                unique.setdefault(hashlib.file_digest(file, "sha256").hexdigest(), path)
    if not unique:
        parser.error("the folder holds no files")
    rows = []
    with ProcessPoolExecutor(asked.processes) as pool:
        jobs = [pool.submit(scan, path, quick=asked.quick) for path in unique.values()]
        for number, job in enumerate(jobs, 1):
            rows.append(job.result())
            print(f"\r{number} of {len(jobs)}", end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)
    result = {
        "deadduck": __version__,
        "label": asked.label,
        "quick": asked.quick,
        "summary": summarise(rows),
        "files": rows,
    }
    with asked.output.open("x", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
