"""Helper for plugins written in Python. It is installed in every worker image.

    result = Result()
    result.finding("Starts PowerShell", "high", "medium", [offset(120, 40)])
    result.save()

Plugins in other languages can write /out/result.json themselves.
"""

import json
import resource
import subprocess
import sys
from pathlib import Path
from typing import Any

CONTRACT = 1
SAMPLE = Path("/in/sample")
FILES = Path("/out/files")
RESULT = Path("/out/result.json")
MB = 1024 * 1024


def request() -> dict[str, Any]:
    """What DeadDuck asks for: ``type``, ``limits`` and the analyst's ``options``."""
    found: dict[str, Any] = json.loads(sys.argv[-1])
    return found


def offset(start: int, length: int) -> dict[str, Any]:
    return {"kind": "offset", "start": start, "length": length}


def line(number: int) -> dict[str, Any]:
    return {"kind": "line", "start": number}


def function(address: int) -> dict[str, Any]:
    return {"kind": "function", "start": address}


def event(number: int) -> dict[str, Any]:
    """Evidence: an event, by the number that ``Result.event`` gave it."""
    return {"kind": "event", "start": number}


class Result:
    def __init__(self) -> None:
        self.type: str | None = None
        self.facts: dict[str, Any] = {}
        self._incomplete: list[str] = []
        self._findings: list[dict[str, Any]] = []
        self._indicators: list[dict[str, str]] = []
        self._files: list[dict[str, str]] = []
        self._events: list[dict[str, Any]] = []

    def incomplete(self, reason: str) -> None:
        """Say what could not be seen. A plugin must never hide this."""
        if reason not in self._incomplete:
            self._incomplete.append(reason)

    def finding(
        self,
        claim: str,
        severity: str,
        confidence: str,
        evidence: list[dict[str, Any]],
        attack: tuple[str, ...] = (),
        rule: str = "",
        *,
        reassuring: bool = False,
    ) -> None:
        """``rule`` names the detection rule behind the claim, if there is one.

        ``reassuring`` marks something that speaks against the file being malicious.
        """
        self._findings.append(
            {
                **({"rule": rule} if rule else {}),
                **({"reassuring": True} if reassuring else {}),
                "claim": claim,
                "severity": severity,
                "confidence": confidence,
                "attack": list(attack),
                "evidence": evidence,
            }
        )

    def indicator(self, kind: str, value: str, context: str) -> None:
        entry = {"kind": kind, "value": value, "context": context}
        if entry not in self._indicators:
            self._indicators.append(entry)

    def event(
        self,
        kind: str,
        action: str,
        target: str,
        *,
        time: int | None = None,
        process: int | None = None,
        parent: int | None = None,
        detail: dict[str, str] | None = None,
    ) -> int:
        """Note one thing the sample did, and return its number for use as evidence."""
        found = {"time": time, "process": process, "parent": parent, "detail": detail}
        self._events.append(
            {
                "kind": kind,
                "action": action,
                "target": target[:4000],
                **{key: value for key, value in found.items() if value is not None},
            }
        )
        return len(self._events) - 1

    def new_file(self, name: str, how: str = "extracted") -> Path:
        """Where to write an extracted file. ``name`` is only a label, so any text is safe."""
        FILES.mkdir(exist_ok=True)
        path = f"{len(self._files):06}"
        self._files.append({"path": path, "name": name[:1000] or "(no name)", "how": how})
        return FILES / path

    def save(self) -> None:
        table: dict[str, Any] = {
            "contract": CONTRACT,
            "incomplete": "; ".join(self._incomplete)[:500],
            "facts": self.facts,
            "findings": self._findings,
            "indicators": self._indicators,
            "files": self._files,
        }
        if self._events:
            table["events"] = self._events
        if self.type:
            table["type"] = self.type
        RESULT.write_text(json.dumps(table), encoding="utf-8")


def json_from(result: Result, name: str, command: list[str], report: Path) -> Any:
    """What another program prints as JSON, or None after saying in ``result`` why there is none.

    The program gets a little less time and memory than the worker has. A file that makes it use
    too much then stops only that program, and the plugin is still there to say so.
    """
    limits = request()["limits"]
    memory = int(limits["memory_mb"] * 0.75) * MB
    with report.open("wb") as output:
        try:
            done = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.PIPE,
                timeout=limits["seconds"] * 0.9,
                preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (memory, memory)),
            )
        except subprocess.TimeoutExpired:
            result.incomplete(f"{name} ran out of time")
            return None
    try:
        return json.loads(report.read_bytes())
    except ValueError:
        pass
    errors = done.stderr.decode(errors="replace").strip()
    if "MemoryError" in errors or done.returncode == -9:
        result.incomplete(f"{name} ran out of memory")
    else:
        reason = errors.splitlines()[-1] if errors else f"exit code {done.returncode}"
        result.incomplete(f"{name} could not read the program: {reason}"[:300])
    return None
