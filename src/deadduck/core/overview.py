"""Everything known about a case as plain data, for ``--json``, the reports and the screen.

Texts in it come from samples. Whoever shows them must make them safe first.
"""

import json
from collections.abc import Iterable, Sequence
from fnmatch import fnmatchcase
from typing import Any

from deadduck import __version__
from deadduck.core import practice
from deadduck.core.database import Database
from deadduck.core.model import (
    Case,
    Detonation,
    Entry,
    Event,
    Evidence,
    Finding,
    Request,
    Run,
    Suggestion,
    User,
)
from deadduck.core.plugin import Manifest
from deadduck.core.verdict import assess, latest_jobs

FORMAT = 2  # goes up when something is renamed or removed, not when something is added

NO_VERDICT = "DeadDuck gives no verdict, because nobody has measured how much malware it finds."
EXPERIMENTAL = {  # kinds of files that DeadDuck met only a few times, or only in made-up form
    "windows/lnk": "Windows shortcuts",
    "windows/msi*": "Installers",
    "android/*": "Android apps",
    "macos/*": "macOS programs",
    "script/applescript": "macOS programs",
    "firmware/*": "Firmware",
    "capture/*": "Network captures",
    "sandbox/*": "Sandbox reports",
    "memory/*": "Memory captures",
}
EXPERIMENTAL_PLUGINS = {  # these have something to say only about such a file
    "dotnet": ".NET programs",
    "installer": "Installers",
}


def overview(db: Database, case: Case, plugins: Iterable[Manifest]) -> dict[str, Any]:
    assessment = assess(db, case.id, plugins)
    verdict = assessment.verdict  # saved, but not told: see NO_VERDICT
    files = _files(db, case.id)
    runs = [db.run(job.run_id) for job in latest_jobs(db, case.id) if job.run_id is not None]
    return {
        "format": FORMAT,
        "deadduck": __version__,
        "case": {"id": case.id, "title": case.title, "created": case.created.isoformat()},
        "summary": {
            "to_check": list(verdict.reasons_for),
            "reassuring": list(verdict.reasons_against),
            "not_checked": list(verdict.not_checked),
            "next": assessment.advice.value,
        },
        "no_verdict": NO_VERDICT,
        "practice": practice.note(files),
        "experimental": _experimental(files, runs),
        "files": files,
        "findings": [describe_finding(finding, run) for run in runs for finding in run.findings],
        "indicators": _indicators(runs),
        "runs": [describe_run(run) for run in runs],
        "suggestions": [describe_suggestion(made) for made in db.suggestions(case.id)],
        "detonations": _detonations(db.detonations(case.id), runs),
        "behaviour": [
            {
                "file": run.artefact,
                "plugin": run.plugin,
                "events": [describe_event(event) for event in run.events],
            }
            for run in runs
            if run.events
        ],
    }


def _experimental(files: Iterable[dict[str, Any]], runs: Iterable[Run]) -> list[str]:
    """The kinds of files in this case that DeadDuck has hardly been tried on."""
    kinds = {
        name
        for file in files
        for pattern, name in EXPERIMENTAL.items()
        if fnmatchcase(file["type"] or "", pattern)
    }
    kinds |= {
        EXPERIMENTAL_PLUGINS[run.plugin]
        for run in runs
        # An empty list, such as "no commands", says nothing yet.
        if run.plugin in EXPERIMENTAL_PLUGINS and any(run.facts.values())
    }
    return sorted(kinds, key=str.casefold)


def describe_finding(finding: Finding, run: Run) -> dict[str, Any]:
    return {
        "id": finding.id,
        "file": run.artefact,
        "plugin": run.plugin,
        "claim": finding.claim,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "origin": finding.origin.value,
        "attack": list(finding.attack),
        "reassuring": finding.reassuring,
        "evidence": [_evidence(piece) for piece in finding.evidence],
    }


def describe_event(event: Event) -> dict[str, Any]:
    return {
        "number": event.number,
        "time": event.time,
        "kind": event.kind.value,
        "action": event.action,
        "target": event.target,
        "process": event.process,
        "parent": event.parent,
        "detail": event.detail,
    }


def describe_request(request: Request) -> dict[str, Any]:
    return {
        "id": request.id,
        "case": request.case_id,
        "file": request.artefact,
        "action": request.action,
        "plan": request.plan,
        "steps": [
            {"step": step.name, "who": step.who, "at": step.at.isoformat()}
            for step in request.steps
        ],
    }


def describe_user(user: User) -> dict[str, Any]:
    return {
        "name": user.name,
        "role": user.role,
        "active": user.active,
        "ready": bool(user.password),  # has chosen a password
    }


def describe_entry(entry: Entry) -> dict[str, Any]:
    return {
        "at": entry.at.isoformat(),
        "who": entry.who,
        "what": entry.what,
        "case": entry.case_id,
    }


def describe_suggestion(made: Suggestion) -> dict[str, Any]:
    return {
        "id": made.id,
        "claim": made.claim,
        "cites": list(made.cites),
        "source": made.source,
        "created": made.created.isoformat(),
        "state": made.state.value,
        "decided_by": made.decided_by,
    }


def _detonations(sent: Sequence[Detonation], runs: Iterable[Run]) -> list[dict[str, Any]]:
    """``other_networks`` are ones that a report says were used, but that nobody approved."""
    used: dict[str, set[str]] = {}
    for run in runs:
        network = run.facts.get("network")
        if isinstance(network, str) and network:
            used.setdefault(str(run.facts.get("report_on")), set()).add(network)
    approved: dict[str, set[str]] = {}
    for detonation in sent:
        approved.setdefault(detonation.artefact, set()).add(detonation.plan["route"])
    return [
        {
            "request": detonation.request_id,
            "file": detonation.artefact,
            "plan": detonation.plan,
            "state": detonation.state.value,
            "message": detonation.message,
            "other_networks": sorted(
                used.get(detonation.artefact, set()) - approved[detonation.artefact]
            ),
        }
        for detonation in sent
    ]


def describe_run(run: Run) -> dict[str, Any]:
    return {
        "file": run.artefact,
        "plugin": run.plugin,
        "version": run.plugin_version,
        "settings": run.settings,
        "outcome": run.outcome.value,
        "message": run.message,
        "started": run.started.isoformat(),
        "seconds": round(run.seconds, 1),
        "facts": run.facts,
    }


def _evidence(piece: Evidence) -> dict[str, Any]:
    place: dict[str, Any] = {"kind": piece.kind.value, "start": piece.start}
    return place if piece.length is None else {**place, "length": piece.length}


def as_json(view: dict[str, Any]) -> str:
    """ASCII only, so that text from a sample cannot disturb whoever reads it."""
    return json.dumps(view, indent=2) + "\n"


def _files(db: Database, case_id: int) -> list[dict[str, Any]]:
    """Each file once, with every place it turned up."""
    files: dict[str, dict[str, Any]] = {}
    for appearance in db.appearances(case_id):
        if appearance.artefact not in files:
            artefact = db.artefact(appearance.artefact)
            assert artefact is not None  # noqa: S101 - the database guarantees it
            files[artefact.sha256] = {
                "sha256": artefact.sha256,
                "size": artefact.size,
                "type": artefact.type,
                "found": [],
            }
        files[appearance.artefact]["found"].append(
            {
                "name": appearance.name,
                "parent": appearance.parent,
                "how": appearance.how.value if appearance.how else None,
            }
        )
    return list(files.values())


def _indicators(runs: Iterable[Run]) -> list[dict[str, Any]]:
    """Each address, path and so on once, with every place it was seen."""
    found: dict[tuple[str, str], list[dict[str, str]]] = {}
    for run in runs:
        for item in run.indicators:
            place = {"file": run.artefact, "context": item.context}
            seen = found.setdefault((item.kind, item.value), [])
            if place not in seen:
                seen.append(place)
    return [
        {"kind": kind, "value": value, "seen": seen}
        for (kind, value), seen in sorted(found.items())
    ]
