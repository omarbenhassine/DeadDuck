"""Checks the JSON a plugin returns. It may come from a plugin that a sample took over.

A result with the wrong shape is refused whole. A single claim that does not hold up, for example
because its evidence lies outside the file, is dropped and counted, and the rest is kept.
"""

import json
import re
from collections.abc import Container
from dataclasses import dataclass
from typing import Any

from deadduck.core.model import (
    Confidence,
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    How,
    Indicator,
    Origin,
    Severity,
)
from deadduck.core.plugin import TYPE, Manifest

MAX_ITEMS = 10_000
MAX_CLAIM = 500
MAX_VALUE = 4096
MAX_RULE = 200
MAX_DETAILS = 20
MAX_FACTS = 1024 * 1024
MAX_DEPTH = 20
MAX_INTEGER = 2**63 - 1  # the largest number the database can hold
TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
INDICATOR_KIND = re.compile(r"[a-z][a-z0-9-]{0,31}")
WORD = re.compile(r"[a-z][a-z0-9-]{0,31}")  # an action, or the name of a detail


class ResultError(Exception):
    """The result as a whole cannot be used."""


class _Dropped(Exception):
    """One item in the result cannot be used."""


@dataclass(frozen=True)
class ChildNote:
    """What the plugin says about one file it extracted."""

    name: str
    how: How


@dataclass(frozen=True)
class CheckedResult:
    incomplete: str  # why the plugin could not see everything; empty if it could
    type: str | None
    facts: dict[str, Any]
    findings: tuple[Finding, ...]
    indicators: tuple[Indicator, ...]
    children: dict[str, ChildNote]  # by the path the plugin wrote the file to
    events: tuple[Event, ...]
    dropped: tuple[str, ...]  # why each unusable item was dropped


def check_result(data: bytes | None, manifest: Manifest, sha256: str, size: int) -> CheckedResult:
    table = _parse(data)
    keys = {
        "contract": int,
        "incomplete": str,
        "type": str,
        "facts": dict,
        "findings": list,
        "indicators": list,
        "files": list,
        "events": list,
    }
    if unknown := sorted(set(table) - set(keys)):
        raise ResultError(f"unknown field {unknown[0][:50]!r}")
    for key, value in table.items():
        if type(value) is not keys[key]:
            raise ResultError(f"field {key!r} has the wrong type")
        if isinstance(value, list) and len(value) > MAX_ITEMS:
            raise ResultError(f"more than {MAX_ITEMS} entries in {key!r}")
    if table.get("contract") != manifest.contract:
        raise ResultError("the result follows a different contract than the manifest")
    needs = {
        "type": "type",
        "facts": "facts",
        "findings": "finding",
        "indicators": "indicator",
        "files": "artefact",
        "events": "event",
    }
    for key, product in needs.items():
        if table.get(key) and product not in manifest.produces:
            raise ResultError(f"returned {key!r}, which the manifest does not declare")
    kind = table.get("type")
    if kind is not None and ("*" in kind or len(kind) > 100 or not TYPE.fullmatch(kind)):
        raise ResultError("the file type is badly formed")
    facts = table.get("facts", {})
    if len(json.dumps(facts)) > MAX_FACTS:
        raise ResultError("the facts are too large")

    dropped: list[str] = []
    findings: list[Finding] = []
    indicators: list[Indicator] = []
    children: dict[str, ChildNote] = {}
    events: dict[int, Event] = {}
    # A dropped event leaves its number unused, so that evidence still points to the right one.
    for number, item in enumerate(table.get("events", [])):
        try:
            events[number] = _event(item, number)
        except (_Dropped, ValueError) as reason:
            dropped.append(f"event: {reason}"[:200])
    for item in table.get("findings", []):
        try:
            findings.append(_finding(item, sha256, size, events))
        except (_Dropped, ValueError) as reason:
            dropped.append(f"finding: {reason}"[:200])
    for item in table.get("indicators", []):
        try:
            indicators.append(_indicator(item))
        except (_Dropped, ValueError) as reason:
            dropped.append(f"indicator: {reason}"[:200])
    for item in table.get("files", []):
        try:
            row = _table(item, {"path", "name", "how"}, {"path", "name"})
            children[_text(row, "path", MAX_VALUE)] = ChildNote(
                _text(row, "name", MAX_VALUE), How(row.get("how", How.EXTRACTED))
            )
        except (_Dropped, ValueError) as reason:
            dropped.append(f"file: {reason}"[:200])
    return CheckedResult(
        incomplete=table.get("incomplete", "")[:MAX_CLAIM],
        type=kind,
        facts=facts,
        findings=tuple(findings),
        indicators=tuple(indicators),
        children=children,
        events=tuple(events.values()),
        dropped=tuple(dropped),
    )


def _parse(data: bytes | None) -> dict[str, Any]:
    if data is None:
        raise ResultError("the plugin returned no result")
    try:
        table = _clean(json.loads(data.decode("utf-8"), parse_constant=_no_constants))
    except (ValueError, RecursionError):
        raise ResultError("the result is not valid JSON") from None
    if not isinstance(table, dict):
        raise ResultError("the result is not a JSON object")
    return table


def _no_constants(name: str) -> None:
    raise ValueError(name)  # NaN and Infinity are not JSON, though Python accepts them


def _clean(value: Any, depth: int = 0) -> Any:
    """Replace half characters, which JSON can express but no text file or database can hold."""
    if depth > MAX_DEPTH:
        raise ResultError("the result is nested too deeply")
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace").decode("utf-8")
    if isinstance(value, list):
        return [_clean(item, depth + 1) for item in value]
    if isinstance(value, dict):
        return {_clean(key): _clean(item, depth + 1) for key, item in value.items()}
    return value


def _table(item: Any, known: set[str], required: set[str]) -> dict[str, Any]:
    if not isinstance(item, dict) or set(item) - known or required - set(item):
        raise _Dropped("wrong fields")
    return item


def _text(row: dict[str, Any], key: str, longest: int) -> str:
    value = row[key]
    if not isinstance(value, str) or not value.strip() or len(value) > longest:
        raise _Dropped(f"{key} is empty, too long or not text")
    return value


def _finding(item: Any, sha256: str, size: int, events: Container[int]) -> Finding:
    row = _table(
        item,
        {"claim", "severity", "confidence", "attack", "evidence", "rule", "reassuring"},
        {"claim", "severity", "confidence", "evidence"},
    )
    evidence, attack = row["evidence"], row.get("attack", [])
    if not isinstance(evidence, list) or not 0 < len(evidence) <= 100:
        raise _Dropped("needs between 1 and 100 pieces of evidence")
    if not isinstance(attack, list) or not all(
        isinstance(name, str) and TECHNIQUE.fullmatch(name) for name in attack
    ):
        raise _Dropped("an ATT&CK technique is badly formed")
    if type(row.get("reassuring", False)) is not bool:
        raise _Dropped("reassuring must be true or false")
    rule = _text(row, "rule", MAX_RULE) if "rule" in row else ""
    return Finding(
        claim=_text(row, "claim", MAX_CLAIM) + (f" [{rule}]" if rule else ""),
        origin=Origin.RULE if rule else Origin.TOOL,
        severity=Severity(row["severity"]),
        confidence=Confidence(row["confidence"]),
        attack=tuple(attack),
        reassuring=row.get("reassuring", False),
        evidence=tuple(_evidence(piece, sha256, size, events) for piece in evidence),
    )


def _evidence(item: Any, sha256: str, size: int, events: Container[int]) -> Evidence:
    row = _table(item, {"kind", "start", "length"}, {"kind", "start"})
    kind, start, length = EvidenceKind(row["kind"]), row["start"], row.get("length")
    if type(start) is not int or type(length) not in (int, type(None)):
        raise _Dropped("evidence position is not a whole number")
    evidence = Evidence(sha256, kind, start, length)
    outside = {
        EvidenceKind.OFFSET: start + (length or 0) > size,
        EvidenceKind.LINE: start > size + 1,  # a file has at most one line more than it has bytes
        EvidenceKind.FUNCTION: start > MAX_INTEGER,
        EvidenceKind.EVENT: start not in events,
    }
    if outside[kind]:
        raise _Dropped("evidence points outside the file")
    return evidence


def _event(item: Any, number: int) -> Event:
    row = _table(
        item,
        {"kind", "action", "target", "time", "process", "parent", "detail"},
        {"kind", "action", "target"},
    )
    numbers = {key: row.get(key) for key in ("time", "process", "parent")}
    for value in numbers.values():
        if value is not None and (type(value) is not int or value > MAX_INTEGER):
            raise _Dropped("a number is badly formed")
    action, detail = _text(row, "action", 32), row.get("detail", {})
    if not isinstance(detail, dict) or len(detail) > MAX_DETAILS:
        raise _Dropped("the details are badly formed")
    if not all(WORD.fullmatch(word) for word in (action, *detail)):
        raise _Dropped("the action or a detail has a badly formed name")
    return Event(
        number=number,
        kind=EventKind(row["kind"]),
        action=action,
        target=_text(row, "target", MAX_VALUE),
        detail={key: _text(detail, key, MAX_VALUE) for key in detail},
        **numbers,
    )


def _indicator(item: Any) -> Indicator:
    row = _table(item, {"kind", "value", "context"}, {"kind", "value", "context"})
    kind = _text(row, "kind", 32)
    if not INDICATOR_KIND.fullmatch(kind):
        raise _Dropped("kind is badly formed")
    return Indicator(kind, _text(row, "value", MAX_VALUE), _text(row, "context", MAX_CLAIM))
