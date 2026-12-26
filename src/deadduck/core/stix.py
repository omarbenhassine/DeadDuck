"""Writes a case as a STIX 2.1 bundle, which threat intelligence platforms can read.

Addresses go in as things that were seen, not as signs of an attack, because ordinary software
contains addresses too. Only files of a malicious case become indicators.
"""

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4, uuid5

from deadduck.core.text import printable

OBSERVABLES = UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # the standard's own namespace
RESULTS = {"malicious": "malicious", "suspicious": "suspicious"}  # anything else is "unknown"
SEEN = {"url": "url", "domain": "domain-name", "ip": "ipv4-addr", "email": "email-addr"}
MAX_CLAIMS = 200


def bundle(view: dict[str, Any]) -> dict[str, Any]:
    """The bundle for a case, given its overview."""
    files = {item["sha256"]: _file(item) for item in view["files"]}
    seen = list(_addresses(view))
    analyses = list(_analyses(view, files, seen))
    techniques = list(_techniques(view))
    indicators = list(_indicators(view)) if view["verdict"]["result"] == "malicious" else []
    parts = [*files.values(), *seen, *analyses, *techniques, *indicators]
    if view.get("notes"):
        refs = [item["id"] for item in analyses]
        content = "\n".join(printable(line, 5000) for line in view["notes"].splitlines())
        parts.append(_made("note", content=content, object_refs=refs))
    report = _made(
        "report",
        name=printable(view["case"]["title"], 300) or f"Case {view['case']['id']}",
        description=_description(view),
        report_types=["malware"],
        published=_now(),
        object_refs=[item["id"] for item in parts],
    )
    return {"type": "bundle", "id": f"bundle--{uuid4()}", "objects": [*parts, report]}


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _made(kind: str, **content: Any) -> dict[str, Any]:
    moment = _now()
    return {
        "type": kind,
        "spec_version": "2.1",
        "id": f"{kind}--{uuid4()}",
        "created": moment,
        "modified": moment,
        **content,
    }


def _observed(kind: str, identity: dict[str, Any], **more: Any) -> dict[str, Any]:
    """Something that was seen. The same thing gets the same ID everywhere."""
    text = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    number = uuid5(OBSERVABLES, text)
    return {"type": kind, "spec_version": "2.1", "id": f"{kind}--{number}", **identity, **more}


def _file(item: dict[str, Any]) -> dict[str, Any]:
    name = printable(item["found"][0]["name"], 300)
    identity: dict[str, Any] = {"hashes": {"SHA-256": item["sha256"]}}
    if name:
        identity["name"] = name
    return _observed("file", identity, size=item["size"])


def _addresses(view: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for item in view["indicators"]:
        if kind := SEEN.get(item["kind"]):
            if kind == "ipv4-addr" and ":" in item["value"]:
                kind = "ipv6-addr"
            yield _observed(kind, {"value": printable(item["value"], 5000)})


def _analyses(
    view: dict[str, Any], files: dict[str, dict[str, Any]], seen: list[dict[str, Any]]
) -> Iterator[dict[str, Any]]:
    """One for each file that the case began with."""
    found = [item["id"] for item in [*files.values(), *seen]]
    for item in _first_files(view):
        yield _made(
            "malware-analysis",
            product="deadduck",
            version=view["deadduck"],
            result=RESULTS.get(view["verdict"]["result"], "unknown"),
            sample_ref=files[item["sha256"]]["id"],
            analysis_sco_refs=found,
        )


def _first_files(view: dict[str, Any]) -> list[dict[str, Any]]:
    return [f for f in view["files"] if any(place["parent"] is None for place in f["found"])]


def _techniques(view: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for number in sorted({number for item in view["findings"] for number in item["attack"]}):
        source = {"source_name": "mitre-attack", "external_id": number}
        yield _made("attack-pattern", name=number, external_references=[source])


def _indicators(view: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for item in _first_files(view):
        yield _made(
            "indicator",
            name=printable(item["found"][0]["name"], 300) or item["sha256"],
            indicator_types=["malicious-activity"],
            pattern=f"[file:hashes.'SHA-256' = '{item['sha256']}']",
            pattern_type="stix",
            valid_from=_now(),
        )


def _description(view: dict[str, Any]) -> str:
    verdict = view["verdict"]
    lines = [f"DeadDuck verdict: {verdict['result']}, confidence {verdict['confidence']}."]
    lines += [
        f"{item['severity']}: {printable(item['claim'], 500)}"
        for item in view["findings"][:MAX_CLAIMS]
    ]
    if view.get("left_out"):
        lines.append(f"The analyst left {view['left_out']} findings out.")
    lines += [f"Not checked: {printable(line, 400)}" for line in verdict["not_checked"]]
    return "\n".join(lines)
