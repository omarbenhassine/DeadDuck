"""STIX bundles, read back with the reference library."""

import json
from typing import Any

import pytest
import stix2

from deadduck.core import report
from deadduck.core.model import Notes
from deadduck.core.stix import bundle

TOP, CHILD = "a" * 64, "b" * 64


def view(result: str) -> dict[str, Any]:
    def finding(number: int, claim: str) -> dict[str, Any]:
        return {"id": number, "severity": "high", "claim": claim, "attack": ["T1059.001"]}

    return {
        "deadduck": "1.0",
        "case": {"id": 1, "title": "mail\x1b"},
        "verdict": {
            "result": result,
            "confidence": "high",
            "reasons_for": [1, 2],
            "reasons_against": [],
            "not_checked": ["a locked file"],
        },
        "files": [
            {"sha256": TOP, "size": 5, "found": [{"name": "a.eml", "parent": None}]},
            {"sha256": CHILD, "size": 6, "found": [{"name": "b'\u202e.exe", "parent": TOP}]},
        ],
        "findings": [finding(1, "Runs a program"), finding(2, "Hides")],
        "indicators": [
            {"kind": "url", "value": "http://bad.example/a"},
            {"kind": "ip", "value": "192.0.2.1"},
            {"kind": "ip", "value": "2001:db8::1"},
            {"kind": "email", "value": "a@bad.example"},
            {"kind": "domain", "value": "bad.example"},
            {"kind": "path", "value": "C:\\a"},
        ],
        "suggestions": [],
        "behaviour": [],
    }


def kinds(made: Any) -> list[str]:
    return sorted(item["type"] for item in made["objects"])


@pytest.mark.parametrize("result", ["malicious", "suspicious", "no-threat-found", "unknown"])
def test_the_reference_library_can_read_it(result: str) -> None:
    made = bundle(report.chosen(view(result), Notes("Seen before", (2,))))
    parsed = stix2.parse(json.dumps(made), allow_custom=False)
    expected = [
        "attack-pattern",
        "domain-name",
        "email-addr",
        "file",
        "file",
        "ipv4-addr",
        "ipv6-addr",
        "malware-analysis",
        "note",
        "report",
        "url",
    ]
    assert kinds(parsed) == sorted(expected + ["indicator"] * (result == "malicious"))
    [analysis] = [item for item in parsed.objects if item.type == "malware-analysis"]
    assert analysis.result == (result if result in ("malicious", "suspicious") else "unknown")
    summary = parsed.objects[-1].description
    assert "Runs a program" in summary
    assert "Hides" not in summary
    assert "left 1 findings out" in summary


def test_the_same_thing_has_the_same_id_as_elsewhere() -> None:
    [*_, address] = [i for i in bundle(view("unknown"))["objects"] if i["type"] == "domain-name"]
    assert address["id"] == stix2.DomainName(value="bad.example").id
    file = bundle(view("unknown"))["objects"][0]
    assert file["id"] == stix2.File(name="a.eml", hashes={"SHA-256": TOP}).id


def test_behaviour_is_told_in_the_words_of_the_standard() -> None:
    def event(kind: str, action: str, target: str, **more: Any) -> dict[str, Any]:
        named = {"kind": kind, "action": action, "target": target}
        return {**named, "process": None, "parent": None, "detail": {}, **more}

    events = [
        event("process", "start", "a.exe", process=1),
        event("process", "start", "cmd /c\x1b", process=2, parent=1),
        event("process", "start", "lost", process=3, parent=9),
        event("system", "create-mutex", "Global\\abc"),
        event("registry", "write", "HKCU\\Run\\x", detail={"data": "a.exe"}),
        event("network", "connect", "192.0.2.1:80"),
        event("network", "connect", "192.0.2.1:80"),
        event("network", "connect", "[2001:db8::2]:99999", detail={"protocol": "udp"}),
        event("network", "connect", "a.example:80"),
        event("file", "write", "C:\\x"),
    ]
    made = bundle({**view("malicious"), "behaviour": [{"events": events}]})
    parsed = stix2.parse(json.dumps(made), allow_custom=False)
    found: dict[str, list[Any]] = {}
    for item in parsed.objects:
        found.setdefault(item.type, []).append(item)
    first, second, third = found["process"]
    assert second.parent_ref == first.id
    assert "parent_ref" not in third
    assert second.command_line == "cmd /c\\u{1b}"
    assert [item.name for item in found["mutex"]] == ["Global\\abc"]
    [key] = found["windows-registry-key"]
    assert (key.key, key["values"][0].name) == ("HKCU\\Run", "x")
    one, two = found["network-traffic"]
    assert (one.dst_port, one.protocols, one.dst_ref) == (80, ["tcp"], found["ipv4-addr"][0].id)
    assert ("dst_port" in two, two.protocols) == (False, ["udp"])
    ids = [item["id"] for item in made["objects"]]
    assert len(ids) == len(set(ids))
    assert key.id in found["malware-analysis"][0].analysis_sco_refs
