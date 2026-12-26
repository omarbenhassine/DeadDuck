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
