"""The HTML report, given the most hostile case that the database could hold."""

import re
from html.parser import HTMLParser
from typing import Any

import pytest

from deadduck.core.report import MAX_ROWS, html

ATTACK = "\"><script>alert(1)</script><img src=x onerror=alert(1)>\x1b[2J\u202e' style='x"
SHA = "a" * 64


def case(count: int = 1, result: str = "suspicious") -> dict[str, Any]:
    findings = [
        {
            "id": number,
            "file": SHA,
            "plugin": ATTACK,
            "claim": ATTACK,
            "severity": "high",
            "confidence": "medium",
            "origin": "rule",
            "attack": ["T1027"],
            "reassuring": False,
            "evidence": [{"kind": "offset", "start": 0, "length": 500}],
        }
        for number in range(1, count + 1)
    ]
    place = {"file": SHA, "context": ATTACK}
    return {
        "format": 1,
        "deadduck": "1.0.0",
        "case": {"id": 7, "title": ATTACK, "created": "2026-12-25T10:20:30+00:00"},
        "verdict": {
            "result": result,
            "confidence": "medium",
            "rules_version": "1",
            "reasons_for": [1],
            "reasons_against": [1],
            "not_checked": [ATTACK],
            "next": "read",
        },
        "files": [
            {
                "sha256": SHA,
                "size": 500,
                "type": ATTACK,
                "found": [
                    {"name": ATTACK, "parent": None, "how": None},
                    {"name": "loop", "parent": SHA, "how": "extracted"},
                ],
            }
        ],
        "findings": findings,
        "indicators": [
            {"kind": "url", "value": f"http://bad.example.com/{ATTACK}", "seen": [place]}
        ],
        "runs": [
            {
                "file": SHA,
                "plugin": ATTACK,
                "version": ATTACK,
                "settings": "{}",
                "outcome": "incomplete",
                "message": ATTACK,
                "started": "2026-12-25T10:20:30+00:00",
                "seconds": 1.0,
                "facts": {"anything": ATTACK},
            }
        ],
        "behaviour": [],
    }


def sample(sha256: str, start: int, length: int) -> bytes:
    return (ATTACK.encode() * 20)[start : start + length]


class Page(HTMLParser):
    def __init__(self, page: str) -> None:
        super().__init__()
        self.tags: set[str] = set()
        self.attributes: set[str] = set()
        self.feed(page)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add(tag)
        self.attributes |= {name for name, _ in attrs}


def test_a_hostile_case_stays_plain_text() -> None:
    page = html(case(), sample)
    found = Page(page)
    assert found.tags.isdisjoint({"script", "img", "a", "iframe", "link", "object", "form"})
    assert found.attributes <= {"lang", "charset", "http-equiv", "content", "name", "class"}
    assert "\x1b" not in page
    assert "\u202e" not in page
    assert "http://bad" not in page
    assert "hxxp://bad[.]example[.]com" in page
    assert "default-src 'none'" in page


def test_an_event_is_told_as_a_reason() -> None:
    view = case()
    view["findings"][0]["evidence"] = [{"kind": "event", "start": 4}]
    event = {"number": 4, "time": 1250, "kind": "process", "action": "start", "target": ATTACK}
    view["behaviour"] = [{"file": SHA, "plugin": ATTACK, "events": [event]}]
    page = html(view, sample)
    assert "event 4 at 1.2 s: process start" in page
    assert Page(page).tags.isdisjoint({"script", "img"})
    assert "\x1b" not in page


def test_every_part_is_there() -> None:
    page = html(case(), sample)
    for part in ("Suspicious", "What was not checked", "F-1", "T1027", SHA, "00000000  22 3e 3c"):
        assert part in page
    assert "2026-12-25 10:20 UTC" in page


def test_long_lists_are_cut_and_say_so() -> None:
    page = html(case(count=MAX_ROWS + 5), sample)
    assert "5 more are left out here" in page
    assert len(re.findall(r">F-\d+</td>", page)) == MAX_ROWS


@pytest.mark.parametrize("result", ["malicious", "no-threat-found", "unknown"])
def test_no_verdict_claims_that_a_file_is_safe(result: str) -> None:
    page = html(case(result=result), sample).lower()
    assert not re.search(r"\b(clean|safe|harmless)\b", page)
