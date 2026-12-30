"""The HTML report, given the most hostile case that the database could hold."""

import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from deadduck.core.overview import NO_VERDICT
from deadduck.core.report import MAX_ROWS, SIGNS, WORDMARK, html

ATTACK = "\"><script>alert(1)</script><img src=x onerror=alert(1)>\x1b[2J\u202e' style='x"
SHA = "a" * 64


def case(count: int = 1, to_check: tuple[int, ...] = (1,)) -> dict[str, Any]:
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
        "no_verdict": NO_VERDICT,
        "practice": "",
        "experimental": [ATTACK],
        "summary": {
            "to_check": list(to_check),
            "reassuring": [1],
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
        "suggestions": [],
        "detonations": [],
    }


def event(number: int, kind: str, action: str, target: str, **more: Any) -> dict[str, Any]:
    empty: dict[str, Any] = {"time": None, "process": None, "parent": None, "detail": {}}
    return {"number": number, "kind": kind, "action": action, "target": target, **empty, **more}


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
    drawing = {
        "viewbox",
        "fill",
        "stroke",
        "stroke-width",
        "d",
        "role",
        "aria-label",
        "aria-hidden",
    }
    plain = {"lang", "charset", "http-equiv", "content", "name", "class"}
    assert found.attributes <= plain | drawing
    assert "\x1b" not in page
    assert "\u202e" not in page
    assert "http://bad" not in page
    assert "hxxp://bad[.]example[.]com" in page
    assert "default-src 'none'" in page


def test_the_report_and_the_gui_draw_the_same_signs() -> None:
    gui = Path(__file__).parents[2] / "gui" / "src"
    signs, name = (gui / "parts.tsx").read_text("utf-8"), (gui / "Wordmark.tsx").read_text("utf-8")
    assert all(f'"{sign}"' in signs for sign in SIGNS.values())
    paths = re.findall(r' d="([^"]+)"', WORDMARK)
    assert len(paths) == 2
    assert all(f'"{path}"' in name for path in paths)


def test_an_event_is_told_as_a_reason() -> None:
    view = case()
    view["findings"][0]["evidence"] = [{"kind": "event", "start": 4}]
    start = event(4, "process", "start", ATTACK, time=1250, process=1)
    view["behaviour"] = [{"file": SHA, "plugin": ATTACK, "events": [start]}]
    page = html(view, sample)
    assert "event 4 at 1.2 s: process start" in page
    assert Page(page).tags.isdisjoint({"script", "img"})
    assert "\x1b" not in page


def test_what_a_sample_did_when_it_ran() -> None:
    view = case()
    plan = {"seconds": "60", "network": "simulated"}
    run = {"file": SHA, "plan": plan, "state": "finished", "other_networks": [ATTACK]}
    view["detonations"] = [run]
    events = [
        event(
            1,
            "process",
            "start",
            "one /a http://bad.example.com",
            time=0,
            process=1,
            detail={"name": "one.exe"},
        ),
        event(2, "process", "start", ATTACK, time=9, process=2, parent=1),
        event(3, "process", "start", "circle", process=3, parent=4),
        event(4, "process", "start", "of two", process=4, parent=3),
        event(5, "network", "request", "GET http://bad.example.com/a", process=2, time=9900),
        *(event(n, "file", "write", f"C:\\{n}", process=1) for n in range(6, 600)),
    ]
    view["behaviour"] = [{"file": SHA, "plugin": ATTACK, "events": events}]
    page = html(view, sample)
    found = Page(page)
    assert found.tags.isdisjoint({"script", "img", "a"})
    assert "http://bad" not in page
    for part in (
        "GET hxxp://bad[.]example[.]com/a",
        "nobody approved",
        "9.9 s",
        "circle",
        "of two",
    ):
        assert part in page
    assert "295 more are left out here" in page
    assert page.count("one /a") == 1


def test_a_deep_or_large_record_is_no_problem() -> None:
    view = case()
    events = [
        event(n, "process", "start", f"p{n}", process=n, parent=n - 1 or None)
        for n in range(1, 10_000)
    ]
    view["behaviour"] = [{"file": SHA, "plugin": "x", "events": events}]
    assert "9,699 more are left out here" in html(view, sample)


def test_every_part_is_there() -> None:
    page = html(case(), sample)
    for part in (
        "1 finding to check",
        NO_VERDICT,
        "What was not checked",
        "F-1",
        "T1027",
        SHA,
        "00000000  22 3e 3c",
    ):
        assert part in page
    assert "2026-12-25 10:20 UTC" in page


def test_evidence_that_is_text_shows_its_line() -> None:
    data = b"one\ntwo <b>evil</b> http://a.example/b " + "\u202e".encode() + b"\nthree"
    view = case()
    view["findings"][0]["evidence"] = [
        {"kind": "offset", "start": data.index(b"evil"), "length": 4}
    ]
    page = html(view, lambda sha, start, length: data[start : start + length])
    assert "two &lt;b&gt;<mark>evil</mark>&lt;/b&gt; hxxp://a[.]example/b \\u{202e}</pre>" in page
    assert "It is at byte 0xb of the file" in page
    assert "three" not in page


def test_an_address_stays_harmless_where_the_evidence_cuts_it() -> None:
    data = b"see http://a.example.com/x.js now"
    view = case()
    for part in (b"a.example", b"http", b"p://a.ex", b"http://a.example.com/x.js"):
        start = data.index(part)
        view["findings"][0]["evidence"] = [{"kind": "offset", "start": start, "length": len(part)}]
        page = html(view, lambda sha, at, length: data[at : at + length])
        shown = re.sub("</?mark>", "", page)
        assert "see hxxp://a[.]example[.]com/x.js now" in shown


def test_long_lists_are_cut_and_say_so() -> None:
    page = html(case(count=MAX_ROWS + 5), sample)
    assert "5 more are left out here" in page
    assert len(re.findall(r">F-\d+</td>", page)) == MAX_ROWS


@pytest.mark.parametrize("to_check", [(), (1,)])
def test_the_report_never_judges_the_file(to_check: tuple[int, ...]) -> None:
    page = html(case(to_check=to_check), sample).lower()
    assert not re.search(r"\b(clean|safe|harmless|malicious|suspicious|no threat found)\b", page)
    assert "experimental, hardly tried so far" in page
