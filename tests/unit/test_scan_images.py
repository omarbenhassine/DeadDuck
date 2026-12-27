from datetime import date
from typing import Any

import pytest

from scan_images import ACCEPTED, accepted, flaws, overdue, summary, together

TODAY = date(2026, 12, 27)


def answer(
    *fixed: str, score: str = "9.8", published: str = "2026-12-01T00:00:00Z", about: str = "zlib"
) -> dict[str, Any]:
    """What the scanner says about an image whose zlib has one flaw."""
    package = {"name": "zlib", "version": "1.2", "ecosystem": "Debian:12"}
    events = [{"introduced": "0"}, *({"fixed": version} for version in fixed)]
    flaw = {
        "id": "CVE-1",
        "published": published,
        "affected": [
            {"package": {"name": about, "ecosystem": "Debian:12"}, "ranges": [{"events": events}]}
        ],
    }
    groups = [{"ids": ["CVE-1"], "max_severity": score}]
    packages = [{"package": package, "vulnerabilities": [flaw], "groups": groups}]
    return {"results": [{"packages": packages}]}


@pytest.mark.parametrize(
    ("said", "late"),
    [
        (answer("1.3"), True),
        (answer(), False),  # there is no fix
        (answer("1.3", about="minizip"), False),  # the fix is for another package
        (answer("1.3", about="other"), False),
        (answer("1.3", score="8.9"), False),
        (answer("1.3", score=""), False),
        (answer("1.3", published="2026-12-20T00:00:00Z"), False),  # there is still time
        (answer("1.3", published="2026-12-19T23:00:00Z"), True),
    ],
)
def test_only_critical_flaws_that_had_time_for_a_fix_fail(said: dict[str, Any], late: bool) -> None:
    found = together(flaws("deadduck-a", said))
    assert len(found) == 1
    assert bool(overdue(found, set(), TODAY)) is late


def test_a_flaw_of_several_images_is_listed_once() -> None:
    found = together([*flaws("deadduck-a", answer("1.3")), *flaws("deadduck-b", answer("1.3"))])
    assert [flaw.images for flaw in found] == [{"deadduck-a", "deadduck-b"}]
    text = summary(3, found, found)
    assert "deadduck-a, deadduck-b" in text
    assert "1 critical flaws could" in text


def test_accepting_a_flaw_needs_a_reason_and_ends() -> None:
    entry = '[[flaw]]\nname = "CVE-1"\nreason = "unused"\nuntil = 2026-12-27\n'
    assert accepted(entry, TODAY) == {"CVE-1"}
    assert accepted(entry, date(2026, 12, 28)) == set()
    assert overdue(together(flaws("a", answer("1.3"))), {"CVE-1"}, TODAY) == []
    for wrong in (entry.replace("unused", " "), entry.replace("until", "end")):
        with pytest.raises(SystemExit, match="needs a name, a reason"):
            accepted(wrong, TODAY)


def test_the_list_of_accepted_flaws_can_be_read() -> None:
    accepted(ACCEPTED.read_text(encoding="utf-8"), TODAY)
