import re
from pathlib import Path

import pytest

from deadduck import __version__
from release_notes import entry, notes

ROOT = Path(__file__).parents[2]
LOG = (ROOT / "CHANGELOG.md").read_text("utf-8")
FIRST = (
    "> **Detection has not been measured on real malware.** Nobody knows how much DeadDuck misses."
)


def test_this_version_has_an_entry() -> None:
    date, text = entry(__version__, LOG)
    assert re.fullmatch(r"Unreleased|\d{4}-\d\d-\d\d", date)
    assert "Before you update" in text


def test_a_version_without_an_entry_stops_the_release() -> None:
    log = "## [1.0] - 2027-01-01\n\nFirst.\n\n## [0.9] - 2026-12-01\n\n[1.0]: https://example.com\n"
    assert entry("1.0", log) == ("2027-01-01", "First.")
    for version in ("1.1", "1", "0.9"):
        with pytest.raises(SystemExit, match="no entry"):
            entry(version, log)


def test_the_notes_begin_with_what_nobody_knows() -> None:
    text = notes(__version__, LOG)
    assert text.startswith(FIRST)
    assert "docs/known-problems.md" in text[:400]
    links = re.findall(r"\]\(([^)]+)\)", text)
    ours = [link.split(f"/blob/v{__version__}/")[1] for link in links if "/deadduck/blob/" in link]
    assert all((ROOT / link.split("#")[0]).is_file() for link in ours)
    assert all(link.startswith("https://") for link in links)


def test_the_known_problems_begin_with_the_most_serious_one() -> None:
    page = (ROOT / "docs/known-problems.md").read_text("utf-8")
    assert page.startswith(f"# Known problems\n\n{FIRST}")
    assert f"This page is for version {__version__}," in page
    for part in page.split("\n### ")[1:]:
        for word in ("What happens", "Who", "Meanwhile", "Since"):
            assert part.count(f"- **{word}:** ") == 1, part.splitlines()[0]
