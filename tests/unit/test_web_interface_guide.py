"""docs/web-interface.md writes the words on the screen in bold. This keeps them true."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
PAGE = (ROOT / "docs" / "web-interface.md").read_text("utf-8")
SOURCE = " ".join(
    " ".join(path.read_text("utf-8").split()) for path in sorted((ROOT / "gui/src").glob("*.ts*"))
)
# Bold for its own sake, and not a name on the screen.
EMPHASIS = {
    "It runs on your computer.",
    "It shares its cases with the terminal.",
    "Words in bold",
    "Keep the address to yourself.",
    "Use the newest address.",
    "To stop,",
    "before",
    "Folders:",
    "Limits:",
    "Several cases:",
    "Filter:",
    "Search,",
    "What stands out?",
    "It is the real file.",
    "Notes are not saved while you type.",
    "nobody can bring it back",
}
LABELS = sorted(set(re.findall(r"\*\*(.+?)\*\*", PAGE)) - EMPHASIS)


@pytest.mark.parametrize("label", LABELS)
def test_every_name_in_bold_is_on_the_screen(label: str) -> None:
    assert label.removesuffix(":") in SOURCE


def test_every_tab_is_explained() -> None:
    [tabs] = re.findall(r"const TABS = \[(.*?)\] as const", SOURCE)
    names = set(re.findall(r'\["[a-z]*", "(.+?)"\]', tabs)) - {"People"}  # only on a team server
    assert names == set(re.findall(r"^\| \*\*(.+?)\*\* \|", PAGE, re.M)) & names
    assert len(names) == 8
