"""docs/design.md gives values from the code. This keeps the two the same.

It reads the page's tables by their first heading, so a table can move but not change its heading.
"""

import re
from pathlib import Path

import pytest

from deadduck.cli import show
from deadduck.core import report

ROOT = Path(__file__).parents[2]
PAGE = ROOT / "docs" / "design.md"
TEXT = PAGE.read_text("utf-8")
CSS = re.sub(r"/\*.*?\*/", "", (ROOT / "gui/src/style.css").read_text("utf-8"), flags=re.S)
PICTURES = PAGE.parent / "images" / "design"
RULE = "Rule in `style.css`"

type Themes = tuple[str, str]
"""A value in the light and in the dark theme."""


def flat(text: str) -> str:
    return " ".join(text.split())


def tables() -> list[list[list[str]]]:
    """The cells of every table, without the line below its header."""
    found = []
    for table in re.findall(r"(?:^\|.*\|\n)+", TEXT, re.M):
        lines = [[cell.strip() for cell in row.strip("|").split("|")] for row in table.splitlines()]
        found.append(lines[:1] + lines[2:])
    return found


def rows(heading: str) -> list[list[str]]:
    """The rows of every table that begins with this heading, each with its header first."""
    found = [row for table in tables() if table[0][0] == heading for row in table]
    assert found, f"no table begins with {heading}"
    return found


def code(cell: str) -> str:
    return cell.strip("`")


def values(css: str) -> dict[str, str]:
    return dict(re.findall(r"--([\w-]+): ([^;]+);", css))


def colours() -> dict[str, Themes]:
    """Each named colour of the web interface."""
    named = values(CSS.split("}")[0])
    found = {name: re.findall(r"#[0-9a-f]{6}", value) for name, value in named.items()}
    return {name: (both[0], both[-1]) for name, both in found.items() if both}


def written(heading: str) -> dict[str, Themes]:
    return {code(name)[2:]: (code(light), code(dark)) for name, light, dark, _ in rows(heading)[1:]}


def contrast(one: str, other: str) -> float:
    """From 1 to 21, as WCAG 2 counts it."""

    def light(colour: str) -> float:
        parts = [int(colour[at : at + 2], 16) / 255 for at in (1, 3, 5)]
        red, green, blue = (
            part / 12.92 if part <= 0.04045 else ((part + 0.055) / 1.055) ** 2.4 for part in parts
        )
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue

    low, high = sorted((light(one), light(other)))
    return (high + 0.05) / (low + 0.05)


def test_the_colours_of_the_web_interface() -> None:
    assert written("Name") == colours()


def test_the_colours_of_the_report() -> None:
    light, dark = (values(part) for part in report.STYLE.split("@media")[:2])
    assert written("Name in `report.py`") == {name: (light[name], dark[name]) for name in light}


def test_the_swatches() -> None:
    picture = (PICTURES / "colours.svg").read_text("utf-8")
    shown = re.findall(r">--([\w-]+)</text>.*?>(#\w+)</text>.*?>(#\w+)</text>", picture, re.S)
    assert {name: (light, dark) for name, light, dark in shown} == colours()


def test_the_rules_of_the_style_sheet() -> None:
    blocks = [
        ([flat(one) for one in names.split(",")], flat(body))
        for names, body in re.findall(r"([^{};]+)\{([^{}]*)\}", CSS)
    ]
    written = [row for table in tables() if table[0][1] == RULE for row in table[1:]]
    assert written
    for _, selector, value in written:
        assert any(
            code(selector) in names and f"{code(value)};" in body for names, body in blocks
        ), f"{selector} has no {value}"


def test_the_widths_of_the_window() -> None:
    written = {code(width) for width, _ in rows(RULE)[1:]}
    assert written == set(re.findall(r"@media \((?:min|max)-width: [^)]+\)", CSS))


@pytest.mark.parametrize(
    "heading", ["Text", "Text on colour", "Text on orange", "Sign, border or background"]
)
def test_the_contrast(heading: str) -> None:
    known, checked = colours(), 0
    backs: list[str] = []
    for first, *cells in rows(heading):
        if cells[0].startswith("on `"):
            backs = [code(cell[3:])[2:] for cell in cells]
        elif first.startswith("`--"):
            for back, cell in zip(backs, cells, strict=True):
                pairs = zip(known[code(first)[2:]], known[back], strict=True)
                assert cell == " / ".join(f"{contrast(*pair):.2f}" for pair in pairs), first
                checked += 1
    assert checked


@pytest.mark.parametrize(
    ("picture", "sign"),
    [("warning", "some"), ("question", "nothing"), ("check", None)],
)
def test_the_signs(picture: str, sign: str | None) -> None:
    drawn = re.findall(r'<path d="([^"]+)"', (PICTURES / f"sign-{picture}.svg").read_text("utf-8"))
    source = (ROOT / "gui/src/parts.tsx").read_text("utf-8")
    assert drawn
    assert all(f'{picture}: "{path}"' in source for path in drawn)
    if sign:
        assert set(drawn) == {report.SIGNS[sign]}


def test_the_signs_of_the_command_line() -> None:
    signs = {code(row[0]): code(row[1]) for row in rows("Sign") if row[1].startswith("`")}
    assert signs == {
        "▲": show.SOME,
        "?": show.NOTHING,
        "+": show.RED,
        "-": show.CYAN,
        "!": show.YELLOW,
        "✓": show.CYAN,
        "×": show.RED,
        "NEXT": show.ORANGE,
    }


def test_the_examples_of_wording() -> None:
    examples = [row[-2:] for heading in ("Rule", "Message") for row in rows(heading)[1:]]
    for example, source in examples:
        assert example.strip('"') in flat((ROOT / code(source)).read_text("utf-8")), example


def test_the_sentences_of_a_result() -> None:
    for to_check, not_checked in (([1], []), ([], ["x"]), ([], [])):
        assert report.meaning({"to_check": to_check, "not_checked": not_checked}) in TEXT


def test_every_link_and_picture_is_there() -> None:
    headings = re.findall(r"^#{2,4} (.+)$", TEXT, re.M)
    anchors = {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in headings}
    links = re.findall(r"\]\((?!https?:)([^)\s]+)\)", TEXT) + re.findall(r'src="([^"]+)"', TEXT)
    for link in links:
        path, _, anchor = link.partition("#")
        assert (PAGE.parent / path).exists(), path
        assert path or anchor in anchors, anchor
    used = {Path(link).name for link in links if link.startswith("images/design/")}
    assert used == {picture.name for picture in PICTURES.iterdir()}
    assert "![]" not in TEXT
    assert 'alt=""' not in TEXT
