"""docs/cli.md has one section for each command. This keeps those sections true to the parser.

A section starts with a heading such as ``### `team add` ``. The first column of its table names
the arguments and options, and the rest of the row their defaults and allowed values.
"""

import argparse
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

from deadduck.cli.main import build_parser

PAGE = Path(__file__).parents[2] / "docs" / "cli.md"
GLOBAL = "Global options"
NAME = re.compile(r"`(-{0,2}[A-Za-z][\w-]*)[^`]*`")


def below(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    found: dict[str, argparse.ArgumentParser] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            found |= action.choices
    return found


def parsers() -> Iterator[tuple[str, argparse.ArgumentParser]]:
    """Every heading that the page needs, with the parser that it describes."""
    top = build_parser()
    yield GLOBAL, top
    for name, command in below(top).items():
        yield name, command
        for action, parser in below(command).items():
            yield f"{name} {action}", parser


def sections() -> dict[str, str]:
    text = re.sub(r"^```.*?^```", "", PAGE.read_text("utf-8"), flags=re.S | re.M)
    parts = re.split(r"^#{2,4} (.+)$", text, flags=re.M)
    names = [heading.strip("`") for heading in parts[1::2]]
    assert len(names) == len(set(names)), "two sections have the same heading"
    return dict(zip(names, parts[2::2], strict=True))


def rows(section: str) -> dict[str, str]:
    """Each argument and option that the tables of a section name, with its row."""
    found = {}
    for row in re.findall(r"^\|.*\|$", section, re.M):
        for name in NAME.findall(row.split("|")[1]):
            found[name.lower()] = row
    return found


def taken(parser: argparse.ArgumentParser) -> dict[str, argparse.Action]:
    """What a parser takes, by the name that a person types or reads."""
    return {
        (action.option_strings[-1] if action.option_strings else action.dest): action
        for action in parser._actions
        if not isinstance(action, argparse._HelpAction | argparse._SubParsersAction)
    }


def test_the_page_has_exactly_the_commands_that_exist() -> None:
    headings = re.findall(r"^#{2,4} `(.+)`$", PAGE.read_text("utf-8"), re.M)
    assert set(headings) == {name for name, _ in parsers()} - {GLOBAL}


@pytest.mark.parametrize(("name", "parser"), list(parsers()), ids=lambda value: str(value)[:20])
def test_each_section_has_exactly_the_options_that_exist(
    name: str, parser: argparse.ArgumentParser
) -> None:
    written, real = rows(sections()[name]), taken(parser)
    assert set(written) == set(real)
    for option, action in real.items():
        if isinstance(action.default, int | str) and not isinstance(action.default, bool):
            shown = "" if action.default == argparse.SUPPRESS else str(action.default)
            assert shown in written[option], f"{option} has the default {shown}"
        for choice in action.choices or ():
            assert f"`{choice}`" in written[option], f"{option} allows {choice}"


def test_the_quick_reference_leads_to_every_command() -> None:
    table = sections()["Quick reference"]
    links = dict(re.findall(r"^\| \[`(.+?)`\]\(#(.+?)\)", table, re.M))
    assert links == {name: name.replace(" ", "-") for name, _ in parsers() if name != GLOBAL}


def test_every_link_leads_somewhere() -> None:
    text = PAGE.read_text("utf-8")
    anchors = {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in sections()}
    for path, anchor in re.findall(r"\]\((?!https?:)([^)#]*)#?([^)]*)\)", text):
        assert (PAGE.parent / path).exists(), path
        if not path:
            assert anchor in anchors, anchor
