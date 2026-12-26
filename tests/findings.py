"""Compares a plugin's findings with the ones a test expects."""

from collections.abc import Mapping

from deadduck_plugin import Result


def severities(result: Result) -> dict[str, str]:
    return {finding["claim"]: finding["severity"] for finding in result._findings}


def same(found: Mapping[str, str], expected: Mapping[str, str]) -> None:
    """``expected`` gives a part of each claim and its severity. Nothing else may be found."""
    assert len(found) == len(expected), found
    for part, severity in expected.items():
        assert [level for claim, level in found.items() if part in claim] == [severity], found
