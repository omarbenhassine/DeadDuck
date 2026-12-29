from typing import Any

import pytest

from check_release import problems

GREEN = {"name": "all-checks", "conclusion": "success", "app": {"slug": "github-actions"}}
WAITS = {"type": "required_reviewers", "reviewers": [{"type": "User"}]}
GOOD: dict[str, Any] = {
    "tag": "v1.0",
    "version": "1.0",
    "on_main": True,
    "checks": [GREEN],
    "rules": [WAITS],
    "releases": ["v0.9"],
    "date": "2027-01-01",
}


def test_a_good_commit_passes() -> None:
    assert problems(**GOOD) == []


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"tag": "1.0"}, "the tag is 1.0, and pyproject.toml says 1.0"),
        ({"tag": "v1.1"}, "the tag is v1.1, and pyproject.toml says 1.0"),
        ({"date": "Unreleased"}, "CHANGELOG.md still says 'Unreleased' instead of the date"),
        ({"on_main": False}, "this commit is not on main"),
        ({"checks": []}, "all-checks did not run for this commit"),
        ({"checks": [GREEN | {"conclusion": None}]}, "all-checks is not green for this commit"),
        (
            {"checks": [GREEN | {"app": {"slug": "somebody"}}]},
            "all-checks did not run for this commit",
        ),
        ({"rules": []}, "the environment 'release' does not ask a person before it signs"),
        ({"releases": ["v1.0"]}, "there is a release v1.0 already"),
    ],
)
def test_anything_else_stops_the_release(change: dict[str, Any], reason: str) -> None:
    assert problems(**(GOOD | change)) == [reason]
