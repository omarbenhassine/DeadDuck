"""TLSH, against values from the original program (py-tlsh 5.0.0)."""

import random

import pytest

from deadduck.core.compare import distance, fingerprint
from deadduck.plugins.identify import tlsh as module
from deadduck.plugins.identify.tlsh import tlsh

WORDS = [b"alpha", b"beta", b"gamma", b"delta", b"open", b"close", b"file", b"key"]


def words(seed: int, count: int) -> bytes:
    choose = random.Random(seed).choice  # noqa: S311 - only for a repeatable text
    return b" ".join(choose(WORDS) for _ in range(count))


SHORT = words(1, 20), "T16AB0922BCBC2A012080F200B2BE014520C07E2186812D62A8102A280600D0E428D3088"
OTHER = words(2, 3000), "T1FD72632BCEC5B2A74EF6112E36D03463184BE73C592799A7D29AE7C1B48D1E43DE20C5"
LONG = words(1, 3000), "T13372732FCEC5B2A74EF6112E36D02463184BE73C592399B7A29AE7D1B45D1E43CE20C5"
CHANGED = (
    words(1, 2900) + words(3, 100),
    "T17372732FCEC5B2A74EF6112E36D03463184BE73C5923A9A7929AE7D1B45D1E43CE20C5",
)


@pytest.mark.parametrize("piece", [1024 * 1024, 1000, 7])
def test_same_values_as_the_original(monkeypatch: pytest.MonkeyPatch, piece: int) -> None:
    monkeypatch.setattr(module, "PIECE", piece)
    for data, expected in (SHORT, OTHER, LONG, CHANGED):
        assert tlsh(data) == expected


def test_short_and_plain_files_have_none() -> None:
    assert [tlsh(data) for data in (b"", b"x" * 49, b"x" * 5000)] == ["", "", ""]


def test_same_distances_as_the_original() -> None:
    one, two, three, four = (fingerprint(value) for _, value in (SHORT, OTHER, LONG, CHANGED))
    assert one and two and three and four
    assert (distance(two, one), distance(three, one)) == (455, 443)
    assert (distance(two, three), distance(three, two), distance(three, four)) == (12, 12, 5)
    assert distance(three, three) == 0
    assert distance(three, one, 70) > 70


@pytest.mark.parametrize("text", ["", "T1", "T1" + "Z" * 70, "T1" + "A" * 71])
def test_what_is_not_a_fingerprint(text: str) -> None:
    assert fingerprint(text) is None
