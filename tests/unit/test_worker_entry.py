"""The program that runs in a worker's container, tested without a container."""

import io
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from deadduck.worker_image import entry


@pytest.fixture
def pipe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[int, int]]:
    monkeypatch.setattr(entry, "SAMPLE", tmp_path / "sample")
    ends = os.pipe()
    yield ends
    for end in ends:
        os.close(end)


@pytest.mark.parametrize("sample", [b"", b"sample"])
def test_an_input_that_never_ends_does_not_stop_the_worker(
    pipe: tuple[int, int], sample: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DEADDUCK_SAMPLE_SIZE", str(len(sample)))
    os.write(pipe[1], sample)  # and the writing end stays open
    with os.fdopen(pipe[0], "rb", closefd=False) as source:
        entry.take_sample(source)
    assert entry.SAMPLE.read_bytes() == sample


def test_a_sample_that_was_cut_off_is_not_analysed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(entry, "SAMPLE", tmp_path / "sample")
    monkeypatch.setenv("DEADDUCK_SAMPLE_SIZE", "10")
    with pytest.raises(SystemExit, match="cut off"):
        entry.take_sample(io.BytesIO(b"short"))
