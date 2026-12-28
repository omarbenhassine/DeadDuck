"""The program that runs in a worker's container, tested without a container."""

import io
import os
import signal
import subprocess
import sys
from collections.abc import Iterator
from contextlib import suppress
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


def test_the_request_follows_the_sample(
    pipe: tuple[int, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DEADDUCK_SAMPLE_SIZE", "6")
    monkeypatch.setenv("DEADDUCK_REQUEST_SIZE", "3")
    os.write(pipe[1], "sample{é".encode())  # and the writing end stays open
    with os.fdopen(pipe[0], "rb", closefd=False) as source:
        entry.take_sample(source)
        assert entry.take_request(source) == ["{é"]
        monkeypatch.setenv("DEADDUCK_REQUEST_SIZE", "0")
        assert entry.take_request(source) == []
    assert entry.SAMPLE.read_bytes() == b"sample"
    monkeypatch.setenv("DEADDUCK_REQUEST_SIZE", "3")
    with pytest.raises(SystemExit, match="cut off"):
        entry.take_request(io.BytesIO(b"{"))


FAKE_RUNSC = '#!/bin/sh\necho $$ > "$PID_FILE"\nexec sleep 60\n'
WORKER = """
import sys
from pathlib import Path
from deadduck.worker_image import entry
entry.WORK = Path(sys.argv[1])
entry.SAMPLE, entry.OUT, entry.BUNDLE = (entry.WORK / name for name in ("sample", "out", "bundle"))
sys.argv = ["entry.py", "tool"]
entry.main()
"""


def start(tmp_path: Path, seconds: float) -> subprocess.Popen[bytes]:
    """A worker whose analyser never ends, waiting for DeadDuck to close its input."""
    (tmp_path / "runsc").write_text(FAKE_RUNSC)
    (tmp_path / "runsc").chmod(0o700)
    worker = subprocess.Popen(
        [sys.executable, "-c", WORKER, str(tmp_path / "work")],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        env=os.environ
        | {
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "PID_FILE": str(tmp_path / "pid"),
            "DEADDUCK_SAMPLE_SIZE": "6",
            "DEADDUCK_REQUEST_SIZE": "0",
            "DEADDUCK_SECONDS": str(seconds),
        },
    )
    assert worker.stdin is not None
    worker.stdin.write(b"sample")
    worker.stdin.flush()
    return worker


def finish(worker: subprocess.Popen[bytes], tmp_path: Path) -> None:
    """Stop what the kernel would stop together with a container."""
    worker.kill()
    worker.wait()
    assert worker.stdin is not None
    worker.stdin.close()
    with suppress(FileNotFoundError, ProcessLookupError):
        os.kill(int((tmp_path / "pid").read_text()), signal.SIGKILL)


def test_a_worker_stops_when_deadduck_is_gone(tmp_path: Path) -> None:
    worker = start(tmp_path, 600)
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            worker.wait(2)
        assert worker.stdin is not None
        worker.stdin.close()
        assert worker.wait(10) == 1
    finally:
        finish(worker, tmp_path)


def test_a_worker_keeps_its_own_time(tmp_path: Path) -> None:
    worker = start(tmp_path, 1)
    try:
        assert worker.wait(10) == 1
    finally:
        finish(worker, tmp_path)
