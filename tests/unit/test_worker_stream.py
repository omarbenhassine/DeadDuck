"""The host's side of the worker protocol, fed by a hostile stand-in for Docker."""

import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import BinaryIO

import pytest

from deadduck.core.model import Artefact, Outcome
from deadduck.core.store import Store
from deadduck.core.worker import DockerError, Limits, Runner, WorkerError, WorkerResult


def frame(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">cQ", kind, len(data)) + data


END = frame(b"E", b"0")


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "samples", bytes(32))


def run(tmp_path: Path, store: Store, output: bytes, limits: Limits | None = None) -> WorkerResult:
    """Run with a fake Docker that reads the sample and then prints ``output``."""
    (tmp_path / "output").write_bytes(output)
    fake = tmp_path / "docker"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "if sys.argv[1] == 'info': print('[]')\n"
        "elif sys.argv[1] == 'run':\n"
        "    sys.stdin.buffer.read(6)\n"
        f"    sys.stdout.buffer.write(open({str(tmp_path / 'output')!r}, 'rb').read())\n"
    )
    fake.chmod(0o700)
    return Runner(str(fake)).run("image", ["tool"], [b"sample"], 6, store.add, limits)


def test_a_request_is_no_argument_that_others_can_read(tmp_path: Path, store: Store) -> None:
    (tmp_path / "output").write_bytes(b"")
    fake = tmp_path / "docker"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, sys\n"
        "if sys.argv[1] == 'info': print('[]')\n"
        "elif sys.argv[1] == 'run':\n"
        f"    pathlib.Path({str(tmp_path / 'line')!r}).write_text(' '.join(sys.argv))\n"
        f"    pathlib.Path({str(tmp_path / 'input')!r}).write_bytes(sys.stdin.buffer.read(17))\n"
    )
    fake.chmod(0o700)
    Runner(str(fake)).run("image", ["tool"], [b"sample"], 6, store.add, None, "GreenLanté")
    assert (tmp_path / "input").read_bytes() == b"sample" + "GreenLanté".encode()
    line = (tmp_path / "line").read_text()
    assert line.endswith(" image tool")
    assert "Green" not in line
    assert "DEADDUCK_REQUEST_SIZE=11" in line


def test_complete_answer(tmp_path: Path, store: Store) -> None:
    output = (
        frame(b"J", b"{}")
        + frame(b"N", b"inner/a.txt")
        + frame(b"D", b"hello")
        + frame(b"L", b"note\xff")
        + END
    )
    result = run(tmp_path, store, output)
    assert result.outcome is Outcome.OK
    assert result.result == b"{}"
    assert result.log == "note\ufffd"
    [extracted] = result.files
    assert extracted.name == "inner/a.txt"
    assert b"".join(store.read(extracted.artefact.sha256)) == b"hello"


@pytest.mark.parametrize(
    "output",
    [
        b"",
        b"garbage that is not a frame",
        frame(b"J", b"{}"),  # no end
        frame(b"J", b"{}") * 2 + END,
        frame(b"D", b"data without a name") + END,
        frame(b"N", b"a") + frame(b"N", b"b") + END,
        frame(b"N", b"x" * 5000) + END,
        frame(b"L", b"x" * 70_000) + END,
        frame(b"E", b"zero"),
        frame(b"E", b"123456"),
        struct.pack(">cQ", b"L", 100) + b"short",
        frame(b"N", b"a") + struct.pack(">cQ", b"D", 100) + b"short",
    ],
)
def test_broken_answers_fail_safely(tmp_path: Path, store: Store, output: bytes) -> None:
    result = run(tmp_path, store, output)
    assert result.outcome is Outcome.FAILED
    assert "unexpectedly" in result.message


def test_claimed_sizes_are_not_trusted(tmp_path: Path, store: Store) -> None:
    result = run(tmp_path, store, struct.pack(">cQ", b"J", 2**63))
    assert result.outcome is Outcome.INCOMPLETE
    result = run(tmp_path, store, frame(b"N", b"a") + struct.pack(">cQ", b"D", 2**63))
    assert result.outcome is Outcome.INCOMPLETE


def test_file_count_and_size_limits_keep_what_fits(tmp_path: Path, store: Store) -> None:
    files = b"".join(frame(b"N", b"f%d" % i) + frame(b"D", b"%d" % i) for i in range(5))
    result = run(tmp_path, store, files + END, Limits(files=3))
    assert (result.outcome, len(result.files)) == (Outcome.INCOMPLETE, 3)
    assert "3 extracted files" in result.message

    big = frame(b"N", b"big") + frame(b"D", bytes(1024 * 1024)) + files + END
    result = run(tmp_path, store, big, Limits(output_mb=1))
    assert (result.outcome, len(result.files)) == (Outcome.INCOMPLETE, 1)


def test_analyser_failure_is_reported(tmp_path: Path, store: Store) -> None:
    result = run(tmp_path, store, frame(b"L", b"crashed") + frame(b"E", b"3"))
    assert (result.outcome, result.log) == (Outcome.FAILED, "crashed")
    assert "exit code 3" in result.message
    killed = run(tmp_path, store, frame(b"E", b"137"))
    assert killed.outcome is Outcome.FAILED
    assert "out of memory" in killed.message


def test_a_failing_store_is_not_hidden(tmp_path: Path, store: Store) -> None:
    def broken(source: BinaryIO, max_size: int) -> Artefact:
        raise OSError("disk full")

    (tmp_path / "x").mkdir()
    output = frame(b"N", b"a") + frame(b"D", b"1") + END
    store.add = broken  # type: ignore[method-assign]
    with pytest.raises(OSError, match="disk full"):
        run(tmp_path, store, output)


def test_missing_docker_is_explained(store: Store) -> None:
    with pytest.raises(WorkerError, match="not installed"):
        Runner("no-such-docker").run("image", [], [], 0, store.add)


def test_docker_refusing_to_start_is_explained(tmp_path: Path, store: Store) -> None:
    fake = tmp_path / "docker"
    fake.write_text(
        "#!/bin/sh\n[ $1 = info ] && echo '[]' && exit\necho 'no such image' >&2\nexit 125\n"
    )
    fake.chmod(0o700)
    with pytest.raises(WorkerError, match="no such image"):
        Runner(str(fake)).run("image", [], [], 0, store.add)


def test_docker_stopping_is_not_blamed_on_the_file(tmp_path: Path, store: Store) -> None:
    fake = tmp_path / "docker"
    fake.write_text(
        "#!/bin/sh\n[ $1 = info ] && echo '[]' && exit\n"
        "echo 'failed to connect to the docker API at unix:///x' >&2\nexit 1\n"
    )
    fake.chmod(0o700)
    with pytest.raises(DockerError, match="is not running"):
        Runner(str(fake)).run("image", [], [], 0, store.add)


def test_the_input_ends_when_deadduck_is_killed(tmp_path: Path) -> None:
    fake = tmp_path / "docker"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, sys\n"
        "if sys.argv[1] == 'info': print('[]')\n"
        "elif sys.argv[1] == 'run':\n"
        "    sys.stdin.buffer.read(6)\n"
        f"    pathlib.Path({str(tmp_path / 'started')!r}).touch()\n"
        "    sys.stdin.buffer.read()\n"
        f"    pathlib.Path({str(tmp_path / 'ended')!r}).touch()\n"
    )
    fake.chmod(0o700)
    code = (
        "import sys; from deadduck.core.worker import Runner\n"
        "Runner(sys.argv[1]).run('image', ['tool'], [b'sample'], 6, lambda *_: None)"
    )
    scan = subprocess.Popen([sys.executable, "-c", code, str(fake)])
    try:
        wait_for(tmp_path / "started")
        time.sleep(0.5)
        assert not (tmp_path / "ended").exists()
    finally:
        scan.kill()
        scan.wait()
    wait_for(tmp_path / "ended")


def wait_for(path: Path) -> None:
    deadline = time.monotonic() + 10
    while not path.exists():
        assert time.monotonic() < deadline, path.name
        time.sleep(0.05)
