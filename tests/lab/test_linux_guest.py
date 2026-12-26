"""Records a harmless script with the real Tracee. Needs root, and a computer to throw away.

Runs only if DEADDUCK_TRACEE names Tracee's program, because Tracee needs a kernel that allows it.
"""

import os
import runpy
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from deadduck.plugins.tracee import main as tracee

pytestmark = pytest.mark.lab
SCRIPT = Path(__file__).parents[2] / "tools" / "lab" / "linux_guest.py"
PROGRAM = os.environ.get("DEADDUCK_TRACEE", "")
HARMLESS = """#!/bin/bash
cp /bin/true ./dropped
./dropped
echo hello > note.txt
mv note.txt moved.txt
rm moved.txt
(exec 3<>/dev/tcp/127.0.0.1/9)
getent hosts deadduck-test.example
rm "$0"
"""


def test_it_refuses_to_run_outside_a_guest(tmp_path: Path) -> None:
    sample = tmp_path / "sample"
    sample.write_text(f"#!/bin/sh\ntouch {tmp_path}/ran\n")
    command = [sys.executable, "-I", str(SCRIPT), str(sample), str(tmp_path / "out")]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    assert done.returncode == 2
    assert "this is no sandbox guest" in done.stderr
    assert not (tmp_path / "ran").exists()


@pytest.mark.skipif(not PROGRAM, reason="DEADDUCK_TRACEE does not name Tracee's program")
def test_a_harmless_script_is_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample, recording, marker = (tmp_path / name for name in ("sample.sh", "out", "marker"))
    sample.write_text(HARMLESS)
    marker.touch()
    record: Any = runpy.run_path(str(SCRIPT))["main"]
    record([str(sample), str(recording), "--tracee", PROGRAM, "--seconds", "8"], marker)

    monkeypatch.setattr(tracee, "SAMPLE", recording)
    read = tracee.Recording()
    with recording.open("rb") as file:
        read.read(iter(file.readline, b""))
    told = {(act.kind, act.action, act.target.rpartition("/")[2]) for act in read.acts}
    print(recording.read_text()[:200_000])  # shown only if something below fails
    assert {
        ("process", "start", "dropped"),
        ("file", "write", "dropped"),
        ("file", "move", "moved.txt"),
        ("file", "delete", "moved.txt"),
        ("network", "connect", "127.0.0.1:9"),
        ("network", "look-up", "deadduck-test.example"),
    } <= told
    assert {"Runs a program that it wrote itself", "Deletes its own file"} <= set(read.found)
