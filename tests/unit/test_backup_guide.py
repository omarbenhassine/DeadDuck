"""Follows docs/backup.md to the letter, from one home folder to another."""

import io
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from deadduck.core.model import (
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    Job,
    Outcome,
    Run,
    Severity,
    now,
)
from deadduck.core.workspace import Workspace

PAGE = Path(__file__).parents[2] / "docs" / "backup.md"
SECRET = b"what the finding points at"


def commands(heading: str) -> str:
    [part] = re.findall(rf"^## {heading}$(.*?)^## ", PAGE.read_text("utf-8"), re.S | re.M)
    return "\n".join(re.findall(r"```sh\n(.*?)```", part, re.S))


def follow(heading: str, home: Path) -> str:
    """Run the commands under a heading, as somebody whose home folder this is."""
    tools = home / "bin"
    tools.mkdir()
    program = tools / "deadduck"
    program.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m deadduck.cli.main "$@"\n')
    program.chmod(0o755)
    hidden = ("DEADDUCK_HOME", "XDG_DATA_HOME")
    settings = {name: value for name, value in os.environ.items() if name not in hidden}
    settings |= {"HOME": str(home), "PATH": f"{tools}:{os.environ['PATH']}"}
    done = subprocess.run(
        ["sh", "-c", f"set -e\n{commands(heading)}"],
        capture_output=True,
        text=True,
        env=settings,
        check=False,
    )
    # 30 says that not everything in the case was checked, and stops the commands there.
    assert done.returncode == 0, done.stderr
    return done.stdout


def fill(folder: Path) -> None:
    folder.parent.mkdir(parents=True)
    with Workspace(folder, []) as workspace:
        case = workspace.open_case([("letter.txt", io.BytesIO(b"x" * 100 + SECRET))])
        [appearance] = workspace.db.appearances(case.id)
        sha256 = appearance.artefact
        place = Evidence(sha256, EvidenceKind.OFFSET, 100, len(SECRET))
        finding = Finding("Stands out", Severity.HIGH, Confidence.HIGH, (place,))
        workspace.db.add_jobs([Job(case.id, sha256, "test", "1", "{}")])
        job = workspace.db.next_job(case.id, ["test"])
        assert job is not None
        run = Run(sha256, "test", "1", "{}", Outcome.OK, 0.0, started=now(), findings=(finding,))
        workspace.db.finish_job(job, run, "text/plain", [])


@pytest.mark.sqlite
@pytest.mark.parametrize("used_before", [False, True])
def test_a_case_and_its_evidence_open_on_another_computer(
    tmp_path: Path, used_before: bool
) -> None:
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    fill(old / ".local/share/deadduck")
    if used_before:
        fill(new / ".local/share/deadduck")
    follow("Make a backup", old)
    backup = old / "deadduck-backup.tar"
    assert backup.stat().st_mode & 0o077 == 0
    backup.rename(new / backup.name)
    old.rename(tmp_path / "out of reach")

    shown = follow("Restore it", new)
    assert "letter.txt" in shown
    assert "Stands out" in shown
    assert SECRET[:16].decode() in shown
    assert (new / ".local/share/deadduck-before").exists() is used_before
