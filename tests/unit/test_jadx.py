import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from deadduck.plugins.jadx import main as jadx
from tests.bench import Bench

LIMITS = {"seconds": 60, "memory_mb": 100, "output_mb": 9}
type Pretend = Callable[..., None]


@pytest.fixture
def pretend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Pretend:
    """Take the place of jadx: write these classes, and say this."""
    monkeypatch.setattr(jadx, "WORK", tmp_path / "work")
    monkeypatch.setattr(jadx, "request", lambda: {"type": "android/apk", "limits": LIMITS})

    def set_up(classes: dict[str, str], says: str = "", *, slow: bool = False) -> None:
        def run(command: list[str], *, stdout: Any, **_: object) -> None:
            assert Path(command[-1]).read_bytes() == b"app"
            for name, code in classes.items():
                path = Path(command[-2]) / "sources" / f"{name}.java"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(code)
            stdout.write(says.encode())
            if slow:
                raise subprocess.TimeoutExpired(command, 1)

        monkeypatch.setattr(subprocess, "run", run)

    return set_up


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    return Bench(tmp_path, monkeypatch, "jadx")


def test_classes_become_one_file(bench: Bench, pretend: Pretend) -> None:
    pretend({"androidx/A": "class A {}\n", "com/example/B": "class B {\n}\n", "C": "class C {}"})
    report = bench.run(b"app", "android/apk")
    code = report.files["decompiled.java"]
    rows = report.facts["functions"]
    assert [row[4] for row in rows] == ["C", "com.example.B", "androidx.A"]
    assert code[rows[1][2] :][: rows[1][3]] == b"// com.example.B\nclass B {\n}\n\n"
    assert rows[1][:2] == [2, 4]
    assert (report.facts["found"], report.missed) == (3, "")


@pytest.mark.parametrize(
    ("classes", "says", "slow", "missed"),
    [
        ({"A": ""}, "ERROR - finished with errors, count: 7", False, "could not read 7 parts"),
        ({"A": ""}, "java.lang.OutOfMemoryError: heap", False, "ran out of memory"),
        ({"A": ""}, "", True, "ran out of time"),
        ({}, "", False, "found no code"),
    ],
)
def test_what_is_missing_is_said(
    bench: Bench,
    pretend: Pretend,
    classes: dict[str, str],
    says: str,
    slow: bool,
    missed: str,
) -> None:
    pretend(classes, says, slow=slow)
    report = bench.run(b"app", "android/apk")
    assert missed in report.missed
    assert bool(report.files) == bool(classes)


def test_too_much_code_is_cut(
    bench: Bench, pretend: Pretend, monkeypatch: pytest.MonkeyPatch
) -> None:
    pretend({f"C{number}": "x" * 50 for number in range(9)})
    monkeypatch.setattr(jadx, "LONGEST", 200)
    monkeypatch.setattr(jadx, "MAX_TEXT", 40)
    report = bench.run(b"app", "android/apk")
    assert "only a part was kept" in report.missed
    assert len(report.files["decompiled.java"]) <= 200
    assert len(json.dumps(report.facts["functions"])) <= 42
