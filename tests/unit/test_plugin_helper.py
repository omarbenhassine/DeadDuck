"""Running another program from inside a plugin."""

import json
import sys
from pathlib import Path

import pytest
from deadduck_plugin import Result, event, json_from

from deadduck.core.model import Event, EventKind

from .test_results import check


@pytest.mark.parametrize(
    ("code", "found", "said"),
    [
        ("print('[1]')", [1], ""),
        ("print('[1]'); exit(3)", [1], ""),
        ("bytearray(2**30)", None, "Tool ran out of memory"),
        ("import os; os.kill(os.getpid(), 9)", None, "Tool ran out of memory"),
        ("exit('bad header')", None, "Tool could not read the program: bad header"),
        ("exit(3)", None, "Tool could not read the program: exit code 3"),
        ("import time; time.sleep(60)", None, "Tool ran out of time"),
    ],
)
def test_a_tool_that_fails_is_explained(
    code: str, found: object, said: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = {"limits": {"memory_mb": 512, "seconds": 1 if "sleep" in code else 10}}
    monkeypatch.setattr(sys, "argv", ["plugin", json.dumps(limits)])
    monkeypatch.setattr("deadduck_plugin.RESULT", tmp_path / "result.json")
    result = Result()
    assert json_from(result, "Tool", [sys.executable, "-c", code], tmp_path / "out") == found
    result.save()
    assert json.loads((tmp_path / "result.json").read_text())["incomplete"] == said


def test_events_arrive_as_they_were_noted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["plugin", "{}"])
    monkeypatch.setattr("deadduck_plugin.RESULT", tmp_path / "result.json")
    result = Result()
    result.event("process", "start", "a.exe", time=0, process=0, detail={"image": "a.exe"})
    number = result.event("file", "write", "b" * 5000, process=0)
    result.finding("Writes a file", "low", "high", [event(number)])
    result.save()
    checked = check(**json.loads((tmp_path / "result.json").read_text()))
    assert checked.dropped == ()
    assert checked.events[0] == Event(
        0, EventKind.PROCESS, "start", "a.exe", 0, 0, detail={"image": "a.exe"}
    )
    assert checked.events[1].target == "b" * 4000
    assert checked.findings[0].evidence[0].start == 1
