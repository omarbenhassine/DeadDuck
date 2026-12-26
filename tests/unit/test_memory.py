"""Reading results of Volatility."""

import json
from pathlib import Path
from typing import Any

import pytest

from deadduck.plugins.identify.filetype import decide
from deadduck.plugins.memory import main as memory
from tests.captures_of_memory import infected, process, results, windows


@pytest.fixture
def read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    def read(data: bytes) -> dict[str, Any]:
        sample = tmp_path / "sample"
        sample.write_bytes(data)
        monkeypatch.setattr(memory, "SAMPLE", sample)
        monkeypatch.setattr("deadduck_plugin.RESULT", tmp_path / "result.json")
        monkeypatch.setattr("deadduck_plugin.FILES", tmp_path / "files")
        memory.main()
        result: dict[str, Any] = json.loads((tmp_path / "result.json").read_text())
        return result

    return read


def claims(result: dict[str, Any]) -> list[tuple[str, str]]:
    return [(item["severity"], item["claim"]) for item in result["findings"]]


def test_an_ordinary_windows_has_no_findings(read: Any) -> None:
    result = read(results(pstree=windows()))
    assert (result["findings"], result["incomplete"], result["files"]) == ([], "", [])
    assert [(e["target"], e.get("parent"), e["time"]) for e in result["events"]] == [
        ("C:\\Windows\\System32\\wininit.exe", None, 0),
        ("C:\\Windows\\System32\\services.exe", 1, 10_000),
        ("C:\\Windows\\System32\\svchost.exe -k netsvcs", 2, 20_000),
        ("C:\\Windows\\System32\\lsass.exe", 1, 11_000),
    ]


def test_an_infected_computer(read: Any, tmp_path: Path) -> None:
    data = infected()
    result = read(data)
    assert claims(result) == [
        ("medium", "WINWORD.EXE started powershell.exe"),
        ("high", "A program is hidden in the memory of powershell.exe (50)"),
    ]
    [evidence] = result["findings"][1]["evidence"]
    line = data[evidence["start"] : evidence["start"] + evidence["length"]]
    assert json.loads(line)["Hexdump"] == "4d 5a 90 00"
    assert [(e["target"], e["process"]) for e in result["events"] if e["kind"] == "network"] == [
        ("8.8.4.4:443", 6)
    ]
    assert [item["value"] for item in result["indicators"]] == ["8.8.4.4"]
    assert [file["name"] for file in result["files"]] == ["commands.cmd"]
    assert "-enc SQBFAFgA" in (tmp_path / "files" / result["files"][0]["path"]).read_text()


ROW = {"PID": 7, "Process": "a.exe", "Name": "a.exe"}


@pytest.mark.parametrize(
    ("parts", "found"),
    [
        (
            {"pstree": windows(process(40, "explorer.exe", process(41, "svchost.exe")))},
            [("medium", "svchost.exe was started by explorer.exe, not by Windows")],
        ),
        (
            {"pstree": windows(process(40, "lsass.exe", Path="C:\\Users\\a\\lsass.exe"))},
            [("high", "lsass.exe is named like a part of Windows, but runs from elsewhere")],
        ),
        (
            {"malware_malfind": [{**ROW, "Hexdump": "00 00"}] * 9},
            [
                (
                    "low",
                    "Memory that can be both changed and run, as browsers also have it: a.exe (7)",
                )
            ],
        ),
        (
            {"malware_hollowprocesses": [ROW]},
            [("high", "Another program took the place of a.exe (7)")],
        ),
        (
            {"malware_processghosting": [ROW]},
            [("high", "a.exe (7) runs from a file that was deleted before it started")],
        ),
        (
            {"malware_psxview": [{**ROW, "pslist": False, "thrdscan": True, "Exit Time": ""}]},
            [("medium", "a.exe (7) runs, but is missing from the list that Windows keeps")],
        ),
        (
            {
                "malware_psxview": [
                    {**ROW, "pslist": False, "thrdscan": True, "Exit Time": "2026-12-26"},
                    {**ROW, "pslist": False, "thrdscan": False, "Exit Time": ""},
                    {**ROW, "pslist": True, "thrdscan": True, "csrss": False, "Exit Time": ""},
                ]
            },
            [],
        ),
    ],
)
def test_what_stands_out(read: Any, parts: dict[str, Any], found: list[tuple[str, str]]) -> None:
    assert claims(read(results(**parts))) == found


def test_what_volatility_did_not_finish_is_a_gap(read: Any) -> None:
    data = results(pstree=windows()).replace(b'{"finished": "netscan"}', b"")
    assert read(data)["incomplete"] == ("Volatility gave no complete list of network connections")


def test_odd_rows_break_nothing(read: Any) -> None:
    deep: dict[str, Any] = process(1, "a.exe")
    for number in range(300):
        deep = process(number, "a.exe", deep)
    odd = {"PID": [], "ImageFileName": 5, "CreateTime": "soon", "__children": [5, None, {}]}
    data = results(pstree=[deep, odd], netscan=[{"ForeignAddr": {}, "ForeignPort": 1}])
    result = read(data + b"\xff\n[]\n")
    assert "2 lines could not be read" in result["incomplete"]
    assert len(result["events"]) == 303


def test_types() -> None:
    data = infected()
    assert decide(data[:4096], data, "json", "code", 0.9) == "memory/volatility"
    dump = b"PAGEDU64" + bytes(5000)
    assert decide(dump[:4096], dump, "unknown", "unknown", 0.1) == "memory/windows-crash-dump"
