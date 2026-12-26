from pathlib import Path

import pytest

from deadduck.plugins.dotnet.code import NotCodeError, uses
from deadduck.plugins.dotnet.main import decoded
from tests.assemblies import PLAIN, TRICKS
from tests.bench import Bench
from tests.findings import same
from tests.programs import program

EXE = "windows/exe"


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    return Bench(tmp_path, monkeypatch, "dotnet")


def test_instructions_are_followed() -> None:
    switch = b"\x45\x02\x00\x00\x00" + bytes(8)
    text, call = b"\x72\x05\x00\x00\x70", b"\x28\x01\x00\x00\x0a"
    code = switch + b"\x1f\x72" + text + b"\xfe\x06\x02\x00\x00\x06" + call + b"\x2a"
    data = b"\x00" + bytes([len(code) << 2 | 2]) + code
    assert list(uses(data, 1)) == [(17, 0x70000005), (22, 0x06000002), (28, 0x0A000001)]
    for damaged in (data[:-1], b"\x00\x06\xff", b"\x00\x04"):
        with pytest.raises(NotCodeError):
            list(uses(damaged, 1))


def test_an_ordinary_program(bench: Bench) -> None:
    report = bench.run(PLAIN, EXE)
    same(report.findings, {"Starts another program": "low"})
    assert not report.missed
    assert report.facts["name"] == "plain"
    [finding] = report.raw["findings"]
    assert PLAIN[finding["evidence"][0]["start"]] == 0x28, "the place of the call"


def test_tricks(bench: Bench) -> None:
    report = bench.run(TRICKS, EXE)
    same(
        report.findings,
        {
            "Downloads or unpacks a program and runs it from memory": "high",
            "Downloads something": "low",
            "put code into another program": "high",
            "browsers keep passwords": "high",
            "start by themselves": "medium",
            "with ConfuserEx": "medium",
            "Carries encrypted data": "medium",
            "Hides a program as text": "high",
        },
    )
    assert report.files["decoded-2.exe"] == program()
    assert "http://bad.example.com/a.bin" in report.indicators
    assert report.facts["windows_functions"] == ["CreateRemoteThread", "WriteProcessMemory"]


def test_encrypted_code_is_said(bench: Bench) -> None:
    half = bytes.fromhex("0223000000000000 04405b2a")  # x / 2.5
    data = PLAIN.replace(half, b"\xff" * len(half))
    assert "the code of 1 of 4 methods is not readable" in bench.run(data, EXE).missed


def test_other_programs_are_left_alone(bench: Bench) -> None:
    report = bench.run(program(), EXE)
    assert not report.findings
    assert not report.missed


def test_long_texts() -> None:
    made = program()
    assert decoded(made.hex()) == decoded(made.hex()[::-1]) == made
    assert decoded("plain words " * 40) is None


def test_damaged_programs_are_answered(bench: Bench) -> None:
    bench.damage([(PLAIN, EXE), (TRICKS, EXE)], times=50)
