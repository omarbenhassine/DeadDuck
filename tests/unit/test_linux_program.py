import random
from pathlib import Path

import pytest

from tests.bench import Bench
from tests.findings import same
from tests.linux_programs import REPLACES_READDIR, program

ELF = "linux/elf"
NOISE = random.Random(7).randbytes(8000)  # noqa: S311 - repeatable, not secret


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    return Bench(tmp_path, monkeypatch, "linux_program")


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (program(b"hello, world\x00"), {}),
        (REPLACES_READDIR, {"Takes the place of functions that list files": "high"}),
        (
            program(b"/bin/busybox MIRAI\x00root\x00xc3511\x00"),
            {"passwords that worms try": "high"},
        ),
        (program(b"stratum+tcp://pool.example.com:3333\x00"), {"cryptocurrency": "high"}),
        (program(b"/etc/ld.so.preload\x00"), {"makes every program load": "medium"}),
        (program(b"see /etc/ld.so.preload in the manual\x00"), {}),
        (
            program(b"All your files have been encrypted!\x00Send bitcoin to\x00"),
            {"Asks for money": "high"},
        ),
        (program(NOISE), {"packed or encrypted": "medium"}),
        (program(b"UPX!" + NOISE), {"Packed with UPX": "medium"}),
        (program(writable=True), {"both changed and run": "low"}),
        (program(extra=program() * 2), {"extra data after the program": "medium"}),
    ],
)
def test_what_is_found(bench: Bench, data: bytes, expected: dict[str, str]) -> None:
    report = bench.run(data, ELF)
    same(report.findings, expected)
    assert not report.missed


def test_facts(bench: Bench) -> None:
    facts = bench.run(REPLACES_READDIR, ELF).facts
    assert facts["machine"] == "X86_64"
    assert facts["exports"] == ["readdir"]
    assert facts["imports"] == ["dlsym"]
    report = bench.run(program(b"http://bad.example.com/a\x00"), ELF)
    assert report.indicators == {"http://bad.example.com/a"}
    assert report.facts["self_contained"] is True


def test_damaged_programs_are_answered(bench: Bench) -> None:
    bench.damage([(REPLACES_READDIR, ELF), (program(b"text " * 9), ELF)])
    assert "damaged" in bench.run(b"\x7fELF" + bytes(9), ELF).missed
