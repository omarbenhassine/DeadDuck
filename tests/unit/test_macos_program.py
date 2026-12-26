import struct
from pathlib import Path

import pytest
from deadduck_der import certificates, subject

from deadduck.plugins.macos_program import signing as reader
from tests.bench import Bench, Report
from tests.der import signature
from tests.macos import for_two, program, signing

KIND = "macos/macho"
ID = "Developer ID Application: Example (ABC123)"
CHROME = b"Library/Application Support/Google/Chrome\x00Login Data\x00Cookies\x00"


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    return Bench(tmp_path, monkeypatch, "macos_program")


def read(bench: Bench, data: bytes) -> Report:
    return bench.run(data, KIND)


def test_an_ordinary_program(bench: Bench) -> None:
    sign = signing("Example CA", ID, team="ABC123", rights={"com.example.right": True})
    report = read(bench, program(b"see https://good.example.com/help\x00", signed=sign))
    assert (report.findings, report.missed) == ({}, "")
    assert report.indicators == {"https://good.example.com/help"}
    [facts] = report.facts["programs"]
    assert (facts["processor"], facts["type"], facts["oldest_system"]) == (
        "ARM64",
        "EXECUTE",
        "11.0.0",
    )
    assert facts["loads"] == ["/usr/lib/libSystem.B.dylib"]
    assert facts["imports"] == ["_exit"]
    assert facts["signed_by"] == {
        "name": "com.example.tool",
        "team": "ABC123",
        "certificates": ["CN=Example CA", f"CN={ID}"],
        "rights": ["com.example.right"],
    }


@pytest.mark.parametrize(
    ("data", "claim", "severity"),
    [
        (program(), "Has a signature that names nobody", "low"),
        (program(signed=b""), "Is not signed", "low"),
        (
            program(
                signed=signing(
                    ID, rights={"com.apple.security.cs.disable-library-validation": True}
                )
            ),
            "Switches off a protection: it loads libraries of anybody",
            "low",
        ),
        (
            program(library="/Users/Shared/x.dylib"),
            "Loads a library from a folder open to everyone: /Users/Shared/x.dylib",
            "medium",
        ),
        (
            program(writable=True),
            "Part of it can be both changed and run, as self-changing code needs",
            "low",
        ),
        (program(b"UPX!"), "Packed with UPX", "medium"),
        (
            program(uses=["_task_for_pid", "_mach_vm_write"]),
            "Can put code into another program",
            "medium",
        ),
        (
            program(b'display dialog "Your password" default answer "" with hidden answer\x00'),
            "Shows a window that asks for the user's password",
            "high",
        ),
        (
            program(b"dscl . authonly %s\x00"),
            "Checks whether a password is right, as password thieves do",
            "high",
        ),
        (
            program(CHROME),
            "Names files where browsers and wallets keep passwords and money",
            "high",
        ),
        (
            program(b"xattr -c /tmp/a\x00"),
            "Removes the mark that makes macOS check a downloaded file",
            "medium",
        ),
        (program(b"spctl --master-disable\x00"), "Turns off the protection of macOS", "high"),
        (
            program(b"stratum+tcp://pool.example:3333\x00"),
            "Uses this computer to make cryptocurrency",
            "high",
        ),
        (
            program(b"https://api.telegram.org/bot%s/send\x00"),
            "Sends data to a Telegram bot, as programs that steal do",
            "medium",
        ),
    ],
)
def test_what_stands_out(bench: Bench, data: bytes, claim: str, severity: str) -> None:
    assert read(bench, data).findings.get(claim) == severity


@pytest.mark.parametrize(
    "data",
    [
        program(uses=["_task_for_pid"]),
        program(b"Library/Application Support/Google/Chrome\x00"),
        program(b"your password\x00display dialog\x00"),
        program(b"com.apple.quarantine\x00"),
    ],
)
def test_one_half_of_a_sign_is_none(bench: Bench, data: bytes) -> None:
    assert set(read(bench, data).findings) == {"Has a signature that names nobody"}


def test_a_program_for_two_processors(bench: Bench) -> None:
    hidden = program(uses=["_task_for_pid", "_mach_vm_write"], signed=b"")
    data = for_two(program(), hidden)
    report = read(bench, data)
    assert len(report.facts["programs"]) == 2
    assert report.findings["Can put code into another program"] == "medium"
    [found] = [item for item in report.raw["findings"] if item["claim"] == "Is not signed"]
    assert found["evidence"][0]["start"] == data.rindex(b"\xcf\xfa\xed\xfe")


def test_packed_code(bench: Bench) -> None:
    noise = b"".join(struct.pack(">Q", pow(3, n, 2**61 - 1) * 7) for n in range(9000))
    claims = read(bench, program(noise)).findings
    assert any(claim.startswith("Its code is packed or encrypted") for claim in claims)


def test_certificates_in_both_forms() -> None:
    for apple in (False, True):
        held = certificates(signature("One", "Two", apple=apple))
        assert [subject(item) for item in held] == ["CN=One", "CN=Two"]
    assert certificates(b"") == []


def test_damaged_signatures_are_survived() -> None:
    good = signing(ID, team="A", rights={"a": True})
    assert reader.read(b"no signature") is None
    for size in range(0, len(good), 7):
        reader.read(good[:size])
    for at in range(0, len(good), 5):
        reader.read(good[:at] + b"\xff\xff" + good[at + 2 :])


def test_damaged_programs_get_an_answer(bench: Bench) -> None:
    assert "headers are damaged" in read(bench, b"\xcf\xfa\xed\xfe").missed
    good = program(CHROME, signed=signing(ID, rights={"a": True}))
    bench.damage([(good, KIND), (for_two(good, program()), KIND)], times=30)
