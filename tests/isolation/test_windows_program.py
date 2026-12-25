"""The Windows program plugin, on programs built here. Needs Docker."""

import io
import random
import zipfile

import pytest

from deadduck.core.analyse import Analysis
from deadduck.core.model import Finding, Outcome
from tests.programs import CODE, WRITABLE_CODE, Section, program

from .conftest import Workshop

pytestmark = pytest.mark.isolation
NOISE = random.Random(3).randbytes(8192)  # noqa: S311 - looks encrypted, holds nothing
PLAIN = {"KERNEL32.dll": ["ExitProcess", "GetTickCount"], "USER32.dll": ["MessageBoxW"]}


def finding(analysis: Analysis, words: str) -> Finding:
    [found] = [f for f in analysis.run.findings if words in f.claim]
    return found


def shown(sample: bytes, found: Finding) -> list[bytes]:
    return [sample[e.start :][: e.length or 0] for e in found.evidence]


def test_plugin_keeps_the_contract(workshop: Workshop) -> None:
    analysis = workshop.check("windows_program", program(imports=PLAIN), "windows/exe")
    facts = analysis.run.facts
    assert analysis.run.findings == ()
    assert facts["imports"] == PLAIN
    assert (facts["machine"], facts["dotnet"]) == ("AMD64", False)
    assert [section["name"] for section in facts["sections"]] == [".text", ".idata"]
    assert facts["signature"] == {"present": False}


def test_packed_program(workshop: Workshop) -> None:
    sample = program(
        [Section("UPX0", b"", WRITABLE_CODE), Section("UPX1", NOISE, WRITABLE_CODE)],
        {"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]},
        entry=0x3000,
    )
    analysis = workshop.run("windows_program", sample, "windows/exe")
    assert analysis.run.facts["packed"] is True
    assert shown(sample, finding(analysis, "is packed or encrypted")) == [NOISE]
    assert [text[:4] for text in shown(sample, finding(analysis, "Packed with UPX"))] == [
        b"UPX0",
        b"UPX1",
    ]
    assert shown(sample, finding(analysis, "Names only 3")) == [b"GetProcAddress", b"LoadLibraryA"]


def test_injection_functions(workshop: Workshop) -> None:
    names = ["OpenProcess", "WriteProcessMemory", "CreateRemoteThread"]
    sample = program(imports={"KERNEL32.dll": names})
    found = finding(workshop.run("windows_program", sample, "windows/exe"), "into another program")
    assert found.attack == ("T1055",)
    assert shown(sample, found) == [b"WriteProcessMemory", b"CreateRemoteThread"]


def test_hidden_files_are_taken_out(workshop: Workshop) -> None:
    inner = program(imports=PLAIN)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as file:
        file.writestr("a.txt", "x" * 200)
    sample = program(imports=PLAIN, resource=inner, overlay=archive.getvalue())
    analysis = workshop.run("windows_program", sample, "windows/exe")
    assert analysis.run.outcome is Outcome.OK, analysis.run.message
    assert {
        child.name: b"".join(workshop.store.read(child.artefact.sha256))
        for child in analysis.children
    } == {"resource-10-1-1033.exe": inner, "overlay.zip": archive.getvalue()}
    assert shown(sample, finding(analysis, "another Windows program")) == [inner]
    assert shown(sample, finding(analysis, "extra data")) == [archive.getvalue()]


def test_odd_structure(workshop: Workshop) -> None:
    sample = program([Section("odd", b"\x90" * 2048, WRITABLE_CODE)], PLAIN, entry=0x9000000)
    analysis = workshop.run("windows_program", sample, "windows/exe")
    assert finding(analysis, "changed and run").evidence
    assert finding(analysis, "outside its normal code").evidence


def test_ordinary_dotnet_and_dense_data_are_not_accused(workshop: Workshop) -> None:
    loader = {"mscoree.dll": ["_CorExeMain"]}
    sample = program(
        [Section(".data", NOISE), Section("code2", b"\x90" * 64, CODE)], loader, dotnet=True
    )
    analysis = workshop.run("windows_program", sample, "windows/exe")
    assert analysis.run.findings == ()
    assert analysis.run.facts["dotnet"] is True
