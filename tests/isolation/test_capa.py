"""capa on programs built here. Needs Docker."""

import pytest

from deadduck.core.model import EvidenceKind, Origin, Outcome
from tests.programs import ALIGN_MEMORY, LEAVE, WRITABLE_CODE, Section, call, program, spelled_out

from .conftest import Workshop

pytestmark = pytest.mark.isolation
HIDDEN = b"http://hidden.example.com/a"
START = 0x140000000 + ALIGN_MEMORY


def code(addresses: dict[str, int]) -> bytes:
    """Builds a text on the stack, prints it for a debugger, and names CreateProcessA."""
    start = spelled_out(HIDDEN)
    first = call(addresses["OutputDebugStringA"], len(start))
    second = call(addresses["CreateProcessA"], len(start) + len(first))
    return start + first + second + LEAVE


SAMPLE = program(imports={"KERNEL32.dll": ["OutputDebugStringA", "CreateProcessA"]}, code=code)


def test_capa_keeps_the_contract(workshop: Workshop) -> None:
    analysis = workshop.check("capa", SAMPLE, "windows/exe")
    [found] = [f for f in analysis.run.findings if f.claim.startswith("Create process on Windows")]
    assert found.origin is Origin.RULE
    [evidence] = found.evidence
    assert evidence.kind is EvidenceKind.FUNCTION
    assert START < evidence.start < START + 512


def test_packed_program_is_marked_incomplete(workshop: Workshop) -> None:
    sample = program(
        [
            Section("UPX0", b"", WRITABLE_CODE),
            Section("UPX1", b"\x90" * 600 + b"\xc3", WRITABLE_CODE),
        ],
        {"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]},
    )
    run = workshop.run("capa", sample, "windows/exe").run
    assert run.outcome is Outcome.INCOMPLETE
    assert "saw only part of the program (packer)" in run.message
