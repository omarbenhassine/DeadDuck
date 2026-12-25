"""FLOSS on a program built here. Needs Docker."""

import pytest

from deadduck.core.model import EvidenceKind, Indicator
from tests.programs import ALIGN_MEMORY, LEAVE, call, program, spelled_out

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


def test_floss_keeps_the_contract(workshop: Workshop) -> None:
    assert HIDDEN not in SAMPLE
    analysis = workshop.check("floss", SAMPLE, "windows/exe")
    assert [item["text"] for item in analysis.run.facts["stack"]] == [HIDDEN.decode()]
    place = f"hidden text built at {START:#x}"
    assert Indicator("url", HIDDEN.decode(), place) in analysis.run.indicators
    [found] = analysis.run.findings
    assert [(e.kind, e.start) for e in found.evidence] == [(EvidenceKind.FUNCTION, START)]
