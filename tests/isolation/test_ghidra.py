"""Taking harmless programs apart. Needs Docker."""

import pytest

from deadduck.core.model import How, Outcome
from tests.assemblies import PLAIN
from tests.programs import program

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_a_program_becomes_code(workshop: Workshop) -> None:
    analysis = workshop.check("ghidra", program(), "windows/exe")
    [child] = analysis.children
    assert (child.name, child.how) == ("decompiled.c", How.DECOMPILED)
    code = b"".join(workshop.store.read(child.artefact.sha256))
    [[address, place, length, name]] = analysis.run.facts["functions"]
    assert (address, name) == (0x140001000, "entry")
    assert code[place : place + length].startswith(b"// 140001000  entry\n")
    assert b"entry(void)" in code


def test_dotnet_is_left_to_ilspy(workshop: Workshop) -> None:
    analysis = workshop.run("ghidra", PLAIN, "windows/exe")
    assert not analysis.children
    assert analysis.run.outcome is Outcome.INCOMPLETE
    assert "ILSpy" in analysis.run.message
