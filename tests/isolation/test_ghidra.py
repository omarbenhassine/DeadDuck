"""Taking harmless programs apart. Needs Docker."""

import pytest

from deadduck.core.model import How, Outcome
from tests.assemblies import PLAIN
from tests.linux_programs import program as linux_program
from tests.programs import program as windows_program

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_a_program_becomes_code(workshop: Workshop) -> None:
    analysis = workshop.check("ghidra", windows_program(), "windows/exe")
    [child] = analysis.children
    assert (child.name, child.how) == ("decompiled.c", How.DECOMPILED)
    code = b"".join(workshop.store.read(child.artefact.sha256))
    [[address, size, place, length, name]] = analysis.run.facts["functions"]
    assert (address, name) == (0x140001000, "entry")
    assert size > 0
    assert code[place : place + length].startswith(b"// 140001000  entry\n")
    assert b"entry(void)" in code


@pytest.mark.parametrize(
    ("sample", "kind"),
    [(windows_program(), "windows/exe"), (linux_program(), "linux/elf")],
)
def test_capa_and_ghidra_agree_on_where_a_program_begins(
    workshop: Workshop, sample: bytes, kind: str
) -> None:
    capa, ghidra = (workshop.run(name, sample, kind).run for name in ("capa", "ghidra"))
    assert capa.facts["base"] == ghidra.facts["base"]


def test_dotnet_is_left_to_ilspy(workshop: Workshop) -> None:
    analysis = workshop.run("ghidra", PLAIN, "windows/exe")
    assert not analysis.children
    assert analysis.run.outcome is Outcome.INCOMPLETE
    assert "ILSpy" in analysis.run.message
