"""The .NET plugins on two harmless programs. Needs Docker."""

import pytest

from deadduck.core.model import Outcome
from tests.assemblies import PLAIN, TRICKS
from tests.programs import program

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_dotnet_keeps_the_contract(workshop: Workshop) -> None:
    analysis = workshop.check("dotnet", TRICKS, "windows/exe")
    assert {child.name for child in analysis.children} == {"settings.bin", "decoded-2.exe"}


def test_source_code_comes_back(workshop: Workshop) -> None:
    analysis = workshop.check("ilspy", PLAIN, "windows/exe")
    [child] = analysis.children
    source = b"".join(workshop.store.read(child.artefact.sha256)).decode()
    assert 'Process.Start("notepad.exe");' in source
    assert "return x / 2.5;" in source


def test_ilspy_leaves_other_programs_alone(workshop: Workshop) -> None:
    analysis = workshop.run("ilspy", program(), "windows/exe")
    assert not analysis.children
    assert analysis.run.outcome is Outcome.OK
