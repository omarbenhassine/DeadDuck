"""Linux programs and scripts in the container. Needs Docker."""

import importlib.util
import marshal

import pytest

from deadduck.core.model import Outcome
from tests.linux_programs import REPLACES_READDIR, program

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_linux_program_keeps_the_contract(workshop: Workshop) -> None:
    analysis = workshop.check("linux_program", REPLACES_READDIR, "linux/elf")
    [finding] = analysis.run.findings
    assert "list files" in finding.claim


def test_capa_reads_linux_programs(workshop: Workshop) -> None:
    analysis = workshop.run("capa", program(b"hello\x00"), "linux/elf")
    assert analysis.run.outcome in (Outcome.OK, Outcome.INCOMPLETE), analysis.run.message
    assert "could not read" not in analysis.run.message


def test_compiled_python_keeps_the_contract(workshop: Workshop) -> None:
    code = marshal.dumps(compile("import os\nos.system('ls')\n", "a.py", "exec"))
    data = importlib.util.MAGIC_NUMBER + bytes(12) + code
    analysis = workshop.check("script", data, "script/python-bytecode")
    assert [child.name for child in analysis.children] == ["names-and-texts.txt"]
