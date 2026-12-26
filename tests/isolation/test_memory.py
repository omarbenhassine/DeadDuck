"""The memory plugin on made-up results of Volatility. Needs Docker."""

import pytest

from deadduck.core.model import Outcome
from tests.captures_of_memory import infected

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_memory_keeps_the_contract(workshop: Workshop) -> None:
    assert workshop.run("identify", infected(), None).type == "memory/volatility"
    analysis = workshop.check("memory", infected(), "memory/volatility")
    assert analysis.run.outcome is Outcome.OK
    assert len(analysis.run.findings) == 2
    assert [child.name for child in analysis.children] == ["commands.cmd"]
