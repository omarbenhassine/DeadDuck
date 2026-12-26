"""The Tracee plugin on a small made-up recording. Needs Docker."""

import pytest

from deadduck.core.model import Outcome
from tests.recordings import SAMPLE, dropper, written

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_tracee_keeps_the_contract(workshop: Workshop) -> None:
    data = written(dropper())
    identified = workshop.run("identify", data, None)
    assert identified.type == "sandbox/tracee"
    assert identified.run.indicators == ()
    analysis = workshop.check("tracee", data, "sandbox/tracee")
    assert analysis.run.outcome is Outcome.OK
    assert analysis.run.facts["report_on"] == SAMPLE
    assert len(analysis.run.events) == 9
    assert len(analysis.run.findings) == 3
