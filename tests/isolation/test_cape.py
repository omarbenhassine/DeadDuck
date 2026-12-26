"""The CAPE plugin on a small made-up report. Needs Docker."""

import json

import pytest

from deadduck.core.model import Outcome
from tests.sandbox import SAMPLE, report, written

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_cape_keeps_the_contract(workshop: Workshop) -> None:
    data = written(report())
    identified = workshop.run("identify", data, None)
    assert identified.type == "sandbox/cape"
    assert identified.run.indicators == ()
    analysis = workshop.check("cape", data, "sandbox/cape")
    assert analysis.run.outcome is Outcome.OK
    assert analysis.run.facts["report_on"] == SAMPLE
    assert len(analysis.run.events) == 13
    assert [len(finding.evidence) for finding in analysis.run.findings] == [2, 1]


def test_a_large_report_fits(workshop: Workshop) -> None:
    made = report()
    reads = made["behavior"]["processes"][1]["calls"][:1] * 250_000
    made["behavior"]["processes"][1]["calls"] += reads
    data = json.dumps(made).encode()
    assert len(data) > 40_000_000
    analysis = workshop.run("cape", data, "sandbox/cape")
    assert analysis.run.outcome is Outcome.OK
    assert len(analysis.run.events) == 13
