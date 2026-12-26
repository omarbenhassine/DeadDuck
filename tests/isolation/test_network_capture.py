"""The network capture plugin on made-up traffic. Needs Docker."""

import pytest

from deadduck.core.model import How, Outcome
from tests.captures import SERVER, http, lookup, pcapng, talk

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_network_capture_keeps_the_contract(workshop: Workshop) -> None:
    program = b"MZ" + bytes(3000)
    asked, told = http("/pic.jpg", program, "image/jpeg")
    data = pcapng([*lookup("bad.example.com", SERVER), *talk(asked, told)])
    assert workshop.run("identify", data, None).type == "capture/pcapng"
    analysis = workshop.check("network_capture", data, "capture/pcapng")
    assert analysis.run.outcome is Outcome.OK
    assert [event.action for event in analysis.run.events] == ["look-up", "connect", "request"]
    [child] = analysis.children
    assert (child.name, child.how) == ("pic.jpg", How.DOWNLOADED)
    assert b"".join(workshop.store.read(child.artefact.sha256)) == program
