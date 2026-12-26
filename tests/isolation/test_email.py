"""The email plugin on harmless messages. Needs Docker."""

import pytest

from tests import messages

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_message_keeps_the_contract(workshop: Workshop) -> None:
    data = messages.eml("Password: Ab12", html="<b>hi</b>", files={"a.zip": b"PK\x03\x04"})
    analysis = workshop.check("email", data, "email/eml")
    assert [child.name for child in analysis.children] == ["a.zip", "body-1.html", "body.txt"]
    assert analysis.run.facts["passwords"] == ["Ab12"]


def test_outlook_message_keeps_the_contract(workshop: Workshop) -> None:
    data = messages.msg("Plan", "hello", {"a.pdf": b"%PDF" * 2000})
    analysis = workshop.check("email", data, "email/msg")
    assert [child.name for child in analysis.children] == ["a.pdf", "body.txt"]
