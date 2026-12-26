"""The PDF plugin on harmless files that use attackers' tricks. Needs Docker."""

import pytest

from tests.pdfs import LOCKED, pdf

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_pdf_keeps_the_contract(workshop: Workshop) -> None:
    data = pdf(
        "<</OpenAction<</S/JavaScript/JS(go())>>/Names 2 0 R>>",
        "<</EF<</F 3 0 R>>/F(invoice.exe)>>",
        ("/Type/EmbeddedFile", b"MZ harmless"),
        "<</S/URI/URI(http://bad.example.com/a)>>",
    )
    analysis = workshop.check("pdf", data, "document/pdf")
    assert {child.name for child in analysis.children} == {"script-1.js", "invoice.exe"}
    assert "http://bad.example.com/a" in {item.value for item in analysis.run.indicators}


def test_locked_pdf_opens_without_a_password(workshop: Workshop) -> None:
    analysis = workshop.check("pdf", LOCKED[4], "document/pdf")
    [child] = analysis.children
    assert b"".join(workshop.store.read(child.artefact.sha256)) == b"app.alert('locked');"
