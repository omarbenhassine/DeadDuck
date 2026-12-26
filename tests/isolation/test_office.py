"""The document plugin on harmless documents. Needs Docker."""

import pytest

from tests.documents import macros, rtf, word
from tests.ole import ole

from .conftest import Workshop

pytestmark = pytest.mark.isolation

MACRO = 'Sub AutoOpen()\r\nShell "calc"\r\nEnd Sub\r\n'


@pytest.mark.parametrize(
    ("kind", "data"),
    [
        ("document/docx", word(word__vbaProject_bin=ole(macros({"Module1": MACRO})))),
        ("document/doc", ole({"WordDocument": bytes(5000), "Macros": macros({"Module1": MACRO})})),
    ],
)
def test_documents_keep_the_contract(workshop: Workshop, kind: str, data: bytes) -> None:
    analysis = workshop.check("office", data, kind)
    [child] = analysis.children
    assert child.name == "Module1.vba"
    assert b"".join(workshop.store.read(child.artefact.sha256)).decode().split() == MACRO.split()


def test_text_formats_keep_the_contract(workshop: Workshop) -> None:
    analysis = workshop.check("office", rtf("{\\*\\template http://a.test/x}"), "document/rtf")
    assert len(analysis.run.findings) == 1
