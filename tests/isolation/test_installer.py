"""The installer plugin on tiny, harmless installers. Needs Docker."""

import pytest

from tests.installers import MSI, NSIS, pyinstaller

from .conftest import Workshop

pytestmark = pytest.mark.isolation


@pytest.mark.parametrize(
    ("data", "kind", "names"),
    [
        (MSI, "windows/msi", {"Helper", "a.cab", "Ask.vbs", "commands.cmd"}),
        (NSIS, "windows/exe", {"note.txt", "installer-steps.txt", "commands.cmd"}),
        (
            pyinstaller({"app": "x = 1"}, {"helper": "y = 2"}),
            "linux/elf",
            {"app.pyc", "helper.pyc"},
        ),
    ],
    ids=["msi", "nsis", "pyinstaller"],
)
def test_installers_keep_the_contract(
    workshop: Workshop, data: bytes, kind: str, names: set[str]
) -> None:
    analysis = workshop.check("installer", data, kind)
    assert {child.name for child in analysis.children} == names
