import pytest

from deadduck.plugins.archive.main import entries
from deadduck.plugins.archive.names import tricks


@pytest.mark.parametrize(
    ("name", "severities"),
    [
        ("invoice.pdf.exe", ["high"]),
        ("invoice.pdf  .exe", ["high"]),
        ("photo.jpg_.scr", ["high"]),
        ("cod\u202efdp.exe", ["high"]),
        ("letter          .exe", ["high"]),
        ("../../start.bat", ["medium"]),
        ("C:\\Windows\\x.dll", ["medium"]),
        ("/etc/passwd", ["medium"]),
        ("setup.exe", []),
        ("notes..txt", []),
        ("report.final.pdf", []),
        ("jquery.min.js", []),
        ("archive.tar.gz", []),
    ],
)
def test_names(name: str, severities: list[str]) -> None:
    assert [severity for _, severity, _ in tricks(name)] == severities


def test_listing_leaves_folders_out() -> None:
    listing = (
        "Path = /in/sample\nType = zip\n\n----------\n"
        "Path = docs\nFolder = +\nSize = 0\n\n"
        "Path = old\nSize = 0\nAttributes = D drwxr-xr-x\n\n"
        "Path = docs/a = b.txt\nFolder = -\nSize = 12\nEncrypted = +\nAttributes = A\n\n"
    )
    [entry] = entries(listing)
    assert (entry["Path"], entry["Size"], entry["Encrypted"]) == ("docs/a = b.txt", "12", "+")
