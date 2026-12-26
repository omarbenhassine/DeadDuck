import io
import lzma
import struct

import pytest
from deadduck_names import tricks

from deadduck.plugins.archive import pbzx, rpm
from deadduck.plugins.archive.main import entries
from tests.packages import rpm as package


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


def packed(*pieces: bytes) -> io.BytesIO:
    head = b"pbzx" + bytes(8)
    return io.BytesIO(head + b"".join(struct.pack(">QQ", 0, len(item)) + item for item in pieces))


def test_the_pieces_of_an_apple_package() -> None:
    assert list(pbzx.pieces(packed(lzma.compress(b"one"), b"two"))) == [b"one", b"two"]
    assert list(pbzx.pieces(packed())) == []


@pytest.mark.parametrize(
    ("file", "message"),
    [
        (io.BytesIO(b"pbzx" + bytes(12)), "too early"),
        (io.BytesIO(packed(b"piece").getvalue()[:-1]), "too early"),
        (io.BytesIO(b"pbzx" + bytes(16) + b"\xff" * 8), "larger"),
        (packed(lzma.compress(b"one")[:20] + bytes(40)), "[Cc]orrupt"),
        (packed(lzma.compress(bytes(pbzx.LARGEST + 1))), "larger"),
    ],
)
def test_damaged_pieces(file: io.BytesIO, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        list(pbzx.pieces(file))


def test_the_scripts_of_a_linux_package() -> None:
    made = package({1024: ["echo one"], 1065: ["echo two", "echo three"], 1000: ["name"]})
    assert list(rpm.scripts(made)) == [
        ("after-install", b"echo one"),
        ("trigger-1", b"echo two"),
        ("trigger-2", b"echo three"),
    ]


def test_a_damaged_linux_package() -> None:
    made = package({1024: ["echo one"]})
    for size in range(len(made)):
        try:
            list(rpm.scripts(made[:size]))
        except ValueError:
            continue
    with pytest.raises(ValueError, match="missing"):
        list(rpm.scripts(bytes(500)))
