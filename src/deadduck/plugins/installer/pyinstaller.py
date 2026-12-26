"""Takes the Python code out of programs made with PyInstaller."""

import struct
import sys
import zlib
from dataclasses import dataclass

from deadduck_marshal import DamagedError, Reader, version_of

COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
LARGEST = 200 * 1024 * 1024
# Parts that PyInstaller adds to every program.
OWN = ("pyi", "struct", "zipimport")


@dataclass(frozen=True)
class Part:
    name: str
    kind: str
    start: int
    size: int
    full_size: int
    packed: bool


class Bundle:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.cookie = data.rfind(COOKIE)
        length, table, table_length, version = struct.unpack_from(">4I", data, self.cookie + 8)
        # Versions since 2.1 also name the Python library they bring along.
        named = b"python" in data[self.cookie + 24 : self.cookie + 88].lower()
        cookie_length = 88 if named else 24
        self.start = self.cookie + cookie_length - length
        if self.start < 0 or table + table_length > length:
            raise ValueError("its list of parts is damaged")
        self.version = divmod(version, 100) if version >= 100 else divmod(version, 10)
        self.parts = self._read(self.start + table, table_length)

    def _read(self, at: int, length: int) -> list[Part]:
        found, end = [], at + length
        while at + 18 <= end:
            size, start, packed, full, flag, kind = struct.unpack_from(">IIIIBc", self.data, at)
            if size < 18:
                break
            name = self.data[at + 18 : at + size].partition(b"\x00")[0].decode("utf-8", "replace")
            where = self.start + start
            found.append(Part(name, kind.decode("latin-1"), where, packed, full, bool(flag)))
            at += size
        return found

    def content(self, part: Part) -> bytes:
        raw = self.data[part.start : part.start + part.size]
        return zlib.decompressobj().decompress(raw, LARGEST) if part.packed else raw


def modules(archive: bytes) -> tuple[bytes, dict[str, tuple[int, int]]]:
    """The start of a .pyc file, and where each module lies in a packed library."""
    if archive[:4] != b"PYZ\x00":
        raise DamagedError("the packed library is damaged")
    magic, start = archive[4:8], struct.unpack_from(">I", archive, 8)[0]
    version = version_of(magic)
    if version is None:
        raise DamagedError("the packed library is from an unknown Python version")
    listed = Reader(archive, start, version).value()
    if isinstance(listed, dict):
        pairs = list(listed.items())
    else:
        pairs = [(item[0], item[1]) for item in listed if isinstance(item, list) and len(item) == 2]
    found = {}
    for name, about in pairs:
        if isinstance(about, list) and len(about) == 3 and all(type(n) is int for n in about):
            text = name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name)
            found[text] = (about[1], about[2])
    return magic, found


def compiled(magic: bytes, code: bytes) -> bytes:
    """Code as an ordinary .pyc file. PyInstaller leaves the start out."""
    version = version_of(magic) or (3, 12)
    empty = 4 if version[0] == 2 else 12 if version >= (3, 7) else 8
    return code if version_of(code) else magic + bytes(empty) + code


def written_for_this(name: str) -> bool:
    """Whether a module is neither Python's own nor part of a larger, usually public, library."""
    return "." not in name and name not in sys.stdlib_module_names and not name.startswith(OWN)
