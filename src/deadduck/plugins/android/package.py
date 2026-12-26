"""Reads the ZIP of an Android app, also one that is broken on purpose.

Android is more forgiving than most ZIP programs, and malware uses that: a phone installs the app,
while the tools of analysts give up. So this reader does what Android does, and says what was odd.
"""

import struct
import zlib
from dataclasses import dataclass

END = b"PK\x05\x06"
CENTRAL = b"PK\x01\x02"
LOCAL = b"PK\x03\x04"
MAX_FILES = 100_000
STORED, PACKED = 0, 8


@dataclass(frozen=True)
class File:
    name: str
    start: int  # of its contents
    packed: int  # bytes in the package
    size: int
    method: int
    odd: str  # what is wrong with it on purpose

    @property
    def place(self) -> tuple[int, int]:
        return self.start, max(self.packed, 1)


class Package:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.files: list[File] = []
        self.directory = 0  # where the list of files starts
        self.damaged = False
        end = data.rfind(END)
        if end < 0 or end + 22 > len(data):
            self.damaged = True
            return
        count, size, start = struct.unpack_from("<HII", data, end + 10)
        if data[start : start + 4] != CENTRAL:
            start = end - size
        self.directory = max(start, 0)
        self._list(self.directory, count)

    def _list(self, at: int, count: int) -> None:
        data = self.data
        while data[at : at + 4] == CENTRAL and len(self.files) < MAX_FILES:
            if at + 46 > len(data):
                break
            flags, method = struct.unpack_from("<HH", data, at + 8)
            packed, size, name, extra, comment = struct.unpack_from("<IIHHH", data, at + 20)
            local = struct.unpack_from("<I", data, at + 42)[0]
            text = data[at + 46 : at + 46 + name].decode("utf-8", "replace")
            at += 46 + name + extra + comment
            found = self._file(text, flags, method, packed, size, local)
            if found:
                self.files.append(found)
            else:
                self.damaged = True
        if len(self.files) < min(count, MAX_FILES):
            self.damaged = True

    def _file(
        self, name: str, flags: int, method: int, packed: int, size: int, local: int
    ) -> File | None:
        if self.data[local : local + 4] != LOCAL or local + 30 > len(self.data):
            return None
        _, own_flags, own_method = struct.unpack_from("<HHH", self.data, local + 4)
        own_name, extra = struct.unpack_from("<HH", self.data, local + 26)
        start = local + 30 + own_name + extra
        odd = ""
        if method not in (STORED, PACKED) or own_method not in (STORED, PACKED):
            odd = "claims a kind of compression that does not exist"
        elif method != own_method:
            odd = "is described in two different ways"
        elif (flags | own_flags) & 1:
            odd = "claims to have a password, which apps cannot have"
        elif method == STORED and packed != size:
            odd = "gives a wrong size"
        if method != PACKED:  # Android takes everything else as not compressed.
            packed = size
        packed = max(0, min(packed, len(self.data) - start))
        return File(name, start, packed, size, method, odd)

    def read(self, file: File, limit: int) -> bytes:
        raw = self.data[file.start : file.start + file.packed]
        if file.method != PACKED:
            return raw[:limit]
        reader = zlib.decompressobj(-15)
        try:
            return reader.decompress(raw, limit)
        except zlib.error:
            return b""

    def begin(self, file: File, length: int = 64) -> bytes:
        """The first bytes of a file, without reading the rest."""
        raw = self.data[file.start : file.start + min(file.packed, 4096)]
        if file.method != PACKED:
            return raw[:length]
        try:
            return zlib.decompressobj(-15).decompress(raw, length)
        except zlib.error:
            return b""
