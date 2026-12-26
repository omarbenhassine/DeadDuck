"""Reads the names and texts in a DEX file, the compiled code of an Android app."""

import re
import struct
from collections.abc import Iterator

HALVES = re.compile(rb"(?:\xed[\xa0-\xbf][\x80-\xbf])+")
LARGEST = 2_000_000  # entries of one kind; the format allows few files with more


class Dex:
    def __init__(self, data: bytes) -> None:
        """Raises ValueError if this is no DEX file, or one that no phone could run."""
        self.data = data
        if data[:4] != b"dex\n" or len(data) < 112:
            raise ValueError("this is not a DEX file")
        tables = struct.unpack_from("<14I", data, 56)
        (self.texts, self._texts), (self.types, self._types) = tables[0:2], tables[2:4]
        (self.methods, self._methods), (self.classes, self._classes) = tables[8:10], tables[10:12]
        for count, start, width in (
            (self.texts, self._texts, 4),
            (self.types, self._types, 4),
            (self.methods, self._methods, 8),
            (self.classes, self._classes, 32),
        ):
            if count > LARGEST or start + count * width > len(data):
                raise ValueError("its tables lie outside the file")

    def _number(self, at: int) -> int:
        return int.from_bytes(self.data[at : at + 4], "little")

    def text(self, number: int) -> tuple[int, bytes]:
        """Where a text starts, and the text itself."""
        if number >= self.texts:
            return 0, b""
        at = self._number(self._texts + 4 * number)
        for _ in range(5):  # its length, in up to five bytes
            at += 1
            if at > len(self.data) or self.data[at - 1] < 0x80:
                break
        end = self.data.find(b"\x00", at)
        return at, self.data[at:end] if end >= 0 else b""

    def all_texts(self) -> Iterator[tuple[int, str]]:
        for number in range(self.texts):
            at, text = self.text(number)
            if text:
                yield at, decoded(text)

    def type_name(self, number: int) -> str:
        if number >= self.types:
            return ""
        return decoded(self.text(self._number(self._types + 4 * number))[1])

    def all_classes(self) -> Iterator[str]:
        """The classes in this file, written as in Java."""
        for number in range(self.classes):
            name = self.type_name(self._number(self._classes + 32 * number))
            yield name.removeprefix("L").removesuffix(";").replace("/", ".")

    def all_methods(self) -> Iterator[tuple[int, int, str]]:
        """Each method that the code has or uses: where its name is, how long that is, and both
        class and name, as in ``Ljava/lang/Runtime;->exec``."""
        for number in range(self.methods):
            at = self._methods + 8 * number
            owner = self.type_name(int.from_bytes(self.data[at : at + 2], "little"))
            place, name = self.text(self._number(at + 4))
            yield place, len(name), f"{owner}->{decoded(name)}"


def decoded(text: bytes) -> str:
    """DEX files write rare letters as two halves, and a zero as two bytes."""
    text = text.replace(b"\xc0\x80", b"\x00")
    try:
        return text.decode("utf-8")
    except UnicodeDecodeError:
        found = HALVES.sub(lambda match: _joined(match.group()), text)
        return found.decode("utf-8", "replace")


def _joined(halves: bytes) -> bytes:
    letters = halves.decode("utf-8", "surrogatepass").encode("utf-16-le", "surrogatepass")
    return letters.decode("utf-16-le", "replace").encode()
