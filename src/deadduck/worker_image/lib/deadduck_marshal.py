"""Reads compiled Python code of any version. It only reads: nothing is ever loaded or run."""

import struct
from dataclasses import dataclass, field
from typing import Any

MAX_DEPTH = 100
MAX_ITEMS = 5_000_000
# The first number in a .pyc file, by the version that writes it. Each version has a small range.
VERSIONS = [
    (3000, 3399, (3, 7)),  # these versions store code the same way
    (3400, 3419, (3, 8)),
    (3420, 3429, (3, 9)),
    (3430, 3449, (3, 10)),
    (3450, 3499, (3, 11)),
    (3500, 3549, (3, 12)),
    (3550, 3599, (3, 13)),
    (3600, 3699, (3, 14)),
    (62171, 62219, (2, 7)),
]


class DamagedError(Exception):
    pass


@dataclass(eq=False)
class Code:
    name: str = ""
    file: str = ""
    constants: list[Any] = field(default_factory=list)
    names: list[Any] = field(default_factory=list)
    code: bytes = b""
    start: int = 0
    end: int = 0

    def everything(self) -> list["Code"]:
        """This code and all the functions and classes inside it."""
        found: dict[Code, None] = {}  # in the order of the source
        waiting = [self]
        while waiting:
            code = waiting.pop()
            if code not in found:
                found[code] = None
                waiting += [item for item in reversed(code.constants) if isinstance(item, Code)]
        return list(found)


def version_of(header: bytes) -> tuple[int, int] | None:
    """The Python version of a .pyc file, from its first four bytes."""
    if len(header) < 4 or header[2:4] != b"\r\n":
        return None
    number = int.from_bytes(header[:2], "little")
    return next((version for low, high, version in VERSIONS if low <= number <= high), None)


def code_of(data: bytes) -> tuple[Code, tuple[int, int]]:
    """The code in a .pyc file, and its Python version."""
    version = version_of(data)
    if version is None:
        raise DamagedError("the Python version is not known")
    # Python 3.7 and later have four numbers in front, earlier ones three, and Python 2 two.
    starts = (8,) if version[0] == 2 else (16, 12)
    for start in starts:
        if len(data) > start and data[start] & 0x7F == ord("c"):
            made = Reader(data, start, version).value()
            if isinstance(made, Code):
                return made, version
    raise DamagedError("it holds no code")


class Reader:
    def __init__(self, data: bytes, at: int, version: tuple[int, int]) -> None:
        self.data = data
        self.at = at
        self.version = version
        self._kept: list[Any] = []
        self._items = 0

    def value(self, depth: int = 0) -> Any:
        self._items += 1
        if depth > MAX_DEPTH or self._items > MAX_ITEMS:
            raise DamagedError("the code is nested too deeply")
        start = self.at
        kind = self._take(1)[0]
        keep, letter = kind & 0x80, chr(kind & 0x7F)
        place = len(self._kept)
        if keep:
            self._kept.append(None)
        made = self._code(start, depth) if letter == "c" else self._plain(letter, depth)
        if keep:
            self._kept[place] = made
        return made

    def _take(self, count: int) -> bytes:
        if count < 0 or self.at + count > len(self.data):
            raise DamagedError("the code ends too early")
        self.at += count
        return self.data[self.at - count : self.at]

    def _int(self) -> int:
        return int(struct.unpack("<i", self._take(4))[0])

    def _plain(self, letter: str, depth: int) -> Any:
        fixed = {"N": None, "T": True, "F": False, "0": None, "S": StopIteration, ".": Ellipsis}
        if letter in fixed:
            return fixed[letter]
        if letter == "i":
            return self._int()
        if letter == "I":
            return struct.unpack("<q", self._take(8))[0]
        if letter == "g":
            return struct.unpack("<d", self._take(8))[0]
        if letter == "y":
            return complex(*struct.unpack("<dd", self._take(16)))
        if letter == "f":
            return self._take(self._take(1)[0]).decode("latin-1")
        if letter == "x":
            return "+".join(self._take(self._take(1)[0]).decode("latin-1") for _ in "ri")
        if letter == "l":
            return self._long()
        if letter in "zZ":
            return self._take(self._take(1)[0]).decode("latin-1")
        if letter in "aA":
            return self._take(self._int()).decode("latin-1")
        if letter == "s":
            return self._take(self._int())
        if letter in "ut":
            try:
                text = self._take(self._int()).decode("utf-8", "surrogatepass")
            except UnicodeDecodeError:
                raise DamagedError("a text in the code is damaged") from None
            if letter == "t" and self.version[0] == 2:
                self._kept.append(text)
            return text
        if letter in "rR":
            number = self._int()
            if not 0 <= number < len(self._kept):
                raise DamagedError("the code refers to something that is not there")
            return self._kept[number]
        if letter in ")([<>:":
            count = 3 if letter == ":" else self._take(1)[0] if letter == ")" else self._int()
            if not 0 <= count <= len(self.data):
                raise DamagedError("the code ends too early")
            return [self.value(depth + 1) for _ in range(count)]
        if letter == "{":
            return self._table(depth)
        raise DamagedError(f"the code holds an unknown kind of value, {letter!r}")

    def _long(self) -> int:
        count = self._int()
        digits = struct.unpack(f"<{abs(count)}H", self._take(2 * abs(count)))
        value = sum(digit << 15 * place for place, digit in enumerate(digits[:2000]))
        return -value if count < 0 else value

    def _table(self, depth: int) -> dict[str, Any]:
        made = {}
        while self.data[self.at : self.at + 1] != b"0":
            key = self.value(depth + 1)
            made[str(key)] = self.value(depth + 1)
        self.at += 1
        return made

    def _code(self, start: int, depth: int) -> Code:
        numbers = {2: 4}.get(self.version[0], 6 if (3, 8) <= self.version < (3, 11) else 5)
        self._take(4 * numbers)
        made = Code(start=start)

        def part() -> Any:
            return self.value(depth + 1)

        made.code = _bytes(part())
        made.constants, made.names = _list(part()), _list(part())
        for _ in range(2 if self.version >= (3, 11) else 3):  # the names of local variables
            part()
        made.file, made.name = str(part()), str(part())
        if self.version >= (3, 11):
            made.name = str(part())  # with the class it belongs to
        self._int()
        part()
        if self.version >= (3, 11):
            part()
        made.end = self.at
        return made


def _bytes(value: Any) -> bytes:
    return value if isinstance(value, bytes) else b""


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []
