"""Reads the binary form of XML that Android uses, and the table of an app's texts."""

import struct
from dataclasses import dataclass, field
from functools import cached_property
from xml.sax.saxutils import quoteattr

MAX_ELEMENTS = 50_000
MAX_DEPTH = 100
NONE = 0xFFFFFFFF
# What Android goes by is the number. Malware leaves the names out, or writes wrong ones.
NAMES = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x0101000B: "sharedUserId",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x0101001C: "priority",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010202: "targetActivity",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x01010280: "allowBackup",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
}
REFERENCE, TEXT, WHOLE, HEX, TRUTH = 1, 3, 0x10, 0x11, 0x12

type Value = str | int | bool


class Texts:
    """A list of texts, each read only when it is asked for."""

    def __init__(self, data: bytes, at: int) -> None:
        self.data = data
        header = struct.unpack_from("<HHIIIIII", data, at)
        _, head, _, self.count, _, flags, start, _ = header
        self.wide = not flags & 0x100
        self.index = at + head
        self.start = at + start

    def get(self, number: int) -> str:
        if not 0 <= number < self.count:
            return ""
        try:
            at = self.start + struct.unpack_from("<I", self.data, self.index + 4 * number)[0]
            if self.wide:
                length = struct.unpack_from("<H", self.data, at)[0]
                at += 2
                if length & 0x8000:
                    length = (length & 0x7FFF) << 16 | struct.unpack_from("<H", self.data, at)[0]
                    at += 2
                return self.data[at : at + 2 * length].decode("utf-16-le", "replace")
            _, at = self._short(at)
            length, at = self._short(at)
            return self.data[at : at + length].decode("utf-8", "replace")
        except (struct.error, IndexError):
            return ""

    def _short(self, at: int) -> tuple[int, int]:
        first = self.data[at]
        if first & 0x80:
            return (first & 0x7F) << 8 | self.data[at + 1], at + 2
        return first, at + 1


@dataclass
class Element:
    tag: str
    values: dict[str, Value] = field(default_factory=dict)
    inside: list["Element"] = field(default_factory=list)

    def all(self, *tags: str) -> list["Element"]:
        """The elements with one of these tags, at any depth."""
        found, waiting = [], [self]
        while waiting:
            element = waiting.pop(0)
            if element.tag in tags:
                found.append(element)
            waiting.extend(element.inside)
        return found

    def text(self, name: str) -> str:
        value = self.values.get(name, "")
        return value if isinstance(value, str) else str(value)


def read_xml(data: bytes) -> Element | None:
    """The outermost element, or None if there is none that can be read."""
    texts: Texts | None = None
    numbers: list[int] = []
    top: Element | None = None
    path: list[Element] = []
    count = 0
    at = 8
    while at + 8 <= len(data) and count < MAX_ELEMENTS:
        kind, head, size = struct.unpack_from("<HHI", data, at)
        if size < 8:
            break
        if kind == 0x0001 and texts is None:
            texts = Texts(data, at)
        elif kind == 0x0180:
            size = min(size, len(data) - at)
            many = (size - head) // 4
            numbers = [n for (n,) in struct.iter_unpack("<I", data[at + head :][: many * 4])]
        elif kind == 0x0102 and texts is not None:
            count += 1
            element = _element(data, at + head, texts, numbers)
            if path:
                path[-1].inside.append(element)
            elif top is None:
                top = element
            if len(path) < MAX_DEPTH:
                path.append(element)
        elif kind == 0x0103 and path:
            path.pop()
        at += size
    return top


def _element(data: bytes, at: int, texts: Texts, numbers: list[int]) -> Element:
    _, tag, first, size, count = struct.unpack_from("<IIHHH", data, at)
    element = Element(texts.get(tag))
    for number in range(count):
        place = at + first + number * max(size, 20)
        if place + 20 > len(data):
            break
        _, name, raw, _, _, kind, value = struct.unpack_from("<IIIHBBI", data, place)
        known = NAMES.get(numbers[name]) if name < len(numbers) else None
        text = known or texts.get(name) or f"attribute{number}"
        # The first one counts, as on a phone.
        element.values.setdefault(text, _value(kind, value, raw, texts))
    return element


def _value(kind: int, value: int, raw: int, texts: Texts) -> Value:
    if kind == TEXT:
        return texts.get(value)
    if kind == REFERENCE:
        return f"@{value:#010x}"
    if kind == TRUTH:
        return value != 0
    if kind in (WHOLE, HEX):
        return value - 2**32 if value >= 2**31 else value
    return texts.get(raw) if raw != NONE else f"{kind:#x}:{value:#x}"


def as_text(element: Element, depth: int = 0) -> str:
    """Ordinary XML that a person can read."""
    space = "  " * depth
    values = "".join(
        f"\n{space}    {_name(name)}={quoteattr(_plain(value))}"
        for name, value in element.values.items()
    )
    if not element.inside:
        return f"{space}<{_name(element.tag)}{values}/>\n"
    inside = "".join(as_text(child, depth + 1) for child in element.inside)
    return f"{space}<{_name(element.tag)}{values}>\n{inside}{space}</{_name(element.tag)}>\n"


def _name(text: str) -> str:
    return "".join(letter if letter.isalnum() or letter in "-_.:" else "_" for letter in text)


def _plain(value: Value) -> str:
    return str(value).lower() if isinstance(value, bool) else str(value)


class Resources:
    """The texts that an app keeps apart from its manifest, such as its name."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    @cached_property
    def _parts(self) -> tuple[Texts | None, dict[tuple[int, int], int]]:
        """The texts, and where the first table for each kind of resource starts."""
        texts: Texts | None = None
        tables: dict[tuple[int, int], int] = {}
        waiting = [(12, len(self.data))]
        while waiting:
            at, end = waiting.pop()
            while at + 8 <= end:
                kind, head, size = struct.unpack_from("<HHI", self.data, at)
                if size < 8:
                    break
                if kind == 0x0001 and texts is None:
                    texts = Texts(self.data, at)
                elif kind == 0x0200 and at + 12 <= end:
                    package = struct.unpack_from("<I", self.data, at + 8)[0]
                    for table in self._tables(at + head, min(at + size, end)):
                        tables.setdefault((package, self.data[table + 8]), table)
                at += size
        return texts, tables

    def _tables(self, at: int, end: int) -> list[int]:
        found = []
        while at + 20 <= end:
            kind, _, size = struct.unpack_from("<HHI", self.data, at)
            if size < 8:
                break
            if kind == 0x0201:
                found.append(at)
            at += size
        return found

    def text(self, reference: str) -> str:
        """What ``@0x7f010000`` stands for, or an empty text."""
        for _ in range(5):
            try:
                number = int(reference[1:], 16)
                kind, value = self._entry(number >> 24, number >> 16 & 0xFF, number & 0xFFFF)
            except (ValueError, struct.error, KeyError, IndexError):
                return ""
            if kind == TEXT and (texts := self._parts[0]):
                return texts.get(value)
            if kind != REFERENCE:
                return ""
            reference = f"@{value:#x}"
        return ""

    def _entry(self, package: int, kind: int, number: int) -> tuple[int, int]:
        table = self._parts[1][package, kind]
        head, _, _, flags, _, count, entries = struct.unpack_from("<HIBBHII", self.data, table + 2)
        if flags & 1:  # only the ones that exist are listed
            listed = struct.iter_unpack("<HH", self.data[table + head :][: 4 * count])
            place = dict(listed)[number] * 4
        elif number >= count:
            raise KeyError(number)
        elif flags & 2:
            place = struct.unpack_from("<H", self.data, table + head + 2 * number)[0]
            place = NONE if place == 0xFFFF else place * 4
        else:
            place = struct.unpack_from("<I", self.data, table + head + 4 * number)[0]
        if place == NONE:
            raise KeyError(number)
        at = table + entries + place
        size, form = struct.unpack_from("<HH", self.data, at)
        if form & 8:  # the short form keeps the value where the key would be
            return form >> 8, struct.unpack_from("<I", self.data, at + 4)[0]
        if form & 1:
            raise KeyError(number)  # a list of values
        return struct.unpack_from("<xxxBI", self.data, at + size)
