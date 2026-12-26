"""Reads Windows shortcut files (.lnk), following Microsoft's MS-SHLLINK description."""

import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

HEADER = 76
FLAGS = {"items": 0x1, "link_info": 0x2, "unicode": 0x80, "no_link_info": 0x100}
# The texts after the header, in this order, each present only if its flag is set.
TEXTS = {
    "description": 0x4,
    "relative_path": 0x8,
    "folder": 0x10,
    "arguments": 0x20,
    "icon": 0x40,
}
ENVIRONMENT = 0xA0000001
TRACKER = 0xA0000003
ICON_ENVIRONMENT = 0xA0000007
KNOWN_BLOCKS = range(0xA0000001, 0xA000000D)
LONG_NAME = 0xBEEF0004
MAX_ITEMS = 100


class DamagedError(Exception):
    pass


@dataclass(frozen=True)
class Text:
    value: str
    start: int
    length: int  # bytes in the file


@dataclass
class Shortcut:
    texts: dict[str, Text] = field(default_factory=dict)
    path: Text | None = None  # from the list of folders that leads to the target
    local: Text | None = None
    share: Text | None = None
    environment: Text | None = None
    icon_environment: Text | None = None
    window: int = 1
    times: dict[str, str] = field(default_factory=dict)
    size: int = 0  # of the target
    machine: str = ""
    network_card: str = ""
    end: int = 0  # where the shortcut stops; anything after it was added
    damage: str = ""

    @property
    def target(self) -> Text | None:
        """What Windows starts. The environment block wins, as it does in Windows."""
        choices = [self.environment, self.share, self.local, self.path]
        choices.append(self.texts.get("relative_path"))
        return next((text for text in choices if text and text.value), None)

    def text(self, name: str) -> str:
        found = self.texts.get(name)
        return found.value if found else ""


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def number(self, kind: str, at: int) -> int:
        try:
            found: int = struct.unpack_from("<" + kind, self.data, at)[0]
        except struct.error:
            raise DamagedError("the shortcut ends too early") from None
        return found

    def until_zero(self, start: int, end: int, *, wide: bool) -> Text:
        """Text that ends at a zero, or at ``end``."""
        end = min(end, len(self.data))
        if not 0 <= start < end:
            raise DamagedError("a text lies outside its block")
        if wide:
            stop = next(
                (at for at in range(start, end - 1, 2) if self.data[at : at + 2] == b"\x00\x00"),
                start + (end - start) // 2 * 2,
            )
            return Text(self.data[start:stop].decode("utf-16-le", "replace"), start, stop - start)
        stop = self.data.find(b"\x00", start, end)
        stop = end if stop < 0 else stop
        return Text(self.data[start:stop].decode("cp1252", "replace"), start, stop - start)


def moment(ticks: int) -> str:
    """A Windows time, or an empty text if it is unset or impossible."""
    try:
        when = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ticks // 10)
    except OverflowError:
        return ""
    return when.isoformat(timespec="seconds") if ticks else ""


def read(data: bytes) -> Shortcut:
    """Everything that can be read. ``damage`` says why it stopped early, if it did."""
    reader = _Reader(data)
    link = Shortcut()
    try:
        _read(reader, link)
    except DamagedError as error:
        link.damage = str(error)
        link.end = len(data)
    return link


def _read(reader: _Reader, link: Shortcut) -> None:
    if reader.number("I", 0) != HEADER:
        raise DamagedError("this is not a shortcut")
    flags = reader.number("I", 20)
    link.times = {
        name: when
        for name, at in (("created", 28), ("opened", 36), ("changed", 44))
        if (when := moment(reader.number("Q", at)))
    }
    link.size = reader.number("I", 52)
    link.window = reader.number("I", 60)
    at = HEADER
    if flags & FLAGS["items"]:
        size = reader.number("H", at)
        link.path = _items(reader, at + 2, at + 2 + size)
        at += 2 + size
    if flags & FLAGS["link_info"] and not flags & FLAGS["no_link_info"]:
        size = reader.number("I", at)
        _link_info(reader, link, at, size)
        at += size
    width = 2 if flags & FLAGS["unicode"] else 1
    for name, flag in TEXTS.items():
        if flags & flag:
            length = reader.number("H", at) * width
            raw = reader.data[at + 2 : at + 2 + length]
            value = raw.decode("utf-16-le" if width == 2 else "cp1252", "replace")
            link.texts[name] = Text(value, at + 2, len(raw))
            if len(raw) < length:
                raise DamagedError("the shortcut ends too early")
            at += 2 + length
    link.end = _blocks(reader, link, at)


def _items(reader: _Reader, at: int, end: int) -> Text | None:
    """The path that a list of folders leads to."""
    first, parts = at, []
    for _ in range(MAX_ITEMS):
        size = reader.number("H", at)
        if size < 3 or at + size > end:
            break
        kind = reader.data[at + 2]
        if kind & 0x70 == 0x20 and size > 4:  # a drive
            parts = [reader.until_zero(at + 3, at + size, wide=False).value.rstrip("\\")]
        elif kind & 0x70 == 0x30 and size > 14:  # a file or folder
            parts.append(_name(reader, at, size, wide=bool(kind & 0x4)))
        elif kind & 0x70 == 0x40 and size > 5:  # a place on the network
            parts = [reader.until_zero(at + 5, at + size, wide=False).value.rstrip("\\")]
        at += size
    path = "\\".join(part for part in parts if part)
    return Text(path, first, max(at - first, 1)) if path else None


def _name(reader: _Reader, at: int, size: int, *, wide: bool) -> str:
    short = reader.until_zero(at + 14, at + size, wide=wide).value
    extra = at + reader.number("H", at + size - 2)
    if not at + 14 < extra < at + size - 20 or reader.number("I", extra + 4) != LONG_NAME:
        return short
    version = reader.number("H", extra + 2)
    skip = 20 + 18 * (version >= 7) + 4 * (version >= 8) + 4 * (version >= 9)
    if version < 3 or extra + skip >= at + size:
        return short
    return reader.until_zero(extra + skip, at + size, wide=True).value or short


def _link_info(reader: _Reader, link: Shortcut, at: int, size: int) -> None:
    end = at + size
    header, flags = reader.number("I", at + 4), reader.number("I", at + 8)
    suffix_at = reader.number("I", at + 24)
    suffix = reader.until_zero(at + suffix_at, end, wide=False).value if suffix_at else ""
    if flags & 1:
        wide = header >= 0x24 and reader.number("I", at + 28)
        base = reader.until_zero(at + (wide or reader.number("I", at + 16)), end, wide=bool(wide))
        if wide and (wide_suffix := reader.number("I", at + 32)):
            suffix = reader.until_zero(at + wide_suffix, end, wide=True).value
        link.local = Text(base.value + suffix, base.start, max(base.length, 1))
    if flags & 2:
        network = at + reader.number("I", at + 20)
        name = reader.until_zero(network + reader.number("I", network + 8), end, wide=False)
        path = name.value.rstrip("\\") + ("\\" + suffix if suffix else "")
        link.share = Text(path, name.start, max(name.length, 1))


def _blocks(reader: _Reader, link: Shortcut, at: int) -> int:
    """Read the extra blocks, and return where they end."""
    while at + 4 <= len(reader.data):
        size = reader.number("I", at)
        if size < 4:
            return at + 4
        kind = reader.number("I", at + 4) if size >= 8 else 0
        if kind not in KNOWN_BLOCKS or at + size > len(reader.data):
            return at  # Not part of the shortcut, so somebody added it.
        if kind in (ENVIRONMENT, ICON_ENVIRONMENT) and size >= 788:
            text = reader.until_zero(at + 268, at + 788, wide=True)
            if not text.value:
                text = reader.until_zero(at + 8, at + 268, wide=False)
            if kind == ENVIRONMENT:
                link.environment = text
            else:
                link.icon_environment = text
        elif kind == TRACKER and size >= 96:
            link.machine = reader.until_zero(at + 16, at + 32, wide=False).value
            card = reader.data[at + 58 : at + 64]
            # Only identifiers of version 1 hold the network card's address.
            if reader.data[at + 55] >> 4 == 1:
                link.network_card = card.hex(":")
        at += size
    return at
