"""Finds every object of a PDF file, also those its own table of contents does not mention."""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from deadduck.plugins.pdf.filters import UnreadableError, undo
from deadduck.plugins.pdf.locks import Lock
from deadduck.plugins.pdf.syntax import Dict, Reader, Ref

OBJECT = re.compile(rb"(?<!\d)(\d{1,10})[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+obj")
STREAM = re.compile(rb"[\x00\t\n\x0c\r ]*stream(?:\r\n|\n|\r)?")
ENDED = re.compile(rb"\s*endstream")
TRAILER = re.compile(rb"\btrailer\b")
MAX_OBJECTS = 200_000
MAX_UNPACKED = 300 * 1024 * 1024


@dataclass
class Item:
    number: int
    generation: int
    value: Any
    start: int  # where it lies in the file, or the packed object that holds it
    length: int
    raw: bytes | None = None  # the data that follows it, still encoded

    @property
    def about(self) -> Dict:
        return self.value if isinstance(self.value, Dict) else Dict()


@dataclass
class Document:
    data: bytes
    items: list[Item] = field(default_factory=list)
    trailers: list[Dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    lock: Lock | None = None
    encrypted: bool = False
    _latest: dict[int, Item] = field(default_factory=dict)
    _left: int = MAX_UNPACKED

    def follow(self, value: Any) -> Any:
        """What a reference points to. Anything else is returned as it is."""
        for _ in range(20):
            if not isinstance(value, Ref):
                return value
            item = self._latest.get(value.number)
            value = item.value if item else None
        return None

    def item(self, value: Any) -> Item | None:
        return self._latest.get(value.number) if isinstance(value, Ref) else None

    def content(self, item: Item) -> bytes:
        """An object's data in readable form."""
        if item.raw is None or self._left <= 0:
            return b""
        raw = item.raw
        if self.lock and item.about.get("Type") != "XRef":
            raw = self.lock.open(raw, item.number, item.generation)
        about = Dict({key: self.follow(value) for key, value in item.about.items.items()})
        for key in ("Filter", "DecodeParms"):
            if isinstance(value := about.get(key), list):
                about.items[key] = [self.follow(part) for part in value]
        try:
            made = undo(raw, about)
        except UnreadableError as error:
            self.problem(f"some data could not be read: {error}")
            return b""
        self._left -= len(made)
        if self._left <= 0:
            self.problem("the file unpacks to more than DeadDuck reads")
        return made

    def problem(self, text: str) -> None:
        if text not in self.problems:
            self.problems.append(text)

    def add(self, item: Item) -> None:
        self.items.append(item)
        self._latest[item.number] = item


def read(data: bytes, passwords: list[str]) -> Document:
    document = Document(data)
    at = 0
    while match := OBJECT.search(data, at):
        if len(document.items) >= MAX_OBJECTS:
            document.problem(f"only the first {MAX_OBJECTS} objects were read")
            break
        item, at = _object(data, match)
        document.add(item)
    for match in TRAILER.finditer(data):
        if isinstance(value := Reader(data, match.end()).value(), Dict):
            document.trailers.append(value)
    document.trailers += [i.about for i in document.items if i.about.get("Type") == "XRef"]
    _unlock(document, passwords)
    if not document.encrypted or document.lock:
        for item in list(document.items):
            if item.about.get("Type") == "ObjStm":
                for inner in _packed(document, item):
                    document.add(inner)
    return document


def _object(data: bytes, match: re.Match[bytes]) -> tuple[Item, int]:
    reader = Reader(data, match.end())
    value = reader.value()
    end = reader.at
    item = Item(int(match[1]), int(match[2]), value, match.start(), end - match.start())
    if isinstance(value, Dict) and (stream := STREAM.match(data, end)):
        start, length = stream.end(), value.get("Length")
        # The length given can be wrong, on purpose or not. What counts is where the data ends.
        fits = isinstance(length, int) and 0 <= length <= len(data) - start
        if fits and ENDED.match(data, start + length):
            item.raw = data[start : start + length]
            return item, start + length
        stop = data.find(b"endstream", start)
        stop = len(data) if stop < 0 else stop
        # The line break before "endstream" is not part of the data.
        item.raw = data[start:stop].removesuffix(b"\n").removesuffix(b"\r")
        return item, stop
    return item, max(end, match.end())


def _packed(document: Document, holder: Item) -> Iterator[Item]:
    """The objects inside a packed one."""
    body = document.content(holder)
    first, count = (
        document.follow(holder.about.get("First")),
        document.follow(holder.about.get("N")),
    )
    if not body or not isinstance(first, int) or not isinstance(count, int):
        return
    numbers = [int(word) for word in re.findall(rb"\d{1,10}", body[: max(first, 0)])]
    for number, start in list(zip(numbers[::2], numbers[1::2], strict=False))[: max(count, 0)]:
        if len(document.items) >= MAX_OBJECTS:
            document.problem(f"only the first {MAX_OBJECTS} objects were read")
            return
        value = Reader(body, first + start).value()
        yield Item(number, 0, value, holder.start, holder.length)


def _unlock(document: Document, passwords: list[str]) -> None:
    about = next((t.get("Encrypt") for t in document.trailers if t.get("Encrypt")), None)
    about = document.follow(about)
    if not isinstance(about, Dict):
        return
    document.encrypted = True
    ids = next((t.get("ID") for t in document.trailers if t.get("ID")), None)
    ids = document.follow(ids)
    first = ids[0] if isinstance(ids, list) and ids and isinstance(ids[0], bytes) else b""
    for password in ["", *passwords]:
        for encoding in ("utf-8", "latin-1"):
            lock = Lock(about, first, password.encode(encoding, "replace"))
            if lock.key:
                document.lock = lock
                for item in document.items:
                    if item.value is not about:
                        item.value = _open(lock, item, item.value)
                return


def _open(lock: Lock, item: Item, value: Any) -> Any:
    """Decrypt every text in an object."""
    if isinstance(value, bytes):
        return lock.open(value, item.number, item.generation)
    if isinstance(value, list):
        return [_open(lock, item, part) for part in value]
    if isinstance(value, Dict):
        return Dict({k: _open(lock, item, part) for k, part in value.items.items()}, value.odd)
    return value
