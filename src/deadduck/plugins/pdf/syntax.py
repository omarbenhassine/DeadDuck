"""Reads the values that PDF files are made of. Damaged ones give what could be read."""

import re
from dataclasses import dataclass, field
from typing import Any

SPACE = b"\x00\t\n\x0c\r "
SKIP = re.compile(rb"(?:[\x00\t\n\x0c\r ]+|%[^\r\n]*)*")
NAME = re.compile(rb"/([^\x00\t\n\x0c\r ()<>\[\]{}/%]*)")
NUMBER = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")
REFERENCE = re.compile(rb"(\d{1,10})[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+R(?![A-Za-z])")
WORD = re.compile(rb"[A-Za-z*'\"]+")
HEX_STRING = re.compile(rb"<([0-9A-Fa-f\x00\t\n\x0c\r ]*)>?")
OCTAL = re.compile(rb"[0-7]{1,3}")
PLAIN = re.compile(rb"[^()\\]+")
ESCAPES = {110: b"\n", 114: b"\r", 116: b"\t", 98: b"\b", 102: b"\x0c"}
MAX_DEPTH = 50


class Name(str):
    """A name such as /OpenAction, without its slash. ``odd`` if it was partly written in code."""

    odd = False


@dataclass(frozen=True)
class Ref:
    number: int


@dataclass
class Dict:
    items: dict[str, Any] = field(default_factory=dict)
    odd: list[str] = field(default_factory=list)  # names written in code for no good reason

    def get(self, key: str) -> Any:
        return self.items.get(key)


class Reader:
    def __init__(self, data: bytes, at: int = 0) -> None:
        self.data = data
        self.at = at

    def skip(self) -> None:
        match = SKIP.match(self.data, self.at)
        assert match  # noqa: S101 - it also matches nothing
        self.at = match.end()

    def value(self, depth: int = 0) -> Any:
        """The next value, or None for a word that is no value, or at the end."""
        self.skip()
        data, at = self.data, self.at
        first = data[at : at + 1]
        if not first or depth > MAX_DEPTH:
            self.at = len(data)
            return None
        if first == b"/":
            return self._name()
        if first == b"<":
            return self._dict(depth) if data[at + 1 : at + 2] == b"<" else self._hex()
        if first == b"(":
            return self._text()
        if first == b"[":
            return self._list(depth)
        if first in b"0123456789+-.":
            if match := REFERENCE.match(data, at):
                self.at = match.end()
                return Ref(int(match[1]))
            if match := NUMBER.match(data, at):
                self.at = match.end()
                return float(match.group()) if b"." in match.group() else int(match.group()[:18])
        if match := WORD.match(data, at):
            self.at = match.end()
            return {b"true": True, b"false": False}.get(match.group())
        self.at += 1
        return None

    def _name(self) -> Name:
        match = NAME.match(self.data, self.at)
        assert match  # noqa: S101 - the slash was seen
        self.at = match.end()
        raw = match[1]
        if b"#" not in raw:
            return Name(raw.decode("latin-1"))
        codes = re.findall(rb"#([0-9A-Fa-f]{2})", raw)
        plain = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), raw)
        name = Name(plain.decode("latin-1"))
        # Letters and digits never need to be written in code.
        name.odd = any(bytes([int(code, 16)]).isalnum() for code in codes)
        return name

    def _hex(self) -> bytes:
        match = HEX_STRING.match(self.data, self.at)
        if not match:
            self.at += 1
            return b""
        self.at = match.end()
        digits = match[1].translate(None, SPACE)
        return bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode())

    def _text(self) -> bytes:
        data, at, depth = self.data, self.at + 1, 1
        made = bytearray()
        while at < len(data):
            if match := PLAIN.match(data, at):
                made += match.group()
                at = match.end()
                continue
            letter = data[at]
            at += 1
            if letter == 40:
                depth += 1
            elif letter == 41:
                depth -= 1
                if depth == 0:
                    break
            else:
                code = data[at : at + 1]
                if octal := OCTAL.match(data, at):
                    made.append(int(octal.group(), 8) & 255)
                    at = octal.end()
                elif code == b"\r":
                    at += 2 if data[at + 1 : at + 2] == b"\n" else 1
                elif code == b"\n":
                    at += 1
                elif code:
                    made += ESCAPES.get(code[0], code)
                    at += 1
                continue
            made.append(letter)
        self.at = at
        return bytes(made)

    def _list(self, depth: int) -> list[Any]:
        self.at += 1
        found: list[Any] = []
        while True:
            self.skip()
            if self.data[self.at : self.at + 1] in (b"]", b""):
                self.at += 1
                return found
            if self._stop():
                return found
            found.append(self.value(depth + 1))

    def _dict(self, depth: int) -> Dict:
        self.at += 2
        found = Dict()
        while True:
            self.skip()
            if self.data.startswith(b">>", self.at):
                self.at += 2
                return found
            if self.at >= len(self.data) or self._stop():
                return found
            if self.data[self.at] != 47:  # not a key, so skip it
                self.value(depth + 1)
                continue
            key = self._name()
            if key.odd:
                found.odd.append(key)
            self.skip()
            if self.data.startswith(b">>", self.at):
                continue
            value = self.value(depth + 1)
            if isinstance(value, Name) and value.odd:
                found.odd.append(value)
            found.items[key] = value

    def _stop(self) -> bool:
        """Whether a damaged value runs into what follows the object."""
        return self.data.startswith((b"endobj", b"stream", b"endstream"), self.at)
