"""Finds readable text in a file, and addresses, paths and names worth looking up in it."""

import heapq
import ipaddress
import re
import sys
from array import array
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from deadduck_plugin import offset

SHORTEST = 6
LONGEST = 2000
ASCII = re.compile(rb"[\x20-\x7e\t]{%d,%d}" % (SHORTEST, LONGEST))
WIDE = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,%d}" % (SHORTEST, LONGEST))

# Only endings that are common in attacks and rare as ordinary words with a dot in the middle.
ENDINGS = (
    "com|net|org|info|biz|ru|cn|su|top|xyz|online|site|club|shop|live|io|cc|tk|ml|ga|cf|gq|pw|ws|"
    "onion|test|dev|app|cloud|link|space|website|store|tech|pro|icu|vip|fun|uk|de|fr|br|in|eu|nl|pl"
)
NAME = rf"(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{ENDINGS})"
PATTERNS = [
    ("url", re.compile(r"\b(?:https?|ftp|wss?|tcp)://[^\s\"'<>`|\\^{}\x00-\x1f]{3,2000}", re.I)),
    ("email", re.compile(rf"\b[a-z0-9._%+-]{{1,64}}@{NAME}\b", re.I)),
    ("domain", re.compile(rf"(?<![\w@./\\-]){NAME}(?![\w.(-])", re.I)),
    ("ip", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")),
    (
        "registry-key",
        re.compile(r"\b(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U))\\[^\x00-\x1f\"'<>|]{3,300}", re.I),
    ),
    (
        "registry-key",
        re.compile(r"\bSoftware\\Microsoft\\Windows\\CurrentVersion\\[\w\\ -]{3,200}", re.I),
    ),
    ("path", re.compile(r"\b[A-Z]:\\[^\x00-\x1f\"'<>|*?:]{3,300}", re.I)),
    (
        "path",
        re.compile(
            r"%(?:APPDATA|TEMP|TMP|LOCALAPPDATA|PROGRAMDATA|PUBLIC)%\\[^\s\"'<>|]{2,300}", re.I
        ),
    ),
]
# Addresses inside file formats and certificates. They say nothing about what the file does.
COMMON = re.compile(
    r"(?:^|\.)(?:w3\.org|openxmlformats\.org|purl\.org|schemas\.microsoft\.com|xmlsoap\.org"
    r"|digicert\.com|verisign\.com|symantec\.com|symcb\.com|symcd\.com|globalsign\.(?:com|net)"
    r"|thawte\.com|sectigo\.com|usertrust\.com|comodoca\.com|entrust\.net|ns\.adobe\.com"
    r"|schemas\.android\.com|xmlpull\.org|xml\.org|java\.sun\.com|apple\.com)$",
    re.I,
)


@dataclass(frozen=True)
class Source:
    """A file's text, where every position can be traced back to the file."""

    text: str
    start: int  # bytes before the text
    width: int  # bytes for each letter

    @classmethod
    def read(cls, data: bytes) -> "Source":
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return cls(wide(data[2:], "utf-16-le" if data[0] == 0xFF else "utf-16-be"), 2, 2)
        if len(data) > 3 and data[1] == 0 and data[3] == 0:
            return cls(wide(data, "utf-16-le"), 0, 2)
        # One letter for each byte. The words that matter in scripts are plain ASCII.
        skip = 3 if data.startswith(b"\xef\xbb\xbf") else 0
        return cls(data[skip:].decode("latin-1"), skip, 1)

    def at(self, start: int, end: int) -> dict[str, Any]:
        return offset(self.start + start * self.width, max(1, end - start) * self.width)

    def save(self, text: str) -> bytes:
        if self.width == 1:
            return text.encode("latin-1", "replace")
        joined = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
        return joined.encode("utf-8")


def wide(data: bytes, encoding: str) -> str:
    """UTF-16 text with one letter for every two bytes, so that every position stays right."""
    data = data[: len(data) // 2 * 2]
    text = data.decode(encoding, "surrogatepass")
    if len(text) * 2 == len(data):
        return text
    # Rare signs, such as emoji, take four bytes. Keep their halves apart.
    halves = array("H", data)
    if (encoding == "utf-16-le") != (sys.byteorder == "little"):
        halves.byteswap()
    return "".join(map(chr, halves))


PART = 8  # letters that must match


def strings(data: bytes) -> Iterator[tuple[int, str, str]]:
    """Every piece of text with its offset and encoding, in the order of the file."""
    narrow = ((m.start(), "ascii", m.group().decode("ascii")) for m in ASCII.finditer(data))
    wide = ((m.start(), "utf-16", m.group().decode("utf-16-le")) for m in WIDE.finditer(data))
    yield from heapq.merge(narrow, wide)


def indicators(text: str) -> Iterator[tuple[str, str]]:
    seen_in_url: list[tuple[int, int]] = []
    for kind, pattern in PATTERNS:
        for match in pattern.finditer(text):
            value = match.group().rstrip(".,;:)]} \t")
            if any(start <= match.start() < end for start, end in seen_in_url):
                continue
            if kind == "url":
                seen_in_url.append(match.span())
                host = re.sub(r"^\w+://(?:[^/@]*@)?([^/:?#]*).*$", r"\1", value, flags=re.S)
                if COMMON.search(host) or "." not in host:
                    continue
            elif (kind == "domain" and COMMON.search(value)) or (
                kind == "ip" and not is_address(value)
            ):
                continue
            yield kind, value


def is_address(value: str) -> bool:
    """Whether this can be a computer's address. Version numbers often look like one."""
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    special = address.is_loopback or address.is_unspecified or address.is_multicast
    return not (special or address.is_reserved or value.endswith(".0"))


def not_in(data: bytes, found: list[tuple[str, int]]) -> list[tuple[str, int]]:
    """The texts of which no part can be read in ``data``, so they really were hidden."""

    def readable(value: str) -> bool:
        parts = [value[at : at + PART] for at in range(0, min(len(value), 64) - PART + 1, 4)]
        return any(
            part.encode(encoding, "replace") in data
            for part in parts
            for encoding in ("utf-8", "utf-16-le")
        )

    # Shorter texts are too often chance.
    return [item for item in found[:200] if len(item[0]) >= PART and not readable(item[0])]
