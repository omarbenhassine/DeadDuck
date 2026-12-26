"""Finds embedded objects and hidden commands in RTF files, however oddly they are written."""

import re
from dataclasses import dataclass, field

HEX = re.compile(rb"[0-9A-Fa-f]")
WORD = re.compile(rb"\\([a-z]{1,40})(-?\d{1,10})? ?", re.I)
MAX_OBJECTS = 200
SKIPPED = {b"objclass", b"objname", b"blipuid", b"objalias", b"objsect"}


@dataclass(frozen=True)
class Blob:
    start: int
    length: int  # in the file
    content: bytes
    odd: bool  # whether something other than line breaks was mixed in


@dataclass
class Rtf:
    objects: list[Blob] = field(default_factory=list)
    updates: int = -1  # where an object is told to load by itself, or -1
    templates: list[tuple[int, str]] = field(default_factory=list)
    commands: list[tuple[int, str]] = field(default_factory=list)  # field instructions
    truncated: bool = False


def read(data: bytes) -> Rtf:
    found = Rtf()
    at = 0
    while (start := data.find(b"\\objdata", at)) >= 0:
        if len(found.objects) >= MAX_OBJECTS:
            found.truncated = True
            break
        blob = _object(data, start + 8)
        found.objects.append(blob)
        at = max(start + 8, blob.start + blob.length)
    # Not "\objupdate " alone: any other sign may follow the word.
    if update := re.search(rb"\\objupdate(?![a-z])|\\objautlink(?![a-z])", data):
        found.updates = update.start()
    for match in re.finditer(rb"\\\*\s*\\template\s+([^{}]{1,2000})", data):
        found.templates.append((match.start(1), _plain(match[1])))
    done = 0
    for match in re.finditer(rb"\\fldinst(?![a-z])", data):
        if match.start() >= done and len(found.commands) < 5000:
            text, done = _group(data, match.end())
            found.commands.append((match.start(), text))
    return found


def _object(data: bytes, at: int) -> Blob:
    """The hexadecimal text up to the end of its group, without the junk mixed into it."""
    begin, depth = at, 0
    digits = bytearray()
    binary = b""
    odd = False
    size = len(data)
    while at < size:
        letter = data[at]
        if letter in b"0123456789abcdefABCDEF":
            digits.append(letter)
            at += 1
        elif letter in b"\r\n\t \x00":
            at += 1
        elif letter == ord("{"):
            depth += 1
            at += 1
        elif letter == ord("}"):
            if depth == 0:
                break
            depth -= 1
            at += 1
        elif letter == ord("\\"):
            word = WORD.match(data, at)
            if word and word[1] == b"bin" and word[2]:
                length = max(int(word[2]), 0)
                binary += data[word.end() : word.end() + length]
                at = word.end() + length
            elif word:
                at = word.end()
                odd = True
                if word[1].lower() in SKIPPED:
                    end = data.find(b"}", at)
                    at = end if end >= 0 else size
            else:
                at += 4 if data[at + 1 : at + 2] == b"'" else 2
                odd = True
        else:
            odd = True
            at += 1
    if len(digits) % 2:
        digits.pop()
    return Blob(begin, max(at - begin, 1), bytes.fromhex(digits.decode()) + binary, odd)


def _group(data: bytes, at: int) -> tuple[str, int]:
    """The text of a group without its formatting, and where the group ends."""
    end, depth = at, 0
    limit = min(len(data), at + 20_000)
    while end < limit:
        if data[end] == ord("{"):
            depth += 1
        elif data[end] == ord("}"):
            if depth == 0:
                break
            depth -= 1
        end += 1
    return _plain(data[at:end]), end


def _plain(data: bytes) -> str:
    text = re.sub(rb"\\'([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m[1].decode()), data)
    text = re.sub(
        rb"\\u(-?\d{1,5}) ?\??", lambda m: chr(int(m[1]) % 65536).encode("utf-8", "replace"), text
    )
    text = re.sub(rb"\\\\", b"\x00", text)
    text = re.sub(rb"\\\*|\\[a-z]+-?\d* ?|[{}\r\n]", b"", text, flags=re.I)
    return text.replace(b"\x00", b"\\").decode("utf-8", "replace").strip()
