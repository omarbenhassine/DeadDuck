"""Reads what was said in a connection: DNS, HTTP, mail, and the opening of TLS."""

import hashlib
import ipaddress
import re
import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field

MB = 1024 * 1024
MAX_NAMES = 200
MAX_BODY = 64 * MB
METHOD = re.compile(rb"([A-Z]{3,12}) (\S{1,8000}) HTTP/1\.[01]\r?\n")
ANSWER = re.compile(rb"HTTP/1\.[01] (\d{3})[^\r\n]{0,300}\r?\n")
BLANK = re.compile(rb"\r?\n\r?\n")
RECORDS = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}
GREASE = {n << 8 | n for n in range(0x0A, 0x100, 0x10)}  # numbers that mean nothing on purpose
TLS_VERSIONS = {0x304: "13", 0x303: "12", 0x302: "11", 0x301: "10", 0x300: "s3"}
MAIL = re.compile(rb"\r\nDATA\r\n(.*?)\r\n\.\r\n", re.S | re.I)


# DNS


@dataclass
class Lookup:
    name: str
    kind: str
    number: int
    is_answer: bool
    failed: bool = False
    answers: list[str] = field(default_factory=list)


def _name(data: bytes, at: int) -> tuple[str, int]:
    """A name, and where the text after it begins. Names can point back to earlier ones."""
    parts: list[str] = []
    after = None
    for _ in range(MAX_NAMES):
        size = data[at]
        if size >= 0xC0:
            after = at + 2 if after is None else after
            at = (size & 0x3F) << 8 | data[at + 1]
            continue
        at += 1
        if size == 0:
            break
        parts.append(data[at : at + size].decode("latin-1"))
        at += size
    else:
        raise ValueError("a name without an end")
    return ".".join(parts)[:300], at if after is None else after


def dns(data: bytes) -> Lookup | None:
    """The first question of a DNS message, with its answers."""
    try:
        number, flags, questions, answers = struct.unpack_from(">HHHH", data)
        if questions != 1 or flags & 0x7800 or answers > 200:
            return None
        name, at = _name(data, 12)
        kind, group = struct.unpack_from(">HH", data, at)
        at += 4
        if group & 0x7FFF != 1 or not name:
            return None
        failed = flags & 15 == 3
        found = Lookup(name, RECORDS.get(kind, str(kind)), number, bool(flags & 0x8000), failed)
        for _ in range(answers):
            _, at = _name(data, at)
            kind, _, _, size = struct.unpack_from(">HHIH", data, at)
            at += 10
            value = data[at : at + size]
            if (kind, len(value)) in ((1, 4), (28, 16)):
                found.answers.append(str(ipaddress.ip_address(value)))
            elif kind in (2, 5, 12):
                found.answers.append(_name(data, at)[0])
            elif kind == 16:
                found.answers.append(value[1:].decode("latin-1"))
            at += size
    except (IndexError, struct.error, ValueError):
        return None
    return found


# HTTP


@dataclass
class Message:
    """A request or an answer."""

    start: int
    first: tuple[str, ...]  # method and path, or the status
    headers: dict[str, str]
    body: bytes = b""
    whole: bool = True


def requests(data: bytes) -> Iterator[Message]:
    at = 0
    while match := METHOD.match(data, at):
        first = tuple(part.decode("latin-1") for part in match.groups())
        message, at = _message(data, match, first, None)
        yield message


def answers(data: bytes, asked: list[Message]) -> Iterator[Message]:
    at = 0
    number = 0
    while match := ANSWER.match(data, at):
        status = match[1].decode()
        question = asked[number] if number < len(asked) else None
        empty = status in ("204", "304") or status[0] == "1"
        if question and question.first[0] == "HEAD":
            empty = True
        message, at = _message(data, match, (status,), b"" if empty else data)
        if status[0] != "1":  # "100 Continue" comes before the real answer
            number += 1
            yield message


def _message(
    data: bytes, match: re.Match[bytes], first: tuple[str, ...], rest: bytes | None
) -> tuple[Message, int]:
    """``rest`` is what to take if the message does not give a size: nothing, or all there is."""
    # The blank line can directly follow the first one.
    blank = BLANK.search(data, match.end() - 2, match.end() + 256 * 1024)
    if blank is None:
        return Message(match.start(), first, {}, whole=False), len(data)
    headers: dict[str, str] = {}
    for line in data[match.end() : blank.start()].decode("latin-1").split("\n"):
        name, colon, value = line.partition(":")
        if colon:
            headers.setdefault(name.strip().lower(), value.strip())
    at = blank.end()
    message = Message(match.start(), first, headers)
    if rest == b"":
        return message, at
    if "chunked" in headers.get("transfer-encoding", "").lower():
        message.body, at, message.whole = _chunks(data, at)
    elif re.fullmatch(r"\d{1,12}", size := headers.get("content-length", "")):
        message.body = data[at : at + int(size)]
        message.whole = len(message.body) == int(size)
        at += int(size)
    elif rest is not None:
        message.body, at = data[at:], len(data)
    how = headers.get("content-encoding", "").lower()
    if how in ("gzip", "deflate", "x-gzip") and message.body:
        message.body, whole = _unpacked(message.body)
        message.whole &= whole
    return message, at


def _chunks(data: bytes, at: int) -> tuple[bytes, int, bool]:
    parts: list[bytes] = []
    while line := re.compile(rb"([0-9a-fA-F]{1,7})[^\r\n]{0,200}\r?\n").match(data, at):
        size, at = int(line[1], 16), line.end()
        if size == 0:
            end = BLANK.search(data, at - 2, at + 64 * 1024)
            return b"".join(parts), end.end() if end else at, True
        parts.append(data[at : at + size])
        at += size + 2
    return b"".join(parts), len(data), False


def _unpacked(data: bytes) -> tuple[bytes, bool]:
    # Some servers leave out the header of "deflate".
    for bits in (47, -15):
        tool = zlib.decompressobj(bits)
        try:
            made = tool.decompress(data, MAX_BODY)
        except zlib.error:
            continue
        return made, tool.eof
    return data, False


# TLS


@dataclass
class Hello:
    """What a program says to open an encrypted connection. Programs differ in how they say it."""

    server: str
    ja4: str


def tls(data: bytes) -> Hello | None:
    """The start of a TLS connection, which is still readable."""
    try:
        return _hello(data)
    except (IndexError, struct.error):
        return None


def _hello(data: bytes) -> Hello | None:
    if data[:2] != b"\x16\x03" or data[5] != 1:
        return None
    # A long hello is spread over several records.
    parts, at = [], 0
    while data[at : at + 2] == b"\x16\x03" and at < 70_000:
        size = struct.unpack_from(">H", data, at + 3)[0]
        parts.append(data[at + 5 : at + 5 + size])
        at += 5 + size
    hello = b"".join(parts)
    hello = hello[4 : 4 + int.from_bytes(hello[1:4])]
    version = struct.unpack_from(">H", hello)[0]
    at = 34 + 1 + hello[34]
    size = struct.unpack_from(">H", hello, at)[0]
    ciphers = [n for n in _numbers(hello[at + 2 : at + 2 + size]) if n not in GREASE]
    at += 2 + size
    at += 1 + hello[at]
    extensions: dict[int, bytes] = {}
    if at + 2 <= len(hello):
        end = at + 2 + struct.unpack_from(">H", hello, at)[0]
        at += 2
        while at + 4 <= min(end, len(hello)):
            kind, size = struct.unpack_from(">HH", hello, at)
            if kind not in GREASE:
                extensions[kind] = hello[at + 4 : at + 4 + size]
            at += 4 + size
    name = extensions.get(0, b"")
    server = name[5:].decode("latin-1") if len(name) > 5 and name[2] == 0 else ""
    if 43 in extensions:
        offered = [n for n in _numbers(extensions[43][1:]) if n not in GREASE]
        version = max(offered, default=version)
    return Hello(server[:300], _ja4(version, ciphers, extensions, bool(server)))


def _numbers(data: bytes) -> list[int]:
    return [int.from_bytes(data[at : at + 2]) for at in range(0, len(data) - 1, 2)]


def _ja4(version: int, ciphers: list[int], extensions: dict[int, bytes], named: bool) -> str:
    """The JA4 fingerprint, which public lists use to name programs. It is free to use (BSD)."""
    protocols = extensions.get(16, b"")
    first = protocols[3 : 3 + protocols[2]] if len(protocols) > 3 else b""
    offer = "00"
    if first:
        ends = bytes((first[0], first[-1]))
        offer = ends.decode() if ends.isalnum() else ends.hex()[0] + ends.hex()[-1]
    signatures = _numbers(extensions.get(13, b"")[2:])
    listed = ",".join(f"{n:04x}" for n in sorted(extensions) if n not in (0, 16))
    if signatures:
        listed += "_" + ",".join(f"{n:04x}" for n in signatures if n not in GREASE)
    return (
        f"t{TLS_VERSIONS.get(version, '00')}{'d' if named else 'i'}"
        f"{min(len(ciphers), 99):02}{min(len(extensions), 99):02}{offer}"
        f"_{_short(','.join(f'{n:04x}' for n in sorted(ciphers)))}_{_short(listed)}"
    )


def _short(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "0" * 12


# Mail


def mails(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Messages that were handed to a mail server without encryption."""
    if re.match(rb"(?:EHLO|HELO)\b", data, re.I):
        for match in MAIL.finditer(data):
            yield match.start(1), match[1].replace(b"\r\n..", b"\r\n.")
