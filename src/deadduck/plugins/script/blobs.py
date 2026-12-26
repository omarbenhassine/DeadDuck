"""Finds data that a script carries in disguise, and decodes it."""

import base64
import binascii
import re
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

SHORTEST = 16  # bytes after decoding
LARGEST = 32 * 1024 * 1024
MAX_BLOBS = 200

BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{2}){20,}(?![0-9A-Za-z])")
LIST = re.compile(
    r"(?:(?:0x[0-9a-f]{1,2}|&h[0-9a-f]{1,2}|\d{1,3})\s*,\s*){19,}(?:0x[0-9a-f]{1,2}|&h[0-9a-f]{1,2}|\d{1,3})",
    re.I,
)
ESCAPED = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){16,}")
BACKWARDS = re.compile(r"(?<![A-Za-z0-9+/=])={0,2}[A-Za-z0-9+/]{24,}(?![A-Za-z0-9+/=])")
TURNS_ROUND = re.compile(r"\[::-1\]|\|\s*rev\b|\breversed\s*\(")
LAYERS = 200  # how often some tools pack a script into itself
KEY = re.compile(
    r"(?:-bxor|\bxor|\^)\s*\(?\s*(?P<key>0x[0-9a-f]{1,2}|&h[0-9a-f]{1,2}|\d{1,3})\b", re.I
)

FILES = [
    (b"PK\x03\x04", "zip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"%PDF-", "pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"MSCF\x00\x00\x00\x00", "cab"),
    (b"\x7fELF", "elf"),
    (b"\x89PNG\r\n", "png"),
]


@dataclass(frozen=True)
class Blob:
    start: int
    end: int
    encoding: str  # how it was hidden, such as "base64" or "a list of numbers"
    kind: str  # "program", "text", a file ending, or "data" if it is not recognised
    content: bytes


def number(text: str) -> int:
    return int(text[2:], 16) if text[:2].lower() in ("0x", "&h") else int(text)


def recognise(content: bytes) -> str | None:
    if content[:2] == b"MZ" and b"PE\x00\x00" in content[:4096]:
        return "program"
    for start, kind in FILES:
        if content.startswith(start):
            return kind
    return "text" if as_text(content) else None


def as_text(content: bytes) -> str | None:
    """The text these bytes hold, if they clearly are text."""
    if len(content) < 8:
        return None
    if (
        content.startswith(b"\xff\xfe")
        or content[1:40:2].count(0) >= min(len(content), 40) // 2 - 2
    ):
        encoding = "utf-16"
    else:
        encoding = "utf-8"
    try:
        text = content.decode(encoding)
    except UnicodeDecodeError:
        return None
    sample = text[:4000]
    readable = sum(1 for letter in sample if letter.isprintable() or letter in "\r\n\t")
    common = sum(1 for letter in sample if " " <= letter <= "~" or letter in "\r\n\t")
    if readable < len(sample) or common < 0.9 * len(sample):
        return None
    # Random bytes can come out as a few letters. Real scripts have spaces or punctuation.
    return text if re.search(r"[\s(){}:;=/\\.$-]", sample) else None


def unpack(content: bytes) -> tuple[bytes, str] | None:
    for window, name in ((31, "gzip"), (15, "zlib"), (-15, "deflate")):
        try:
            tool = zlib.decompressobj(window)
            made = tool.decompress(content, LARGEST)
        except zlib.error:
            continue
        # Almost any bytes start like raw deflate, so that must end properly too.
        if len(made) >= SHORTEST and (window > 0 or tool.eof):
            return made, name
    return None


def wordy(content: bytes) -> bool:
    """Whether text is mostly words. A wrong key often gives printable nonsense."""
    text = as_text(content) or ""
    words = {word.lower() for word in re.findall(r"[A-Za-z]{4,}", text)}
    return len(words) >= 2 and sum(map(str.isalpha, text)) >= 0.5 * len(text)


def understand(content: bytes, keys: list[int]) -> tuple[str, str, bytes] | None:
    """Try the bytes as they are, unpacked, and with each key used in the script."""
    if kind := recognise(content):
        return kind, "", content
    if packed := unpack(content):
        kind = recognise(packed[0])
        # Random bytes sometimes unpack as raw deflate, but not into anything known.
        if kind or packed[1] != "deflate":
            return kind or "data", f", {packed[1]}", packed[0]
    for key in keys:
        made = bytes(byte ^ key for byte in content)
        results = [(made, "")]
        if packed := unpack(made):
            results.append((packed[0], f", {packed[1]}"))
        for result, how in results:
            kind = recognise(result)
            if kind and (kind != "text" or wordy(result)):
                return kind, f", XOR {key}{how}", result
    return None


def peel(content: bytes) -> bytes:
    """Undo the same trick again while a script holds nothing but the next, packed one."""
    for _ in range(LAYERS):
        text = as_text(content)
        if text is None or len(text) > LARGEST or not re.match(r"\s*exec\s*\(", text):
            break
        inner = [blob for blob in find(text, backwards=True) if blob.kind == "text"]
        if len(inner) != 1 or len(inner[0].content) < 0.3 * len(content):
            break
        content = inner[0].content
    return content


def candidates(text: str, backwards: bool) -> Iterator[tuple[re.Match[str], str, bytes]]:
    for match in LIST.finditer(text):
        values = [number(value) for value in re.split(r"\s*,\s*", match.group())]
        if all(value < 256 for value in values):
            yield match, "a list of numbers", bytes(values)
    for match in HEX.finditer(text):
        yield match, "hexadecimal", bytes.fromhex(match.group())
    for match in ESCAPED.finditer(text):
        yield match, "escaped letters", bytes.fromhex(match.group().replace("\\x", ""))
    if backwards or TURNS_ROUND.search(text):
        for match in BACKWARDS.finditer(text):
            body = match.group()[::-1].rstrip("=")
            if len(body) % 4 != 1:
                content = base64.b64decode(body + "=" * (-len(body) % 4))
                if understand(content, []):
                    yield match, "base64 written backwards", content
    for match in BASE64.finditer(text):
        body = match.group().rstrip("=")
        if len(body) % 4 == 1 or HEX.fullmatch(match.group()):
            continue
        try:
            yield match, "base64", base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
        except binascii.Error:
            continue


def find(text: str, *, backwards: bool = False) -> list[Blob]:
    """The data in a script. ``backwards`` also tries it from the end when the script does not."""
    keys = sorted({number(m["key"]) for m in KEY.finditer(text)} & set(range(1, 256)))[:20]
    found: list[Blob] = []
    for match, encoding, content in candidates(text, backwards):
        if len(found) >= MAX_BLOBS:
            break
        if len(content) < SHORTEST:
            continue
        if understood := understand(content, keys):
            kind, how, made = understood
            found.append(Blob(match.start(), match.end(), encoding + how, kind, made))
        elif (len(content) >= 256 and encoding != "base64") or len(content) >= 2048:
            found.append(Blob(match.start(), match.end(), encoding, "data", content))
    return sorted(found, key=lambda blob: blob.start)
