"""Undoes the encodings that data in a PDF can have."""

import base64
import re
import zlib
from typing import Any

from deadduck.plugins.pdf.syntax import Dict, Name

LARGEST = 64 * 1024 * 1024
PICTURES = {"DCTDecode", "DCT", "JPXDecode", "CCITTFaxDecode", "CCF", "JBIG2Decode"}


class UnreadableError(Exception):
    pass


def undo(data: bytes, about: Dict) -> bytes:
    """The data as it was before it was encoded. Pictures keep their own format."""
    names = about.get("Filter") or about.get("F") or []
    settings = about.get("DecodeParms") or about.get("DP") or []
    names = names if isinstance(names, list) else [names]
    settings = settings if isinstance(settings, list) else [settings]
    for number, name in enumerate(names[:10]):
        if name in PICTURES:
            return data
        if not isinstance(name, Name):
            raise UnreadableError("an encoding is not named")
        data = _step(data, name)
        if number < len(settings) and isinstance(settings[number], Dict):
            data = _predicted(data, settings[number])
    return data


def _step(data: bytes, name: str) -> bytes:
    if name in ("FlateDecode", "Fl"):
        return _inflate(data)
    if name in ("ASCIIHexDecode", "AHx"):
        digits = re.sub(rb"[^0-9A-Fa-f]", b"", data.partition(b">")[0])
        return bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode())
    if name in ("ASCII85Decode", "A85"):
        try:
            return base64.a85decode(data.partition(b"~")[0].strip(), ignorechars=b" \t\n\r\x0b\x00")
        except ValueError:
            raise UnreadableError("base-85 text is damaged") from None
    if name in ("LZWDecode", "LZW"):
        return _lzw(data)
    if name in ("RunLengthDecode", "RL"):
        return _runs(data)
    if name == "Crypt":
        return data
    raise UnreadableError(f"the encoding {name[:40]} is not known")


def _inflate(data: bytes) -> bytes:
    for window, start in ((15, data), (15, data.lstrip(b"\r\n")), (-15, data[2:])):
        tool = zlib.decompressobj(window)
        made = b""
        try:
            made = tool.decompress(start, LARGEST)
        except zlib.error:
            # Take what comes before the damage, as PDF readers do.
            made = _until_damage(start, window)
        if made:
            return made
    if len(data) > 20:
        raise UnreadableError("compressed data is damaged")
    return b""


def _until_damage(data: bytes, window: int) -> bytes:
    tool, made = zlib.decompressobj(window), bytearray()
    try:
        for at in range(0, len(data), 64):
            made += tool.decompress(data[at : at + 64], LARGEST)
            if len(made) > LARGEST:
                break
    except zlib.error:
        pass
    return bytes(made)


def _lzw(data: bytes) -> bytes:
    table = [bytes([value]) for value in range(256)] + [b"", b""]
    made, before = bytearray(), b""
    width, bits, held = 9, 0, 0
    for byte in data:
        held = (held << 8 | byte) & 0xFFFFFFFF
        bits += 8
        if bits < width:
            continue
        bits -= width
        code = held >> bits & ((1 << width) - 1)
        if code == 257 or len(made) > LARGEST:
            break
        if code == 256:
            del table[258:]
            width, before = 9, b""
            continue
        if code < len(table):
            entry = table[code]
        elif before:
            entry = before + before[:1]
        else:
            break
        made += entry
        if before and len(table) < 4096:
            table.append(before + entry[:1])
        before = entry
        width = min(max((len(table) + 1).bit_length(), 9), 12)
    return bytes(made)


def _runs(data: bytes) -> bytes:
    made, at = bytearray(), 0
    while at < len(data) and data[at] != 128 and len(made) < LARGEST:
        length = data[at]
        if length < 128:
            made += data[at + 1 : at + 2 + length]
            at += 2 + length
        else:
            made += data[at + 1 : at + 2] * (257 - length)
            at += 2
    return bytes(made)


def _predicted(data: bytes, about: Dict) -> bytes:
    def number(key: str, usual: int) -> int:
        value: Any = about.get(key)
        return value if isinstance(value, int) and 0 < value < 100_000 else usual

    kind = number("Predictor", 1)
    colours, depth = number("Colors", 1), number("BitsPerComponent", 8)
    row = (number("Columns", 1) * colours * depth + 7) // 8
    if kind < 10 or colours * depth % 8:
        return data  # Only pictures use the others.
    step = max(colours * depth // 8, 1)
    made, above = bytearray(), bytearray(row)
    for at in range(0, len(data), row + 1):
        how, line = data[at], bytearray(data[at + 1 : at + 1 + row])
        for spot in range(len(line)):
            left = line[spot - step] if spot >= step else 0
            corner = above[spot - step] if spot >= step else 0
            line[spot] = (line[spot] + _guess(how, left, above[spot], corner)) & 255
        made += line
        above = line.ljust(row, b"\x00")
    return bytes(made)


def _guess(how: int, left: int, up: int, corner: int) -> int:
    if how == 4:
        sides = sorted(
            (abs(left + up - corner - value), order, value)
            for order, value in enumerate((left, up, corner))
        )
        return sides[0][2]
    return (0, left, up, (left + up) // 2)[how] if how < 4 else 0
