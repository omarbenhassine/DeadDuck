"""Finds out what an installer made with NSIS does. 7-Zip takes out its files, but not that."""

import bz2
import lzma
import struct
import zlib
from collections.abc import Iterator

SIGNATURE = b"\xef\xbe\xad\xdeNullsoftInst"
LARGEST = 32 * 1024 * 1024
VARIABLES = [
    *(f"${number}" for number in range(10)),
    *(f"$R{number}" for number in range(10)),
    *[
        "$CMDLINE",
        "$INSTDIR",
        "$OUTDIR",
        "$EXEDIR",
        "$LANGUAGE",
        "$TEMP",
        "$PLUGINSDIR",
        "$EXEPATH",
        "$EXEFILE",
    ],
    *["$HWNDPARENT", "$_CLICK", "$_OUTDIR"],
]
FOLDERS = {2: "$SMPROGRAMS", 5: "$DOCUMENTS", 7: "$SMSTARTUP", 11: "$STARTMENU", 16: "$DESKTOP"}
FOLDERS |= {26: "$APPDATA", 28: "$LOCALAPPDATA", 36: "$WINDIR", 37: "$SYSDIR"}
# What the instructions are called in a script, and which of their values are texts.
INSTRUCTIONS = {
    25: ("StrCpy", (1,)),
    31: ("Push", (0,)),
    40: ("ExecShell", (1, 2, 3)),
    41: ("Exec", (0,)),
    45: ("CreateShortcut", (0, 1, 2)),
    51: ("WriteReg", (1, 2, 3)),
}
PUSHES = 31


class NotReadError(Exception):
    pass


def find(data: bytes) -> int | None:
    """Where the installer's own data starts. It lies on a whole multiple of 512 bytes."""
    at = data.find(SIGNATURE)
    while at >= 0:
        if (at - 4) % 512 == 0:
            return at - 4
        at = data.find(SIGNATURE, at + 1)
    return None


def header(data: bytes, start: int) -> bytes:
    """The part with instructions and texts."""
    size, _ = struct.unpack_from("<II", data, start + 20)
    if not 0 < size <= LARGEST:
        raise NotReadError
    body = data[start + 28 :]
    length = struct.unpack_from("<I", body)[0]
    if length == size:
        return body[4 : 4 + size]
    ways = [(body, 4)]  # Everything can be packed together, with the length packed too.
    if length & 0x80000000:
        ways.insert(0, (body[4 : 4 + (length & 0x7FFFFFFF)], 0))
    for packed, skip in ways:
        try:
            made = unpack(packed, size + skip)
        except NotReadError:
            continue
        if len(made) >= size + skip:
            return made[skip : skip + size]
    raise NotReadError


def unpack(body: bytes, size: int) -> bytes:
    for way in (_lzma, _deflate, _bzip2):
        try:
            made = way(body, size)
        except (lzma.LZMAError, zlib.error, OSError, ValueError, struct.error):
            continue
        if len(made) >= size:
            return made
    raise NotReadError


def _lzma(body: bytes, size: int) -> bytes:
    # A first byte of 0 or 1 says whether a filter for programs was used.
    skip = 1 if body[:1] in (b"\x00", b"\x01") and body[1:2] == b"\x5d" else 0
    if body[skip : skip + 1] != b"\x5d":
        raise ValueError
    room = struct.unpack_from("<I", body, skip + 1)[0]
    how = {"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": max(room, 4096)}
    tool = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[how])
    return tool.decompress(body[skip + 5 :], size)


def _deflate(body: bytes, size: int) -> bytes:
    return zlib.decompressobj(-15).decompress(body, size)


def _bzip2(body: bytes, size: int) -> bytes:
    if body[:1] != b"\x31":
        raise ValueError
    return bz2.BZ2Decompressor().decompress(b"BZh9" + body, size)


class Installer:
    def __init__(self, made: bytes) -> None:
        self._data = made
        blocks = [struct.unpack_from("<II", made, 4 + 8 * number) for number in range(5)]
        self._entries, self._count = blocks[2]
        self._texts = blocks[3][0]
        end = blocks[4][0]
        if not 0 < self._entries < self._texts < end <= len(made):
            raise NotReadError
        # The first text is empty, so two zero bytes mean that every letter takes two.
        self._wide = made[self._texts : self._texts + 2] == b"\x00\x00"

    def text(self, number: int) -> str:
        width = 2 if self._wide else 1
        at, made = self._texts + number * width, ""
        while at + width <= len(self._data) and len(made) < 10_000:
            sign = int.from_bytes(self._data[at : at + width], "little")
            at += width
            if sign == 0:
                break
            code = sign if sign <= 4 else {252: 4, 253: 3, 254: 2, 255: 1}.get(sign, 0)
            if code == 0 or (self._wide and sign > 4):
                made += chr(sign) if self._wide else bytes([sign]).decode("cp1252", "replace")
                continue
            low, high = self._data[at : at + 2].ljust(2, b"\x00")
            at += 2
            if code == 4:
                made += chr(low | high << 8) if self._wide else chr(low)
            elif code == 3:
                variable = (low & 0x7F) | (high & 0x7F) << 7
                made += VARIABLES[variable] if variable < len(VARIABLES) else f"$_{variable}"
            elif code == 2:
                made += FOLDERS.get(low, FOLDERS.get(high, "$FOLDER"))
            else:
                made += "$(text)"
        return made

    def instructions(self) -> Iterator[tuple[str, list[str]]]:
        """What the installer does that matters, in the order of its script."""
        for number in range(min(self._count, 200_000)):
            at = self._entries + 28 * number
            if at + 28 > self._texts:
                return
            what, *values = struct.unpack_from("<7i", self._data, at)
            if what not in INSTRUCTIONS or (what == PUSHES and values[1]):
                continue
            name, places = INSTRUCTIONS[what]
            texts = [self.text(values[place]) if values[place] >= 0 else "" for place in places]
            if any(texts):
                yield name, texts
