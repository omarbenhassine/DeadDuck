"""Reads what 7-Zip cannot: UBI volumes, and the file systems JFFS2 and UBIFS.

Both file systems are logs. Each change is a new entry, and the newest one counts. So all entries
are read, wherever they are, instead of following an index that may be damaged or wrong.
"""

import lzma
import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

import lzallright
from deadduck_parts import flash_sum, jffs2_sum

PAGE = 4096
MAX_FILE = 256 * 1024 * 1024
VOLUME_TABLE = 0x7FFFEFFF
FOLDER, FILE = 4, 8  # as in Linux
MAX_FOLDERS = 60  # above each other


class NotReadError(Exception):
    """Something that a file system may hold and this code cannot read."""


@dataclass
class Log:
    """The newest entries of a file system."""

    root: int = 1
    # (folder, name) -> (age, number, kind); number 0 means that it was deleted
    names: dict[tuple[int, bytes], tuple[int, int, int]] = field(default_factory=dict)
    sizes: dict[int, tuple[int, int]] = field(default_factory=dict)  # number -> (age, size)
    # number -> pieces: (age, place in the file, packing, packed data, size)
    pieces: dict[int, list[tuple[int, int, int, bytes, int]]] = field(default_factory=dict)
    missed: set[str] = field(default_factory=set)

    def files(self) -> Iterator[tuple[str, bytes]]:
        for (folder, name), (_, number, kind) in sorted(self.names.items()):
            if number and kind == FILE and (path := self._path(folder)) is not None:
                yield path + name.decode("utf-8", "replace"), self._content(number)

    @cached_property
    def _above(self) -> dict[int, tuple[int, bytes]]:
        return {n: key for key, (_, n, kind) in self.names.items() if n and kind == FOLDER}

    def _path(self, folder: int) -> str | None:
        path = ""
        for _ in range(MAX_FOLDERS):
            if folder == self.root:
                return path
            if folder not in self._above:
                return f"lost/{path}"
            folder, name = self._above[folder]
            path = f"{name.decode('utf-8', 'replace')}/{path}"
        return None

    def _content(self, number: int) -> bytes:
        size = min(self.sizes.get(number, (0, 0))[1], MAX_FILE)
        content = bytearray()
        for _, start, packing, data, length in sorted(self.pieces.get(number, [])):
            if start >= size:
                continue
            try:
                piece = unpack(packing, data, length)
            except NotReadError as error:
                self.missed.add(str(error))
                continue
            except Exception:  # each library has its own errors for damaged data
                self.missed.add("some contents are damaged")
                continue
            if len(content) < start:
                content.extend(bytes(start - len(content)))
            content[start : start + len(piece)] = piece
        return bytes(content[:size])


def unpack(packing: int, data: bytes, size: int) -> bytes:
    """The numbers of the packings are those of JFFS2."""
    if packing == 0:
        return data
    if packing == 1:
        return bytes(min(size, PAGE * 16))
    if packing == 2:
        return _rtime(data, min(size, PAGE * 16))
    if packing == 6:
        return zlib.decompressobj().decompress(data, PAGE * 16)
    if packing == 60:  # UBIFS leaves out the header of zlib
        return zlib.decompressobj(-15).decompress(data, PAGE * 16)
    if packing == 7:
        return bytes(lzallright.LZOCompressor.decompress(data, min(size, PAGE * 16)))
    if packing == 8:
        chosen = {"id": lzma.FILTER_LZMA1, "dict_size": 0x2000, "lc": 0, "lp": 0, "pb": 0}
        reader = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[chosen])
        return reader.decompress(data, min(size, PAGE * 16))
    raise NotReadError(f"files in packing {packing} were not read")


def _rtime(data: bytes, size: int) -> bytes:
    """JFFS2's own packing: each byte, and how much of what followed it last time repeats."""
    made = bytearray()
    last = [0] * 256
    for at in range(0, len(data) - 1, 2):
        value, repeat = data[at], data[at + 1]
        made.append(value)
        start, last[value] = last[value], len(made)
        for step in range(repeat):
            made.append(made[start + step])
        if len(made) >= size:
            break
    return bytes(made[:size])


def jffs2(data: bytes) -> Log:
    order = "<" if data[0] == 0x85 else ">"
    magic = data[:2]
    log = Log()
    at = 0
    while (at := data.find(magic, at)) >= 0 and at + 12 <= len(data):
        kind, size, check = struct.unpack_from(order + "HII", data, at + 2)
        node = data[at : at + size]
        if at % 4 or size < 12 or len(node) < size or jffs2_sum(node[:8]) != check:
            at += 1
            continue
        if kind == 0xE001 and size >= 40 and _whole(order, node, 32):
            folder, age, number = struct.unpack_from(order + "III", node, 12)
            _newest(log.names, (folder, node[40 : 40 + node[28]]), (age, number, node[29]))
        elif kind == 0xE002 and size >= 68 and _whole(order, node, 60, 64):
            number, age = struct.unpack_from(order + "II", node, 12)
            _newest(log.sizes, number, (age, _number(order, node, 28)))
            start, packed, length = struct.unpack_from(order + "III", node, 44)
            piece = (age, start, node[56], node[68 : 68 + packed], length)
            if length:
                log.pieces.setdefault(number, []).append(piece)
        at += size
    return log


def _whole(order: str, node: bytes, size: int, place: int | None = None) -> bool:
    return jffs2_sum(node[:size]) == _number(order, node, place or size)


def _number(order: str, data: bytes, at: int) -> int:
    return int(struct.unpack_from(order + "I", data, at)[0])


def _newest[K, V: tuple[Any, ...]](table: dict[K, V], key: K, value: V) -> None:
    if key not in table or value[0] >= table[key][0]:
        table[key] = value


UBIFS = b"\x31\x18\x10\x06"
UBIFS_PACKING = {0: 0, 1: 7, 2: 60, 3: 99}
UBIFS_KINDS = {0: FILE, 1: FOLDER}


def ubifs(data: bytes) -> Log:
    log = Log()
    found: dict[tuple[int, int], tuple[int, int, int, bytes, int]] = {}
    at = 0
    while (at := data.find(UBIFS, at)) >= 0 and at + 24 <= len(data):
        check, age, size, kind = struct.unpack_from("<IQIB", data, at + 4)
        node = data[at : at + size]
        if at % 8 or size < 24 or len(node) < size or flash_sum(node[8:]) != check:
            at += 1
            continue
        if kind == 0 and size >= 108:
            _newest(log.sizes, _number("<", node, 24), (age, struct.unpack_from("<Q", node, 48)[0]))
        elif kind == 1 and size >= 48:
            number, block = struct.unpack_from("<II", node, 24)
            length, packing = struct.unpack_from("<IH", node, 40)
            place = (block & 0x1FFFFFFF) * PAGE
            piece = (age, place, UBIFS_PACKING.get(packing, 99), node[48:], length)
            _newest(found, (number, place), piece)
        elif kind == 2 and size >= 56:
            folder, number = _number("<", node, 24), struct.unpack_from("<Q", node, 40)[0]
            length = struct.unpack_from("<H", node, 50)[0]
            entry = (age, number, UBIFS_KINDS.get(node[49], 0))
            _newest(log.names, (folder, node[56 : 56 + length]), entry)
        at += size
    for (number, _), piece in found.items():
        log.pieces.setdefault(number, []).append(piece)
    return log


def volumes(data: bytes, block: int) -> dict[str, bytes]:
    """The contents of each volume. The device spreads their blocks over the whole memory."""
    blocks: dict[int, dict[int, tuple[int, bytes]]] = {}
    count = len(data) // block + 1
    for start in range(0, len(data), block):
        head, content = _volume_block(data[start : start + block])
        if head and content:
            volume, number = struct.unpack_from(">II", head, 8)
            if number < 2 * count:  # a larger number would only waste memory
                age = struct.unpack_from(">Q", head, 40)[0]
                _newest(blocks.setdefault(volume, {}), number, (age, content))
    names = _volume_names(blocks.pop(VOLUME_TABLE, {}))
    made = {}
    for volume, held in sorted(blocks.items()):
        size = max(len(content) for _, content in held.values())
        whole = b"".join(
            held.get(number, (0, b""))[1].ljust(size, b"\xff") for number in range(max(held) + 1)
        )
        made[names.get(volume) or f"volume-{volume}"] = whole
    return made


def _volume_block(raw: bytes) -> tuple[bytes, bytes]:
    if len(raw) < 64 or raw[:4] != b"UBI#":
        return b"", b""
    where, start = struct.unpack_from(">II", raw, 16)
    head = raw[where : where + 64]
    if len(head) < 64 or head[:4] != b"UBI!" or flash_sum(head[:60]) != _number(">", head, 60):
        return b"", b""
    return head, raw[start:]


def _volume_names(table: dict[int, tuple[int, bytes]]) -> dict[int, str]:
    names = {}
    for _, content in table.values():
        for number in range(min(128, len(content) // 172)):
            entry = content[172 * number : 172 * number + 172]
            if flash_sum(entry[:168]) == _number(">", entry, 168) and any(entry[:4]):
                length = struct.unpack_from(">H", entry, 14)[0]
                names[number] = entry[16 : 16 + min(length, 127)].decode("utf-8", "replace")
    return names
