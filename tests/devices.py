"""Small firmware images that run on nothing."""

import struct
import zlib
from collections.abc import Mapping

ERASED = 0xFFFFFFFF
FOLDER, FILE = 4, 8


def _padded(data: bytes, size: int, with_: bytes = b"\xff") -> bytes:
    return data + with_ * (-len(data) % size)


def _tree(files: Mapping[str, bytes]) -> list[tuple[int, str, int, bytes | None]]:
    """Each folder and file as: folder, name, number, contents."""
    numbers = {"": 1}
    rows: list[tuple[int, str, int, bytes | None]] = []
    for path, content in files.items():
        above = ""
        for step in path.split("/")[:-1]:
            here = f"{above}{step}/"
            if here not in numbers:
                numbers[here] = len(rows) + 100
                rows.append((numbers[above], step, numbers[here], None))
            above = here
        rows.append((numbers[above], path.split("/")[-1], len(rows) + 100, content))
    return rows


def jffs2(files: Mapping[str, bytes], order: str = "<", packing: int = 6) -> bytes:
    made = b""
    for age, (folder, name, number, content) in enumerate(_tree(files), 1):
        title = name.encode()
        kind = FOLDER if content is None else FILE
        made += jffs2_name(order, folder, age, number, title, kind)
        for start in range(0, len(content or b""), 4096):
            piece = (content or b"")[start : start + 4096]
            packed = zlib.compress(piece) if packing == 6 else piece
            body = struct.pack(order + "IIIHHI", number, start + 1, 0, 0, 0, len(content or b""))
            body += bytes(12) + struct.pack(order + "III", start, len(packed), len(piece))
            body += bytes([packing, 0, 0, 0])
            made += _jffs2_node(order, 0xE002, body, _sum(packed), packed)
    return made


def jffs2_name(order: str, folder: int, age: int, number: int, name: bytes, kind: int) -> bytes:
    body = struct.pack(order + "IIII", folder, age, number, 0) + bytes([len(name), kind, 0, 0])
    return _jffs2_node(order, 0xE001, body, _sum(name), name, first=True)


def _jffs2_node(
    order: str, kind: int, body: bytes, check: int, data: bytes, *, first: bool = False
) -> bytes:
    size = 12 + len(body) + 8 + len(data)
    head = struct.pack(order + "HHI", 0x1985, kind, size)
    head += struct.pack(order + "I", _sum(head))
    # A name has the sum of its header first, and contents have it second.
    whole = _sum(head + body)
    sums = (whole, check) if first else (check, whole)
    return _padded(head + body + struct.pack(order + "II", *sums) + data, 4)


def _sum(data: bytes) -> int:
    return zlib.crc32(data, ERASED) ^ ERASED


def ubifs(files: Mapping[str, bytes], packing: int = 2) -> bytes:
    made = _ubifs_node(1, 6, bytes(12) + struct.pack("<II", 4096, 100) + bytes(100))
    for folder, name, number, content in _tree(files):
        kind = 1 if content is None else 0
        entry = struct.pack("<IIQQBBHI", folder, 0, 0, number, 0, kind, len(name), 0)
        made += _ubifs_node(number, 2, entry + name.encode() + b"\x00")
        if content is None:
            continue
        inode = struct.pack("<IIQQQ", number, 0, 0, 0, len(content))
        made += _ubifs_node(number, 0, inode + bytes(104))
        for start in range(0, len(content), 4096):
            piece = content[start : start + 4096]
            packed = zlib.compress(piece)[2:-4] if packing == 2 else piece
            key = struct.pack("<IIQ", number, 1 << 29 | start // 4096, 0)
            made += _ubifs_node(
                number, 1, key + struct.pack("<IHH", len(piece), packing, 0) + packed
            )
    return _padded(made, 4096)


def _ubifs_node(age: int, kind: int, body: bytes) -> bytes:
    rest = struct.pack("<QIBBH", age, 24 + len(body), kind, 0, 0) + body
    check = zlib.crc32(rest) ^ ERASED
    return _padded(b"\x31\x18\x10\x06" + struct.pack("<I", check) + rest, 8)


def ubi(volumes: Mapping[str, bytes], block: int = 16384) -> bytes:
    """The blocks lie in reverse order, as nothing on such memory stays in place."""
    room = block - 128
    table = b""
    for name in volumes:
        entry = struct.pack(">IIIBBH", 9, 1, 0, 1, 0, len(name)) + name.encode().ljust(152, b"\x00")
        table += entry + struct.pack(">I", zlib.crc32(entry) ^ ERASED)
    blocks = [_ubi_block(0x7FFFEFFF, 0, table, block)]
    for number, content in enumerate(volumes.values()):
        for at in range(0, len(content), room):
            blocks.append(_ubi_block(number, at // room, content[at : at + room], block))
    return b"".join(reversed(blocks))


def _ubi_block(volume: int, number: int, content: bytes, block: int) -> bytes:
    outer = b"UBI#\x01" + bytes(11) + struct.pack(">II", 64, 128)
    inner = b"UBI!\x01\x01\x00\x00" + struct.pack(">II", volume, number)
    return _padded(_ubi_head(outer) + _ubi_head(inner) + content, block)


def _ubi_head(data: bytes) -> bytes:
    data = data.ljust(60, b"\x00")
    return data + struct.pack(">I", zlib.crc32(data) ^ ERASED)


def uimage(content: bytes, name: str = "Example") -> bytes:
    """What the boot loader U-Boot starts."""
    end = struct.pack(">IIIIBBBB", len(content), 0, 0, zlib.crc32(content), 5, 5, 2, 1)
    end += name.encode().ljust(32, b"\x00")
    check = zlib.crc32(b"\x27\x05\x19\x56" + bytes(8) + end)
    return b"\x27\x05\x19\x56" + struct.pack(">II", check, 0) + end + content


def ramdisk(files: Mapping[str, bytes]) -> bytes:
    made = b""
    for name, content in [*files.items(), ("TRAILER!!!", b"")]:
        title = name.encode() + b"\x00"
        fields = [1, 0o100755, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(title), 0]
        made += _padded(b"070701" + b"".join(b"%08X" % value for value in fields) + title, 4, b"\0")
        made += _padded(content, 4, b"\x00")
    return made
