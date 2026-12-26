"""Builds harmless Windows shortcuts for the tests."""

import struct

CLASS = bytes.fromhex("0114020000000000c000000000000046")
FLAGS = {"description": 0x4, "relative_path": 0x8, "folder": 0x10, "arguments": 0x20, "icon": 0x40}


def item(kind: int, body: bytes) -> bytes:
    return struct.pack("<HB", len(body) + 3, kind) + body


def file_item(name: str) -> bytes:
    """A file in a folder list, with its long name in the block Windows adds."""
    short = b"\x00" + bytes(10) + name[:8].encode() + b"\x00"
    short += b"\x00" * (len(short) % 2 == 0)
    long = name.encode("utf-16-le") + b"\x00\x00"
    block = struct.pack("<HHI", 46 + len(long) + 2, 9, 0xBEEF0004) + bytes(38) + long
    start = 3 + len(short)
    return item(0x32, short + block + struct.pack("<H", start))


def shortcut(
    path: str = "",
    *,
    local: str = "",
    share: str = "",
    environment: str = "",
    machine: str = "",
    window: int = 1,
    **texts: str,
) -> bytes:
    flags, body = 0x80, b""
    if path:
        drive, *parts = path.split("\\")
        listed = item(0x2F, (drive + "\\").encode() + b"\x00") + b"".join(map(file_item, parts))
        flags |= 0x1
        body += struct.pack("<H", len(listed) + 2) + listed + b"\x00\x00"
    if local or share:
        flags |= 0x2
        text = (local or share).encode() + b"\x00"
        if local:
            info = struct.pack("<6I", 28, 1, 0, 28, 0, 28 + len(text)) + text + b"\x00"
        else:
            network = struct.pack("<5I", 20 + len(text), 0, 20, 0, 0x20000) + text
            info = struct.pack("<6I", 28, 2, 0, 0, 28, 28 + len(network)) + network + b"\x00"
        body += struct.pack("<I", len(info) + 4) + info
    for name, flag in FLAGS.items():
        if name in texts:
            flags |= flag
            body += struct.pack("<H", len(texts[name])) + texts[name].encode("utf-16-le")
    if environment:
        body += struct.pack("<II", 788, 0xA0000001) + environment.encode().ljust(260, b"\x00")
        body += environment.encode("utf-16-le").ljust(520, b"\x00")
    if machine:
        # The last identifier is of version 1, which holds a network card's address.
        droid = bytes(6) + b"\x00\x11" + bytes(2) + bytes.fromhex("020000000001")
        body += struct.pack("<4I", 96, 0xA0000003, 88, 0) + machine.encode().ljust(16, b"\x00")
        body += bytes(16) + droid + bytes(16) + droid
    created = 133_500_000_000_000_000
    header = struct.pack("<I16sII3QIIIH10x", 76, CLASS, flags, 0x20, created, 0, 0, 9, 0, window, 0)
    return header + body + bytes(4)
