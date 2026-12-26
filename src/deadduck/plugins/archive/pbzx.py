"""Takes apart "pbzx", the way in which Apple's installers pack files. 7-Zip cannot read it."""

import lzma
import struct
from collections.abc import Iterator
from typing import BinaryIO

MAGIC = b"pbzx"
XZ = b"\xfd7zXZ\x00"
LARGEST = 64 * 1024 * 1024  # one piece; Apple's have 16 MB


def pieces(file: BinaryIO) -> Iterator[bytes]:
    """The contents, piece by piece. Raises ValueError where the file is damaged."""
    file.seek(12)
    while head := file.read(16):
        if len(head) < 16:
            raise ValueError("it ends too early")
        length = struct.unpack(">QQ", head)[1]
        if length > LARGEST:
            raise ValueError("a piece is larger than Apple makes them")
        piece = file.read(length)
        if len(piece) < length:
            raise ValueError("it ends too early")
        if not piece.startswith(XZ):
            yield piece
            continue
        reader = lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=4 * LARGEST)
        try:
            content = reader.decompress(piece, LARGEST)
        except lzma.LZMAError as error:
            raise ValueError(str(error)) from None
        yield content
        if not reader.eof:
            raise ValueError("a piece is larger than Apple makes them")
