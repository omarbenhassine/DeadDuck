"""Builds the practice case from the readable files in this folder.

Usage: python build.py. It writes practice-case.eml one folder up. The same sources always give the
same bytes, and a test compares them. The installed program holds only the finished message, so
that no readable script lies on a user's disk.
"""

import base64
import struct
import zlib
from pathlib import Path

HERE = Path(__file__).parent
RESULT = HERE.parent / "practice-case.eml"
PASSWORD = "BlueHarbor7"  # noqa: S105 - it stands in the message too
DATE = (2026 - 1980) << 9 | 12 << 5 | 1
TIME = 9 << 11
HEAD = """\
Received: from mail.example.net (mail.example.net [192.0.2.25])
 by mx.example.org; Tue, 01 Dec 2026 09:00:00 +0000
Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=example.com; dmarc=fail
From: "Accounts team" <accounts@example.com>
Reply-To: accounts@example.net
To: office@example.org
Subject: Invoice for December
Date: Tue, 01 Dec 2026 09:00:00 +0000
Message-ID: <practice-case@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="practice"

--practice
Content-Type: text/plain; charset="utf-8"

{text}
--practice
Content-Type: application/zip; name="invoice.zip"
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="invoice.zip"

{attachment}
--practice--
"""


def text(name: str) -> str:
    return (HERE / name).read_text("utf-8")


def script() -> bytes:
    command = base64.b64encode(text("command.ps1").strip().encode("utf-16-le")).decode()
    return text("practice-script.js").replace("{command}", command).encode()


def locked(data: bytes, password: bytes) -> bytes:
    """ZIP's old encryption, which every program can open. It is weak, and need not be more."""
    keys = [0x12345678, 0x23456789, 0x34567890]

    def step(crc: int, byte: int) -> int:
        # zlib turns the bits of its start and result round, and this format does not.
        return zlib.crc32(bytes([byte]), crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF

    def update(byte: int) -> None:
        keys[0] = step(keys[0], byte)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = step(keys[2], keys[1] >> 24)

    for byte in password:
        update(byte)
    made = bytearray()
    for byte in data:
        mix = (keys[2] | 2) & 0xFFFF
        made.append(byte ^ (mix * (mix ^ 1) >> 8 & 0xFF))
        update(byte)
    return bytes(made)


def archive(name: bytes, content: bytes) -> bytes:
    """A locked ZIP with one file. Its start is fixed instead of random, for the same bytes."""
    check = zlib.crc32(content)
    data = locked(b"practice---" + bytes([check >> 24]) + content, PASSWORD.encode())
    about = struct.pack(
        "<HHHHHIIIHH", 20, 1, 0, TIME, DATE, check, len(data), len(content), len(name), 0
    )
    entry = b"PK\x03\x04" + about + name + data
    listed = b"PK\x01\x02" + struct.pack("<H", 20) + about + struct.pack("<HHHII", 0, 0, 0, 0, 0)
    listed += name
    end = struct.pack("<HHHHIIH", 0, 0, 1, 1, len(listed), len(entry), 0)
    return entry + listed + b"PK\x05\x06" + end


def build() -> bytes:
    # ClamAV calls every archive with an "invoice.js" in it a Trojan, only for that name. So the
    # name says what the script is.
    attachment = base64.encodebytes(archive(b"practice-script.js", script())).decode().strip()
    return HEAD.format(text=text("message.txt").strip(), attachment=attachment).encode()


if __name__ == "__main__":
    RESULT.write_bytes(build())
