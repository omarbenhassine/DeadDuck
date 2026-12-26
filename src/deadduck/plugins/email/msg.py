"""Reads messages saved by Outlook (.msg)."""

import email
import re
import struct
from collections.abc import Sequence
from typing import Any

import olefile

from deadduck.plugins.email.eml import address, words
from deadduck.plugins.email.message import Attachment, Message

MAX_DEPTH = 5
DICTIONARY = (
    rb"{\rtf1\ansi\mac\deff0\deftab720{\fonttbl;}{\f0\fnil \froman \fswiss \fmodern \fscript "
    rb"\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\colortbl\red0\green0\blue0"
    b"\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx"
)
SUBJECT, HEADERS, TEXT, HTML, RTF = "0037", "007D", "1000", "1013", "1009"
SENDER_NAME, SENDER, SENDER_SMTP, RECIPIENTS = "0C1A", "0C1F", "5D01", "0E04"
CONTENT, LONG_NAME, SHORT_NAME, SHOWN_NAME = "3701", "3707", "3704", "3001"


def read(data: bytes) -> Message:
    message = Message()
    try:
        with olefile.OleFileIO(data) as ole:
            _Folder(ole, [], message.damage).fill(message, 0)
    except Exception:
        # olefile raises many kinds of error for damaged files.
        message.damage.append("the message is damaged")
    return message


class _Folder:
    """One message, which may lie inside another as an attachment."""

    def __init__(self, ole: Any, path: Sequence[str], damage: list[str]) -> None:
        self.ole = ole
        self.path = list(path)
        self.damage = damage

    def raw(self, *names: str) -> bytes:
        path = [*self.path, *names]
        if not self.ole.exists(path):
            return b""
        try:
            content: bytes = self.ole.openstream(path).read()
        except OSError:
            self.damage.append("a part of the message is damaged")
            return b""
        return content

    def text(self, kind: str) -> str:
        wide = self.raw(f"__substg1.0_{kind}001F")
        if wide:
            return wide.decode("utf-16-le", "replace").rstrip("\x00")
        return self.raw(f"__substg1.0_{kind}001E").decode("cp1252", "replace").rstrip("\x00")

    def fill(self, message: Message, depth: int) -> None:
        message.subject = self.text(SUBJECT)
        message.text = self.text(TEXT)
        if html := self.raw(f"__substg1.0_{HTML}0102") or self.text(HTML).encode():
            message.html.append(html)
        elif rtf := self.raw(f"__substg1.0_{RTF}0102"):
            message.rtf = unpack_rtf(rtf)
        self.sender(message)
        for name in self.folders("__attach_version1.0_"):
            attachment = _Folder(self.ole, [*self.path, name], self.damage)
            attachment.attached(message, depth)
        if not (message.headers or message.subject or message.text or message.attachments):
            self.damage.append("no message was found inside")

    def sender(self, message: Message) -> None:
        if headers := self.text(HEADERS):
            found = email.message_from_string(headers.lstrip())
            message.headers = [(key, words(value)) for key, value in found.items()]
        first = {key.lower(): value for key, value in reversed(message.headers)}
        name, sender = address(first.get("from", ""))
        # Mail inside a company has no headers and an address without "@".
        message.sender_name = name or self.text(SENDER_NAME)
        message.sender = sender or self.text(SENDER_SMTP) or self.text(SENDER)
        message.reply_to = address(first.get("reply-to", ""))[1]
        message.date = first.get("date", "")
        message.recipients = [
            part.strip() for part in self.text(RECIPIENTS).split(";") if part.strip()
        ]

    def folders(self, prefix: str) -> list[str]:
        found = {
            entry[len(self.path)]
            for entry in self.ole.listdir(streams=True, storages=True)
            if len(entry) > len(self.path)
            and entry[: len(self.path)] == self.path
            and entry[len(self.path)].startswith(prefix)
        }
        return sorted(found)

    def attached(self, message: Message, depth: int) -> None:
        name = self.text(LONG_NAME) or self.text(SHORT_NAME) or self.text(SHOWN_NAME)
        if content := self.raw(f"__substg1.0_{CONTENT}0102"):
            message.attachments.append(Attachment(name or "(no name)", content))
            return
        inner = [*self.path, f"__substg1.0_{CONTENT}000D"]
        if not self.ole.exists(inner):
            return
        if depth >= MAX_DEPTH:
            self.damage.append(f"messages more than {MAX_DEPTH} levels deep were not read")
            return
        # A message inside this one is not a file of its own, so its parts join this message's.
        found = Message()
        _Folder(self.ole, inner, self.damage).fill(found, depth + 1)
        message.text += f"\n\n--- Attached message: {found.subject}\n{found.text}"
        message.html += found.html
        message.attachments += found.attachments


def unpack_rtf(data: bytes) -> bytes:
    """Undo Outlook's compression of formatted text (MS-OXRTFCP)."""
    if len(data) < 16:
        return b""
    size, method = struct.unpack_from("<I4s", data, 4)
    if method != b"LZFu":
        return data[16 : 16 + size]
    window = bytearray(DICTIONARY.ljust(4096, b"\x00"))
    write, at, made = len(DICTIONARY), 16, bytearray()
    while at < len(data) and len(made) < size:
        flags = data[at]
        at += 1
        for bit in range(8):
            if not flags >> bit & 1:
                piece = data[at : at + 1]
                at += 1
            else:
                pair = int.from_bytes(data[at : at + 2].ljust(2, b"\x00"))
                at += 2
                start, length = pair >> 4, (pair & 15) + 2
                if start == write % 4096 or at > len(data):
                    return bytes(made)
                piece = b""
                for step in range(length):
                    # Written at once, because a piece may overlap itself.
                    letter = window[(start + step) % 4096]
                    window[(write + step) % 4096] = letter
                    piece += bytes([letter])
                write += length
                made += piece
                continue
            if piece:
                window[write % 4096] = piece[0]
                write += 1
                made += piece
    return bytes(made)


def plain(html: bytes) -> str:
    """Roughly the text a reader sees."""
    text = re.sub(rb"(?is)<(script|style)\b.*?</\1\s*>|<[^>]*>", b" ", html)
    return re.sub(r"&nbsp;|&#160;|\s+", " ", text.decode("utf-8", "replace"))
