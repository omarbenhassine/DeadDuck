"""Reads messages in the format they travel in (.eml)."""

import email
import email.message
import re
from email.errors import CloseBoundaryNotFoundDefect, MessageDefect, StartBoundaryNotFoundDefect
from email.header import decode_header
from email.utils import getaddresses
from typing import Any

from deadduck.plugins.email.message import Attachment, Message
from deadduck.plugins.email.tnef import TNEF, unpack

MAX_PARTS = 2000


def words(value: object) -> str:
    """A header's text, with its encoded words decoded."""
    text = re.sub(r"\s*\r?\n\s*", " ", str(value))
    try:
        parts = decode_header(text)
    except (ValueError, LookupError, MessageDefect):
        return text
    return "".join(
        part if isinstance(part, str) else decode(part, encoding) for part, encoding in parts
    ).strip()


def decode(data: bytes, encoding: str | None) -> str:
    try:
        return data.decode(encoding or "utf-8", "replace")
    except (LookupError, ValueError):
        return data.decode("latin-1")


def body(part: email.message.Message) -> bytes:
    try:
        content = part.get_payload(decode=True)
    except (ValueError, LookupError, AssertionError):
        content = None
    if isinstance(content, bytes):
        return content
    raw = part.get_payload()
    return raw.encode("utf-8", "surrogateescape") if isinstance(raw, str) else b""


def address(value: str) -> tuple[str, str]:
    """The name shown and the real address."""
    found = getaddresses([value], strict=False)
    return found[0] if found else ("", "")


def read(data: bytes) -> Message:
    source = email.message_from_bytes(data)
    message = Message(headers=[(key, words(value)) for key, value in source.items()])
    first = {key.lower(): value for key, value in reversed(message.headers)}
    message.subject = first.get("subject", "")
    message.sender_name, message.sender = address(first.get("from", ""))
    message.reply_to = address(first.get("reply-to", ""))[1]
    message.date = first.get("date", "")
    message.recipients = [
        target
        for _, target in getaddresses(message.all("to") + message.all("cc"), strict=False)
        if target
    ]
    if not message.headers:
        message.damage.append("the message has no headers")
    else:  # Without headers there are no parts, and the text would be the same file again.
        _parts(source, message)
    return message


def messages(parts: list[Any]) -> list[email.message.Message]:
    return [part for part in parts if isinstance(part, email.message.Message)]


def _parts(source: email.message.Message, message: Message) -> None:
    waiting = [source]
    count = 0
    while waiting:
        part = waiting.pop(0)
        count += 1
        if count > MAX_PARTS:
            message.damage.append(f"only the first {MAX_PARTS} parts were read")
            return
        for defect in part.defects:
            if isinstance(defect, CloseBoundaryNotFoundDefect | StartBoundaryNotFoundDefect):
                message.damage.append("the message is cut off or damaged")
        kind = part.get_content_type()
        inside = part.get_payload()
        if kind == "message/rfc822" and isinstance(inside, list):
            for number, inner in enumerate(messages(inside)):
                name = file_name(part) or f"message-{count + number}.eml"
                message.attachments.append(Attachment(name, inner.as_bytes(unixfrom=False)))
        elif isinstance(inside, list):
            waiting = messages(inside) + waiting
        else:
            _leaf(part, kind, count, message)


def _leaf(part: email.message.Message, kind: str, count: int, message: Message) -> None:
    content = body(part)
    name = file_name(part)
    attached = (part.get_content_disposition() or "") == "attachment"
    if content.startswith(TNEF):
        found, damaged = unpack(content)
        message.attachments += found
        if damaged:
            message.damage.append("an attachment in Outlook's own format is damaged")
    elif kind == "text/html" and not attached and not name:
        message.html.append(content)
    elif kind == "text/plain" and not attached and not name:
        encoding = part.get_param("charset")
        message.text += decode(content, encoding if isinstance(encoding, str) else None) + "\n"
    elif content:
        ending = kind.partition("/")[2] if re.fullmatch(r"[\w.+-]+/[\w.+-]+", kind) else "bin"
        message.attachments.append(Attachment(name or f"part-{count}.{ending}", content))


def file_name(part: email.message.Message) -> str:
    try:
        name = part.get_filename()
    except (ValueError, LookupError):
        name = None
    return words(name) if name else ""
