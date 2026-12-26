"""What DeadDuck keeps of a message, whatever format it came in."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Attachment:
    name: str
    content: bytes


@dataclass
class Message:
    headers: list[tuple[str, str]] = field(default_factory=list)  # as sent, in order
    subject: str = ""
    sender_name: str = ""
    sender: str = ""
    reply_to: str = ""
    recipients: list[str] = field(default_factory=list)
    date: str = ""
    text: str = ""
    html: list[bytes] = field(default_factory=list)
    rtf: bytes = b""
    attachments: list[Attachment] = field(default_factory=list)
    damage: list[str] = field(default_factory=list)

    def all(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name]
