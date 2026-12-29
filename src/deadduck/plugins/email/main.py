"""Says who sent a message, what speaks against it, and gives its parts back as files."""

import re
from typing import Any

from deadduck_names import DANGEROUS, tricks
from deadduck_plugin import SAMPLE, Result, offset, request
from deadduck_text import indicators

from deadduck.plugins.email import eml, msg
from deadduck.plugins.email.links import MAX_LINKS, host, links, shown
from deadduck.plugins.email.message import Message

LARGEST = 200 * 1024 * 1024
MAX_TEXT = 1024 * 1024
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ADDRESS = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
PASSWORD = re.compile(
    r"\b(?:pass ?(?:word|code|phrase)|pwd|passwort|kennwort|mot de passe|contrase(?:ñ|n)a|senha"
    r"|wachtwoord|пароль)\b[ \t]*"
    r"(?:(?:(?:to|for) [\w ]{1,40}?)?[ \t]*(?:\b(?:is|ist|est|es)\b[ \t]*:?|[:=\u2013-]))?"
    r"[ \t]*[\"'“«(]?([^\s\"'”»<>()]{3,40})",
    re.I,
)
SENTENCE = re.compile(r"^[a-z]+[.,;!?]?$")  # "password reset", not a password
FAILED = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(fail|softfail|permerror)\b", re.I)
PASSED = re.compile(r"\bdmarc\s*=\s*pass\b", re.I)
CHECKED = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]{1,20})\b", re.I)


def domain(address: str) -> str:
    """The last two parts of the name after the @, which is nearly always who owns it."""
    parts = address.rpartition("@")[2].lower().strip(".>").split(".")
    keep = 3 if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else 2
    return ".".join(parts[-keep:])


def passwords(text: str) -> list[str]:
    found = (match.rstrip(".,;:") for match in PASSWORD.findall(text[:MAX_TEXT]))
    return list(dict.fromkeys(word for word in found if word and not SENTENCE.match(word)))[:20]


class Check:
    def __init__(self, data: bytes, message: Message) -> None:
        self.data = data
        self.message = message
        self.result = Result()

    def find(self, *values: str) -> list[dict[str, Any]]:
        """Where the file holds one of these texts. Encoded ones point to the whole start."""
        for value in filter(None, values):
            for encoding in ("utf-8", "utf-16-le"):
                raw = value.encode(encoding, "replace")
                if (start := self.data.find(raw)) >= 0:
                    return [offset(start, len(raw))]
        return [offset(0, min(len(self.data), 512))]

    def run(self) -> None:
        message = self.message
        for damage in message.damage:
            self.result.incomplete(damage)
        self.result.facts = {
            "from": {"name": message.sender_name[:300], "address": message.sender[:300]},
            "reply_to": message.reply_to[:300],
            "to": [target[:300] for target in message.recipients[:100]],
            "subject": message.subject[:1000],
            "date": message.date[:100],
            "headers": [[key[:100], value[:1000]] for key, value in message.headers[:100]],
            "attachments": [
                {"name": item.name[:300], "size": len(item.content)}
                for item in message.attachments[:500]
            ],
        }
        self.sender()
        self.checks_by_the_server()
        self.route()
        self.attachments()
        self.links()
        self.parts()

    def sender(self) -> None:
        message = self.message
        if "@" in message.sender:
            self.result.indicator("email", message.sender, "sender")
        shown = ADDRESS.search(message.sender_name)
        if shown and "@" in message.sender and domain(shown[0]) != domain(message.sender):
            self.result.finding(
                f"Shows the sender as {shown[0]}, but comes from {message.sender}"[:400],
                "high",
                "medium",
                self.find(message.sender_name, "From:"),
                ("T1656", "T1566"),
            )
        if message.reply_to and "@" in message.sender:
            self.result.indicator("email", message.reply_to, "address for replies")
            if domain(message.reply_to) != domain(message.sender):
                self.result.finding(
                    "Replies go to another domain than the sender's",
                    "low",
                    "medium",
                    self.find(message.reply_to, "Reply-To:"),
                    ("T1566",),
                )

    def checks_by_the_server(self) -> None:
        # Only the first one was added by the receiver. A sender can add others below it.
        found = self.message.all("authentication-results")[:1]
        text = found[0] if found else ""
        checks: dict[str, str] = {}
        for name, answer in CHECKED.findall(re.sub(r"\([^()]*\)", " ", text)):
            checks.setdefault(name.lower(), answer.lower())
        self.result.facts["sender_checks"] = checks
        failed = sorted({match[1].upper() for match in FAILED.finditer(text)})
        if failed:
            self.result.finding(
                f"The receiving server could not confirm the sender ({', '.join(failed)} failed)",
                "medium",
                "medium" if "DMARC" in failed else "low",
                self.find("Authentication-Results"),
                ("T1566", "T1656"),
            )
        elif PASSED.search(text):
            self.result.finding(
                "The receiving server confirmed the sender's domain (DMARC)",
                "info",
                "medium",
                self.find("Authentication-Results"),
                reassuring=True,
            )

    def route(self) -> None:
        for value in self.message.all("received") + self.message.all("x-originating-ip"):
            for kind, address in indicators(value):
                if kind in ("ip", "domain"):
                    self.result.indicator(kind, address, "server the message passed through")

    def attachments(self) -> None:
        for item in self.message.attachments:
            where = self.find(item.name, "filename")
            for claim, severity, attack in tricks(item.name):
                self.result.finding(claim, severity, "medium", where, attack)
            if DANGEROUS.search(item.name):
                ending = item.name.rpartition(".")[2].strip().lower()
                self.result.finding(
                    f"Attaches a .{ending} file, which runs or mounts when opened",
                    "medium",
                    "medium",
                    where,
                    ("T1566.001",),
                )

    def links(self) -> None:
        if any(len(html) > MAX_TEXT for html in self.message.html):
            self.result.incomplete("links were looked for only in the first 1 MB of the text")
        found = [link for html in self.message.html for link in links(html[:MAX_TEXT])]
        listed = []
        for text, target in dict.fromkeys(found):
            real = host(target)
            names = shown(text)
            other = bool(names) and all(domain(name) != domain(real) for name in names)
            listed.append({"text": text, "target": target, "other": other})
        # The ones that show another address come first, so that no limit hides them.
        listed.sort(key=lambda link: not link["other"])
        self.result.facts["links"] = listed[:MAX_LINKS]
        self.result.facts["links_found"] = len(listed)
        if listed and listed[0]["other"]:
            text, target = str(listed[0]["text"]), str(listed[0]["target"])
            self.result.finding(
                f"A link shows {shown(text)[0]}, but leads to {host(target)}"[:400],
                "medium",
                "low",  # newsletters do it too, to count who opens a link
                self.find(target, text, "href"),
                ("T1566.002",),
            )

    def parts(self) -> None:
        message = self.message
        text = f"{message.subject}\n{message.text}"
        for html in message.html:
            text += "\n" + msg.plain(html[:MAX_TEXT])
        for kind, value in indicators(message.text[:MAX_TEXT]):
            self.result.indicator(kind, value, "in the message")
        if message.attachments and (found := passwords(text)):
            self.result.facts["passwords"] = found
            self.result.finding(
                f"The message gives a password for what it carries: {found[0]}",
                "medium",
                "medium",
                self.find(found[0]),
                ("T1027.013",),
            )
        files = [(item.name, item.content) for item in message.attachments]
        files += [(f"body-{n}.html", html) for n, html in enumerate(message.html, 1)]
        if message.text.strip():
            files.append(("body.txt", message.text.encode("utf-8", "replace")))
        if message.rtf:
            files.append(("body.rtf", message.rtf))
        self.save(files)

    def save(self, files: list[tuple[str, bytes]]) -> None:
        limits = request()["limits"]
        left = int(limits["output_mb"] * 1024 * 1024 * 0.95)
        for number, (name, content) in enumerate(files):
            if number >= limits["files"] or len(content) > left:
                self.result.incomplete("the message holds more than fits, so parts were left out")
                return
            left -= len(content)
            if content:
                self.result.new_file(name).write_bytes(content)


def main() -> None:
    with SAMPLE.open("rb") as file:
        data = file.read(LARGEST)
    if data:
        reader = msg.read if data.startswith(OLE) else eml.read
        check = Check(data, reader(data))
        check.run()
        result = check.result
    else:
        result = Result()
    if SAMPLE.stat().st_size > LARGEST:
        result.incomplete(f"only the first {LARGEST // 1024**2} MB were read")
    result.save()


if __name__ == "__main__":
    main()
