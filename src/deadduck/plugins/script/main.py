"""Makes a script readable, says what it does, and takes out what it hides."""

import re
from dataclasses import dataclass
from typing import Any

from deadduck_plugin import SAMPLE, Result, offset, request

from deadduck.plugins.script.behaviour import BEHAVIOURS, FETCH_AND_RUN
from deadduck.plugins.script.blobs import find
from deadduck.plugins.script.simplify import LARGEST, simplify

ENDINGS = {
    "script/powershell": "ps1",
    "script/javascript": "js",
    "script/vbscript": "vbs",
    "script/batch": "bat",
}
MAX_CHILDREN = 100
MAX_PLACES = 10


@dataclass(frozen=True)
class Source:
    """A script's text, where every position can be traced back to the file."""

    text: str
    start: int  # bytes before the text
    width: int  # bytes for each letter

    @classmethod
    def read(cls, data: bytes) -> "Source":
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            order = "utf-16-le" if data[0] == 0xFF else "utf-16-be"
            # "surrogatepass" keeps two bytes for each letter, and so every position.
            text = data[2:].decode("utf-16-le" if order.endswith("le") else order, "replace")
            return cls(text, 2, 2)
        if len(data) > 3 and data[1] == 0 and data[3] == 0:
            return cls(data.decode("utf-16-le", "replace"), 0, 2)
        # One letter for each byte. The words that matter in scripts are plain ASCII.
        skip = 3 if data.startswith(b"\xef\xbb\xbf") else 0
        return cls(data[skip:].decode("latin-1"), skip, 1)

    def at(self, start: int, end: int) -> dict[str, Any]:
        return offset(self.start + start * self.width, max(1, end - start) * self.width)

    def save(self, text: str) -> bytes:
        return text.encode("latin-1", "replace") if self.width == 1 else text.encode("utf-8")


class Script:
    def __init__(self, source: Source, kind: str, size: int, result: Result) -> None:
        self.source = source
        self.kind = kind
        self.size = size
        self.result = result
        self.children = 0
        self.hidden = False  # whether making it readable showed new behaviour

    def everything(self) -> dict[str, object]:
        return offset(0, self.size)

    def run(self) -> None:
        if "#@~^" in self.source.text:
            self.result.incomplete("Microsoft's encoded script format is not decoded yet")
            start = self.source.text.index("#@~^")
            self.result.finding(
                "Script is stored in Microsoft's encoded format, which hides its text",
                "medium",
                "high",
                [self.source.at(start, start + 4)],
                ("T1027.010",),
            )
            return
        if self.kind in ("script/hta", "script/wsf"):
            self.take_out_blocks()
        simple = simplify(self.source.text, self.kind)
        self.behaviours(simple)
        self.blobs(simple)
        self.readable(simple)

    def take_out_blocks(self) -> None:
        """Give each script inside a page back as its own file."""
        pattern = r"<script\b(?P<about>[^>]*)>(?P<body>.*?)(?:</script\s*>|\Z)"
        for match in re.finditer(pattern, self.source.text, re.I | re.S):
            body = match["body"]
            body = re.sub(r"^\s*(?:<!\[CDATA\[|<!--)|(?:\]\]>|-->)\s*$", "", body)
            if body.strip():
                visual = re.search(r"vbs|visualbasic", match["about"], re.I)
                self.child(f"script.{'vbs' if visual else 'js'}", self.source.save(body))

    def behaviours(self, simple: str) -> None:
        seen: dict[str, dict[str, object]] = {}
        for behaviour in BEHAVIOURS:
            original = [m.span() for m in behaviour.pattern.finditer(self.source.text)]
            if original:
                places = [self.source.at(*span) for span in original[:MAX_PLACES]]
            elif behaviour.pattern.search(simple):
                places = [self.everything()]  # Visible only once the script is made readable.
            else:
                continue
            seen[behaviour.claim] = places[0]
            hidden = "" if original else " (hidden in the script)"
            self.hidden = self.hidden or not original
            self.result.finding(
                behaviour.claim + hidden,
                behaviour.severity,
                behaviour.confidence,
                places,
                behaviour.attack,
            )
        fetch, runs = FETCH_AND_RUN
        if fetch in seen and (run := next((claim for claim in runs if claim in seen), None)):
            self.result.finding(
                "Downloads something and can run it",
                "medium",
                "medium",
                [seen[fetch], seen[run]],
                ("T1105", "T1059"),
            )

    def blobs(self, simple: str) -> None:
        done = set()
        for text, in_original in ((self.source.text, True), (simple, False)):
            for blob in find(text):
                if blob.content in done:
                    continue
                done.add(blob.content)
                place = self.source.at(blob.start, blob.end) if in_original else self.everything()
                what, severity = {
                    "program": ("a Windows program", "high"),
                    "text": ("text", "low"),  # what the text does is judged on its own
                    "data": ("unrecognised data", "low"),
                    "png": ("a picture", "info"),
                }.get(blob.kind, (f"a {blob.kind} file", "low"))
                self.result.finding(
                    f"Hides {what} as {blob.encoding}",
                    severity,
                    "medium",
                    [place],
                    ("T1027.013", "T1140"),
                )
                ending = {"program": "exe", "text": "txt", "data": "bin"}.get(blob.kind, blob.kind)
                self.child(f"decoded-{self.children + 1}.{ending}", blob.content)

    def readable(self, simple: str) -> None:
        """Keep the readable version if it differs, and say so if the difference hid something."""
        before, after = ("".join(text.split()) for text in (self.source.text, simple))
        if before == after or not simple.strip():
            return
        self.result.facts["made_readable"] = True
        self.child(f"readable.{ENDINGS.get(self.kind, 'txt')}", self.source.save(simple))
        if self.hidden or len(after) < 0.7 * len(before):
            self.result.finding(
                "Script text was written in a way that hides its meaning",
                "medium",
                "high" if self.hidden else "medium",
                [self.everything()],
                ("T1027.010",),
            )

    def child(self, name: str, content: bytes) -> None:
        self.children += 1
        if self.children > MAX_CHILDREN:
            self.result.incomplete(f"only the first {MAX_CHILDREN} hidden parts were taken out")
        elif content:
            self.result.new_file(name, "decoded").write_bytes(content)


def main() -> None:
    result = Result()
    size = SAMPLE.stat().st_size
    if size > LARGEST:
        result.incomplete(f"only the first {LARGEST // 1024**2} MB were read")
    with SAMPLE.open("rb") as file:
        data = file.read(LARGEST)
    if data:
        kind = request()["type"] or "script/unknown"
        Script(Source.read(data), kind, len(data), result).run()
    result.save()


if __name__ == "__main__":
    main()
