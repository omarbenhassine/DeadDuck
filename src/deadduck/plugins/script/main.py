"""Makes a script readable, says what it does, and takes out what it hides."""

import re

from deadduck_marshal import DamagedError, code_of
from deadduck_plugin import SAMPLE, Result, offset, request
from deadduck_text import Source

from deadduck.plugins.script.apple import COMPILED, texts
from deadduck.plugins.script.behaviour import FETCH_AND_RUN
from deadduck.plugins.script.blobs import SHORTEST, find, peel, understand
from deadduck.plugins.script.bytecode import listing
from deadduck.plugins.script.simplify import LARGEST, simplify, use_names
from deadduck.plugins.script.unix import rules_for

ENDINGS = {
    "script/powershell": "ps1",
    "script/javascript": "js",
    "script/vbscript": "vbs",
    "script/batch": "bat",
    "script/shell": "sh",
    "script/python": "py",
    "script/applescript": "applescript",
}
MAX_CHILDREN = 100
MAX_PLACES = 10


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
        named = use_names(self.source.text, self.kind)
        for behaviour in rules_for(self.kind):
            original = behaviour.places(self.source.text)
            if original:
                places = [self.source.at(*span) for span in original[:MAX_PLACES]]
            elif behaviour.places(simple):
                places = [self.everything()]  # Visible only once the script is made readable.
            else:
                continue
            seen[behaviour.claim] = places[0]
            # Giving a command a name and then using the name is good style, and hides nothing.
            hidden = not original and not behaviour.places(named)
            self.hidden = self.hidden or hidden
            self.result.finding(
                behaviour.claim + (" (hidden in the script)" if hidden else ""),
                behaviour.severity,
                behaviour.confidence,
                places,
                behaviour.attack,
            )
        fetch, runs = FETCH_AND_RUN
        if (
            self.kind != "script/python"
            and fetch in seen
            and (run := next((claim for claim in runs if claim in seen), None))
        ):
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
                content = peel(blob.content) if blob.kind == "text" else blob.content
                self.child(f"decoded-{self.children + 1}.{ending}", content)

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


def compiled(data: bytes, result: Result) -> None:
    """Compiled Python code. It is read, never loaded."""
    try:
        code, version = code_of(data)
    except DamagedError as error:
        result.incomplete(f"the compiled code could not be read: {error}")
        return
    result.facts["python"] = ".".join(map(str, version))
    result.facts["source_name"] = code.file[:300]
    source, complete = listing(code)
    if not complete:
        result.incomplete("only the first part of the code was listed")
    script = Script(source, "script/python", len(data), result)
    script.behaviours(source.text)
    script.blobs(source.text)
    for item in code.everything():
        for value in item.constants:
            # Packed data can be there as it is, without any letters to hide it in.
            if isinstance(value, bytes) and len(value) >= SHORTEST * 4:
                found = understand(value, [])
                if found and (found[1] or found[0] != "text"):
                    place = offset(item.start, max(1, item.end - item.start))
                    claim = f"Carries a hidden {found[0]}{found[1]} in its code"
                    severity = "high" if found[0] == "program" else "low"
                    result.finding(claim, severity, "medium", [place], ("T1027.009",))
                    script.child(f"hidden-{script.children + 1}.{found[0]}", peel(found[2]))
    script.child("names-and-texts.txt", source.save(source.text))


def compiled_apple(data: bytes, result: Result) -> None:
    """A compiled AppleScript. Its commands are numbers, but the texts are readable."""
    found = texts(data)
    # Where a text is in the list says nothing about where it is in the file.
    script = Script(Source("", 0, 1), "script/applescript", len(data), result)
    script.behaviours(found)
    script.child("texts.txt", found.encode())
    result.incomplete("of a compiled AppleScript only the texts are read")


def main() -> None:
    result = Result()
    size = SAMPLE.stat().st_size
    if size > LARGEST:
        result.incomplete(f"only the first {LARGEST // 1024**2} MB were read")
    with SAMPLE.open("rb") as file:
        data = file.read(LARGEST)
    if data:
        kind = request()["type"] or "script/unknown"
        if kind == "script/python-bytecode":
            compiled(data, result)
        elif data.startswith(COMPILED):
            compiled_apple(data, result)
        else:
            Script(Source.read(data), kind, len(data), result).run()
    result.save()


if __name__ == "__main__":
    main()
