"""Reads the parts of a web page or SVG picture that matter: tags, scripts and visible text."""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser


@dataclass(frozen=True)
class Tag:
    name: str
    about: dict[str, str]
    start: int
    end: int


@dataclass
class Script:
    text: str
    start: int
    end: int
    visual_basic: bool = False


@dataclass
class Page:
    tags: list[Tag] = field(default_factory=list)
    scripts: list[Script] = field(default_factory=list)
    text: str = ""


DATA_BLOCK = re.compile(
    r"json|template|importmap|mermaid|text/plain|x-handlebars|glsl|shader", re.I
)
SILENT = {"style", "title", "head", "noscript", "template"}
MAX_TEXT = 100_000


class _Parser(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page = Page()
        self._lines = [0, *(match.end() for match in re.finditer("\n", source))]
        self._size = len(source)
        self._inside: list[str] = []
        self._script: Script | None = None
        self._text: list[str] = []
        self._length = 0

    def _at(self) -> int:
        line, column = self.getpos()
        return min(self._lines[line - 1] + column, self._size)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        start = self._at()
        end = start + len(self.get_starttag_text() or tag)
        about = {name: value or "" for name, value in reversed(attrs)}
        # An SVG can write xlink:href or, with its own prefix, anything:script.
        about = {name.rpartition(":")[2]: value for name, value in about.items()} | about
        name = tag.rpartition(":")[2]
        self.page.tags.append(Tag(name, about, start, end))
        if name == "script":
            kind = about.get("type", "") + about.get("language", "")
            if not DATA_BLOCK.search(kind):
                visual = bool(re.search(r"vbs|visualbasic", kind, re.I))
                self._script = Script("", end, end, visual)
        elif name in SILENT:
            self._inside.append(name)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        # Browsers do not close these in a page, but they do in an SVG, where scripts can be empty.
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        name = tag.rpartition(":")[2]
        if name == "script":
            self.finish_script()
        elif name in self._inside:
            while self._inside.pop() != name:
                pass

    def finish_script(self) -> None:
        script, self._script = self._script, None
        if script and script.text.strip():
            script.end = max(script.end, min(self._at(), self._size))
            self.page.scripts.append(script)

    def handle_data(self, data: str) -> None:
        if self._script:
            self._script.text += data
        elif not self._inside and self._length < MAX_TEXT:
            self._text.append(data)
            self._length += len(data)

    def unknown_decl(self, data: str) -> None:
        if self._script and data.startswith("CDATA["):
            self._script.text += data[6:]

    def finish(self) -> Page:
        self.finish_script()
        self.page.text = " ".join("".join(self._text).split())
        return self.page


def read(source: str) -> Page:
    parser = _Parser(source)
    parser.feed(source)
    parser.close()
    return parser.finish()
