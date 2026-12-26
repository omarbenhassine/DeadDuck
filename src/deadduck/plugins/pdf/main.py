"""Looks for what a PDF file does by itself, where its links go, and what it carries."""

import re
from collections.abc import Iterator
from typing import Any

from deadduck_names import DANGEROUS, tricks
from deadduck_plugin import SAMPLE, Result, offset, request
from deadduck_text import indicators

from deadduck.plugins.pdf.document import Document, Item, read
from deadduck.plugins.pdf.syntax import Dict

MB = 1024 * 1024
LARGEST = 300 * MB
MAX_DEPTH = 40
# Words that matter to a scanner, and that nobody writes in code without a reason.
TELLING = {"JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI", "SubmitForm"}
OPENS_ATTACHMENT = re.compile(r"\bexportDataObject\b[\s\S]{0,300}?\bnLaunch\s*:\s*[12]")
REMOTE = re.compile(r"^(?:\\\\|//|file://(?!/)|https?://)", re.I)
REMOTE_FILE = re.compile(r"^(?:\\\\[^\\?.]|file:(?://(?!/|localhost/|[A-Za-z]:|%)|/{4,5})\w)", re.I)
XFA_SCRIPT = re.compile(
    rb"<(?:\w+:)?script\b[^>]*javascript[^>]*>(.*?)</(?:\w+:)?script>", re.S | re.I
)
PROGRAM_LINK = re.compile(
    r"^(?:\w+:/+)?+[^/?#]+/[^?#]*\.(?:exe|scr|com|pif|bat|cmd|ps1|jse?|vb[es]|ws[fh]|hta|lnk|ms[ix]x?|jar|iso|img|vhdx?|apk"
    r"|dmg|xll)(?:[?#]|$)",
    re.I,
)


def text(value: Any) -> str:
    if not isinstance(value, bytes):
        return ""
    if value.startswith((b"\xfe\xff", b"\xff\xfe")):
        return value.decode("utf-16", "replace")
    return value.removeprefix(b"\xef\xbb\xbf").decode(
        "utf-8" if value[:1] == b"\xef" else "latin-1"
    )


class Check:
    def __init__(self, document: Document, result: Result) -> None:
        self.document = document
        self.result = result
        limits = request()["limits"]
        self._left = int(limits["output_mb"] * MB * 0.95)
        self._files = limits["files"]
        self._scripts: set[bytes] = set()
        self._seen: set[tuple[str, int]] = set()
        self._links: list[tuple[Item, Dict, str]] = []

    def add(self, claim: str, level: str, item: Item, *attack: str) -> None:
        if (claim, item.start) in self._seen or len(self._seen) > 2000:
            return
        self._seen.add((claim, item.start))
        severity, confidence = level.split("/")
        where = [offset(item.start, max(item.length, 1))]
        self.result.finding(claim[:480], severity, confidence, where, attack)

    def save(self, name: str, content: bytes, how: str = "extracted") -> None:
        if not content:
            return
        self._files -= 1
        if self._files < 0 or len(content) > self._left:
            self.result.incomplete("the file holds more than fits, so parts were left out")
            return
        self._left -= len(content)
        self.result.new_file(name, how).write_bytes(content)

    def run(self) -> None:
        document = self.document
        if document.encrypted and not document.lock:
            self.result.incomplete("the file is password-protected, and no password fits")
        for item in document.items:
            self.item(item)
        pages = [item for item in document.items if item.about.get("Type") == "Page"]
        self.pages(pages)
        self.after_the_end()
        self.result.facts.update(
            {
                "objects": len(document.items),
                "pages": len(pages),
                "encrypted": document.encrypted,
                "links": sorted({link for _, _, link in self._links})[:500],
                "about": self.about(),
            }
        )
        if not document.items:
            self.result.incomplete("no objects were found, so the file is damaged")
        for problem in document.problems:
            self.result.incomplete(problem)

    def about(self) -> dict[str, str]:
        for trailer in reversed(self.document.trailers):
            info = self.document.follow(trailer.get("Info"))
            if isinstance(info, Dict):
                return {
                    key[:50]: text(self.document.follow(value))[:300]
                    for key, value in list(info.items.items())[:20]
                }
        return {}

    def item(self, item: Item) -> None:
        for part in self.dicts(item.value):
            self.part(item, part)
        kind = item.about.get("Type")
        if kind == "EmbeddedFile" and item.raw is not None:
            self.attachment(item)

    def dicts(self, value: Any, depth: int = 0) -> Iterator[Dict]:
        """Every dictionary written inside this object."""
        if depth > MAX_DEPTH:
            return
        if isinstance(value, Dict):
            yield value
            value = list(value.items.values())
        if isinstance(value, list):
            for part in value:
                if isinstance(part, Dict | list):
                    yield from self.dicts(part, depth + 1)

    def part(self, item: Item, part: Dict) -> None:
        if odd := sorted(set(part.odd) & TELLING):
            self.add(
                f"Hides the word /{odd[0]} by writing its letters in code",
                "high/medium",
                item,
                "T1027",
            )
        if "OpenAction" in part.items:
            self.opening(item, part.get("OpenAction"))
        if "AA" in part.items:
            self.opening(item, part.get("AA"), page=True)
        if "JS" in part.items:
            self.script(item, part.get("JS"))
        if "XFA" in part.items:
            self.form(item, part.get("XFA"))
        if part.get("Subtype") == "RichMedia" or part.get("Type") == "RichMedia":
            self.add("Carries Flash or other active media", "medium/medium", item, "T1203")
        kind = part.get("S")
        if kind == "Launch":
            self.launch(item, part)
        elif kind == "URI":
            link = text(self.document.follow(part.get("URI")))
            self._links.append((item, part, link))
            self.link(item, link)
        elif kind in ("GoToR", "GoToE", "SubmitForm", "ImportData"):
            self.elsewhere(item, part, str(kind))

    def opening(self, item: Item, value: Any, *, page: bool = False) -> None:
        """Something that happens by itself. Only code and programs are worth a finding."""
        for part in self.dicts(self.document.follow(value)):
            actions = [part, *(self.document.follow(v) for v in part.items.values())]
            for action in actions:
                if not isinstance(action, Dict):
                    continue
                if action.get("S") == "JavaScript":
                    claim = (
                        "Runs code when a page or field is used"
                        if page
                        else "Runs code by itself when opened"
                    )
                    level = "low/medium" if page else "medium/medium"
                    self.add(claim, level, item, "T1059.007")
                elif action.get("S") in ("Launch", "URI", "SubmitForm") and not page:
                    self.add(
                        "Follows a link or starts something by itself when opened",
                        "high/medium",
                        item,
                        "T1204",
                    )

    def script(self, item: Item, value: Any) -> None:
        target = self.document.item(value)
        if target and target.raw is not None:
            code = self.document.content(target)
        else:
            found = self.document.follow(value)
            code = found if isinstance(found, bytes) else b""
        readable = text(code) if code[:2] in (b"\xfe\xff", b"\xff\xfe") else ""
        code = readable.encode("utf-8", "replace") if readable else code
        if not code.strip() or code in self._scripts:
            return
        self._scripts.add(code)
        self.save(f"script-{len(self._scripts)}.js", code)
        if OPENS_ATTACHMENT.search(code.decode("latin-1")):
            self.add("Its code opens an attached file", "high/medium", item, "T1204.002")

    def form(self, item: Item, value: Any) -> None:
        """Forms in Adobe's XML format have scripts of their own."""
        value = value if isinstance(value, list) else [value]
        found = self.document.follow(value[0]) if len(value) == 1 else None
        for part in found if isinstance(found, list) else value:
            target = self.document.item(part)
            if target is None:
                continue
            for code in XFA_SCRIPT.findall(self.document.content(target)):
                if code.strip() and code not in self._scripts:
                    self._scripts.add(code)
                    self.save(f"script-{len(self._scripts)}.js", code)

    def name_of(self, value: Any) -> str:
        """A file name, given directly or in a description of the file."""
        value = self.document.follow(value)
        if isinstance(value, Dict):
            for key in ("UF", "F", "Unix", "DOS"):
                if name := text(self.document.follow(value.get(key))):
                    return name
            return ""
        return text(value)

    def launch(self, item: Item, part: Dict) -> None:
        windows = self.document.follow(part.get("Win"))
        name = self.name_of(part.get("F"))
        arguments = ""
        if isinstance(windows, Dict):
            name = self.name_of(windows.get("F")) or name
            arguments = text(self.document.follow(windows.get("P")))
        command = f"{name} {arguments}".strip()
        if not (arguments or DANGEROUS.search(name) or REMOTE.match(name)):
            self.add("Has a link that opens another file", "low/medium", item)
            return
        self.add(f"Starts a program: {command[:200]}", "high/medium", item, "T1204.002")
        self.save("launched.cmd", command.encode("utf-8", "replace") + b"\r\n", "decoded")

    def link(self, item: Item, link: str) -> None:
        for kind, value in indicators(link):
            self.result.indicator(kind, value, "link in the document")
        if PROGRAM_LINK.search(link):
            self.add(f"Links to a program: {link[:200]}", "medium/medium", item, "T1204.001")
        elif REMOTE_FILE.match(link):
            self.result.indicator("network-path", link[:2000], "link in the document")
            self.add("Links to a file on another computer", "medium/medium", item, "T1187")
        elif re.match(r"(?:javascript|data|vbscript|ms-\w+|search-ms):", link, re.I):
            scheme = link.partition(":")[0].lower()
            self.add(f"Link is of the unusual kind {scheme}:", "medium/medium", item, "T1204.001")

    def elsewhere(self, item: Item, part: Dict, kind: str) -> None:
        target = self.name_of(part.get("F"))
        if not REMOTE.match(target):
            return
        for sort, value in indicators(target):
            self.result.indicator(sort, value, "address in the document")
        if kind == "SubmitForm":
            self.add("Sends what the reader enters to a website", "medium/low", item, "T1056.003")
        elif not target.lower().startswith("http"):
            self.result.indicator("network-path", target[:2000], "address in the document")
            self.add("Opens a file on another computer", "high/medium", item, "T1187")

    def attachment(self, item: Item) -> None:
        name = (
            next(
                (
                    self.name_of(other.value)
                    for other in self.document.items
                    if isinstance(files := self.document.follow(other.about.get("EF")), Dict)
                    and any(self.document.item(value) is item for value in files.items.values())
                ),
                "",
            )
            or f"attachment-{item.number}.bin"
        )
        content = self.document.content(item)
        for claim, severity, attack in tricks(name):
            self.add(claim, f"{severity}/medium", item, *attack)
        if DANGEROUS.search(name) or content[:2] == b"MZ":
            self.add(
                f"Carries a file that runs when opened: {name}",
                "high/medium",
                item,
                "T1204.002",
                "T1027.009",
            )
        self.save(name, content)

    def pages(self, pages: list[Item]) -> None:
        """A page that is one large link is usual for phishing, and rare otherwise."""
        if not 0 < len(pages) <= 3:
            return
        box = self.document.follow(pages[0].about.get("MediaBox"))
        whole = self.area(box) or 595 * 842.0
        for item, _, link in self._links:
            covered = self.area(self.document.follow(item.about.get("Rect")))
            if covered > 0.4 * whole and link.lower().startswith("http"):
                self.add("Most of a page is one large link", "medium/medium", item, "T1566.002")

    def area(self, box: Any) -> float:
        if not isinstance(box, list) or len(box) != 4:
            return 0
        sides = [self.document.follow(side) for side in box]
        if not all(isinstance(side, int | float) for side in sides):
            return 0
        left, bottom, right, top = map(float, sides)
        return abs(right - left) * abs(top - bottom)

    def after_the_end(self) -> None:
        data = self.document.data
        end = data.rfind(b"%%EOF")
        extra = data[end + 5 :] if end >= 0 else b""
        if len(extra.strip()) > 1024:
            last = Item(0, 0, None, end + 5, len(extra))
            self.add(
                f"Carries {len(extra):,} bytes of other data after its end",
                "medium/medium",
                last,
                "T1027.009",
            )
            self.save("added-data.bin", extra.lstrip(b"\r\n"))


def main() -> None:
    result = Result()
    with SAMPLE.open("rb") as file:
        data = file.read(LARGEST)
    if SAMPLE.stat().st_size > LARGEST:
        result.incomplete(f"only the first {LARGEST // MB} MB were read")
    if data:
        passwords = [str(word) for word in request()["options"].get("passwords", [])]
        Check(read(data, passwords), result).run()
    result.save()


if __name__ == "__main__":
    main()
