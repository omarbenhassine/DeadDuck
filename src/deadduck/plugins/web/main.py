"""Looks for what a web page or SVG picture does to the person who opens it."""

import base64
import binascii
import re
from collections.abc import Callable
from urllib.parse import unquote, unquote_to_bytes, urlsplit

from deadduck_plugin import SAMPLE, Result, request
from deadduck_text import Source, indicators

from deadduck.plugins.web.page import Page, Script, Tag, read

MB = 1024 * 1024
LARGEST = 30 * MB
# Past this, a script is almost always a well-known library that can do everything.
OWN_CODE = 60_000

LITERAL = re.compile(r"[A-Za-z0-9+/=]{200,}|(?:[0-9A-Fa-f]{2}){100,}|(?:\d{1,3},\s*){100,}")
MAKES_FILE = re.compile(
    r"\bnew\s+(?:Blob|File)\b|\bmsSaveOrOpenBlob\b|\bmsSaveBlob\b|data:application/"
)
SAVES_FILE = re.compile(
    r"\bmsSaveOrOpenBlob\b|\bmsSaveBlob\b|\bshowSaveFilePicker\b|\.download\s*="
    r"|setAttribute\(\s*['\"]download|\blocation(?:\.href)?\s*=\s*\w*URL"
)
DECODES = re.compile(
    r"\batob\b|fromCharCode|charCodeAt|\bUint8Array\b|\bdecodeURIComponent\b|\bunescape\b"
)
COPIES = re.compile(r"clipboard\s*\.\s*write|execCommand\(\s*['\"]copy|setData\(\s*['\"]text", re.I)
COMMAND = re.compile(
    r"(?P<quote>['\"`])(?P<command>[^'\"`\r\n]{0,200}?\b(?:powershell|pwsh|mshta|cmd(?:\.exe)?\s+/|rundll32"
    r"|regsvr32|msiexec|wscript|cscript|certutil|bitsadmin|curl\s|wget\s|bash\s+-c|osascript)"
    r"(?:(?!(?P=quote))[^\r\n]){0,4000})(?P=quote)",
    re.I,
)
RUN_BOX = re.compile(
    r"(?:win(?:dows)?(?:\s+(?:key|button|logo))?|⊞|\bcmd)\W{0,12}(?:\+|and|then|plus)?\W{0,8}\b[RX]\b"
    r"|\brun\s+(?:dialog|box|window)|\bopen\s+(?:the\s+)?(?:terminal|powershell)",
    re.I,
)
PASTES = re.compile(r"\b(?:ctrl|control|cmd|⌘)\W{0,8}V\b|\bpaste\b|\bcoller\b|\beinfügen\b", re.I)
GOES_AWAY = re.compile(
    r"\blocation(?:\.href)?\s*=(?!=)|\blocation\.(?:replace|assign)\s*\(|\bwindow\.open\s*\("
)
WRITES_PAGE = re.compile(
    r"document\.write(?:ln)?\s*\(\s*(?:unescape|decodeURI\w*|atob|\w+\s*\(\s*atob)\s*\(", re.I
)
TELEGRAM = re.compile(r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/", re.I)
ODD_LINK = re.compile(
    r"^(?:search-ms|search|ms-msdt|ms-officecmd|ms-appinstaller|ms-word|ms-excel):", re.I
)
NETWORK_FILE = re.compile(
    r"^(?:\\\\[^\\?.]|file:(?://(?!/|localhost/|[A-Za-z]:|%)|/{4,5})\w)", re.I
)
HARMLESS_DATA = re.compile(
    r"^(?:image/(?!svg)|font/|audio/|video/|text/css|application/(?:x-)?font)", re.I
)
HIDDEN = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|(?:width|height)\s*:\s*[01](?:px)?\b", re.I
)
ENDINGS = {
    "html": "html",
    "xhtml+xml": "html",
    "javascript": "js",
    "x-javascript": "js",
    "svg+xml": "svg",
}
PERCENT = re.compile(r"(?:%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}|[\w.*@/+-]){40,}")
BASE64 = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


def host_of(address: str) -> str:
    try:
        found = urlsplit(address.strip())
    except ValueError:
        return ""
    return (found.hostname or "") if found.scheme.lower() in ("http", "https", "") else ""


class Check:
    def __init__(self, source: Source, kind: str, result: Result) -> None:
        self.source = source
        self.svg = kind == "web/svg"
        self.result = result
        self.page: Page = read(source.text)
        limits = request()["limits"]
        self._left = int(limits["output_mb"] * MB * 0.95)
        self._files = limits["files"]
        self._claims: set[str] = set()
        self._saved: set[bytes] = set()

    def add(self, claim: str, level: str, place: Tag | Script, *attack: str) -> None:
        if claim in self._claims or len(self._claims) > 200:
            return
        self._claims.add(claim)
        severity, confidence = level.split("/")
        where = [self.source.at(place.start, place.end)]
        self.result.finding(claim[:480], severity, confidence, where, attack)

    def save(self, name: str, content: bytes) -> None:
        if not content.strip() or content in self._saved:
            return
        self._saved.add(content)
        self._files -= 1
        if self._files < 0 or len(content) > self._left:
            self.result.incomplete("the page holds more than fits, so parts were left out")
            return
        self._left -= len(content)
        self.result.new_file(name, "extracted").write_bytes(content)

    def run(self) -> None:
        handlers = []
        checks: dict[str, Callable[[Tag], None]] = {
            "meta": self.meta,
            "iframe": self.frame,
            "form": self.form,
        }
        for tag in self.page.tags:
            for name, value in tag.about.items():
                if name.startswith("on") and value.strip():
                    handlers.append(Script(value, tag.start, tag.end))
                elif name in (
                    "href",
                    "src",
                    "data",
                    "action",
                    "formaction",
                    "background",
                    "srcdoc",
                ):
                    self.address(tag, name, value.strip())
            if check := checks.get(tag.name):
                check(tag)
        for number, script in enumerate(self.page.scripts, 1):
            ending = "vbs" if script.visual_basic else "js"
            self.save(f"script-{number}.{ending}", self.source.save(script.text))
        if handlers:
            code = ";\n".join(script.text for script in handlers)
            self.save("event-handlers.js", self.source.save(code))
        for script in [*self.page.scripts, *handlers]:
            self.script(script)
        self.passwords()
        if self.svg and (self.page.scripts or handlers):
            first = [*self.page.scripts, *handlers][0]
            self.add("Picture that runs code when opened", "medium/medium", first, "T1059.007")
        self.result.facts.update(
            {
                "scripts": len(self.page.scripts),
                "title_and_text": self.page.text[:500],
                "loads": sorted(
                    {
                        tag.about["src"][:300]
                        for tag in self.page.tags
                        if tag.name in ("script", "iframe", "embed")
                        and host_of(tag.about.get("src", ""))
                    }
                )[:100],
            }
        )

    # What the tags do

    def address(self, tag: Tag, name: str, value: str) -> None:
        if name == "srcdoc":
            self.save("frame.html", self.source.save(value))
        elif value[:5].lower() == "data:":
            self.carried(tag, value)
        elif value[:11].lower() == "javascript:":
            code = unquote(value[11:])
            if len(code) > 40:
                script = Script(code, tag.start, tag.end)
                self.save("link-code.js", self.source.save(code))
                self.script(script)
        elif ODD_LINK.match(value):
            scheme = value.partition(":")[0].lower()
            self.add(
                f"Opens another program with a {scheme}: link", "high/medium", tag, "T1204.001"
            )
        elif NETWORK_FILE.match(value):
            self.result.indicator("network-path", value[:2000], "address in the page")
            self.add("Uses a file on another computer", "high/medium", tag, "T1187")
        elif name in ("src", "action", "formaction", "data") or tag.name == "a":
            for kind, found in indicators(value):
                self.result.indicator(kind, found, "address in the page")

    def carried(self, tag: Tag, value: str) -> None:
        about, comma, body = value[5:].partition(",")
        kind = about.partition(";")[0].strip().lower()
        if not comma or HARMLESS_DATA.match(kind) or (self.svg and tag.name == "image"):
            return
        if "base64" in about.lower():
            digits = re.sub(r"[^A-Za-z0-9+/]", "", unquote(body))
            try:
                content = base64.b64decode(digits[: len(digits) - (len(digits) % 4 == 1)] + "==")
            except binascii.Error:
                return
        else:
            content = unquote_to_bytes(body.encode("utf-8", "replace"))
        if len(content) < 20:
            return
        name = tag.about.get("download") or f"carried.{ENDINGS.get(kind.partition('/')[2], 'bin')}"
        self.save(name, content)
        if tag.name == "a" and not kind.startswith("text/"):
            self.add("Carries a file inside its own text", "medium/low", tag, "T1027.006")

    def meta(self, tag: Tag) -> None:
        if tag.about.get("http-equiv", "").lower() != "refresh":
            return
        match = re.search(r"url\s*=\s*['\"]?\s*([^'\"]+)", tag.about.get("content", ""), re.I)
        if match and host_of(match[1]):
            for kind, found in indicators(match[1]):
                self.result.indicator(kind, found, "the page sends the browser here")
            self.goes_away(tag)

    def goes_away(self, place: Tag | Script) -> None:
        if len(self.page.text) < 300:
            self.add(
                "Shows almost nothing and sends the browser to another address",
                "medium/medium",
                place,
                "T1204.001",
            )

    def frame(self, tag: Tag) -> None:
        about = tag.about
        small = {about.get("width", ""), about.get("height", "")} & {"0", "1", "0px", "1px"}
        if host_of(about.get("src", "")) and (small or HIDDEN.search(about.get("style", ""))):
            self.add("Loads another website where nobody can see it", "medium/low", tag, "T1189")

    def form(self, tag: Tag) -> None:
        if TELEGRAM.search(tag.about.get("action", "")):
            self.tells_a_bot(tag)

    def passwords(self) -> None:
        field = next(
            (
                tag
                for tag in self.page.tags
                if tag.name == "input" and tag.about.get("type", "").lower() == "password"
            ),
            None,
        )
        if not field:
            return
        for tag in self.page.tags:
            if tag.name == "form" and (host := host_of(tag.about.get("action", ""))):
                self.add(f"Sends a typed password to {host}", "medium/medium", tag, "T1056.003")
                return
        self.add("Asks for a password", "low/medium", field, "T1056.003")

    def tells_a_bot(self, place: Tag | Script) -> None:
        self.add(
            "Sends what it collects to a chat channel, as password thieves do",
            "high/medium",
            place,
            "T1567",
        )

    # What the scripts do

    def script(self, script: Script) -> None:
        text = script.text
        own = LITERAL.sub("", text)
        for match in COMMAND.finditer(text) if COPIES.search(own) else ():
            if len(own) < OWN_CODE:
                command = (
                    match["command"].encode("utf-8", "replace").decode("unicode_escape", "replace")
                )
                self.save("copied-command.cmd", command.encode("utf-8", "replace"))
                self.copies(script)
        if len(own) >= OWN_CODE:
            return
        words = self.page.text
        if COPIES.search(own) and RUN_BOX.search(words) and PASTES.search(words):
            self.copies(script)
        if MAKES_FILE.search(own) and SAVES_FILE.search(own) and DECODES.search(own):
            self.add(
                "Builds a file out of its own text and saves it on the computer",
                "high/medium" if len(own) != len(text) else "medium/medium",
                script,
                "T1027.006",
            )
        if TELEGRAM.search(own):
            self.tells_a_bot(script)
        if GOES_AWAY.search(own):
            if self.svg:
                self.add(
                    "Picture that opens a website by itself", "high/medium", script, "T1204.001"
                )
            elif re.search(r"['\"`]https?://|\batob\b", own):
                self.goes_away(script)
        self.hidden_page(script)

    def copies(self, script: Script) -> None:
        self.add(
            "Copies a command for the reader to paste and run",
            "high/medium",
            script,
            "T1204.004",
        )

    def hidden_page(self, script: Script) -> None:
        found = False
        for match in PERCENT.finditer(script.text):
            if match.group().count("%") > 8:
                text = re.sub(r"%u([0-9A-Fa-f]{4})", lambda m: chr(int(m[1], 16)), match.group())
                found |= self.if_page(unquote_to_bytes(text.encode("utf-8", "replace")))
        for match in BASE64.finditer(script.text):
            digits = match.group().rstrip("=")
            if len(digits) % 4 != 1:
                found |= self.if_page(base64.b64decode(digits + "=" * (-len(digits) % 4)))
        if found or WRITES_PAGE.search(script.text):
            self.add("Hides the real page as encoded text", "medium/medium", script, "T1027.013")

    def if_page(self, content: bytes) -> bool:
        if re.search(
            rb"<(?:html|body|script|form|iframe|!doctype|div|svg)\b", content[:20000], re.I
        ):
            self.save("hidden-page.html", content)
            return True
        return False


def main() -> None:
    result = Result()
    with SAMPLE.open("rb") as file:
        data = file.read(LARGEST)
    if SAMPLE.stat().st_size > LARGEST:
        result.incomplete(f"only the first {LARGEST // MB} MB were read")
    if data:
        Check(Source.read(data), request()["type"], result).run()
    result.save()


if __name__ == "__main__":
    main()
