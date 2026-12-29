"""Where the links of a message really lead, next to what they show."""

import re
from contextlib import suppress
from html.parser import HTMLParser
from urllib.parse import parse_qs, unquote, urlsplit

from deadduck_text import indicators

MAX_LINKS = 200
MAX_TEXT = 200  # letters of a link's text


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: list[tuple[str, str]] = []
        self._target: str | None = None
        self._text = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        about = {name: value or "" for name, value in reversed(attrs)}
        if tag in ("a", "area"):
            self.finish()
            self._target = about.get("href", "").strip()
        elif tag == "img" and self._target is not None:
            self._text += f" {about.get('alt', '')} "

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self.finish()

    def handle_data(self, data: str) -> None:
        if self._target is not None and len(self._text) < 2 * MAX_TEXT:
            self._text += data

    def finish(self) -> None:
        if self._target and web(self._target):
            text = " ".join(self._text.split())[:MAX_TEXT]
            self.found.append((text, unwrapped(self._target)[:2000]))
        self._target, self._text = None, ""


def web(address: str) -> bool:
    return address[:8].lower().startswith(("http://", "https://"))


def host(address: str) -> str:
    try:
        return (urlsplit(address).hostname or "").rstrip(".")
    except ValueError:
        return ""


def unwrapped(address: str) -> str:
    """The address as the sender wrote it, if a mail server put its own in front to check it."""
    where = host(address)
    inner = ""
    if where.endswith(".safelinks.protection.outlook.com"):
        inner = parse_qs(urlsplit(address).query).get("url", [""])[0]
    elif where.endswith("urldefense.com") and (match := re.search(r"/v3/__(.+?)__;", address)):
        inner = match[1]
    elif where.endswith("urldefense.proofpoint.com"):
        coded = parse_qs(urlsplit(address).query).get("u", [""])[0]
        inner = unquote(coded.replace("-", "%").replace("_", "/"))
    return inner if web(inner) else address


def links(html: bytes) -> list[tuple[str, str]]:
    """The text and the address of each link, once."""
    reader = _Links()
    # Python's reader gives up on a few malformed declarations. What came before them stays.
    with suppress(AssertionError):
        reader.feed(html.decode("utf-8", "replace"))
        reader.close()
    reader.finish()
    return list(dict.fromkeys(reader.found))


def shown(text: str) -> list[str]:
    """The names of the websites that a link's text names."""
    found = indicators(text)
    return [host(value) if kind == "url" else value for kind, value in found if kind in KINDS]


KINDS = ("url", "domain", "ip")
