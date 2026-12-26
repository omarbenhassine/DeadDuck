"""Reads macOS property lists: start-up entries, app descriptions, profiles and web links.

It also reads the steps of installer packages, which can hold scripts.
"""

import plistlib
import re
from collections.abc import Iterator
from itertools import pairwise
from typing import Any

from deadduck_plugin import MB, SAMPLE, Result, offset, request
from deadduck_text import indicators

MAX_READ = 32 * MB
MAX_VALUES = 20_000
MAX_DEPTH = 50
# Where programs lie that everybody may change, or that nobody should see.
ODD_PLACE = re.compile(r"^(?:/private)?/(?:tmp|var/tmp)/|^/Users/Shared/|/\.[^/.][^/]*(?:/|$)")
SHELL = re.compile(r"^(?:\S*/)?(?:ba|z|k|da|c|tc)?sh$")
OWN = re.compile(r"^/(?:System|usr/(?:bin|libexec|sbin)|bin|sbin|Library/Apple)/")
# What a profile can change, when an attacker talks somebody into installing it.
PROFILES = {
    "com.apple.security.root": ("Installs a certificate that the system then trusts", "T1553.004"),
    "com.apple.proxy.http.global": ("Sends all web traffic through another computer", "T1557"),
    "com.apple.webcontent-filter": ("Lets another program see all web traffic", "T1557"),
    "com.apple.mdm": ("Hands control of the device to a server", "T1219"),
}
FORCED = ("ExtensionInstallForcelist", "ExtensionSettings")


class Settings:
    def __init__(self, data: bytes, result: Result) -> None:
        self.data = data
        self.result = result

    def place(self, text: str) -> dict[str, Any]:
        """Where the file holds this text, or its beginning if it is written differently."""
        for encoding in ("utf-8", "utf-16-be"):
            wanted = text.encode(encoding, "replace")
            if wanted and (start := self.data.find(wanted)) >= 0:
                return offset(start, len(wanted))
        return offset(0, min(len(self.data), 64))

    def add(self, claim: str, level: str, text: str, *attack: str) -> None:
        severity, confidence = level.split("/")
        self.result.finding(claim[:480], severity, confidence, [self.place(text)], attack)

    def run(self, top: Any) -> None:
        if not isinstance(top, dict):
            return
        self.result.facts["names"] = [str(key)[:200] for key in top][:500]
        if "Label" in top and ("Program" in top or "ProgramArguments" in top):
            self.start_up(top)
        if "CFBundleIdentifier" in top:
            self.app(top)
        if top.get("PayloadType") == "Configuration":
            self.profile(top)
        if "URL" in top and len(top) < 5:
            self.link(str(top["URL"]))
        for text in texts(top):
            for kind, value in indicators(text) if "." in text or ":" in text else ():
                if kind != "domain" or not value.lower().startswith(("com.", "org.", "net.")):
                    self.result.indicator(kind, value, "text in the settings")

    def start_up(self, top: dict[str, Any]) -> None:
        """An entry that makes launchd start something."""
        arguments = top.get("ProgramArguments")
        words = [str(word) for word in arguments] if isinstance(arguments, list) else []
        program = str(top.get("Program") or (words[0] if words else ""))
        label = str(top["Label"])
        self.result.facts.update(
            {"kind": "start-up entry", "label": label[:200], "command": " ".join(words)[:4000]}
        )
        self.add(f"Starts a program by itself: {program}", "low/medium", program, "T1543.001")
        odd = next((word for word in (program, *words) if ODD_PLACE.search(word)), None)
        if odd:
            claim = f"Starts something from a hidden folder, or one open to everyone: {odd}"
            self.add(claim, "medium/medium", odd, "T1564.001")
        if label.lower().startswith("com.apple.") and not OWN.search(program):
            claim = f"Pretends to be a part of macOS ({label}), but starts {program}"
            self.add(claim, "medium/high", label, "T1036.004")
        self.command(program, words[1:])

    def command(self, program: str, words: list[str]) -> None:
        """What the entry tells a shell to do gets the checks for scripts."""
        apple = program.endswith("osascript")
        if not apple and not SHELL.search(program):
            return
        flag = re.compile(r"-e" if apple else r"-\w*c")
        lines = [after for word, after in pairwise(words) if flag.fullmatch(word)]
        # AppleScript takes one line from each "-e". A shell runs only the first command.
        if code := "\n".join(lines if apple else lines[:1]):
            ending, first = ("applescript", "") if apple else ("sh", "#!/bin/sh\n")
            self.result.new_file(f"command.{ending}", "decoded").write_text(
                f"{first}{code}\n", encoding="utf-8", errors="replace"
            )

    def app(self, top: dict[str, Any]) -> None:
        """The description of an app."""
        links = [
            str(link)
            for kind in _list(top.get("CFBundleURLTypes"))
            if isinstance(kind, dict)
            for link in _list(kind.get("CFBundleURLSchemes"))
        ]
        self.result.facts.update(
            {
                "kind": "app",
                "id": str(top["CFBundleIdentifier"])[:200],
                "name": str(top.get("CFBundleDisplayName") or top.get("CFBundleName", ""))[:200],
                "version": str(top.get("CFBundleShortVersionString", ""))[:100],
                "program": str(top.get("CFBundleExecutable", ""))[:200],
                "no_icon": top.get("LSUIElement") in (True, 1, "1", "YES"),
                "opens_links": [link[:100] for link in links][:100],
                "asks_for": sorted(
                    str(key)[2:].removesuffix("UsageDescription")
                    for key in top
                    if re.fullmatch(r"NS\w{1,100}UsageDescription", str(key))
                ),
            }
        )
        added = top.get("LSEnvironment")
        if isinstance(added, dict) and (path := added.get("DYLD_INSERT_LIBRARIES")):
            claim = f"Makes the app load a library that is not its own: {path}"
            self.add(claim, "medium/medium", "DYLD_INSERT_LIBRARIES", "T1574.006")

    def profile(self, top: dict[str, Any]) -> None:
        """Settings that a person installs with a few clicks."""
        parts = [part for part in _list(top.get("PayloadContent")) if isinstance(part, dict)]
        kinds = [str(part.get("PayloadType", "")) for part in parts]
        self.result.facts.update(
            {
                "kind": "profile",
                "name": str(top.get("PayloadDisplayName", ""))[:200],
                "by": str(top.get("PayloadOrganization", ""))[:200],
                "changes": [kind[:200] for kind in kinds][:200],
            }
        )
        for kind in dict.fromkeys(kinds):
            if kind in PROFILES:
                claim, attack = PROFILES[kind]
                self.add(claim, "medium/medium", kind, attack)
        for name in FORCED:
            if any(name in names for names in _keys(parts)):
                claim = "Installs browser extensions that the user cannot remove"
                self.add(claim, "medium/medium", name, "T1176.001")
                break
        if top.get("PayloadRemovalDisallowed") is True:
            claim = "Cannot be removed by the user"
            self.add(claim, "low/medium", "PayloadRemovalDisallowed")

    def link(self, address: str) -> None:
        self.result.facts.update({"kind": "link", "opens": address[:2000]})
        if re.match(r"(?i)(?:file|smb|afp|nfs):", address):
            claim = f"Looks like a web link, but opens a file: {address}"
            self.add(claim, "medium/medium", address, "T1204.002")

    def installer(self) -> None:
        """The steps of an installer package."""
        text = self.data.decode("utf-8", "replace")
        self.result.facts["kind"] = "installer steps"
        found = re.findall(r"<script\b[^>]*>(.*?)</script\s*>", text, re.S | re.I)
        code = "\n".join(re.sub(r"^\s*<!\[CDATA\[|\]\]>\s*$", "", part) for part in found)
        if code.strip():
            self.result.new_file("installer.js", "decoded").write_text(code, encoding="utf-8")
        if run := re.search(r"\bsystem\.run(?:Once)?\s*\(", text):
            claim = "Runs a program before anything is installed"
            self.add(claim, "medium/medium", run.group(), "T1059.007")
        names = re.findall(r"<(?:preinstall|postinstall)\b[^>]*\bfile=[\"']([^\"']+)", text)
        self.result.facts["runs"] = [name[:200] for name in names][:50]
        self.result.facts["as_administrator"] = 'auth="root"' in text or "auth='root'" in text


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _keys(parts: list[Any]) -> Iterator[set[str]]:
    """The names in each dictionary, however deep."""
    for value in walk(parts):
        if isinstance(value, dict):
            yield {str(key) for key in value}


def walk(top: Any) -> Iterator[Any]:
    waiting, count = [(top, 0)], 0
    while waiting and count < MAX_VALUES:
        value, depth = waiting.pop()
        count += 1
        yield value
        if depth < MAX_DEPTH and isinstance(value, dict | list):
            inner = value.values() if isinstance(value, dict) else value
            waiting.extend((item, depth + 1) for item in inner)


def texts(top: Any) -> Iterator[str]:
    return (value for value in walk(top) if isinstance(value, str))


def main() -> None:
    result = Result()
    if SAMPLE.stat().st_size > MAX_READ:
        result.incomplete(f"settings above {MAX_READ // MB} MB are not read")
        result.save()
        return
    settings = Settings(SAMPLE.read_bytes(), result)
    if request()["type"] == "macos/installer-steps":
        settings.installer()
    else:
        try:
            top = plistlib.loads(settings.data)
        except Exception as error:  # plistlib raises nearly anything for damaged files
            result.incomplete(f"the settings are damaged: {type(error).__name__}")
        else:
            settings.run(top)
    result.save()


if __name__ == "__main__":
    main()
