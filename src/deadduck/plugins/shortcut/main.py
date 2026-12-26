"""Says what a shortcut really starts, and what it does to hide that."""

import configparser
import re
from typing import Any

from deadduck_plugin import SAMPLE, Result, offset, request
from deadduck_text import indicators

from deadduck.plugins.shortcut.lnk import Shortcut, Text, read

LARGEST = 100 * 1024 * 1024
SHOWN = 260  # letters of a command that Windows shows in a shortcut's properties
PADDING = re.compile(r"[\s\u00a0\u2000-\u200f\u3000]{40,}")
# Programs that come with Windows and run whatever they are told to.
TOOLS = re.compile(
    r"(?:^|[\\/\"])(?P<name>powershell(?:_ise)?|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32"
    r"|certutil|bitsadmin|curl|msiexec|msbuild|installutil|forfiles|conhost|pcalua|ssh|wmic"
    r"|schtasks|explorer|ftp|scriptrunner|hh|cmstp|odbcconf|control|finger|bash|wsl|python)"
    r"(?:\.exe)?\"?$",
    re.I,
)
ORDINARY_TOOLS = {"explorer", "control", "python", "hh", "bash", "wsl", "ssh"}
LOOKS = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|zip|csv|html?)$"
    r"|(?:winword|excel|powerpnt|acrord32|acrobat|foxit\w*|msedge|chrome|notepad|wordpad)\.exe$",
    re.I,
)
REMOTE = re.compile(r"^(?:\\\\|//|file://+(?!/?[A-Za-z]:|localhost)|https?://)", re.I)
WEB_FOLDER = re.compile(r"@(?:ssl|\d{1,5})(?:[\\/@]|$)|\\DavWWWRoot\b|^file://\d", re.I)
STARTS = re.compile(
    r"\.(?:exe|scr|com|pif|cpl|bat|cmd|ps1|jse?|vb[es]|ws[fh]|hta|lnk|url|ms[ci]|jar|dll|iso|img"
    r"|vhdx?|library-ms|search-ms|appref-ms)(?:[?#].*)?$",
    re.I,
)
ITSELF = re.compile(r"\.lnk\b", re.I)


def place(text: Text) -> dict[str, Any]:
    return offset(text.start, max(text.length, 1))


class Check:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.result = Result()

    def add(self, claim: str, level: str, where: Text, *attack: str) -> None:
        severity, confidence = level.split("/")
        self.result.finding(claim, severity, confidence, [place(where)], attack)

    def look_for_indicators(self, text: str, context: str) -> None:
        for kind, value in indicators(text):
            self.result.indicator(kind, value, context)

    # .lnk files

    def shortcut(self) -> None:
        link = read(self.data)
        if link.damage:
            self.result.incomplete(link.damage)
        target = link.target
        arguments = link.texts.get("arguments")
        icon = link.icon_environment or link.texts.get("icon")
        self.result.facts = {
            "target": target.value if target else "",
            "arguments": (arguments.value if arguments else "")[:8000],
            "description": link.text("description")[:1000],
            "folder": link.text("folder")[:1000],
            "icon": icon.value[:1000] if icon else "",
            "window": {3: "maximised", 7: "minimised"}.get(link.window, "normal"),
            "target_size": link.size,
            "target_times": link.times,
            "made_on": {"computer": link.machine, "network_card": link.network_card},
        }
        if link.machine:
            self.result.indicator("computer", link.machine, "computer the shortcut was made on")
        if target is None and not link.damage:
            self.result.incomplete("the shortcut does not say what it starts")
        tool = self.tool(link, target, arguments)
        if target:
            if not tool:
                self.look_for_indicators(target.value, "target of the shortcut")
            self.remote_target(target)
        if arguments:
            self.look_for_indicators(arguments.value, "command in the shortcut")
            self.hidden_command(arguments)
        if icon:
            self.icon(icon, tool)
        self.added(link)

    def tool(self, link: Shortcut, target: Text | None, arguments: Text | None) -> str:
        """Report a target that runs commands, and give the command back as its own file."""
        match = TOOLS.search(target.value.strip()) if target else None
        if not match or not target or not arguments or not arguments.value.strip():
            return ""
        name = match["name"].lower()
        severity = "low" if name in ORDINARY_TOOLS else "medium"
        self.add(
            f"Opening the shortcut runs a command with {name}",
            f"{severity}/medium",
            arguments,
            "T1204.002",
            "T1059",
        )
        if link.window == 7 and severity == "medium":
            self.add(
                "Starts its command in a minimised window, where it is easy to miss",
                "medium/medium",
                Text("", 60, 4),
                "T1564.003",
            )
        command = f"{name}.exe {PADDING.sub(' ', arguments.value).strip()}\r\n"
        self.result.new_file("command.cmd").write_text(command, encoding="utf-8", newline="")
        return name

    def hidden_command(self, arguments: Text) -> None:
        if gap := PADDING.search(arguments.value):
            self.add(
                f"Pushes its command out of sight with {len(gap.group())} blank characters",
                "high/medium",
                arguments,
                "T1564",
            )
        elif len(arguments.value) > SHOWN:
            self.add(
                f"Command is {len(arguments.value)} letters long, but Windows shows only {SHOWN}",
                "medium/medium",
                arguments,
                "T1564",
            )
        if ITSELF.search(arguments.value):
            self.add(
                "Command reads a shortcut file, a way to carry the next stage inside it",
                "high/medium",
                arguments,
                "T1027.009",
            )

    def remote_target(self, target: Text) -> None:
        if WEB_FOLDER.search(target.value) and REMOTE.search(target.value):
            claim, level = "Starts a file from a folder on a web server", "high/medium"
        elif REMOTE.search(target.value) and STARTS.search(target.value):
            claim, level = "Starts a program from another computer", "medium/medium"
        else:
            return
        self.result.indicator("network-path", target.value[:2000], "what the shortcut starts")
        self.add(claim, level, target, "T1204.002", "T1105")

    def icon(self, icon: Text, tool: str) -> None:
        # "file.dll,3" and "file.dll" both name an icon in file.dll.
        path = re.sub(r",-?\d+$", "", icon.value.strip())
        if tool and tool not in ORDINARY_TOOLS and LOOKS.search(path):
            self.add(
                "Shows the icon of a document, but runs a command",
                "high/medium",
                icon,
                "T1036",
            )
        self.remote_icon(path, icon)

    def remote_icon(self, path: str, icon: Text) -> None:
        if REMOTE.search(path):
            self.result.indicator("network-path", path[:2000], "where the icon comes from")
            # Windows signs in to a file server by itself, which gives a hash of the password.
            share = not path.lower().startswith("http")
            self.add(
                "Loads its icon from another computer as soon as its folder is opened",
                "medium/medium",
                icon,
                "T1187" if share else "T1027.012",
            )

    def added(self, link: Shortcut) -> None:
        extra = self.data[link.end :]
        if link.damage or not extra.strip(b"\x00"):
            return
        self.add(
            f"Carries {len(extra):,} bytes of other data after the shortcut itself",
            "high/medium" if len(extra) > 1024 else "medium/medium",
            Text("", link.end, len(extra)),
            "T1027.009",
        )
        if len(extra) <= request()["limits"]["output_mb"] * 1024 * 1024 * 0.9:
            self.result.new_file("added-data.bin").write_bytes(extra)
        else:
            self.result.incomplete("the added data is too large to take out")

    # .url files

    def internet_shortcut(self) -> None:
        text = decoded(self.data)
        parser = configparser.RawConfigParser(strict=False, allow_no_value=True)
        try:
            parser.read_string(text)
        except configparser.Error:
            self.result.incomplete("the shortcut's text is damaged")
        entries = {
            key: value.strip().strip('"')
            for section in parser.sections()
            for key, value in parser.items(section)
            if value
        }
        self.result.facts = {key[:100]: value[:2000] for key, value in list(entries.items())[:50]}
        if address := entries.get("url"):
            where = self.find(address)
            self.look_for_indicators(address, "address the shortcut opens")
            scheme = address.partition(":")[0].lower()
            if scheme in ("mhtml", "javascript", "vbscript", "ms-msdt", "search-ms", "mk"):
                self.add(
                    f"Opens an address of the unusual kind {scheme}:, which attacks have used",
                    "high/medium",
                    where,
                    "T1204.001",
                    "T1218",
                )
            elif scheme not in ("http", "https"):
                self.remote_target(Text(address, where.start, where.length))
        elif not self.result.facts:
            self.result.incomplete("the shortcut has no address")
        icon = entries.get("iconfile", "")
        if not icon.lower().startswith("http"):  # Saved favourites do this all the time.
            self.remote_icon(icon, self.find(icon))
        folder = entries.get("workingdirectory", "")
        if REMOTE.search(folder):
            self.add(
                "Works in a folder on another computer, so programs load from there",
                "high/medium",
                self.find(folder),
                "T1574",
            )

    def find(self, value: str) -> Text:
        for encoding in ("utf-8", "cp1252", "utf-16-le"):
            raw = value.encode(encoding, "replace")
            if (start := self.data.find(raw)) >= 0:
                return Text(value, start, len(raw))
        return Text(value, 0, len(self.data))


def decoded(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return data.removeprefix(b"\xef\xbb\xbf").decode("utf-8", "replace")


def main() -> None:
    with SAMPLE.open("rb") as file:
        data = file.read(LARGEST)
    check = Check(data)
    if SAMPLE.stat().st_size > LARGEST:
        check.result.incomplete(f"only the first {LARGEST // 1024**2} MB were read")
    if data and request()["type"] == "web/url-shortcut":
        check.internet_shortcut()
    elif data:
        check.shortcut()
    check.result.save()


if __name__ == "__main__":
    main()
