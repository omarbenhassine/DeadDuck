"""Shows what an installer does, and takes out what it brings along."""

import re
import shutil
import struct
import subprocess
import zipfile
import zlib
from io import BytesIO
from pathlib import Path
from typing import Any

import olefile
from deadduck_marshal import DamagedError
from deadduck_names import DANGEROUS
from deadduck_plugin import MB, SAMPLE, Result, offset, request
from deadduck_text import indicators

from deadduck.plugins.installer import nsis, pyinstaller
from deadduck.plugins.installer.msi import Row, Tables, plain_name

LARGEST = 600 * MB
UNPACKED = Path("/out/unpacked")
SHELL = re.compile(
    r"\b(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|curl"
    r"|schtasks)(?:\.exe)?\b",
    re.I,
)
HIDES = re.compile(
    r"-w\w*\s+hidden|-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20}|\bbypass\b|\bhttps?://|\biex\b"
    r"|\bDownload(?:String|File)\b|\bMpPreference\b",
    re.I,
)
STARTS = re.compile(r"\\CurrentVersion\\Run(?:Once)?\b", re.I)
MAX_MODULES = 200


class Installer:
    def __init__(self, data: bytes, result: Result) -> None:
        self.data = data
        self.result = result
        limits = request()["limits"]
        self.seconds = limits["seconds"]
        self._files = limits["files"]
        self._left = int(limits["output_mb"] * MB * 0.95)
        self._commands: list[str] = []

    def add(self, claim: str, level: str, place: tuple[int, int], *attack: str) -> None:
        severity, confidence = level.split("/")
        start = min(max(place[0], 0), len(self.data) - 1)
        where = offset(start, max(1, min(place[1], len(self.data) - start)))
        self.result.finding(claim[:480], severity, confidence, [where], attack)

    def save(self, name: str, content: bytes, how: str = "extracted") -> None:
        if not content:
            return
        self._files -= 1
        if self._files < 0 or len(content) > self._left:
            self.result.incomplete("the installer holds more than fits, so parts were left out")
            return
        self._left -= len(content)
        self.result.new_file(name[:300], how).write_bytes(content)

    def place(self, text: str) -> tuple[int, int]:
        """Where the file holds a text, or its start if the text is packed."""
        for encoding in ("utf-8", "utf-16-le"):
            raw = text[:200].encode(encoding, "replace")
            if raw and (at := self.data.find(raw)) >= 0:
                return at, len(raw)
        return 0, 8

    def command(self, command: str, place: tuple[int, int] | None = None) -> None:
        """Something the installer starts."""
        command = command.strip()
        if not command or command in self._commands:
            return
        self._commands.append(command)
        for kind, value in indicators(command):
            self.result.indicator(kind, value, "command in the installer")
        if SHELL.search(command):
            level = "high/medium" if HIDES.search(command) else "low/medium"
            claim = f"Runs a command while installing: {command[:200]}"
            self.add(claim, level, place or self.place(command), "T1059", "T1218.007")

    def finish(self) -> None:
        self.result.facts["commands"] = [command[:1000] for command in self._commands[:500]]
        text = "\r\n".join(command for command in self._commands if SHELL.search(command))
        self.save("commands.cmd", text.encode("utf-8", "replace"), "decoded")

    # Windows Installer

    def msi(self) -> None:
        if not olefile.isOleFile(self.data):
            self.result.incomplete("the installer is damaged")
            return
        with olefile.OleFileIO(BytesIO(self.data)) as ole:
            parts: dict[str, bytes] = {}
            total = 0
            for path in ole.listdir():
                total += ole.get_size(path)
                if total > LARGEST:
                    self.result.incomplete("the installer unpacks to more than DeadDuck reads")
                    break
                parts["/".join(map(plain_name, path))] = ole.openstream(path).read()
        for name, content in parts.items():
            if name[:1] != "!" and "\x05" not in name:
                self.save(name.removeprefix("Binary."), content)
        tables = Tables(parts)
        properties = {row.get("Property"): row.get("Value") for row in tables.rows("Property")}
        self.result.facts.update(
            {
                "kind": "Windows Installer",
                "tables": tables.names()[:200],
                "properties": {
                    str(k)[:100]: str(v)[:500] for k, v in list(properties.items())[:300]
                },
                "files": [
                    str(row.get("FileName", "")).rpartition("|")[2][:300]
                    for row in tables.rows("File")[:3000]
                ],
            }
        )
        for value in properties.values():
            for kind, found in indicators(str(value or "")):
                self.result.indicator(kind, found, "setting of the installer")
        if properties.get("ARPSYSTEMCOMPONENT") == "1":
            place = self.place("ARPSYSTEMCOMPONENT")
            self.add(
                "Hides itself from the list of installed programs", "low/medium", place, "T1564"
            )
        for row in tables.rows("CustomAction"):
            self.action(row, properties)
        for row in tables.rows("Registry"):
            self.registry(str(row.get("Key") or ""), str(row.get("Value") or ""))
        services = [str(row.get("Name") or "") for row in tables.rows("ServiceInstall")]
        self.result.facts["services"] = services[:200]
        if services:
            claim = f"Installs a Windows service: {services[0][:100]}"
            self.add(claim, "low/medium", self.place(services[0]), "T1543.003")

    def action(self, row: Row, properties: dict[Any, Any]) -> None:
        """A step that the maker of the installer added."""
        kind = (row.get("Type") or 0) & 0x3F
        source, target = str(row.get("Source") or ""), str(row.get("Target") or "")
        name = str(row.get("Action") or "action")
        if kind in (2, 18, 34, 50):  # starts a program
            program = str(properties.get(source) or "") if kind == 50 else ""
            program = source if kind in (2, 18) else program
            self.command(f"{program} {target}", self.place(target or source))
        elif kind in (37, 38):  # a script written in the table itself
            self.save(f"{name}.{'js' if kind == 37 else 'vbs'}", target.encode("utf-8", "replace"))
        elif len(target) > 100 or SHELL.search(target):
            # Tools that make installers keep their PowerShell scripts in settings.
            if SHELL.search(target) and "\n" not in target:
                self.command(target, self.place(target))
            self.save(f"{name}.txt", target.encode("utf-8", "replace"))

    def registry(self, key: str, value: str) -> None:
        if STARTS.search(key):
            self.add(
                f"Sets a program to start with Windows: {value[:200]}",
                "low/medium",
                self.place(key),
                "T1547.001",
            )
        if SHELL.search(value):
            self.command(value)

    # Windows app packages. The archive check unpacks them.

    def msix(self) -> None:
        self.result.facts["kind"] = "Windows app package"
        with zipfile.ZipFile(BytesIO(self.data)) as package:
            names = package.namelist()
            texts = {
                name: package.read(name)[: 4 * MB].decode("utf-8", "replace")
                for name in names
                if name in ("AppxManifest.xml", "config.json")
                and package.getinfo(name).file_size < 4 * MB
            }
        manifest = texts.get("AppxManifest.xml", "")
        for key in ("Name", "Publisher", "Version"):
            if match := re.search(rf"<Identity\b[^>]*\b{key}\s*=\s*[\"']([^\"']*)", manifest):
                self.result.facts[key.lower()] = match[1][:300]
        starts = re.findall(r"<Application\b[^>]*\bExecutable\s*=\s*[\"']([^\"']*)", manifest)
        self.result.facts["starts"] = [name[:300] for name in starts[:50]]
        self.result.facts["signed"] = "AppxSignature.p7x" in names
        config = texts.get("config.json", "")
        if scripts := re.findall(r"\"scriptPath\"\s*:\s*\"((?:[^\"\\]|\\.)*)", config):
            self.add(
                f"Runs a script when the app is started: {scripts[0][:200]}",
                "medium/medium",
                self.place("config.json"),
                "T1059.001",
            )

    # Programs that unpack themselves

    def program(self) -> None:
        if (start := nsis.find(self.data)) is not None:
            self.nsis(start)
        elif self.data.rfind(pyinstaller.COOKIE) >= 0:
            self.pyinstaller()
        elif b"Inno Setup Setup Data (" in self.data:
            self.result.facts["kind"] = "Inno Setup"
            self.result.incomplete("installers made with Inno Setup are not unpacked yet")

    def nsis(self, start: int) -> None:
        self.result.facts["kind"] = "NSIS"
        try:
            script = nsis.Installer(nsis.header(self.data, start))
            steps = list(script.instructions())
        except (nsis.NotReadError, struct.error):
            self.result.incomplete("what the installer does could not be read, only its files")
            steps = []
        place = (start, 28)
        for name, texts in steps:
            line = " ".join(filter(None, texts))
            for kind, value in indicators(line):
                self.result.indicator(kind, value, "text in the installer")
            if name in ("Exec", "ExecShell") or (name == "Push" and SHELL.search(line)):
                self.command(line, place)
            elif name == "WriteReg" and STARTS.search(line):
                claim = f"Sets a program to start with Windows: {texts[-1][:200]}"
                self.add(claim, "low/medium", place, "T1547.001")
        listing = "\r\n".join(f"{name} {' | '.join(texts)}" for name, texts in steps)
        self.save("installer-steps.txt", listing.encode("utf-8", "replace"), "decoded")
        self.unpack()

    def unpack(self) -> None:
        """7-Zip knows how NSIS stores its files."""
        try:
            done = subprocess.run(
                ["7zz", "x", "-tNsis", "-bd", "-y", "-aou", "-snl-", f"-o{UNPACKED}", str(SAMPLE)],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=self.seconds * 0.6,
            )
            if done.returncode:
                self.result.incomplete("some files could not be unpacked")
        except subprocess.TimeoutExpired:
            self.result.incomplete("time ran out while unpacking")
        for path in sorted(UNPACKED.rglob("*")):
            if path.is_file() and not path.is_symlink():
                self.save(str(path.relative_to(UNPACKED)), path.read_bytes())
        shutil.rmtree(UNPACKED, ignore_errors=True)

    def pyinstaller(self) -> None:
        self.result.facts["kind"] = "PyInstaller"
        try:
            bundle = pyinstaller.Bundle(self.data)
        except (ValueError, struct.error):
            self.result.incomplete("the Python code inside is damaged and could not be taken out")
            return
        self.result.facts["python"] = ".".join(map(str, bundle.version))
        magic, libraries, own = b"", [], 0
        code: list[tuple[str, bytes]] = []
        for part in bundle.parts:
            try:
                content = bundle.content(part)
            except zlib.error:
                self.result.incomplete("a part of the program is damaged")
                continue
            if part.kind == "s":
                if not part.name.startswith(pyinstaller.OWN):
                    code.append((part.name, content))
            elif part.kind in "zZ":
                try:
                    magic, found = pyinstaller.modules(content)
                except (DamagedError, struct.error, ValueError) as error:
                    self.result.incomplete(f"a library in it could not be read: {error}"[:200])
                    continue
                libraries += sorted(found)
                for name, (start, size) in found.items():
                    if not pyinstaller.written_for_this(name):
                        continue
                    own += 1
                    if own > MAX_MODULES:
                        continue
                    try:
                        code.append((name, zlib.decompress(content[start : start + size])))
                    except zlib.error:
                        reason = "some of its Python code is encrypted or damaged"
                        self.result.incomplete(reason)
            elif part.kind in "xb" and DANGEROUS.search(part.name) and part.name.endswith(".exe"):
                self.save(part.name, content)
        if own > MAX_MODULES:
            self.result.incomplete(f"only the first {MAX_MODULES} Python modules were taken out")
        for name, content in code:
            if content.strip():
                self.save(f"{name}.pyc", pyinstaller.compiled(magic, content))
        self.result.facts["modules"] = libraries[:3000]


def main() -> None:
    result = Result()
    size = SAMPLE.stat().st_size
    if size > LARGEST:
        result.incomplete(f"installers above {LARGEST // MB} MB are not read")
    elif size:
        installer = Installer(SAMPLE.read_bytes(), result)
        kind = request()["type"]
        steps = {"windows/msi": installer.msi, "windows/msix": installer.msix}
        try:
            steps.get(kind, installer.program)()
        except Exception as error:
            result.incomplete(f"the installer is damaged: {error}"[:200])
        installer.finish()
    result.save()


if __name__ == "__main__":
    main()
