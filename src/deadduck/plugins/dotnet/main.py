"""Reads .NET programs: what they use, how they are protected, and what they carry."""

import base64
import binascii
import logging
import re
import struct
import zlib
from collections.abc import Iterable
from typing import Any

import dnfile
import pefile
from deadduck_bytes import embedded_kind, entropy, is_dotnet
from deadduck_plugin import SAMPLE, Result, offset
from deadduck_text import indicators

from deadduck.plugins.dotnet.code import NotCodeError, uses
from deadduck.plugins.dotnet.rules import CALLS, FREE_PROTECTORS, LOADER, PROTECTORS, TEXTS, Rule

MB = 1024 * 1024
LARGEST = 200 * MB
MAX_CHILDREN = 80
MAX_UNPACKED = 200 * MB
TEXT = 0x70  # what the numbers of texts begin with
MANY_DECLARED = 150  # Windows functions; more than that is a collection for others to use
DENSE = 7.8  # bits per byte
ODD_LETTERS = re.compile(r"[^\x20-\x7e\u00c0-\u024f]")
LONG_TEXT = re.compile(r"[A-Za-z0-9+/=\s-]{200,}")
PICTURES = (
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"GIF8",
    b"BM",
    b"\x00\x00\x01\x00",
    b"RIFF",
    b"OggS",
    b"ID3",
    b"wOF",
)

Place = tuple[int, int]


class Program:
    def __init__(self, data: bytes, pe: Any, result: Result) -> None:
        self.data = data
        self.pe = pe
        self.net = pe.net
        self.result = result
        self.children = 0
        self.unpacked = 0
        self.strings_at = self._stream(b"#Strings")
        self.texts: dict[str, Place] = {}
        self.calls: dict[str, Place] = {}

    def run(self) -> None:
        for step in (self.about, self.code, self.protection, self.resources, self.long_texts):
            try:
                step()
            except Exception as error:
                self.result.incomplete(f"the {step.__name__} could not be read: {error}"[:200])

    def _stream(self, name: bytes) -> int:
        found = getattr(self.net.metadata, "streams", {}).get(name)
        return int(found.file_offset) if found is not None else 0

    def at(self, start: int, length: int) -> dict[str, Any]:
        start = min(max(start, 0), len(self.data) - 1)
        return offset(start, max(1, min(length, len(self.data) - start)))

    def rows(self, table: str) -> list[Any]:
        found = getattr(self.net.mdtables, table, None)
        return list(found.rows) if found is not None else []

    def name_at(self, name: str) -> Place:
        """Where a name is stored."""
        raw = name.encode("utf-8", "replace") + b"\x00"
        return max(self.data.find(b"\x00" + raw, self.strings_at) + 1, 0), len(raw) - 1

    def about(self) -> None:
        facts = self.result.facts
        for row in self.rows("Assembly"):
            facts["name"] = str(row.Name)[:300]
            numbers = (row.MajorVersion, row.MinorVersion, row.BuildNumber, row.RevisionNumber)
            facts["version"] = ".".join(map(str, numbers))
        for row in self.rows("Module"):
            facts["module"] = str(row.Name)[:300]
            facts["module_id"] = str(row.Mvid)[:80]
        version = getattr(self.net.metadata.struct, "Version", b"")
        facts["runtime"] = bytes(version).rstrip(b"\x00").decode("latin-1")[:50]
        facts["uses_libraries"] = [str(row.Name)[:200] for row in self.rows("AssemblyRef")][:500]
        facts["types"] = len(self.rows("TypeDef"))
        facts["methods"] = len(self.rows("MethodDef"))

    def code(self) -> None:
        """Look at what every method calls, in the order it does so."""
        names = self.names()
        unreadable = methods = 0
        loader: Place | None = None
        for row in self.rows("MethodDef"):
            if not row.Rva or not row.ImplFlags.miIL:
                continue
            methods += 1
            try:
                here = self.method(self.pe.get_offset_from_rva(row.Rva), names)
            except (NotCodeError, struct.error, pefile.PEFormatError):
                unreadable += 1
                continue
            if loader is None and all(any(map(need.search, here)) for need in LOADER.needs):
                loader = next(here[name] for name in here if LOADER.needs[0].search(name))
        declared = [name for name in names.values() if name.startswith("!")]
        # Such a collection offers everything to other programs, so it says nothing by itself.
        known = {} if len(declared) > MANY_DECLARED else {n: self.name_at(n[1:]) for n in declared}
        used = {name: place for name, place in self.calls.items() if name[0] != "!"}
        # A Windows function is declared for a purpose, even if the call itself is hidden.
        self.calls = used | {name: self.calls.get(name, place) for name, place in known.items()}
        self.result.facts["windows_functions"] = sorted({name[1:] for name in declared})[:2000]
        for text in self.texts:
            for kind, value in indicators(text):
                self.result.indicator(kind, value, "text in the program")
        if loader:
            self.add(LOADER.claim, LOADER.level, [loader], LOADER.attack)
        for rule in CALLS:
            self.judge(rule, self.calls, skip=bool(loader) and rule.claim.startswith("Loads"))
        for rule in TEXTS:
            self.judge(rule, self.texts)
        if methods and unreadable * 2 > methods:
            self.add(
                "Most of its code is encrypted or damaged",
                "high/medium",
                [(self.strings_at, 16)],
                ("T1027.002",),
            )
        if unreadable:
            self.result.incomplete(f"the code of {unreadable} of {methods} methods is not readable")

    def names(self) -> dict[int, str]:
        """What each number in the code stands for."""
        found: dict[int, str] = {}
        for number, row in enumerate(self.rows("MemberRef"), 1):
            owner = getattr(row.Class, "row", None)
            kind = str(getattr(owner, "TypeName", "") or getattr(owner, "Name", "") or "")
            name = f"{kind}.{row.Name}"
            # The kinds of the arguments follow, and 1D 05 is a list of bytes.
            if name.endswith(".Load") and b"\x1d\x05" in bytes(row.Signature.value or b"")[2:]:
                name += "(bytes)"
            found[0x0A000000 | number] = name
        for row in self.rows("ImplMap"):
            method = row.MemberForwarded
            if method is not None and method.row_index:
                found[0x06000000 | method.row_index] = f"!{row.ImportName or method.row.Name}"
        for number, row in enumerate(self.rows("MethodSpec"), 1):
            method = row.Method
            if method is not None and method.row_index:
                table = 0x06 if method.table and method.table.name == "MethodDef" else 0x0A
                if (origin := table << 24 | method.row_index) in found:
                    found[0x2B000000 | number] = found[origin]
        return found

    def method(self, start: int, names: dict[int, str]) -> dict[str, Place]:
        here: dict[str, Place] = {}
        for place, number in uses(self.data, start):
            if number >> 24 == TEXT:
                text = self.net.user_strings.get(number & 0xFFFFFF)
                value = getattr(text, "value", None)
                if value:
                    self.texts.setdefault(value, (place, 5))
            elif number in names:
                for found in (here, self.calls):
                    found.setdefault(names[number], (place, 5))
        return here

    def judge(self, rule: Rule, found: dict[str, Place], *, skip: bool = False) -> None:
        matches = [next((name for name in found if need.search(name)), None) for need in rule.needs]
        if skip or not all(matches):
            return
        places = [found[name] for name in dict.fromkeys(matches) if name]
        self.add(rule.claim, rule.level, places, rule.attack)

    def add(self, claim: str, level: str, places: Iterable[Place], attack: Iterable[str]) -> None:
        severity, confidence = level.split("/")
        where = [self.at(*place) for place in places]
        self.result.finding(claim[:480], severity, confidence, where, tuple(attack))

    def protection(self) -> None:
        types = [str(row.TypeName) for row in self.rows("TypeDef")][1:]
        namespaces = {str(row.TypeNamespace) for row in self.rows("TypeDef")}
        seen = {*types, *namespaces, *(str(row.TypeName) for row in self.rows("TypeRef"))}
        module = {str(row.Name) for row in self.rows("Module")}
        for protector, pattern in PROTECTORS:
            if match := next(
                (name for name in sorted(seen | module) if pattern.search(name)), None
            ):
                self.result.facts["protected_with"] = protector
                level = "medium/medium" if protector in FREE_PROTECTORS else "low/high"
                claim = f"Its code was made hard to read with {protector}"
                self.add(claim, level, [self.name_at(match)], ("T1027.002",))
                return
        names = types + [str(row.Name) for row in self.rows("MethodDef")]
        odd = [name for name in names if name and ODD_LETTERS.search(name)]
        if len(names) >= 10 and len(odd) > 0.3 * len(names):
            claim = "The names in its code were replaced with unreadable signs"
            self.add(claim, "medium/medium", [self.name_at(odd[0])], ("T1027.010",))

    # What it carries

    def resources(self) -> None:
        listed = []
        for resource in self.net.resources or []:
            name, content = str(resource.name), resource.data
            if isinstance(content, bytes):
                listed.append({"name": name[:300], "size": len(content)})
                self.carried(name, content)
                continue
            for entry in getattr(content, "entries", None) or []:
                value = entry.value if isinstance(entry.value, bytes) else entry.data
                label = f"{name}/{entry.name}"
                if isinstance(value, bytes):
                    listed.append({"name": label[:300], "size": len(value)})
                    self.carried(label, value)
        self.result.facts["resources"] = listed[:1000]

    def carried(self, name: str, content: bytes) -> None:
        kind, unpacked = embedded_kind(content), self.unpack(content)
        packed = f", {unpacked[1]}" if unpacked else ""
        if unpacked:
            content = unpacked[0]
            kind = embedded_kind(content)
        font = content[34:36] == b"LP"  # in the format of old Internet Explorers
        dense = len(content) >= 4096 and not (font or content.startswith(PICTURES))
        place = self.find(content if not packed else b"", name)
        if kind == "exe":
            claim = f"Carries another program inside it{packed}"
            self.add(claim, "low/medium", [place], ("T1027.009",))
        elif not kind and dense and entropy(content) >= DENSE:
            claim = "Carries encrypted data inside it"
            self.add(claim, "medium/medium", [place], ("T1027.013",))
            kind = "bin"
        if kind:
            self.save(f"{name[-200:]}.{kind}", content)

    def find(self, content: bytes, name: str) -> Place:
        start = self.data.find(content[:64]) if content else -1
        return (start, len(content)) if start >= 0 else self.name_at(name.partition("/")[0])

    def unpack(self, content: bytes) -> tuple[bytes, str] | None:
        # Some loaders put the length in front.
        for skip in (0, 4):
            for window, how in ((31, "gzip"), (15, "zlib"), (-15, "deflate")):
                tool = zlib.decompressobj(window)
                try:
                    made = tool.decompress(content[skip:], MAX_UNPACKED - self.unpacked)
                except zlib.error:
                    continue
                if len(made) > 64 and tool.eof and (window > 0 or embedded_kind(made)):
                    self.unpacked += len(made)
                    return made, how
        return None

    def long_texts(self) -> None:
        for text, place in self.texts.items():
            if not LONG_TEXT.search(text):
                continue
            if content := decoded(text):
                claim = "Hides a program as text"
                self.add(claim, "high/medium", [place], ("T1027.013", "T1140"))
                self.save(f"decoded-{self.children + 1}.exe", content)

    def save(self, name: str, content: bytes) -> None:
        self.children += 1
        if self.children > MAX_CHILDREN:
            self.result.incomplete(f"only the first {MAX_CHILDREN} hidden files were taken out")
            return
        self.result.new_file(name).write_bytes(content)


def decoded(text: str) -> bytes | None:
    """The program that a long text stands for, also if it was written backwards."""
    for written in (text, text[::-1]):
        plain = re.sub(r"[\s-]", "", written)
        for decode in (bytes.fromhex, lambda word: base64.b64decode(word + "=" * (-len(word) % 4))):
            try:
                content = decode(plain)
            except (ValueError, binascii.Error):
                continue
            for made in (
                content,
                *([zlib.decompress(content, 31)] if content[:3] == b"\x1f\x8b\x08" else []),
            ):
                if embedded_kind(made) == "exe":
                    return made
    return None


def main() -> None:
    logging.disable()  # The library notes everything odd it meets.
    open_program: Any = dnfile.dnPE
    result = Result()
    size = SAMPLE.stat().st_size
    data = SAMPLE.read_bytes() if size <= LARGEST else b""
    if size > LARGEST:
        result.incomplete(f"programs above {LARGEST // MB} MB are not read as .NET")
    if is_dotnet(data):
        try:
            pe: Any = open_program(data=data, clr_lazy_load=False)
        except Exception:  # The library fails in many ways on tables that make no sense.
            pe = None
        if pe is not None and pe.net and pe.net.mdtables and pe.net.metadata:
            Program(data, pe, result).run()
        else:
            result.incomplete("its .NET tables are damaged")
    result.save()


if __name__ == "__main__":
    main()
