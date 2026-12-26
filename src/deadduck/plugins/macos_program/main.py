"""Reads the structure of a macOS program or library, who signed it, and what it can do."""

import re
from collections.abc import Iterable
from typing import Any

import lief
from deadduck_bytes import entropy
from deadduck_plugin import MB, SAMPLE, Result, offset
from deadduck_text import indicators, strings

from deadduck.plugins.macos_program import signing
from deadduck.plugins.macos_program.rules import FUNCTIONS, MADE_WITH, RIGHTS, TEXTS, Rule

MAX_READ = 512 * MB
MAX_TEXT = 64 * MB
MAX_NAMES = 5000
MAX_PARTS = 10  # a file can hold the program for several processors
PACKED = 7.2  # bits per byte; ordinary code stays below 6.8
WRITE, RUN = 2, 4

type Place = tuple[int, int]


class Program:
    def __init__(self, data: bytes, parts: Any, result: Result) -> None:
        self.data = data
        self.parts = [parts.at(number) for number in range(min(parts.size, MAX_PARTS))]
        self.result = result
        self.said: set[str] = set()

    def run(self) -> None:
        steps = (self.header, self.signature, self.sections, self.functions)
        for part in self.parts:
            facts: dict[str, Any] = {}
            self.result.facts.setdefault("programs", []).append(facts)
            for step in steps:
                try:
                    step(part, facts)
                except Exception as error:
                    self.result.incomplete(f"{step.__name__} could not be read: {error}"[:200])
        self.texts()

    def add(self, claim: str, level: str, places: Iterable[Place], attack: Iterable[str]) -> None:
        """Say something once, even if it is true for each processor."""
        if claim in self.said:
            return
        self.said.add(claim)
        severity, confidence = level.split("/")
        where = []
        for start, length in places:
            start = min(max(start, 0), len(self.data) - 1)
            where.append(offset(start, max(1, min(length, len(self.data) - start))))
        self.result.finding(claim[:480], severity, confidence, where, tuple(attack))

    def header(self, part: Any, facts: dict[str, Any]) -> None:
        kind = str(part.header.file_type).rpartition(".")[2]
        facts.update(
            {
                "processor": str(part.header.cpu_type).rpartition(".")[2],
                "type": kind,
                "offset": part.fat_offset,
                "loads": [str(library.name)[:200] for library in part.libraries][:500],
            }
        )
        if part.has_build_version:
            facts["oldest_system"] = ".".join(map(str, part.build_version.minos))
        for library in part.libraries:
            name = str(library.name)
            if re.match(r"/(?:tmp|private/tmp|var/tmp|Users)/", name):
                claim = f"Loads a library from a folder open to everyone: {name}"
                self.add(claim, "medium/medium", [self.name_at(name)], ("T1574.006",))

    def signature(self, part: Any, facts: dict[str, Any]) -> None:
        found, where = None, (part.fat_offset, 32)
        if part.has_code_signature:
            place = part.code_signature
            start = part.fat_offset + place.data_offset
            where = (start, place.data_size)
            found = signing.read(self.data[start : start + place.data_size])
        if part.has_encryption_info and part.encryption_info.crypt_id:
            self.result.incomplete("the program is encrypted by the App Store, so it was not seen")
        if found is None:
            if facts["type"] == "EXECUTE":
                self.add("Is not signed", "low/medium", [where], ())
            return
        facts["signed_by"] = {
            "name": found.name,
            "team": found.team,
            "certificates": [name[:300] for name in found.signers],
            "rights": sorted(found.rights)[:200],
        }
        if found.names_nobody and facts["type"] == "EXECUTE":
            self.add("Has a signature that names nobody", "low/low", [where], ())
        for name, meaning in RIGHTS.items():
            if found.rights.get(name) is True:
                self.add(f"Switches off a protection: it {meaning}", "low/low", [where], ())

    def sections(self, part: Any, facts: dict[str, Any]) -> None:
        facts["sections"] = [
            {
                "name": f"{section.segment.name},{section.name}"[:80],
                "offset": part.fat_offset + section.offset,
                "size": section.size,
                "entropy": round(section.entropy, 2),
            }
            for section in list(part.sections)[:200]
        ]
        for segment in part.segments:
            start, size = part.fat_offset + segment.file_offset, segment.file_size
            raw = self.data[start : start + size]
            runs, writes = segment.init_protection & RUN, segment.init_protection & WRITE
            packed = b"UPX!" in raw[:8192]
            if packed:
                self.add("Packed with UPX", "medium/high", [(start, size)], ("T1027.002",))
            elif runs and len(raw) >= 4096 and (measured := entropy(raw)) >= PACKED:
                claim = f"Its code is packed or encrypted (entropy {measured})"
                self.add(claim, "medium/medium", [(start, size)], ("T1027.002",))
            if runs and writes and not packed:
                claim = "Part of it can be both changed and run, as self-changing code needs"
                self.add(claim, "low/medium", [(start, size)], ("T1027.002",))

    def functions(self, part: Any, facts: dict[str, Any]) -> None:
        used = [str(symbol.name) for symbol in part.imported_symbols if symbol.name]
        facts["imports"] = [name[:300] for name in used][:MAX_NAMES]
        facts["exports"] = [str(item.name)[:300] for item in part.exported_symbols][:MAX_NAMES]
        for rule in FUNCTIONS:
            self.judge(rule, {name: self.name_at(name) for name in used if matters(rule, name)})

    def name_at(self, name: str) -> Place:
        start = self.data.find(name.encode("utf-8", "replace") + b"\x00")
        return (start, len(name)) if start >= 0 else (0, 32)

    def judge(self, rule: Rule, found: dict[str, Place]) -> None:
        fits = [next((name for name in found if need.search(name)), None) for need in rule.needs]
        if all(fits):
            places = [found[name] for name in dict.fromkeys(fits) if name]
            self.add(rule.claim, rule.level, places, rule.attack)

    def texts(self) -> None:
        for language, pattern in MADE_WITH:
            if re.search(pattern, self.data[:MAX_TEXT]):
                self.result.facts["made_with"] = language
                break
        if len(self.data) > MAX_TEXT:
            self.result.incomplete(f"texts were read only in the first {MAX_TEXT // MB} MB")
        found: dict[int, dict[str, Place]] = {}
        for start, _, text in strings(self.data[:MAX_TEXT]):
            for number, rule in enumerate(TEXTS):
                if matters(rule, text):
                    found.setdefault(number, {}).setdefault(text, (start, len(text)))
            for kind, value in indicators(text) if "." in text or ":" in text else ():
                self.result.indicator(kind, value, "text in the program")
        for number, matches in found.items():
            self.judge(TEXTS[number], matches)


def matters(rule: Rule, text: str) -> bool:
    return any(need.search(text) for need in rule.needs)


def main() -> None:
    lief.logging.disable()
    result = Result()
    size = SAMPLE.stat().st_size
    if size > MAX_READ:
        result.incomplete(f"programs above {MAX_READ // MB} MB are not read")
    else:
        data = SAMPLE.read_bytes()
        parts = lief.MachO.parse(data) if data else None
        if parts is None or not parts.size:
            result.incomplete("the program's headers are damaged")
        else:
            Program(data, parts, result).run()
    result.save()


if __name__ == "__main__":
    main()
