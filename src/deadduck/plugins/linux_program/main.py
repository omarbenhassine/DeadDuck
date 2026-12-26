"""Reads the structure of a Linux program or library, and what it can do."""

import re
from collections.abc import Iterable
from typing import Any

import lief
from deadduck_bytes import embedded_kind, entropy
from deadduck_plugin import MB, SAMPLE, Result, offset
from deadduck_text import indicators, strings

from deadduck.plugins.linux_program.rules import FUNCTIONS, MADE_WITH, REPLACES, TEXTS, Rule

ELF = lief.ELF
MAX_READ = 512 * MB
MAX_TEXT = 64 * MB
MAX_NAMES = 5000
PACKED = 7.2  # bits per byte; ordinary code stays below 6.8

type Place = tuple[int, int]


class Program:
    def __init__(self, data: bytes, elf: Any, result: Result) -> None:
        self.data = data
        self.elf = elf
        self.result = result

    def run(self) -> None:
        for step in (self.header, self.sections, self.functions, self.texts, self.overlay):
            try:
                step()
            except Exception as error:
                self.result.incomplete(f"{step.__name__} could not be read: {error}"[:200])

    def add(self, claim: str, level: str, places: Iterable[Place], attack: tuple[str, ...]) -> None:
        severity, confidence = level.split("/")
        where = []
        for start, length in places:
            start = min(max(start, 0), len(self.data) - 1)
            where.append(offset(start, max(1, min(length, len(self.data) - start))))
        self.result.finding(claim[:480], severity, confidence, where, attack)

    def name_at(self, name: str) -> Place:
        start = self.data.find(b"\x00" + name.encode("utf-8", "replace") + b"\x00")
        return (start + 1, len(name)) if start >= 0 else (0, 64)

    def header(self) -> None:
        header = self.elf.header
        self.library = str(header.file_type).endswith("DYN") and not self.elf.has_interpreter
        dynamic = bool(len(self.elf.dynamic_entries))
        self.result.facts.update(
            {
                "machine": str(header.machine_type).rpartition(".")[2],
                "type": str(header.file_type).rpartition(".")[2],
                "entry_point": header.entrypoint,
                "loads": [str(name)[:200] for name in self.elf.libraries][:500],
                "started_by": str(self.elf.interpreter)[:200] if self.elf.has_interpreter else "",
                "self_contained": not dynamic,
                "names_removed": not len(self.elf.symtab_symbols),
            }
        )
        for language, pattern in MADE_WITH:
            if re.search(pattern, self.data[:MAX_TEXT]):
                self.result.facts["made_with"] = language
                break

    def sections(self) -> None:
        self.result.facts["sections"] = [
            {
                "name": str(section.name)[:60],
                "offset": section.file_offset,
                "size": section.size,
                "entropy": round(section.entropy, 2),
            }
            for section in list(self.elf.sections)[:200]
        ]
        flags = ELF.Segment.FLAGS
        upx = self.data.find(b"UPX!")
        last = self.data.rfind(b"UPX!")
        packed = upx >= 0 and (upx < 4096 or last > len(self.data) - 512)
        if packed:
            self.result.facts["packed"] = True
            self.add("Packed with UPX", "medium/high", [(max(upx, 0), 4)], ("T1027.002",))
        for segment in self.elf.segments:
            if segment.type != ELF.Segment.TYPE.LOAD:
                continue
            place = (segment.file_offset, segment.physical_size)
            raw = self.data[place[0] : place[0] + place[1]]
            runs, writes = segment.has(flags.X), segment.has(flags.W)
            if runs and not packed and len(raw) >= 4096 and (measured := entropy(raw)) >= PACKED:
                self.result.facts["packed"] = True
                claim = f"Its code is packed or encrypted (entropy {measured})"
                self.add(claim, "medium/medium", [place], ("T1027.002",))
            if runs and writes and not packed:
                claim = "Part of it can be both changed and run, as self-changing code needs"
                self.add(claim, "low/medium", [place], ("T1027.002",))

    def functions(self) -> None:
        symbols = [symbol for symbol in self.elf.dynamic_symbols if symbol.name]
        # A name that belongs to no section has to come from another library.
        used = {str(symbol.name): None for symbol in symbols if symbol.shndx == 0}
        offered = {str(symbol.name): None for symbol in symbols if symbol.shndx != 0}
        self.result.facts["imports"] = [name[:300] for name in used][:MAX_NAMES]
        self.result.facts["exports"] = [name[:300] for name in offered][:MAX_NAMES]
        for rule in FUNCTIONS:
            self.judge(
                rule, {name: self.name_at(name) for name in used if self.matters(rule, name)}
            )
        if self.library:
            for rule in REPLACES:
                first, second = rule.needs
                found = [name for name in offered if first.search(name)]
                helper = [name for name in used if second.search(name)]
                if found and helper:
                    places = [self.name_at(name) for name in (found[0], helper[0])]
                    self.add(rule.claim, rule.level, places, rule.attack)

    @staticmethod
    def matters(rule: Rule, name: str) -> bool:
        return any(need.search(name) for need in rule.needs)

    def judge(self, rule: Rule, found: dict[str, Place]) -> None:
        matches = [next((name for name in found if need.search(name)), None) for need in rule.needs]
        if all(matches):
            places = [found[name] for name in dict.fromkeys(matches) if name]
            self.add(rule.claim, rule.level, places, rule.attack)

    def texts(self) -> None:
        if len(self.data) > MAX_TEXT:
            self.result.incomplete(f"texts were read only in the first {MAX_TEXT // MB} MB")
        found: dict[int, dict[str, Place]] = {}
        for start, _, text in strings(self.data[:MAX_TEXT]):
            for number, rule in enumerate(TEXTS):
                if self.matters(rule, text):
                    found.setdefault(number, {}).setdefault(text, (start, len(text)))
            for kind, value in indicators(text) if "." in text or ":" in text else ():
                self.result.indicator(kind, value, "text in the program")
        for number, matches in found.items():
            self.judge(TEXTS[number], matches)

    def overlay(self) -> None:
        start = self.elf.eof_offset
        content = self.data[start:] if 0 < start < len(self.data) else b""
        if len(content.strip(b"\x00")) < 64:
            return
        kind = embedded_kind(content) or ("elf" if content[:4] == b"\x7fELF" else None)
        self.result.facts["overlay"] = {"offset": start, "size": len(content)}
        claim = f"Has {len(content):,} bytes of extra data after the program"
        level = "medium/high" if kind == "elf" else "low/high"
        self.add(claim, level, [(start, len(content))], ("T1027.009",))
        self.result.new_file(f"overlay.{kind or 'bin'}").write_bytes(content)


def main() -> None:
    lief.logging.disable()
    result = Result()
    size = SAMPLE.stat().st_size
    if size > MAX_READ:
        result.incomplete(f"programs above {MAX_READ // MB} MB are not read")
    else:
        data = SAMPLE.read_bytes()
        elf = ELF.parse(data) if data[:4] == b"\x7fELF" else None
        if elf is None or not (len(elf.segments) or len(elf.sections)):
            result.incomplete("the program's headers are damaged")
        else:
            Program(data, elf, result).run()
    result.save()


if __name__ == "__main__":
    main()
