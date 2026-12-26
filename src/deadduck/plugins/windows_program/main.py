"""Reads the structure of a Windows program, and takes out files hidden inside it."""

from typing import Any

import lief
from deadduck_bytes import embedded_kind, entropy
from deadduck_plugin import SAMPLE, Result, offset

from deadduck.plugins.windows_program.rules import (
    FIND_AT_RUN_TIME,
    LOAD_AT_RUN_TIME,
    behaviours,
    packer,
)

PE = lief.PE
Flag = PE.Section.CHARACTERISTICS
PACKED = 7.2  # bits per byte; ordinary code stays below 6.8
MAX_IMPORTS = 5000
MAX_EXPORTS = 2000
MAX_CHILDREN = 50
MAX_READ = 512 * 1024 * 1024


class Program:
    def __init__(self, data: bytes, binary: Any, result: Result) -> None:
        self.data = data
        self.pe = binary
        self.result = result
        self.children = 0

    def run(self) -> None:
        for step in (
            self.headers,
            self.sections,
            self.imports,
            self.exports,
            self.signature,
            self.resources,
            self.overlay,
        ):
            try:
                step()
            except Exception as error:
                self.result.incomplete(f"{step.__name__} could not be read: {error}"[:200])

    def at(self, start: int, length: int) -> dict[str, Any]:
        """Evidence that is always inside the file, whatever the headers claim."""
        start = min(max(start, 0), len(self.data) - 1)
        return offset(start, max(1, min(length, len(self.data) - start)))

    def text_at(self, text: str) -> dict[str, Any]:
        start = self.data.find(text.encode() + b"\x00")
        return self.at(start, len(text)) if start >= 0 else self.at(0, 64)

    def headers(self) -> None:
        header, optional = self.pe.header, self.pe.optional_header
        clr = self.pe.data_directory(PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER)
        self.result.facts.update(
            {
                "machine": header.machine.name,
                "subsystem": optional.subsystem.name,
                "time_stamp": header.time_date_stamps,
                "time_stamp_is_a_hash": bool(self.pe.is_reproducible_build),
                "entry_point": optional.addressof_entrypoint,
                "image_base": optional.imagebase,
                "dotnet": bool(clr and clr.rva and clr.size),
                "import_hash": PE.get_imphash(self.pe, PE.IMPHASH_MODE.PEFILE),
            }
        )
        if self.pe.codeview_pdb:
            self.result.facts["debug_path"] = self.pe.codeview_pdb.filename[:500]
        if self.pe.has_tls:
            self.result.facts["code_before_entry_point"] = len(self.pe.tls.callbacks)

    def sections(self) -> None:
        listed = []
        packers = set()
        entry = self.pe.optional_header.addressof_entrypoint
        entry_section = None
        for section in self.pe.sections:
            name = str(section.name)[:40]
            where = self.at(section.pointerto_raw_data, section.sizeof_raw_data)
            raw = self.data[section.pointerto_raw_data :][: section.sizeof_raw_data]
            measured = entropy(raw)
            runs, writes = (
                section.has_characteristic(flag) for flag in (Flag.MEM_EXECUTE, Flag.MEM_WRITE)
            )
            listed.append(
                {
                    "name": name,
                    "address": section.virtual_address,
                    "memory_size": section.virtual_size,
                    "offset": section.pointerto_raw_data,
                    "size": section.sizeof_raw_data,
                    "entropy": measured,
                    "runs": runs,
                    "writable": writes,
                }
            )
            length = max(section.virtual_size, section.sizeof_raw_data)
            if section.virtual_address <= entry < section.virtual_address + length:
                entry_section = (name, runs)
            if known := packer(name):
                packers.add(known)
            if runs and len(raw) >= 1024 and measured >= PACKED:
                self.result.facts["packed"] = True
                self.result.finding(
                    f"Code in section {name!r} is packed or encrypted (entropy {measured})",
                    "medium",
                    "medium",
                    [where],
                    ("T1027.002",),
                )
            elif runs and writes and not known:
                self.result.finding(
                    f"Section {name!r} can be both changed and run, as self-changing code needs",
                    "low",
                    "medium",
                    [where],
                    ("T1027.002",),
                )
        self.result.facts["sections"] = listed
        for known in sorted(packers):
            self.result.facts["packed"] = True
            names = [s["name"] for s in listed if packer(s["name"]) == known]
            self.result.finding(
                f"Packed with {known}",
                "low" if known == "UPX" else "medium",
                "high",
                [self.section_header(name) for name in names],
                ("T1027.002",),
            )
        if entry and (entry_section is None or not entry_section[1]):
            self.result.finding(
                "Starts running outside its normal code",
                "medium",
                "medium",
                [self.at(self.pe.dos_header.addressof_new_exeheader + 40, 4)],
                ("T1027.002",),
            )

    def section_header(self, name: str) -> dict[str, Any]:
        start = self.data.find(name.encode().ljust(8, b"\x00"))
        return self.at(max(start, 0), 40)

    def imports(self) -> None:
        libraries: dict[str, list[str]] = {}
        count = 0
        for library in [*self.pe.imports, *self.pe.delay_imports]:
            names = libraries.setdefault(str(library.name)[:200], [])
            for item in library.entries:
                count += 1
                if count <= MAX_IMPORTS:
                    names.append(f"#{item.ordinal}" if item.is_ordinal else str(item.name)[:300])
        if count > MAX_IMPORTS:
            self.result.incomplete(f"only the first {MAX_IMPORTS} imports were read")
        self.result.facts["imports"] = libraries
        functions = {name for names in libraries.values() for name in names}
        for behaviour, shown in behaviours(functions):
            self.result.finding(
                f"{behaviour.claim} ({', '.join(shown)})",
                behaviour.severity,
                behaviour.confidence,
                [self.text_at(name) for name in shown],
                behaviour.attack,
            )
        few = 0 < count <= 8 and not self.result.facts.get("dotnet")
        finders, loaders = FIND_AT_RUN_TIME & functions, LOAD_AT_RUN_TIME & functions
        if few and finders and loaders:
            shown = [min(finders), min(loaders)]
            self.result.finding(
                f"Names only {count} Windows functions, and can look up others while running",
                "medium",
                "medium",
                [self.text_at(name) for name in shown],
                ("T1027.007",),
            )

    def exports(self) -> None:
        table = self.pe.get_export()
        if table is None:
            return
        names = [str(e.name)[:300] or f"#{e.ordinal}" for e in table.entries]
        self.result.facts["exports"] = {
            "library": str(table.name)[:200],
            "count": len(names),
            "names": names[:MAX_EXPORTS],
        }

    def signature(self) -> None:
        directory = self.pe.cert_dir
        # Whether a certificate has expired depends on today's date, so it is left to the analyst.
        found = self.pe.verify_signature(PE.Signature.VERIFICATION_CHECKS.SKIP_CERT_TIME)
        flags = PE.Signature.VERIFICATION_FLAGS
        if not directory.size:
            self.result.facts["signature"] = {"present": False}
            return
        signers = []
        for signature in self.pe.signatures:
            for signer in signature.signers:
                if signer.cert:
                    signers.append(
                        {
                            "subject": str(signer.cert.subject)[:300],
                            "issuer": str(signer.cert.issuer)[:300],
                            "valid_to": "-".join(f"{n:02}" for n in signer.cert.valid_to[:3]),
                        }
                    )
        matches = found == flags.OK
        self.result.facts["signature"] = {"present": True, "matches": matches, "signers": signers}
        # For this one directory, the address is a position in the file.
        where = self.at(directory.rva, directory.size)
        if matches and signers:
            self.result.finding(
                f"Signed, and unchanged since: {signers[0]['subject']}"[:400],
                "info",
                "medium",
                [where],
                reassuring=True,
            )
        elif flags.BAD_DIGEST in found or flags.BAD_SIGNATURE in found:
            self.result.finding(
                "The digital signature does not belong to this program, or it was changed later",
                "medium",
                "high",
                [where],
                ("T1036.001",),
            )
        else:
            self.result.incomplete("the digital signature could not be checked")

    def resources(self) -> None:
        if not self.pe.has_resources:
            return
        manager = self.pe.resources_manager
        if manager.has_version:
            self.result.facts["version_info"] = {
                str(item.key)[:100]: str(item.value)[:300]
                for version in manager.version
                if version.string_file_info
                for table in version.string_file_info.children
                for item in table.entries
            }
        self.walk(self.pe.resources, ())

    def walk(self, node: Any, path: tuple[str, ...]) -> None:
        if len(path) > 4:
            return
        if not node.is_data:
            for child in node.childs:
                self.walk(child, (*path, str(child.name if child.has_name else child.id)))
            return
        content = bytes(node.content)
        kind = embedded_kind(content)
        # Type 10 is free-form data. Icons and pictures are always dense, so they do not count.
        hidden = path[:1] == ("10",) and len(content) >= 4096 and entropy(content) >= PACKED
        if not kind and not hidden:
            return
        if kind == "exe":
            claim, severity = "Carries another Windows program inside its resources", "medium"
        elif kind:
            claim, severity = f"Carries a {kind} file inside its resources", "low"
        else:
            claim, severity = "Carries packed or encrypted data inside its resources", "medium"
        self.result.finding(
            claim, severity, "medium", [self.at(node.offset, len(content))], ("T1027.009",)
        )
        self.save(f"resource-{'-'.join(path)}.{kind or 'bin'}", content)

    def overlay(self) -> None:
        content = bytes(self.pe.overlay)
        start = self.pe.overlay_offset
        signature = self.pe.cert_dir
        if signature.size and signature.rva >= start:
            content = content[: signature.rva - start]
        if len(content.strip(b"\x00")) < 64:
            return
        kind = embedded_kind(content)
        self.result.facts["overlay"] = {"offset": start, "size": len(content)}
        self.result.finding(
            f"Has {len(content):,} bytes of extra data after the program"
            + (f", which start like a {kind} file" if kind else ""),
            "medium" if kind == "exe" else "low",
            "high",
            [self.at(start, len(content))],
            ("T1027.009",),
        )
        self.save(f"overlay.{kind or 'bin'}", content)

    def save(self, name: str, content: bytes) -> None:
        self.children += 1
        if self.children > MAX_CHILDREN:
            self.result.incomplete(f"only the first {MAX_CHILDREN} hidden files were taken out")
            return
        self.result.new_file(name).write_bytes(content)


def main() -> None:
    lief.logging.disable()
    result = Result()
    size = SAMPLE.stat().st_size
    if size > MAX_READ:
        result.incomplete(f"programs above {MAX_READ // 1024**2} MB are not read")
    else:
        data = SAMPLE.read_bytes()
        binary = PE.parse(data) if data[:2] == b"MZ" else None
        if binary is None:
            result.incomplete("the program's headers are damaged")
        else:
            Program(data, binary, result).run()
    result.save()


if __name__ == "__main__":
    main()
