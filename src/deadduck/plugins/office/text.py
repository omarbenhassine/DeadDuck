"""Checks RTF files and OneNote sections."""

import re

from deadduck_names import DANGEROUS
from deadduck_plugin import offset
from deadduck_text import indicators

from deadduck.plugins.office import onenote as notes
from deadduck.plugins.office import rtf as reader
from deadduck.plugins.office.check import OLE, Check
from deadduck.plugins.office.package import native, old_object

COMMAND = re.compile(r"\bDDE(?:AUTO)?\b", re.I)
REMOTE = re.compile(r"\b(?:https?|ftp|file)://|\\\\[\w.-]+\\", re.I)
PICTURES = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"\x01\x00\x00\x00", b"\xd7\xcd\xc6\x9a")


def rtf(check: Check) -> None:
    data = check.data
    if not data.startswith(b"{\\rtf1"):
        check.add(
            "File starts in a way Word accepts but never writes",
            "medium/medium",
            offset(0, min(len(data), 16)),
            "T1027",
        )
    found = reader.read(data)
    if found.truncated:
        check.result.incomplete("only the first objects were read")
    check.result.facts["objects"] = len(found.objects)
    for number, blob in enumerate(found.objects, 1):
        _object(check, blob, number)
    if found.updates >= 0 and found.objects:
        check.add(
            "Loads its embedded object by itself, without a click",
            "medium/medium",
            offset(found.updates, 10),
            "T1203",
        )
    for start, template in found.templates:
        if REMOTE.search(template):
            _address(check, template, "template")
            check.add(
                "Loads its template from another computer when opened",
                "high/medium",
                offset(start, 1),
                "T1221",
            )
    for start, text in found.commands:
        if COMMAND.match(text):
            check.add(
                f"Asks Word to run a command: {text[:200]}",
                "high/medium",
                offset(start, 8),
                "T1559.002",
            )
            check.save("field-command.cmd", text.encode("utf-8", "replace"), "decoded")
        elif REMOTE.search(text):
            _address(check, text, "field")


def _address(check: Check, text: str, context: str) -> None:
    for kind, value in indicators(text):
        check.result.indicator(kind, value, context)


def _object(check: Check, blob: reader.Blob, number: int) -> None:
    where = offset(blob.start, blob.length)
    if blob.odd:
        check.add(
            "Embedded object is written with junk between its digits",
            "high/medium",
            where,
            "T1027",
        )
    item = old_object(blob.content)
    kind = item.kind.lower() if item else ""
    content = item.content if item else blob.content
    if b"equation" in blob.content[:200].lower() or kind.startswith("equation"):
        check.add(
            "Uses Word's old equation editor, which attackers break into (CVE-2017-11882)",
            "high/medium",
            where,
            "T1203",
        )
    if kind == "ole2link" or (item and item.link):
        check.add("Object is loaded from another place", "high/medium", where, "T1203", "T1221")
        _address(check, item.link if item else "", "object")
    if kind == "package" and (packed := native(content)):
        check.embedded(packed, where)
        return
    start = blob.content.find(OLE)
    inner = blob.content[start:] if start >= 0 else content
    # Addresses in a link object are stored as UTF-16 and in several pieces.
    if kind == "ole2link":
        _address(check, inner.replace(b"\x00", b"").decode("latin-1"), "object")
    check.save(f"object-{number}.{'ole' if start >= 0 else 'bin'}", inner)


def onenote(check: Check) -> None:
    listed = notes.names(check.data)
    risky = [(start, name) for start, name in listed if DANGEROUS.search(name)]
    count = 0
    for start, content in notes.files(check.data):
        count += 1
        if content.startswith(PICTURES):
            continue
        check.save(f"attached-{count}.bin", content)
        if content[:2] == b"MZ":
            check.add(
                "OneNote page carries a Windows program",
                "high/medium",
                offset(start, min(len(content), 512)),
                "T1204.002",
            )
    check.result.facts.update(
        {"stored_files": count, "names": [name[:300] for _, name in listed[:200]]}
    )
    for start, name in risky[:20]:
        check.add(
            f"OneNote page carries a file that runs when clicked: {name}",
            "high/medium",
            offset(start, len(name) * 2),
            "T1204.002",
            "T1566.001",
        )
