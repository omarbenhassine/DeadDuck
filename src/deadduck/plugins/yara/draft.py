"""Helps to draft a YARA rule: picks telling texts out of a file, and tries rules on others.

    python -m deadduck.plugins.yara.draft '{"step": "pick", ...}'

DeadDuck itself writes the rule. This runs in a worker because it reads the file, and because
YARA-X must judge the exact text of the rule.
"""

import json
import re
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from deadduck_plugin import RESULT, SAMPLE, request
from deadduck_text import strings

SIZE = struct.Struct(">Q")
SHORTEST, LONGEST = 8, 100
RANKED = 200  # how many of the best texts are looked for in this image's own files
KEPT = 60
OWN_FILES = Path("/usr")
LARGEST_OWN = 32 * 1024 * 1024

TELLING = re.compile(
    r"://|\\\\|[a-z]:\\|%\w+%|\bsoftware\\|\.(?:exe|dll|ps1|vbs|bat|pdb|onion|php)\b"
    r"|/(?:tmp|etc|dev)/"
    r"|\b(?:cmd|powershell|user-agent|password|decrypt|bitcoin|mutex|bot|inject)\b",
    re.I,
)
# Names that a compiler or Windows gave, which thousands of other programs hold too.
COMMON = re.compile(
    r"^[A-Za-z_]\w*[AW]?$|^(?:api-ms-|ext-ms-|\.\?A|\?\?|_Z)|^[\w.-]+\.(?:dll|so[\d.]*)$"
    r"|This program cannot be run|schemas\.microsoft\.com|requestedPrivileges"
    r"|Microsoft Corporation",
    re.I,
)


def score(text: str) -> float:
    """How well a text tells this file from others. It is a guess that the trial must confirm."""
    words = sum(map(str.isalnum, text)) / len(text)
    points = min(len(text), 40) / 10 + min(len(set(text)), 20) / 10
    points += 4 if TELLING.search(text) else 0
    points += 1 if " " in text else 0
    points -= 5 if COMMON.search(text) else 0
    return points - (4 if words < 0.6 else 0)


def candidates(data: bytes) -> list[dict[str, Any]]:
    """The most telling texts, each with the first place where the file has it."""
    found: dict[tuple[str, str], int] = {}
    for start, encoding, text in strings(data):
        width = 1 if encoding == "ascii" else 2
        skipped = len(text) - len(text.lstrip())
        text = text.strip()[:LONGEST].rstrip()
        if len(text) >= SHORTEST and "\t" not in text and len(set(text)) > 5:
            found.setdefault((encoding, text), start + skipped * width)
    ranked = sorted(found.items(), key=lambda item: (-score(item[0][1]), item[1]))
    return [
        {"offset": place, "encoding": encoding, "text": text}
        for (encoding, text), place in ranked[:RANKED]
        if score(text) > 0
    ]


def own_files() -> Iterator[bytes]:
    """The programs and libraries of this image, which are harmless and always at hand."""
    for path in sorted(OWN_FILES.rglob("*")):
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= LARGEST_OWN:
            try:
                yield path.read_bytes()
            except OSError:
                continue


def packed(data: bytes) -> Iterator[bytes]:
    """The files of a batch: each is its size, then its bytes."""
    place = 0
    while place < len(data):
        (size,) = SIZE.unpack_from(data, place)
        place += SIZE.size
        yield data[place : place + size]
        place += size


def scanner_for(source: str) -> Any:
    import yara_x

    return yara_x.Scanner(yara_x.compile(source))


def matching(scanner: Any, data: bytes) -> list[str] | None:
    """Which patterns are in the data, or None if the rule does not match."""
    for rule in scanner.scan(data).matching_rules:
        return [p.identifier for p in rule.patterns if p.matches]
    return None


def pick(data: bytes) -> dict[str, Any]:
    texts = candidates(data)
    if not texts:
        return {"texts": []}
    lines = [f"$s{number} = {{ {encoded(text).hex()} }}" for number, text in enumerate(texts)]
    source = "rule t { strings: " + "\n".join(lines) + " condition: any of them }"
    scanner = scanner_for(source)
    common: set[str] = set()
    for file in own_files():
        common.update(matching(scanner, file) or ())
    return {"texts": [t for n, t in enumerate(texts) if f"$s{n}" not in common][:KEPT]}


def encoded(text: dict[str, Any]) -> bytes:
    letters: str = text["text"]
    return letters.encode("ascii" if text["encoding"] == "ascii" else "utf-16-le")


def attempt(data: bytes, asked: dict[str, Any]) -> dict[str, Any]:
    """Try a rule on a batch of files, or on this image's own."""
    scanner = scanner_for(asked["rule"])
    head = bytes.fromhex(asked["head"])
    files = same_kind = matched = 0
    patterns: set[str] = set()
    for file in own_files() if asked["own"] else packed(data):
        files += 1
        same_kind += bool(head) and file.startswith(head)
        found = matching(scanner, file)
        if found is not None:
            matched += 1
            patterns.update(found)
    return {
        "files": files,
        "same_kind": same_kind,
        "matched": matched,
        "patterns": sorted(patterns),
    }


def main() -> None:
    asked, data = request(), SAMPLE.read_bytes()
    answer = pick(data) if asked["step"] == "pick" else attempt(data, asked)
    RESULT.write_text(json.dumps(answer), encoding="utf-8")


if __name__ == "__main__":
    main()
