"""Fail when a tracked file looks like a program, archive or document that could carry malware.

This is a safety net, not a malware scanner. Every binary test file must be harmless, listed in
tests/fixtures/allowed.toml with its hash, and explained there.
"""

import hashlib
import subprocess
import sys
import tomllib
from pathlib import Path

ALLOW_LIST = Path("tests/fixtures/allowed.toml")

SIGNATURES: dict[str, bytes] = {
    "Windows program": b"MZ",
    "ELF program": b"\x7fELF",
    "Mach-O program": b"\xcf\xfa\xed\xfe",
    "Mach-O program (32-bit)": b"\xce\xfa\xed\xfe",
    "Mach-O universal program or Java class": b"\xca\xfe\xba\xbe",
    "ZIP archive or modern Office document": b"PK\x03\x04",
    "RAR archive": b"Rar!\x1a\x07",
    "7z archive": b"7z\xbc\xaf\x27\x1c",
    "gzip archive": b"\x1f\x8b",
    "Cabinet archive": b"MSCF",
    "legacy Office document or MSI": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    "PDF document": b"%PDF-",
    "RTF document": b"{\\rtf",
    "Windows shortcut": b"L\x00\x00\x00\x01\x14\x02\x00",
    "Android DEX": b"dex\n",
    "WebAssembly module": b"\x00asm",
}


def identify(data: bytes) -> str | None:
    for label, signature in SIGNATURES.items():
        if data.startswith(signature):
            return label
    # Images, databases and other binary formats also need an explanation.
    return "binary file" if b"\x00" in data else None


def load_allow_list(path: Path) -> dict[str, str]:
    """Map each allowed path to its SHA-256."""
    entries = tomllib.loads(path.read_text(encoding="utf-8"))["file"]
    for entry in entries:
        if not entry.get("reason"):
            raise ValueError(f"{entry['path']}: allow-list entry needs a reason")
    return {entry["path"]: entry["sha256"] for entry in entries}


def problems(paths: list[Path], allowed: dict[str, str]) -> list[str]:
    result: list[str] = []
    for path in paths:
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        label = identify(data)
        if label is None:
            continue
        expected = allowed.get(path.as_posix())
        if expected is None:
            result.append(f"{path}: {label} is not in {ALLOW_LIST}")
        elif hashlib.sha256(data).hexdigest() != expected:
            result.append(f"{path}: contents do not match the hash in {ALLOW_LIST}")
    return result


def tracked_files() -> list[Path]:
    output = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607
        check=True,
        capture_output=True,
    ).stdout
    return [Path(name) for name in output.decode().split("\0") if name]


def main() -> int:
    found = problems(tracked_files(), load_allow_list(ALLOW_LIST))
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
