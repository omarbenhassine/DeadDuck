"""Writes the text of a release from CHANGELOG.md. For the release workflow on GitHub.

    uv run python tools/release_notes.py notes.md

It stops if the version in pyproject.toml has no entry there.
"""

import re
import sys
from pathlib import Path

from deadduck import __version__

ROOT = Path(__file__).resolve().parent.parent
SITE = "https://github.com/omarbenhassine/deadduck/blob"
UNDATED = "Unreleased"
TEXT = """\
> **Detection has not been measured on real malware.** Nobody knows how much DeadDuck misses. \
"Nothing stands out" never means that a file is safe. Read the \
[known problems](docs/known-problems.md) first.

**To install:** download the first two files below, [check them](docs/verify.md), then follow the \
[quick start](docs/quick-start.md#1-download-and-check).

| File | What it is |
|---|---|
| `deadduck-{version}-linux-x86_64.tar` | The installer for Linux on x86-64, with everything it needs |
| `deadduck-{version}.sigstore.json` | The signature of the installer, the list, the source code and \
the checksums |
| `deadduck-{version}-components.cdx.json` | A list of every part of the installer with its licence |
| `deadduck-{version}-sources.tar` | The source code of the parts whose licence asks for it. You do \
not need it to use DeadDuck |
| `deadduck-{version}-SHA256SUMS` | The checksums |
| `deadduck-{version}-demo.webm` | A short film without sound, not signed. \
[The same in pictures](docs/demo.md) |

{entry}
"""  # noqa: E501 - a table in Markdown cannot break its lines


def entry(version: str, log: str) -> tuple[str, str]:
    """The date and the text of one version."""
    found = re.search(
        rf"^## \[{re.escape(version)}\] - (\S+)\n(.*?)(?=^## \[|^\[[^\]]+\]: |\Z)",
        log,
        re.MULTILINE | re.DOTALL,
    )
    if not found or not found[2].strip():
        raise SystemExit(f"CHANGELOG.md has no entry for {version}")
    return found[1], found[2].strip()


def notes(version: str, log: str) -> str:
    text = TEXT.format(version=version, entry=entry(version, log)[1])
    # On the page of a release, a link needs its whole address.
    return re.sub(r"\]\((?!https?:|#)", f"]({SITE}/v{version}/", text)


def main() -> int:
    log = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    Path(sys.argv[1]).write_text(notes(__version__, log), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
