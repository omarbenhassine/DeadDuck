import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILES = sorted(
    path for folder in ("src", "tools", "tests") for path in (ROOT / folder).rglob("Dockerfile*")
)
# Docker also fetches every repository that a repository links to, and those of security tools
# often hold live malware. Add one here only if it has no .gitmodules file at the pinned commit.
WITHOUT_LINKS = {
    "https://github.com/mandiant/capa-rules.git#4442536bae7ba9887f793083bf99a0abeb172a2e"
}


@pytest.mark.parametrize("path", DOCKERFILES, ids=lambda path: str(path.relative_to(ROOT)))
def test_a_build_downloads_only_exact_files(path: Path) -> None:
    text = path.read_text(encoding="utf-8").replace("\\\n", " ")
    for line in re.findall(r"^\s*ADD\s.*$", text, re.MULTILINE | re.IGNORECASE):
        for source in re.findall(r"(?:\w+://|git@)\S+", line):
            assert source in WITHOUT_LINKS or "--checksum=sha256:" in line, line
    assert not re.search(r"\bgit\s+(?:clone|submodule)\b", text)
