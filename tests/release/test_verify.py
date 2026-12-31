"""The commands of docs/verify.md, on a file that another project has signed. Needs a network.

    uv run pytest -m release tests/release

Everything is pinned, so the answers stay the same. The file is a package of the Sigstore project,
signed by a workflow on GitHub in the same way as DeadDuck's releases. One more is DeadDuck's own.
"""

import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from deadduck import __version__
from make_bundle import ROOT, fetch

pytestmark = pytest.mark.release

PAGE = ROOT / "docs/verify.md"
OURS = "omarbenhassine/DeadDuck"
THEIRS = "sigstore/sigstore-js"
KEYS = "https://raw.githubusercontent.com/sigstore/root-signing/fc2cb4b05d8c6e92c7724b994f8523cc3974dd93/targets/trusted_root.json"
PROVENANCE = "https://slsa.dev/provenance/v1"


def commands() -> list[str]:
    return re.findall(r"^```sh\n(.*?)^```$", PAGE.read_text("utf-8"), re.MULTILINE | re.DOTALL)


@pytest.fixture(scope="module")
def folder(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The folder that the page describes: gh, a file, its signature and the trusted keys."""
    place = tmp_path_factory.mktemp("download")
    get_gh = commands()[0]
    done = subprocess.run(["sh", "-ec", get_gh], cwd=place, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert "tar.gz: OK" in done.stdout
    fetch(
        "https://registry.npmjs.org/@sigstore/bundle/-/bundle-5.0.1.tgz",
        "ce7f570353a234ef2ea18b4d58f289d5f5b7748b4134f02a9d83bcf2715aa884",
        place / "file",
    )
    answer = place / "answer"
    with_all = "https://registry.npmjs.org/-/npm/v1/attestations/@sigstore%2fbundle@5.0.1"
    fetch(with_all, "13cba56bebe1f6473bd2a4c14486e2c7a55f289a7cdc9d8837aa3635f0e1505f", answer)
    [bundle] = (
        entry["bundle"]
        for entry in json.loads(answer.read_text("utf-8"))["attestations"]
        if entry["predicateType"] == PROVENANCE
    )
    (place / "signature.json").write_text(json.dumps(bundle), encoding="utf-8")
    fetch(KEYS, "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66", answer)
    one_line = json.dumps(json.loads(answer.read_text("utf-8")))
    (place / "trusted_root.jsonl").write_text(one_line + "\n", encoding="utf-8")
    return place


def check(
    folder: Path,
    command: str,
    repository: str = THEIRS,
    workflow: str = "release.yml",
    ref: str = "refs/heads/main",
    file: str = "file",
    network: bool = False,
) -> tuple[int, str]:
    """Run the command of the page. Only the names are other ones, and npm counts in SHA-512."""
    changed = command.replace(f"deadduck-{__version__}-linux-x86_64.tar", file)
    changed = changed.replace(f"deadduck-{__version__}.sigstore.json", "signature.json")
    changed = changed.replace(OURS, repository).replace("release.yml", workflow)
    changed = changed.replace(f"refs/tags/v{__version__}", ref).rstrip() + " --digest-alg sha512"
    assert __version__ not in changed
    return run(folder, changed, network=network)


def run(folder: Path, command: str, *, network: bool = False) -> tuple[int, str]:
    # As a person sees it who has no account at GitHub.
    environment = {"PATH": os.environ["PATH"], "HOME": str(folder), "GH_FORCE_TTY": "1"}
    if not network:  # Then every way out ends here.
        environment["HTTPS_PROXY"] = "http://127.0.0.1:9"
    elif proxy := os.environ.get("HTTPS_PROXY"):
        environment["HTTPS_PROXY"] = proxy
    [path] = re.findall(r"^export PATH=.*$", commands()[0], re.MULTILINE)
    done = subprocess.run(
        ["sh", "-c", f"{path}\n{command}"],
        cwd=folder,
        env=environment | {"NO_COLOR": "1"},
        capture_output=True,
        text=True,
    )
    return done.returncode, done.stdout + done.stderr


def test_the_right_file_is_accepted_without_a_network(folder: Path) -> None:
    code, answer = check(folder, commands()[3])
    assert (code, "✓ Verification succeeded!" in answer) == (0, True), answer


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"repository": OURS}, "✗ Sigstore verification failed"),
        ({"workflow": "other.yml"}, "✗ Sigstore verification failed"),
        ({"ref": "refs/heads/other"}, "✗ Policy verification failed"),
        ({"file": "changed"}, "✗ Sigstore verification failed"),
    ],
)
def test_anything_else_is_refused(folder: Path, change: dict[str, Any], reason: str) -> None:
    content = bytearray((folder / "file").read_bytes())
    content[100] ^= 1
    (folder / "changed").write_bytes(content)
    code, answer = check(folder, commands()[3], **change)
    assert code != 0
    assert reason in answer
    assert "✓" not in answer


def test_a_file_that_deadduck_signed(folder: Path) -> None:
    """The names in the guide have to be written as in the signature, capital letters too.

    Version 0.1.0b1 was signed and not published, because they were not.
    """
    for signed in (ROOT / "tests/fixtures/release").iterdir():
        shutil.copy(signed, folder)
    first = commands()[3].replace(f"deadduck-{__version__}-linux-x86_64.tar", "SUMS")
    first = first.replace(__version__, "0.1.0b1").replace("SUMS", "deadduck-0.1.0b1-SHA256SUMS")
    code, answer = run(folder, first)
    assert (code, "✓ Verification succeeded!" in answer) == (0, True), answer
    code, answer = run(folder, first.replace("v0.1.0b1", "v0.1.0b2"))
    assert (code != 0, "✗ Policy verification failed" in answer) == (True, True), answer


def test_the_same_with_a_network(folder: Path) -> None:
    """Gets the list of trusted keys itself, as the page says."""
    code, answer = check(folder, commands()[1], network=True)
    assert (code, "✓ Verification succeeded!" in answer) == (0, True), answer
    done = subprocess.run(
        ["sh", "-ec", f"{commands()[0].splitlines()[-1]}\n{commands()[2]}"],
        cwd=folder,
        env={"PATH": os.environ["PATH"], "HOME": str(folder)},
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    code, answer = check(folder, commands()[3])
    assert code == 0, answer


def test_both_ways_ask_for_the_same() -> None:
    connected, alone = (set(re.findall(r"--\S+ \S+", commands()[number])) for number in (1, 3))
    assert alone - connected == {"--custom-trusted-root trusted_root.jsonl"}
    assert connected <= alone
    assert shlex.split(commands()[1])[:3] == ["gh", "attestation", "verify"]
