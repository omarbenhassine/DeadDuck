"""The archive plugin on archives made here. Needs Docker."""

import gzip
import io
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest
import pyzipper

from deadduck.core.analyse import Analysis
from deadduck.core.model import EvidenceKind, Outcome
from deadduck.core.plugin import load_manifest

from .conftest import PLUGINS, Workshop

pytestmark = pytest.mark.isolation
MB = 1024 * 1024


def zipped(files: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return output.getvalue()


def locked(files: dict[str, bytes], password: bytes) -> bytes:
    output = io.BytesIO()
    with pyzipper.AESZipFile(output, "w", encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(password)
        for name, content in files.items():
            archive.writestr(name, content)
    return output.getvalue()


def contents(workshop: Workshop, analysis: Analysis) -> dict[str, bytes]:
    return {
        child.name: b"".join(workshop.store.read(child.artefact.sha256))
        for child in analysis.children
    }


def test_archive_keeps_the_contract(workshop: Workshop) -> None:
    files = {
        "docs/a.txt": b"first " * 50,
        "invoice.pdf.exe": b"second",
        "\u00fcn\u00efc\u00f6de": b"3",
    }
    sample = zipped(files)
    analysis = workshop.check("archive", sample, "archive/zip")
    assert contents(workshop, analysis) == files
    assert analysis.run.facts["count"] == 3
    [finding] = analysis.run.findings
    assert finding.attack == ("T1036.007",)
    [evidence] = finding.evidence
    assert evidence.kind is EvidenceKind.OFFSET
    assert sample[evidence.start :][: evidence.length or 0] == b"invoice.pdf.exe"


def test_common_password_is_found(workshop: Workshop) -> None:
    analysis = workshop.run("archive", locked({"a.txt": b"hello"}, b"infected"), "archive/zip")
    assert analysis.run.outcome is Outcome.OK, analysis.run.message
    assert contents(workshop, analysis) == {"a.txt": b"hello"}
    assert analysis.run.facts["password"] == "infected"  # noqa: S105


def test_unknown_password_is_reported_and_can_be_given(workshop: Workshop) -> None:
    sample = locked({"a.txt": b"hello"}, b"-o/tmp correct horse")
    analysis = workshop.run("archive", sample, "archive/zip")
    assert (analysis.run.outcome, analysis.children) == (Outcome.INCOMPLETE, ())
    assert "1 of 1 files are password-protected" in analysis.run.message
    given = workshop.run("archive", sample, "archive/zip", passwords=["-o/tmp correct horse"])
    assert contents(workshop, given) == {"a.txt": b"hello"}


def test_7z_with_hidden_names(workshop: Workshop, tmp_path: Path) -> None:
    (tmp_path / "secret.js").write_bytes(b"var a = 1;")
    tmp_path.chmod(0o777)
    image = load_manifest(PLUGINS / "archive" / "plugin.toml").image
    workshop.manifest("archive")
    subprocess.run(
        [
            *("docker", "run", "--rm", "--network=none", "--user=0", "--entrypoint=7zz"),
            *(f"--volume={tmp_path}:/work", "--workdir=/work", image),
            *("a", "-bso0", "-pmalware", "-mhe=on", "out.7z", "secret.js"),
        ],
        check=True,
    )
    analysis = workshop.run("archive", (tmp_path / "out.7z").read_bytes(), "archive/7z")
    assert analysis.run.outcome is Outcome.OK, analysis.run.message
    assert contents(workshop, analysis) == {"secret.js": b"var a = 1;"}


def test_links_and_escaping_names_do_no_harm(workshop: Workshop) -> None:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        archive.addfile(link)
        for name in ("../../up.txt", "link/../x", "same", "same"):
            entry = tarfile.TarInfo(name)
            entry.size = 4
            archive.addfile(entry, io.BytesIO(b"data"))
    analysis = workshop.run("archive", output.getvalue(), "archive/tar")
    assert set(contents(workshop, analysis).values()) == {b"data"}
    assert any("points outside" in finding.claim for finding in analysis.run.findings)


def test_single_compressed_file(workshop: Workshop) -> None:
    analysis = workshop.run("archive", gzip.compress(b"hello"), "archive/gzip")
    assert list(contents(workshop, analysis).values()) == [b"hello"]


def test_bomb_is_stopped_and_reported(workshop: Workshop) -> None:
    bomb = zipped({f"{number}.bin": bytes(150 * MB) for number in range(8)})
    analysis = workshop.run("archive", bomb, "archive/zip")
    assert analysis.run.outcome is Outcome.INCOMPLETE
    assert "unpacking stopped at 1024 MB" in analysis.run.message
    assert any("exhaust the computer" in finding.claim for finding in analysis.run.findings)
    assert 0 < len(analysis.children) < 8


def test_too_many_files_are_stopped(workshop: Workshop) -> None:
    sample = zipped({f"{number}.txt": b"x" for number in range(5200)})
    analysis = workshop.run("archive", sample, "archive/zip")
    assert "unpacking stopped at 5000 files" in analysis.run.message
    assert 4000 < len(analysis.children) <= 5000


def test_unsupported_archive_says_so(workshop: Workshop) -> None:
    analysis = workshop.run("archive", b"\x00" * 7 + b"**ACE**" + b"\x00" * 50, "archive/ace")
    assert analysis.run.outcome is Outcome.INCOMPLETE
    assert "cannot open this file" in analysis.run.message
