import hashlib
import os
import re
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError

import pytest

import make_bundle
from make_bundle import fetch, opened, packed, slim
from make_sources import OTHERS, page, sha256_sums


def test_optional_plugins_are_packed_only_when_asked() -> None:
    usual = {plugin.name for plugin, _ in packed()}
    assert "firmware" not in usual
    assert {plugin.name for plugin, _ in packed(["firmware"])} == usual | {"firmware"}
    with pytest.raises(SystemExit, match="not an optional plugin: yara"):
        packed(["yara"])


@pytest.mark.parametrize("page", [page for page in make_bundle.PAGES if page.endswith(".md")])
def test_the_packed_guides_lead_to_packed_pages(page: str) -> None:
    """So that every link works in an installation without a network."""
    text = (make_bundle.ROOT / page).read_text("utf-8")
    linked = re.findall(r"\]\((?!https?:|#)([^)#]+)", text)
    paths = {os.path.normpath(Path(page).parent / link) for link in linked}
    assert not paths - set(make_bundle.PAGES)


def test_a_download_that_is_not_the_expected_file_is_refused(tmp_path: Path) -> None:
    source, target = tmp_path / "source", tmp_path / "target"
    source.write_bytes(b"text")
    fetch(source.as_uri(), hashlib.sha256(b"text").hexdigest(), target)
    assert target.read_bytes() == b"text"
    with pytest.raises(SystemExit, match="not the file that was expected"):
        fetch(source.as_uri(), "0" * 64, target)
    assert not target.exists()


def test_a_busy_site_gets_time(monkeypatch: pytest.MonkeyPatch) -> None:
    waited: list[float] = []
    answers = iter([(429, "40"), (503, ""), (200, "")])

    def answer(address: str, timeout: int) -> str:
        code, wait = next(answers)
        if code != 200:
            headers = Message()
            headers["Retry-After"] = wait
            raise HTTPError(address, code, "busy", headers, None)
        return "content"

    monkeypatch.setattr("urllib.request.urlopen", answer)
    monkeypatch.setattr("time.sleep", waited.append)
    assert opened("https://example.com/a") == "content"
    assert waited == [40, 30]
    answers = iter([(429, "3600")])
    with pytest.raises(SystemExit, match="come back in 3600 seconds"):
        opened("https://example.com/a")
    answers = iter([(404, "")])
    with pytest.raises(SystemExit, match="404"):
        opened("https://example.com/a")


def test_the_packed_python_must_have_the_parts_that_are_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(make_bundle, "LIBRARIES", {})
    monkeypatch.setattr(make_bundle, "UNUSED", ["lib/tk*", "lib/_dbm.*"])
    (tmp_path / "lib/tk9").mkdir(parents=True)
    (tmp_path / "lib/_dbm.so").touch()
    (tmp_path / "lib/other.so").touch()
    slim(tmp_path)
    assert [path.name for path in (tmp_path / "lib").iterdir()] == ["other.so"]
    with pytest.raises(SystemExit, match="has no lib/tk"):
        slim(tmp_path)


def test_every_download_with_such_a_licence_is_in_the_source_list() -> None:
    """A new version in a Dockerfile must not leave the old source code behind."""
    root = Path(make_bundle.ROOT) / "src/deadduck/plugins"
    for source in OTHERS:
        for plugin in source.plugins:
            assert (root / plugin / "Dockerfile").is_file(), plugin
    for plugin in ("archive", "firmware", "installer"):
        assert "/26.06/7z2606-" in (root / plugin / "Dockerfile").read_text(encoding="utf-8")
    assert "jadx-1.5.6.zip" in (root / "jadx/Dockerfile").read_text(encoding="utf-8")
    assert "ghidra_12.1.4_" in (root / "ghidra/Dockerfile").read_text(encoding="utf-8")


def test_the_sums_come_from_the_description_of_a_debian_package() -> None:
    text = (
        "Format: 3.0 (quilt)\nChecksums-Sha1:\n 11 5 a.tar.xz\nChecksums-Sha256:\n"
        " aa 5 a.tar.xz\n bb 6 a_1-1.debian.tar.xz\nFiles:\n cc 5 a.tar.xz\n"
    )
    assert sha256_sums(text) == {"a.tar.xz": "aa", "a_1-1.debian.tar.xz": "bb"}
    with pytest.raises(SystemExit):
        sha256_sums("Format: 1.0\n")


def test_the_page_names_every_part() -> None:
    text = page([("bash", "5.2.15-2")], OTHERS)
    assert "- bash 5.2.15-2" in text
    assert "7-Zip 26.06, in: archive, firmware, installer" in text
