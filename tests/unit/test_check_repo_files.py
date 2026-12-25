import hashlib
from pathlib import Path

import pytest

from check_repo_files import load_allow_list, problems

PROGRAM = b"MZ harmless stand-in for a Windows program"


@pytest.fixture
def program(tmp_path: Path) -> Path:
    path = tmp_path / "sample.txt"
    path.write_bytes(PROGRAM)
    return path


def test_text_passes(tmp_path: Path) -> None:
    path = tmp_path / "notes.md"
    path.write_text("Plain text", encoding="utf-8")
    assert problems([path], {}) == []


def test_program_fails_whatever_its_extension(program: Path) -> None:
    assert "Windows program is not in" in problems([program], {})[0]


def test_unknown_binary_fails(tmp_path: Path) -> None:
    path = tmp_path / "blob"
    path.write_bytes(b"abc\x00def")
    assert "binary file is not in" in problems([path], {})[0]


def test_listed_file_passes(program: Path) -> None:
    allowed = {program.as_posix(): hashlib.sha256(PROGRAM).hexdigest()}
    assert problems([program], allowed) == []


def test_replaced_file_fails(program: Path) -> None:
    assert "do not match" in problems([program], {program.as_posix(): "0" * 64})[0]


def test_allow_list_needs_a_reason(tmp_path: Path) -> None:
    path = tmp_path / "allowed.toml"
    path.write_text('[[file]]\npath = "a"\nsha256 = "b"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="needs a reason"):
        load_allow_list(path)
