"""What happens when the disk is full, Docker stops or the database is damaged."""

import errno
import io
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from deadduck.core.trouble import DAMAGED, DISK_FULL, in_plain_words
from deadduck.core.workspace import Workspace


@pytest.fixture
def workspace(tmp_path: Path) -> Iterator[Workspace]:
    with Workspace(tmp_path, []) as workspace:
        yield workspace


def leave_no_room(workspace: Workspace, pages: int = 0) -> None:
    """Let the database grow by so many pages, and then answer as if the disk were full."""
    [used] = workspace.db._db.execute("PRAGMA page_count").fetchone()
    workspace.db._db.execute(f"PRAGMA max_page_count = {used + pages}")


@pytest.mark.sqlite
@pytest.mark.parametrize("pages", [0, 1, 2, 5, 10])
def test_a_case_is_taken_in_whole_or_not_at_all(workspace: Workspace, pages: int) -> None:
    files = [(f"{number}" * 900, io.BytesIO(bytes([number]))) for number in range(100)]
    leave_no_room(workspace, pages)
    with pytest.raises(sqlite3.Error) as caught:
        workspace.open_case(files, "t" * 5000)
    assert in_plain_words(caught.value) == DISK_FULL
    assert workspace.db.cases() == []
    assert not [path for path in (workspace.home / "samples").rglob("*") if path.is_file()]

    leave_no_room(workspace, 10_000)
    for _, file in files:
        file.seek(0)
    case = workspace.open_case(files)
    assert workspace.db.count_files(case.id) == 100


@pytest.mark.sqlite
def test_the_database_works_on_after_the_disk_was_full(workspace: Workspace) -> None:
    leave_no_room(workspace)
    for _ in range(2):  # the second time shows that no transaction was left open
        with pytest.raises(sqlite3.Error, match="full"):
            workspace.db.create_case("t" * 50_000)
    leave_no_room(workspace, 100)
    workspace.db.create_case("t" * 50_000)


def test_an_empty_case_is_never_called_checked(workspace: Workspace) -> None:
    case = workspace.db.create_case("empty")
    assert workspace.overview(case)["summary"]["not_checked"] == ["there is no file in this case"]


@pytest.mark.sqlite
def test_a_damaged_database_says_what_to_do(tmp_path: Path) -> None:
    (tmp_path / "cases.db").write_bytes(b"not a database, but long enough to look at " * 100)
    with pytest.raises(sqlite3.Error) as caught:
        Workspace(tmp_path, [])
    assert in_plain_words(caught.value) == DAMAGED


def test_other_errors_keep_their_own_words() -> None:
    assert in_plain_words(OSError(errno.ENOSPC, "No space left on device")) == DISK_FULL
    assert in_plain_words(PermissionError(errno.EACCES, "Permission denied", "/x")) == (
        "/x: Permission denied"
    )
    assert in_plain_words(ValueError("why")) == "why"
    assert in_plain_words(ValueError()) == "ValueError"
