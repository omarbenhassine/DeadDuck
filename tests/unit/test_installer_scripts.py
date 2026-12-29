"""The parts of the installer that need no Docker. tests/installer tries all of it."""

import gzip
import io
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

import make_bundle
from deadduck.core.connection import DatabaseError, load_migrations
from deadduck.core.database import Database
from deadduck.core.installed import Installed, RecordError, read_record
from deadduck.core.worker import APPARMOR_PROFILE, Limits, Runner, WorkerError
from deadduck.core.workspace import Workspace

pytestmark = pytest.mark.sqlite
SCRIPTS = make_bundle.ROOT / "tools/installer"
NOW = len(load_migrations())
NEWER = [*load_migrations(), "CREATE TABLE more (id INTEGER PRIMARY KEY) STRICT;"]


def cases(action: str, home: Path, layout: int = NOW) -> tuple[int, str]:
    command = [sys.executable, "-I", str(SCRIPTS / "cases.py"), action, str(home), str(layout)]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    return done.returncode, done.stdout + done.stderr


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """A folder after an update that changed the layout. The second case came after it."""
    folder = tmp_path / "home"
    folder.mkdir()
    with Database(folder / "cases.db") as db:
        db.create_case("old")
    with Database(folder / "cases.db", NEWER) as db:
        db.create_case("new\x1b[2J")
    return folder


def titles(path: Path, migrations: list[str] | None = None) -> list[str]:
    with Database(path, migrations) as db:
        return [case.title for case in db.cases()]


def test_the_copy_from_before_the_update_is_put_back(home: Path) -> None:
    code, text = cases("explain", home)
    assert code == 0
    assert "1 case made since then will not be visible" in text
    assert "0002  new?[2J" in text
    assert titles(home / "cases.db", NEWER) == ["old", "new\x1b[2J"]
    assert cases("restore", home)[0] == 0
    [aside] = home.glob("cases.db.v*.bak")
    assert ".set-aside-" in aside.name
    assert titles(aside, NEWER) == ["old", "new\x1b[2J"]
    assert titles(home / "cases.db") == ["old"]
    assert cases("restore", home) == (0, "")  # there is nothing left to do


def test_a_database_that_fits_stays(home: Path, tmp_path: Path) -> None:
    before = (home / "cases.db").read_bytes()
    assert "stay as they are" in cases("explain", home, NOW + 1)[1]
    assert cases("restore", home, NOW + 1) == (0, "")
    assert (home / "cases.db").read_bytes() == before
    assert cases("restore", tmp_path / "nothing here")[0] == 0
    assert "stay as they are" in cases("explain", tmp_path / "nothing here")[1]


def test_a_purged_case_cannot_come_back(home: Path) -> None:
    [copy] = home.glob("cases.db.v*.bak")
    kept = home.parent / "kept"
    shutil.copy(copy, kept)
    with Database(home / "cases.db", NEWER) as db:
        db.delete_case(1)
    # Somebody who puts the copy back by hand, or a purge that was stopped in between.
    code, text = cases("restore", home)
    assert (code, "purged since" in text) == (1, True)
    copy.unlink()
    code, text = cases("restore", home)
    assert (code, "when a case is purged" in text) == (1, True)
    assert titles(home / "cases.db", NEWER) == ["new\x1b[2J"]


def test_a_damaged_or_wrong_copy_is_refused(home: Path) -> None:
    [copy] = home.glob("cases.db.v*.bak")
    whole = copy.read_bytes()
    copy.write_bytes(whole[:4096] + b"\xff" * (len(whole) - 4096))
    assert cases("restore", home)[0] != 0
    shutil.copy(home / "cases.db", copy)
    with Database(copy, NEWER):
        pass
    code, text = cases("restore", home)
    assert (code, "not what its name says" in text) == (1, True)
    assert titles(home / "cases.db", NEWER) == ["old", "new\x1b[2J"]


def test_a_database_in_use_is_refused(home: Path) -> None:
    with Database(home / "cases.db", NEWER):
        for action in ("explain", "restore", "free"):
            code, text = cases(action, home)
            assert (code, "another DeadDuck uses" in text) == (1, True)
    assert cases("free", home)[0] == 0


def test_a_team_database_is_refused(home: Path) -> None:
    (home / "database.toml").touch()
    code, text = cases("explain", home)
    assert (code, "PostgreSQL" in text) == (1, True)


def test_an_older_program_is_refused_before_it_is_installed(home: Path) -> None:
    code, text = cases("opens", home)
    assert (code, "newer DeadDuck" in text) == (1, True)
    assert cases("opens", home, NOW + 1) == (0, "")
    assert cases("count", home) == (0, "2\n")
    (home / "cases.db").write_bytes(b"no database at all, but a file with this name")
    assert cases("count", home)[0] == 9


def test_only_the_copy_from_the_last_update_is_kept(home: Path) -> None:
    aside = home / f"cases.db.v{NOW - 1}.set-aside-20261229.bak"
    aside.touch()
    with Database(home / "cases.db", [*NEWER, "SELECT 1;"]):
        pass
    copies = {path.name for path in home.glob("cases.db.v*.bak")}
    assert copies == {f"cases.db.v{NOW + 1}.bak", aside.name}


def test_a_purge_deletes_every_copy_first(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with Workspace(tmp_path / "home", []) as workspace:
        case = workspace.db.create_case("one")
        for name in ("cases.db.v3.bak", "cases.db.v9.set-aside-20261229-101500.bak"):
            (workspace.home / name).touch()
        assert len(workspace.copies()) == 2

        def stopped(_: int) -> None:
            raise DatabaseError("stopped")

        monkeypatch.setattr(workspace.db, "delete_case", stopped)
        with pytest.raises(DatabaseError):
            workspace.purge(case)
        assert workspace.copies() == []


def test_a_file_that_was_replaced_is_not_opened_by_its_old_content(home: Path) -> None:
    """Opening waits for the lock, and only then looks which file has the name."""
    code = (
        "import fcntl, sys, time; from pathlib import Path; home = Path(sys.argv[1])\n"
        "lock = (home / 'cases.db.lock').open('w'); fcntl.flock(lock, fcntl.LOCK_EX)\n"
        "print('held', flush=True); time.sleep(1)\n"
        "[copy] = home.glob('cases.db.v*.bak'); copy.replace(home / 'cases.db')\n"
    )
    with subprocess.Popen([sys.executable, "-c", code, str(home)], stdout=subprocess.PIPE) as other:
        assert other.stdout is not None
        other.stdout.readline()
        assert titles(home / "cases.db") == ["old"]


def test_an_installed_copy_knows_its_own_images(tmp_path: Path) -> None:
    python = tmp_path / "python"
    assert read_record(python) == Installed()
    record = tmp_path / "installed.toml"
    record.write_text('profile = "deadduck-worker-12"\n[images]\n"deadduck-yara:1" = "sha256:ab"\n')
    assert read_record(python) == Installed({"deadduck-yara:1": "sha256:ab"}, "deadduck-worker-12")
    for damaged in ("", "profile = 1\n[images]", 'profile = ""\n[images]\na = 1', "[["):
        record.write_text(damaged)
        with pytest.raises(RecordError, match="Run the installer again"):
            read_record(python)


def test_workers_use_the_recorded_image_and_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = tmp_path / "docker"
    docker.write_text('#!/bin/sh\nfor last; do :; done; echo "$last"\n')
    docker.chmod(0o755)
    monkeypatch.setattr(Runner, "_uses_apparmor", True)
    usual, installed = Runner(str(docker)), Runner(str(docker))
    assert usual.image_id("deadduck-yara:1") == "deadduck-yara:1"
    assert f"apparmor={APPARMOR_PROFILE}" in usual._options("a", Limits(), 1, 0, "x")
    record = Installed({"deadduck-yara:1": "sha256:ab"}, "deadduck-worker-12")
    monkeypatch.setattr("deadduck.core.worker.read_record", lambda: record)
    assert installed.image_id("deadduck-yara:1") == "sha256:ab"
    assert installed.image_id("deadduck-firmware:1") == "deadduck-firmware:1"
    assert "apparmor=deadduck-worker-12" in installed._options("a", Limits(), 1, 0, "x")

    def damaged() -> Installed:
        raise RecordError("damaged")

    monkeypatch.setattr("deadduck.core.worker.read_record", damaged)
    with pytest.raises(WorkerError, match="damaged"):
        Runner(str(docker)).image_id("deadduck-yara:1")


def test_the_scripts_are_correct_shell_and_all_packed() -> None:
    names = {path.name for path in SCRIPTS.iterdir() if path.is_file()} - {"try.sh"}
    assert names == set(make_bundle.SCRIPTS)
    for path in SCRIPTS.glob("*.sh"):
        subprocess.run(["sh", "-n", path], check=True)
        text = path.read_text("utf-8")
        # A variable that is empty must never turn a deletion into one of something else.
        for command in re.findall(r"\brm -r?f -- (.*)", text):
            for target in re.findall(r'"\$\{\w+(.*?)\}', command):
                assert target.startswith(":?"), f"{path.name}: {command}"


def test_deleting_cases_knows_every_file_that_deadduck_makes(tmp_path: Path) -> None:
    """remove.sh deletes by name. So a new kind of file has to be named there."""
    text = (SCRIPTS / "remove.sh").read_text("utf-8")
    source = make_bundle.ROOT / "src/deadduck"
    settings = set()
    for path in source.rglob("*.py"):
        settings |= set(re.findall(r'^(?:FILE|SETTINGS) = "(.+)"', path.read_text("utf-8"), re.M))
    assert settings == {"ai.toml", "database.toml", "sandbox.toml"}
    for name in settings:
        assert f"./{name}" in text
    with Workspace(tmp_path / "home", []) as workspace:
        made = {path.name for path in workspace.home.iterdir()}
    assert made <= {"cases.db", "cases.db-wal", "cases.db-shm", "cases.db.lock", "key", "samples"}
    [body] = re.findall(r"^delete_cases\(\).*?^}", text, re.S | re.M)
    for name in made:
        assert re.search(rf"\./{re.escape(name)}\b", body), name


def test_what_the_images_take_is_measured(tmp_path: Path) -> None:
    layer = gzip.compress(b"x" * 1_000_000)
    with tarfile.open(tmp_path / "images.tar.gz", "w:gz") as archive:
        for name, data in (("blob", layer), ("index.json", b"{}")):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    size = make_bundle.images_size(tmp_path / "images.tar.gz")
    assert size == 1_000_000 + len(layer) + 2
    (tmp_path / "python").mkdir()
    (tmp_path / "python/x").write_bytes(bytes(10 * 1024 * 1024))
    make_bundle.write_needs(tmp_path)
    assert (tmp_path / "needs").read_text() == "11 1\n"
