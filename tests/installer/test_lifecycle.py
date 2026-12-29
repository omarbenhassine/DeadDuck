"""Install, update, go back and remove, with real installers and real Docker images.

    uv run python tools/make_bundle.py
    uv run pytest -m installer

Most of these tests use small installers that are made out of the real one, with two plugins only.
Do not run them next to other tests that use Docker: they compare all images before and after.
"""

import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

import pytest

from make_bundle import ROOT, write_sums
from tests.installer.variant import docker, make_variant, stop_at, unpack

pytestmark = pytest.mark.installer

PROFILES = Path("/etc/apparmor.d")
SMALL = ("identify", "yara")
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR" + "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture(scope="session")
def full(tmp_path_factory: pytest.TempPathFactory) -> Path:
    bundles = sorted((ROOT / "dist").glob("deadduck-*-linux-x86_64.tar"))
    chosen = os.environ.get("DEADDUCK_BUNDLE")
    assert chosen or len(bundles) == 1, "build one installer first: tools/make_bundle.py"
    return unpack(Path(chosen) if chosen else bundles[0], tmp_path_factory.mktemp("full"))


@pytest.fixture(scope="session")
def older(full: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    return make_variant(full, tmp_path_factory.mktemp("older") / "it", only=SMALL)


@pytest.fixture(scope="session")
def newer(full: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    return make_variant(full, tmp_path_factory.mktemp("newer") / "it", only=SMALL, newer="99.0")


def images() -> set[str]:
    return set(
        docker(
            "image", "ls", "--all", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}"
        ).splitlines()
    )


def profiles() -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in PROFILES.glob("deadduck-worker-*")}


class Computer:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.prefix = folder / "a place with 'signs' $HOME"
        self.root = self.prefix / "lib/deadduck"
        self.home = folder / "home of cases"
        self.sample = folder / "eicar.txt"
        self.sample.write_text(EICAR)

    def run(self, *command: str | Path, says: str = "") -> subprocess.CompletedProcess[str]:
        settings = {**os.environ, "DEADDUCK_HOME": str(self.home), "DEADDUCK_ALLOW_ROOT": "1"}
        return subprocess.run(
            [str(part) for part in command],
            capture_output=True,
            text=True,
            input=says,
            env=settings,
            cwd=self.folder,
            check=False,
        )

    def good(self, *command: str | Path, says: str = "") -> str:
        done = self.run(*command, says=says)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout

    def refused(self, *command: str | Path, says: str = "") -> str:
        done = self.run(*command, says=says)
        assert done.returncode > 0, done.stdout + done.stderr
        return done.stdout + done.stderr

    def install(self, bundle: Path) -> str:
        return self.good(bundle / "install.sh", "--prefix", self.prefix)

    def deadduck(self, *arguments: str | Path) -> str:
        return self.good(self.prefix / "bin/deadduck", *arguments)

    def scan(self, text: str = "") -> None:
        """A new case. The file gets a different content each time, so that nothing is reused."""
        file = self.folder / f"file {text}.txt"
        file.write_text(EICAR + text)
        done = self.run(self.prefix / "bin/deadduck", "scan", file)
        # 30 says that something was not checked, because the small ones lack most of the plugins.
        assert done.returncode in (0, 30), done.stdout + done.stderr
        assert "1 finding to check" in done.stdout

    def titles(self) -> list[str]:
        return [case["title"] for case in json.loads(self.deadduck("case", "--json"))]

    @property
    def version(self) -> str:
        return (self.root / "current/VERSION").read_text().strip()

    def used_images(self, newest: int = 1000) -> set[str]:
        """The exact images that the newest results in the database came from."""
        ask = "SELECT settings FROM runs ORDER BY id DESC LIMIT ?"
        with closing(sqlite3.connect(self.home / "cases.db")) as db:
            return {json.loads(row[0])["image"] for row in db.execute(ask, (newest,))}

    def recorded(self) -> set[str]:
        text = (self.root / "current/installed.toml").read_text()
        return set(re.findall(r"sha256:[0-9a-f]{64}", text))

    def works(self) -> None:
        """The version in use runs its own tools, opens the cases and reads the samples."""
        self.deadduck("doctor")
        self.scan(f"works {time.monotonic_ns()}")
        used = self.used_images(newest=len(SMALL))
        assert used <= self.recorded()
        assert "EICAR" in self.deadduck("show", "F-1")


@pytest.fixture
def computer(tmp_path: Path) -> Iterator[Computer]:
    """Whatever a test does, removing DeadDuck has to leave nothing but the cases."""
    before = images(), profiles()
    made = Computer(tmp_path)
    yield made
    text = made.good(ROOT / "tools/installer/remove.sh", "--prefix", made.prefix)
    assert "DeadDuck is" in text
    assert images() == before[0]
    assert profiles() == before[1]
    left = list(made.prefix.rglob("*")) if made.prefix.exists() else []
    assert left == []


def differ(older: Path, newer: Path) -> None:
    for name in ("VERSION", "layout", "images.txt", "apparmor.profile"):
        assert (older / name).read_bytes() != (newer / name).read_bytes()


def test_update_and_return(computer: Computer, older: Path, newer: Path) -> None:
    differ(older, newer)
    first = (older / "VERSION").read_text().strip()
    assert "is kept" not in computer.install(older)
    computer.scan("one")
    old_images = computer.recorded()

    text = computer.install(newer)
    assert f"Version {first} is kept" in text
    assert "go-back.sh" in text
    assert computer.version == "99.0"
    computer.scan("two <b>\x1b[31m")
    new_images = computer.recorded()
    assert not old_images & new_images
    assert new_images <= computer.used_images()

    go_back = computer.root / "go-back.sh"
    text = computer.refused(go_back, says="no\n")
    assert "Nothing was changed" in text
    assert "1 case made since then" in text
    assert "0002  file two <b>?[31m.txt" in text
    assert computer.version == "99.0"

    computer.good(go_back, says="yes\n")
    assert computer.version == first
    assert computer.titles() == ["file one.txt"]
    computer.works()
    assert computer.recorded() == old_images
    [aside] = computer.home.glob("cases.db.v*.set-aside-*.bak")
    assert aside.stat().st_mode & 0o077 == 0
    with closing(sqlite3.connect(aside)) as kept:
        assert kept.execute("SELECT count(*) FROM cases").fetchone() == (2,)
    assert "no earlier version" in computer.refused(go_back, "--yes")
    # Another update, and another way back, must leave the first copy alone.
    computer.install(newer)
    computer.good(go_back, "--yes")
    assert aside.exists()
    computer.deadduck("purge", "1", "--yes")
    assert not list(computer.home.glob("cases.db.v*"))


def test_a_purged_case_never_returns(computer: Computer, older: Path, newer: Path) -> None:
    computer.install(older)
    computer.scan("one")
    computer.scan("two")
    computer.install(newer)
    computer.deadduck("purge", "1", "--yes")
    text = computer.refused(computer.root / "go-back.sh", "--yes")
    assert "when a case is purged" in text
    assert "Nothing was changed" in text
    assert computer.version == "99.0"
    assert computer.titles() == ["file two.txt"]


def test_going_back_without_a_new_layout_keeps_every_case(
    computer: Computer, older: Path, tmp_path: Path
) -> None:
    same_layout = tmp_path / "same layout"
    shutil.copytree(older, same_layout, symlinks=True)
    (same_layout / "VERSION").write_text("0.9\n")
    write_sums(same_layout)
    computer.install(older)
    computer.scan("one")
    assert "take no extra space" in computer.install(same_layout)
    computer.scan("two")
    shutil.rmtree(computer.root / "current/python")  # it also works if the new version is broken
    computer.good(computer.root / "go-back.sh", "--yes")
    assert computer.titles() == ["file one.txt", "file two.txt"]


STOPS_INSTALL = [
    "before the images",
    "images loaded",
    "images recorded",
    "program copied",
    "isolation allowed",
    "version changed",
    "start command written",
    "tidied",
]


@pytest.mark.parametrize("mark", STOPS_INSTALL)
def test_an_update_that_is_killed(
    computer: Computer, older: Path, newer: Path, tmp_path: Path, mark: str
) -> None:
    computer.install(older)
    computer.scan("one")
    broken = tmp_path / "stops"
    shutil.copytree(newer, broken, symlinks=True)
    stop_at(broken, "install.sh", mark)
    write_sums(broken)
    done = computer.run(broken / "install.sh", "--prefix", computer.prefix)
    assert done.returncode == -9, done.stdout + done.stderr
    after = STOPS_INSTALL.index(mark) >= STOPS_INSTALL.index("version changed")
    assert (computer.version == "99.0") is after
    computer.works()
    computer.install(newer)
    assert computer.version == "99.0"
    computer.works()
    computer.good(computer.root / "go-back.sh", "--yes")
    computer.works()


@pytest.mark.parametrize("mark", STOPS_INSTALL)
def test_a_first_installation_that_is_killed(
    computer: Computer, older: Path, tmp_path: Path, mark: str
) -> None:
    """The fixture then removes what is there, and finds nothing left."""
    broken = tmp_path / "stops"
    shutil.copytree(older, broken, symlinks=True)
    stop_at(broken, "install.sh", mark)
    write_sums(broken)
    assert computer.run(broken / "install.sh", "--prefix", computer.prefix).returncode == -9


STOPS_RETURN = [
    ("go-back.sh", "isolation allowed"),
    ("go-back.sh", "note written"),
    ("cases.py", "database set aside"),
    ("cases.py", "database restored"),
    ("go-back.sh", "cases restored"),
    ("go-back.sh", "version changed"),
    ("go-back.sh", "tidied"),
]


@pytest.mark.parametrize(("script", "mark"), STOPS_RETURN)
def test_a_return_that_is_killed(
    computer: Computer, older: Path, newer: Path, script: str, mark: str
) -> None:
    computer.install(older)
    computer.scan("one")
    computer.install(newer)
    computer.scan("two")
    whole = (computer.root / "current" / script).read_text()
    stop_at(computer.root / "current", script, mark)
    done = computer.run(computer.root / "go-back.sh", "--yes")
    assert done.returncode == -9, done.stdout + done.stderr
    computer.works()
    if computer.version == "99.0":
        assert "Finish it with" in computer.run(
            computer.prefix / "bin/deadduck", "case"
        ).stderr or (mark == "isolation allowed")
        (computer.root / "current" / script).write_text(whole)
        computer.good(computer.root / "go-back.sh", "--yes")
    elif mark == "version changed":
        assert "Going back is finished" in computer.good(computer.root / "go-back.sh")
        assert len(list((computer.root / "versions").iterdir())) == 1
    assert computer.version != "99.0"
    assert "file one.txt" in computer.titles()
    assert "file two.txt" not in computer.titles()
    computer.works()
    assert "interrupted" not in computer.run(computer.prefix / "bin/deadduck", "case").stderr


def test_nothing_changes_while_deadduck_runs(computer: Computer, older: Path, newer: Path) -> None:
    computer.install(older)
    settings = {**os.environ, "DEADDUCK_HOME": str(computer.home)}
    command = [str(computer.prefix / "bin/deadduck"), "gui", "--no-browser", "--json"]
    with subprocess.Popen(command, env=settings, stdout=subprocess.PIPE) as page:
        assert page.stdout is not None
        page.stdout.readline()
        for call in (
            (newer / "install.sh", "--prefix", computer.prefix),
            (computer.root / "remove.sh",),
            (computer.root / "go-back.sh", "--yes"),
        ):
            assert "DeadDuck is running" in computer.refused(*call)
        page.terminate()
    computer.works()


def test_two_installations_side_by_side(
    computer: Computer, older: Path, newer: Path, tmp_path: Path
) -> None:
    (tmp_path / "other").mkdir()
    other = Computer(tmp_path / "other")
    computer.install(older)
    other.install(newer)
    third = Computer(tmp_path / "other")
    third.prefix = tmp_path / "third"
    third.root = third.prefix / "lib/deadduck"
    third.install(newer)
    computer.works()
    other.works()
    assert computer.recorded() != other.recorded()
    third.good(third.root / "remove.sh")
    other.works()
    other.good(other.root / "remove.sh")
    computer.works()


def test_repairing_keeps_the_way_back(computer: Computer, older: Path, newer: Path) -> None:
    computer.install(older)
    computer.scan("one")
    computer.install(newer)
    shutil.rmtree(computer.root / "current/python/lib")
    assert "is kept" in computer.install(newer)
    computer.works()
    computer.good(computer.root / "go-back.sh", "--yes")
    computer.works()


def test_freeing_the_earlier_version(computer: Computer, older: Path, newer: Path) -> None:
    computer.install(older)
    computer.install(newer)
    computer.good(computer.root / "remove.sh", "--earlier")
    assert len(list((computer.root / "versions").iterdir())) == 1
    assert "no earlier version" in computer.refused(computer.root / "go-back.sh", "--yes")
    computer.works()


def test_removing(computer: Computer, older: Path, newer: Path) -> None:
    computer.install(older)
    computer.scan("one")
    computer.install(newer)
    # It has to work with a broken program, and twice.
    for python in computer.root.glob("versions/*/python"):
        shutil.rmtree(python)
    text = computer.good(computer.root / "remove.sh")
    assert str(computer.home) in text
    assert not computer.root.exists()
    assert (computer.home / "cases.db").exists()
    assert "not installed" in computer.good(newer / "remove.sh", "--prefix", computer.prefix)
    computer.install(newer)
    assert computer.titles() == ["file one.txt"]


def test_removing_the_cases_needs_the_word(computer: Computer, older: Path) -> None:
    computer.install(older)
    computer.scan("one")
    remove = older / "remove.sh"
    own = ("--prefix", computer.prefix, "--cases")
    for answer in ("", "yes\n"):
        text = computer.refused(remove, *own, says=answer)
        assert "the cases (1)" in text
        assert str(computer.home) in text
        assert "Nothing was changed" in text
    computer.works()
    strange = computer.home / "holiday.jpg"
    strange.touch()
    text = computer.good(remove, *own, says="delete\n")
    assert "Other files are in" in text
    assert list(computer.home.iterdir()) == [strange]
    assert "not a folder with DeadDuck's cases" in computer.refused(
        remove, *own, "--home", computer.folder, says="delete\n"
    )


def test_what_is_not_deadducks_is_left_alone(computer: Computer, older: Path) -> None:
    computer.root.mkdir(parents=True)
    (computer.root / "thesis.txt").touch()
    for call in ("install.sh", "remove.sh"):
        assert "not" in computer.refused(older / call, "--prefix", computer.prefix)
    assert (computer.root / "thesis.txt").exists()
    shutil.rmtree(computer.prefix)
    (computer.prefix / "bin").mkdir(parents=True)
    (computer.prefix / "bin/deadduck").write_text("#!/bin/sh\necho mine\n")
    assert "not from this installer" in computer.refused(
        older / "install.sh", "--prefix", computer.prefix
    )
    computer.good(older / "remove.sh", "--prefix", computer.prefix)
    assert (computer.prefix / "bin/deadduck").exists()
    shutil.rmtree(computer.prefix)


def test_refusals_change_nothing(
    computer: Computer, older: Path, newer: Path, tmp_path: Path
) -> None:
    before = images()
    broken = tmp_path / "damaged"
    shutil.copytree(older, broken, symlinks=True)
    with (broken / "images.tar.gz").open("r+b") as file:
        file.seek(1000)
        file.write(b"x")
    assert "damaged" in computer.refused(broken / "install.sh", "--prefix", computer.prefix)
    (broken / "needs").write_text("99999999 1\n")
    assert "are free" in computer.refused(broken / "install.sh", "--prefix", computer.prefix)
    assert not computer.prefix.exists()
    assert images() == before
    computer.install(newer)
    assert "newer DeadDuck" in computer.refused(older / "install.sh", "--prefix", computer.prefix)
    assert computer.version == "99.0"


def test_the_images_of_a_developer_stay(computer: Computer, older: Path) -> None:
    """They have the same name and version, but another content."""
    [image, name] = (older / "images.txt").read_text().splitlines()[0].split()
    before = docker("image", "ls", "--quiet", image)
    if not before:
        docker("build", "-q", "-t", image, "-", stdin=b"FROM scratch\nLABEL mine=1\n")
    mine = docker("image", "inspect", "--format", "{{.Id}}", image)
    computer.install(older)
    assert docker("image", "inspect", "--format", "{{.Id}}", image) == mine
    computer.works()
    computer.good(computer.root / "remove.sh")
    assert docker("image", "inspect", "--format", "{{.Id}}", image) == mine
    if not before:
        docker("image", "rm", image)
    assert name not in " ".join(images())


def test_the_whole_installer(computer: Computer, full: Path, tmp_path: Path) -> None:
    """The one that ships, with every plugin, and an update with every tool changed."""
    update = make_variant(full, tmp_path / "update", newer="99.0")
    computer.install(full)
    computer.scan("one")
    old = computer.recorded()
    computer.install(update)
    computer.scan("two")
    assert not old & computer.recorded()
    computer.good(computer.root / "go-back.sh", "--yes")
    assert computer.recorded() == old
    assert computer.titles() == ["file one.txt"]
    computer.works()
