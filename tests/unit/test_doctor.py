import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from deadduck.cli import doctor

GB = 1024**3
WSL = "6.18.58.1-microsoft-standard-WSL2"
LINUX_DISK = "/dev/sdd / ext4 rw,relatime,discard,errors=remount-ro,data=ordered 0 0\n"
OLD_STYLE = r"C:\134 {} 9p rw,noatime,aname=drvfs;path=C:\;uid=1000;gid=1000,trans=fd 0 0" + "\n"
NEW_STYLE = "drvfs {} virtiofs rw,noatime 0 0\n"


def check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mounts: str,
    free: dict[str, int],
    system: str = WSL,
) -> doctor.Check:
    """The check of the disk, if each folder in ``free`` has that many GB."""

    def usage(folder: Path) -> SimpleNamespace:
        if str(folder) not in free:
            raise FileNotFoundError(folder)
        return SimpleNamespace(free=free[str(folder)] * GB)

    (tmp_path / "mounts").write_text(mounts)
    monkeypatch.setattr(doctor, "MOUNTS", tmp_path / "mounts")
    monkeypatch.setattr(platform, "release", lambda: system)
    monkeypatch.setattr(shutil, "disk_usage", usage)
    return doctor._disk_space(Path("/home/x"))


def test_an_ordinary_linux_computer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    found = check(tmp_path, monkeypatch, LINUX_DISK, {"/home/x": 40}, "6.8.0-generic")
    assert (found.ok, found.detail) == (True, "40 GB free")


@pytest.mark.parametrize("mount", [OLD_STYLE, NEW_STYLE])
def test_the_windows_drive_sets_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mount: str
) -> None:
    mounts = LINUX_DISK + mount.format("/mnt/c")
    found = check(tmp_path, monkeypatch, mounts, {"/home/x": 942, "/mnt/c": 38})
    assert found.ok
    assert found.detail.startswith("38 GB free on the Windows drive C:")
    assert not check(tmp_path, monkeypatch, mounts, {"/home/x": 942, "/mnt/c": 2}).ok
    found = check(tmp_path, monkeypatch, mounts, {"/home/x": 3, "/mnt/c": 38})
    assert (found.ok, found.detail) == (False, "3 GB free")


def test_a_drive_shown_in_a_folder_with_a_space(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mounts = OLD_STYLE.format(r"/my\040drives/c")
    free = {"/home/x": 942, "/my drives/c": 38}
    assert check(tmp_path, monkeypatch, mounts, free).detail.startswith("38 GB")


@pytest.mark.parametrize("mounts", [LINUX_DISK, LINUX_DISK + OLD_STYLE.format("/mnt/c")])
def test_an_unknown_windows_drive_is_not_called_fine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mounts: str
) -> None:
    found = check(tmp_path, monkeypatch, mounts, {"/home/x": 942})
    assert not found.ok
    assert not found.required
    assert "could not be read" in found.detail
