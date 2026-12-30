"""Compares docs/privacy.md with what an installation does. Needs Docker and sudo."""

import getpass
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

import pytest

from make_bundle import ROOT

from .test_lifecycle import EICAR

pytestmark = pytest.mark.installer

PAGE = ROOT / "docs/privacy.md"
RECORDER = Path(__file__).with_name("recorder.py")
DATA = "~/.local/share/deadduck/"

# A day with DeadDuck, from a downloaded installer to a purged case.
STEPS = r"""
"$BUNDLE/install.sh"
program="$HOME/.local/bin/deadduck"
"$program" doctor
"$program" scan eicar.txt
"$program" practice
"$program" gui --no-browser --json > "$PLACE/address" &
gui=$!
for _ in $(seq 20); do [ -s "$PLACE/address" ] && break; sleep 0.5; done
address=$(sed 's/.*"\(http[^"]*\)".*/\1/' "$PLACE/address")
curl --silent --show-error --fail "${address%%#*}" > /dev/null
for page in cases cases/1; do
    curl --silent --show-error --fail --header "Authorization: Bearer ${address##*token=}" \
        "${address%%#*}api/$page" > /dev/null
done
kill "$gui"
wait "$gui"
"$program" report 1
"$program" iocs 2 > /dev/null
"$program" purge 1 --yes
"""


class Day(NamedTuple):
    home: Path
    folder: Path
    attempts: list[str]
    files: set[str]


def record(place: Path, script: str, **settings: str) -> list[str]:
    """What tried to leave the computer while the script ran."""
    target = place / "record"
    done = subprocess.run(
        ["sudo", "--preserve-env", "unshare", "--net", "--mount", sys.executable, "-I"]
        + [str(RECORDER), str(target), getpass.getuser()]
        + ["env", "-i", f"PATH={os.environ['PATH']}", f"PLACE={place}"]
        + [f"{name}={value}" for name, value in settings.items()]
        + ["sh", "-euc", script],
        cwd=place / "work",
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    attempts: list[str] = json.loads(target.read_text(encoding="utf-8"))
    return attempts


def files_on_disk(place: Path) -> set[str]:
    """Every file on this computer, except Docker's own and what the system keeps in memory."""
    skip = ["/proc", "/sys", "/dev", "/run", "/var/lib/docker", "/var/lib/containerd"]
    # Notes of the system, other work of GitHub's machine, and what this test itself writes.
    skip += ["/var/log", "/var/cache", "/home/runner/actions-runner", "/home/runner/runners"]
    skip += ["/home/runner/work", str(ROOT), f"{place}/record", f"{place}/address"]
    pruned = " -o ".join(f"-path '{path}'" for path in skip)
    ask = f"find / \\( {pruned} \\) -prune -o -type f -print"
    # A name can hold any byte.
    done = subprocess.run(
        ["sudo", "sh", "-c", ask], capture_output=True, errors="surrogateescape", check=False
    )
    return set(done.stdout.splitlines())


@pytest.fixture(scope="module")
def day(full: Path, tmp_path_factory: pytest.TempPathFactory) -> Day:
    place = tmp_path_factory.mktemp("privacy")
    home, folder = place / "home", place / "work"
    home.mkdir()
    folder.mkdir()
    (folder / "eicar.txt").write_text(EICAR)
    before = files_on_disk(place)
    settings = {"HOME": str(home), "BUNDLE": str(full), "DEADDUCK_ALLOW_ROOT": "1"}
    try:
        attempts = record(place, STEPS, **settings)
        files = files_on_disk(place) - before
    finally:
        remove = ROOT / "tools/installer/remove.sh"
        subprocess.run([str(remove)], env=os.environ | settings, check=False, capture_output=True)
    return Day(home, folder, attempts, {file.replace(str(home), "~") for file in files})


def test_nothing_tries_to_leave(day: Day) -> None:
    assert day.attempts == []


def test_an_attempt_would_be_seen(tmp_path: Path) -> None:
    (tmp_path / "work").mkdir()
    script = (
        "curl --silent --max-time 1 http://198.51.100.7:8080/ || true;"
        "curl --silent --max-time 1 'http://[2001:db8::7]/' || true;"
        "curl --silent --max-time 2 https://telemetry.example.com/ || true"
    )
    seen = set(record(tmp_path, script, HOME=str(tmp_path)))
    assert {"tcp 198.51.100.7 8080", "udp 192.0.2.53 53 telemetry.example.com"} <= seen
    if Path("/proc/net/if_inet6").exists():
        assert "tcp 2001:db8::7 80" in seen


def table() -> dict[str, str]:
    """The places on the page, and what it says about each."""
    text = PAGE.read_text(encoding="utf-8").split("## What stays on your computer")[1]
    rows = re.findall(r"^\| `([^`]+)` \| (.*?) \|", text.split("\n## ")[0], re.MULTILINE)
    return dict(rows)


def fits(file: str, place: str, folder: Path) -> bool:
    if "/" not in place:
        place = f"{folder}/{place}"
    if place.endswith("/"):
        return file.startswith(place)
    pattern = re.escape(place).replace(r"\*", "[^/]*")
    if place.endswith("cases.db"):
        pattern += r"(?:-wal|-shm|\.lock)?"
    return re.fullmatch(pattern, file) is not None


def test_the_page_names_every_file(day: Day) -> None:
    places = table()
    assert f"{DATA}cases.db" in places
    folder = Path(str(day.folder).replace(str(day.home), "~"))
    unknown = {f for f in day.files if not any(fits(f, place, folder) for place in places)}
    assert unknown == set()
    for place, about in places.items():
        there = any(fits(file, place, folder) for file in day.files)
        assert there or about.startswith("Only "), place


def test_only_the_analyst_can_read_the_cases(day: Day) -> None:
    data = day.home / ".local/share/deadduck"
    assert data.stat().st_mode & 0o077 == 0
    for path in data.rglob("*"):
        # A lock is an empty file, and nobody else gets into the folder.
        assert path.name.endswith(".lock") or path.stat().st_mode & 0o077 == 0, path


def test_what_the_page_calls_encrypted(day: Day) -> None:
    """The practice case is still there. Its samples are encrypted, and its names are not."""
    data = day.home / ".local/share/deadduck"
    samples = [path.read_bytes() for path in (data / "samples").rglob("*") if path.is_file()]
    assert samples
    assert not any(b"From:" in sample or b"PK\x03\x04" in sample for sample in samples)
    assert b"practice-case.eml" in (data / "cases.db").read_bytes()
    # The case that was purged is gone from the database, and so are the names in it.
    assert b"eicar.txt" not in (data / "cases.db").read_bytes()
