"""The practice case: harmless, invented, the same everywhere, and never mistaken for a real one."""

import hashlib
import io
import re
import runpy
import tomllib
from email import message_from_bytes
from pathlib import Path
from typing import Any
from zipfile import ZipFile

from deadduck.core import practice
from deadduck.core.overview import overview
from deadduck.core.report import html
from deadduck.core.stix import bundle
from deadduck.core.workspace import Workspace

from .test_api import Desk, desk  # noqa: F401 - a fixture

ROOT = Path(__file__).parents[2]
SOURCE = practice.MESSAGE.parent / "source"
BUILDER = runpy.run_path(str(SOURCE / "build.py"))
SHA = hashlib.sha256(practice.MESSAGE.read_bytes()).hexdigest()


def script() -> str:
    message = message_from_bytes(practice.MESSAGE.read_bytes())
    attached = message.get_payload(1).get_payload(decode=True)  # type: ignore[union-attr]
    with ZipFile(io.BytesIO(attached)) as archive:  # type: ignore[arg-type]
        return archive.read("practice-script.js", BUILDER["PASSWORD"].encode()).decode()


def test_the_message_is_what_its_source_says() -> None:
    assert practice.MESSAGE.read_bytes() == BUILDER["build"](), "run source/build.py"
    assert script().encode() == BUILDER["script"]()
    assert SHA in practice.KNOWN, "add the new hash, and keep the old ones"


def test_the_script_only_prints_a_text() -> None:
    code = [line for line in script().splitlines() if not line.startswith("//")]
    assert len(code) == 2
    assert code[0] == 'var shell = new ActiveXObject("WScript.Shell");'
    start = r"powershell\.exe -NoProfile -NoExit -EncodedCommand [A-Za-z0-9+/=]+"
    assert re.fullmatch(rf'shell\.Run\("{start}"\);', code[1])
    command = (SOURCE / "command.ps1").read_text("utf-8").strip()
    # Inside these quotes, PowerShell would still run what follows $ or a backtick.
    assert re.fullmatch(r'Write-Output "[^"$`\n]+"', command)


def test_every_address_is_reserved_for_examples() -> None:
    text = practice.MESSAGE.read_text("utf-8") + (SOURCE / "command.ps1").read_text("utf-8")
    hosts = set(re.findall(r"(?:@|://|from |by |\()((?:[a-z]+\.)+[a-z]+)", text))
    assert "files.example.com" in hosts
    assert all(re.search(r"(^|\.)example\.(com|net|org)$", host) for host in hosts), hosts
    assert re.findall(r"\d+\.\d+\.\d+\.\d+", text) == ["192.0.2.25"]


def test_no_readable_script_is_installed() -> None:
    settings = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    left_out = settings["tool"]["hatch"]["build"]["targets"]["wheel"]["exclude"]
    assert str(SOURCE.relative_to(ROOT)) in left_out
    assert {path.suffix for path in practice.MESSAGE.parent.iterdir() if path.is_file()} == {
        *(".py", ".eml")
    }
    content = practice.MESSAGE.read_text("utf-8").lower()
    assert "powershell" not in content
    assert "wscript" not in content


def test_there_is_one_practice_case_and_no_copy(tmp_path: Path) -> None:
    with Workspace(tmp_path, []) as workspace:
        case, new = practice.start(workspace)
        assert (case.title, new) == ("Practice case", True)
        assert practice.start(workspace) == (case, False)
        assert practice.start(workspace, among=[]) != (case, False)  # not one of somebody else
        for one in workspace.db.cases():
            workspace.purge(one)
        assert practice.find(workspace) is None


def view(workspace: Workspace, *files: tuple[str, bytes]) -> dict[str, Any]:
    case = workspace.open_case([(name, io.BytesIO(content)) for name, content in files])
    return overview(workspace.db, case, [])


def test_every_way_out_says_that_it_is_practice(tmp_path: Path) -> None:
    message = (practice.MESSAGE.name, practice.MESSAGE.read_bytes())
    with Workspace(tmp_path, []) as workspace:
        made = view(workspace, message)
        assert made["practice"] == practice.NOTE
        assert "do not put its addresses" in html(made, workspace.store.read_part)
        assert practice.NOTE in bundle(made)["objects"][-1]["description"]
        # A case that holds something of somebody's own is a real one.
        assert view(workspace, message, ("own.txt", b"mine"))["practice"] == ""
        assert view(workspace, ("own.txt", b"mine"))["practice"] == ""


def test_the_button_opens_it_once(desk: Desk) -> None:  # noqa: F811
    made = desk.ask("POST", "/practice")
    assert made["title"] == "Practice case"
    desk.finished(made["id"])
    assert desk.ask("POST", "/practice")["id"] == made["id"]
    assert len(desk.ask("GET", "/cases")) == 1
    assert desk.ask("GET", f"/cases/{made['id']}")["practice"] == practice.NOTE
