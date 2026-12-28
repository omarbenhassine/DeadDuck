"""The command line, with the stand-in analyser of test_schedule instead of Docker."""

import io
import json
import os
import re
import socket
import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Any, cast

import pytest

from deadduck import __version__
from deadduck.api.server import Server
from deadduck.api.service import Request
from deadduck.cli import main as cli
from deadduck.cli import show
from deadduck.cli.doctor import Check
from deadduck.core.analyse import Analyser
from deadduck.core.model import (
    Answer,
    Appearance,
    Confidence,
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    How,
    Indicator,
    Notes,
    Outcome,
    Run,
    Severity,
)
from deadduck.core.suggest import suggest
from deadduck.core.text import defanged
from deadduck.core.workspace import Workspace

from .test_schedule import ALL, INSPECT, FakeAnalyser
from .test_yara_draft import FakeRunner


class Desk:
    """Runs commands in a folder of their own."""

    def __init__(
        self, folder: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self.folder = folder
        self.outcomes: dict[tuple[str, str], Outcome] = {}
        self._capsys = capsys
        (folder / "home").mkdir(mode=0o700)
        monkeypatch.setattr(cli, "Workspace", self.open)
        monkeypatch.setenv("DEADDUCK_HOME", str(folder / "home"))

    def open(self, home: Path | None = None) -> Workspace:
        workspace = Workspace(home or self.folder / "home", ALL)
        analyser = FakeAnalyser(workspace.store)
        analyser.outcomes = self.outcomes
        workspace.analyser = cast(Analyser, analyser)
        return workspace

    def file(self, name: str, text: str) -> str:
        path = self.folder / name
        path.write_text(text)
        return str(path)

    def run(self, *arguments: str) -> tuple[int, str]:
        """The exit code and everything printed."""
        code = cli.main(arguments)
        return code, "".join(self._capsys.readouterr())

    def json(self, *arguments: str) -> Any:
        cli.main([*arguments, "--json"])
        return json.loads(self._capsys.readouterr().out)

    def add_finding(self, evidence: Evidence, severity: Severity, claim: str) -> None:
        """Pretend that the inspect plugin found something in this file."""
        with self.open() as workspace:
            [case] = workspace.db.cases()
            finding = Finding(claim, severity, Confidence.HIGH, (evidence,), attack=("T1027",))
            place = Indicator("url", "http://bad.example.com/a", "in the text")
            old = next(j for j in workspace.db.jobs(case.id) if j.plugin == INSPECT.name)
            run = Run(
                evidence.artefact,
                INSPECT.name,
                "1.0.0",
                old.settings,
                Outcome.OK,
                1.0,
                findings=(finding,),
                events=(
                    Event(3, EventKind.NETWORK, "connect", "192.0.2.7\x1b:443", 900),
                    Event(4, EventKind.NETWORK, "look-up", "bad.example.com", 901),
                ),
                indicators=(place,),
            )
            workspace.db.finish_job(old, run, None, [])


@pytest.fixture
def desk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Desk:
    return Desk(tmp_path, monkeypatch, capsys)


def test_drafting_a_yara_rule(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    text = "http://bad.test/one powershell\0C:\\work\\two.pdb\0cmd /c three.exe four"
    desk.run("scan", desk.file("a", text))
    analyser = FakeAnalyser
    monkeypatch.setattr(analyser, "runner", FakeRunner(), raising=False)
    monkeypatch.setattr(analyser, "image_id", lambda *_: "yara-image", raising=False)
    sha256 = desk.json("case", "1")["files"][0]["sha256"][:12]
    code, shown = desk.run("draft-yara", sha256)
    assert code == 0
    assert '$s1 = "http://bad.test/one powershell" ascii' in shown
    assert "Harmless files tried: 1. Matched: 0" in shown
    assert "not tried on harmless files of the same kind" in shown
    target = desk.folder / "new.yar"
    code, shown = desk.run("draft-yara", sha256, str(target))
    assert (code, target.read_text().startswith("rule draft_")) == (0, True)
    assert "$s1" not in shown
    assert desk.run("draft-yara", sha256, str(target))[0] == 1
    made = desk.json("draft-yara", sha256, "--harmless", desk.file("fine", "nothing"))
    assert (made["harmless_files"], made["matched"]) == (2, 0)
    code, shown = desk.run("draft-yara", sha256, "--harmless", "/no/such/folder")
    assert (code, "there is no folder" in shown) == (1, True)


def test_drafting_sigma_rules(desk: Desk) -> None:
    desk.run("scan", desk.file("a", "a"))
    code, text = desk.run("draft-sigma", "1")
    assert (code, "Nothing to draft from" in text) == (1, True)
    assert desk.json("draft-sigma", "1")["rules"] == []
    code, text = desk.run("draft-sigma", "1", "--harmless", "1")
    assert (code, "its own harmless example" in text) == (1, True)


def test_sigma_rules_are_written_to_a_file(desk: Desk) -> None:
    desk.run("scan", "--quick", desk.file("note", "a"))
    sha = desk.json("case", "1")["files"][0]["sha256"]
    desk.add_finding(Evidence(sha, EvidenceKind.EVENT, 4), Severity.HIGH, "Calls home")
    target = desk.folder / "rules.yml"
    code, text = desk.run("draft-sigma", "1", str(target))
    assert (code, "not tried on the activity of a harmless program" in text) == (0, True)
    assert "QueryName|endswith:\n            - 'bad.example.com'" in target.read_text()
    assert "title: 'Names looked up in DeadDuck case 1'" in desk.run("draft-sigma", "1")[1]


def test_version_is_printed(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.main(["--version"])
    assert stopped.value.code == 0
    assert capsys.readouterr().out == f"deadduck {__version__}\n"


def test_no_arguments_shows_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 0
    assert "usage: deadduck" in capsys.readouterr().out


def test_scan_says_what_stands_out_and_lists_the_case(desk: Desk) -> None:
    code, text = desk.run("scan", desk.file("top.zip", "zip(a,b)"))
    assert code == 0
    assert "Case 0001   top.zip   3 files" in text
    assert "RESULT  ? Nothing stands out\n        Every check that applies ran" in text
    assert "DeadDuck gives no verdict" in text
    assert "NEXT" not in text
    code, text = desk.run("case")
    assert (code, text.split()[0]) == (0, "0001")
    assert "Nothing stands out" in text
    code, text = desk.run("tree", "1")
    assert text.count("├─ a  text/plain") == text.count("└─ b  text/plain") == 1


def test_quick_scan_says_what_is_missing_and_resume_finishes_it(desk: Desk) -> None:
    code, text = desk.run("scan", "--quick", desk.file("note", "a"))
    assert code == 30
    assert "note: deep has not run" in text
    assert "NEXT  deadduck resume 0001" in text
    assert desk.run("resume", "0001")[0] == 0


def test_failed_check_changes_the_exit_code(desk: Desk) -> None:
    desk.outcomes["inspect", "b"] = Outcome.TIMED_OUT
    code, text = desk.run("scan", desk.file("top.zip", "zip(a,b)"))
    assert code == 30
    assert "! b: inspect ran out of time" in text


def test_finding_is_shown_with_its_bytes(desk: Desk) -> None:
    desk.run("scan", "--quick", desk.file("note", "a harmless text\x1b[2J" + "x" * 500))
    sha = desk.json("case", "1")["files"][0]["sha256"]
    desk.add_finding(Evidence(sha, EvidenceKind.OFFSET, 2, 300), Severity.HIGH, "Bad\x1b[2J thing")
    code, text = desk.run("show", "F-1")
    assert code == 0
    assert "\x1b" not in text
    assert "EVIDENCE  offset 0x2, 300 bytes, the first 256 shown" in text
    assert "00000002  68 61 72 6d" in text
    assert desk.json("show", "f1")["evidence"] == [{"kind": "offset", "start": 2, "length": 300}]

    code, text = desk.run("show", "1")
    assert code == 30
    assert "RESULT  ▲ 1 finding to check" in text
    assert "ALL FINDINGS" in text
    assert "NEXT  deadduck show F-1" in text
    assert "hxxp://bad[.]example[.]com/a" in desk.run("iocs", "1")[1]
    assert "http://bad.example.com/a" in desk.run("iocs", "1", "--raw")[1]
    code, text = desk.run("show", sha[:8])
    assert (code, "FINDINGS" in text) == (0, True)


def test_finding_is_shown_with_its_event(desk: Desk) -> None:
    desk.run("scan", "--quick", desk.file("note", "a harmless text"))
    sha = desk.json("case", "1")["files"][0]["sha256"]
    desk.add_finding(Evidence(sha, EvidenceKind.EVENT, 3), Severity.HIGH, "Calls home")
    code, text = desk.run("show", "F-1")
    assert code == 0
    assert "\x1b" not in text
    assert "EVIDENCE  event 3 at 0.9 s: network connect 192[.]0[.]2[.]7" in text
    assert desk.json("case", "1")["behaviour"][0]["events"][0]["number"] == 3


def test_json_never_contains_raw_control_characters(desk: Desk) -> None:
    path = desk.file("odd\x1b[2J\u202ename", "a")
    assert "\x1b" not in desk.run("scan", path)[1]
    _, text = desk.run("case", "1", "--json")
    assert "\x1b" not in text
    assert json.loads(text)["case"]["title"] == "odd\x1b[2J\u202ename"


def test_a_file_name_that_is_not_text(desk: Desk) -> None:
    path = os.fsencode(desk.folder) + b"/bad\xff"
    Path(os.fsdecode(path)).write_bytes(b"a")
    assert desk.run("scan", os.fsdecode(path))[0] == 0


def test_standard_input(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"a")))
    assert "standard input" in desk.run("scan", "-")[1]


@pytest.mark.sqlite
def test_purge_removes_only_what_no_other_case_has(desk: Desk) -> None:
    desk.run("scan", desk.file("one", "zip(a,b)"))
    desk.run("scan", desk.file("two", "zip(b,c)"))
    code, text = desk.run("purge", "1")
    assert (code, "--yes" in text) == (1, True)
    code, text = desk.run("purge", "1", "--yes")
    assert (code, "with 2 files" in text) == (0, True)
    assert desk.run("case", "1")[0] == 1
    assert len(desk.json("tree", "2")) == 3
    desk.run("purge", "2", "--yes")
    home = desk.folder / "home"
    assert [path for path in (home / "samples").rglob("*") if path.is_file()] == []
    assert b"standard" not in (home / "cases.db").read_bytes()
    with desk.open() as workspace:
        assert workspace.db.cases() == []


def test_purge_keeps_files_another_case_can_still_reach(desk: Desk) -> None:
    desk.run("scan", desk.file("one", "zip(a)"))
    with desk.open() as workspace:
        top = next(a for a in workspace.db.appearances(1) if a.parent is None)
        artefact = workspace.db.artefact(top.artefact)
        assert artefact is not None
        case = workspace.db.create_case("not scanned yet")
        workspace.db.add_artefact(case.id, artefact, Appearance(top.artefact, "same"))
        assert workspace.purge(next(iter(workspace.db.cases()))) == 0
    assert desk.run("resume", "2")[0] == 0
    assert len(desk.json("tree", "2")) == 2


def test_an_unreadable_file_leaves_no_case_and_no_sample(desk: Desk) -> None:
    good = desk.file("good", "a")
    for bad in (str(desk.folder), str(desk.folder / "missing")):
        code, text = desk.run("scan", good, bad)
        assert (code, text.count("\n")) == (1, 1)
    code, text = desk.run("scan", good, desk.file("large", "x" * 2_000_000), "--megabytes", "1")
    assert (code, "larger than the limit" in text) == (1, True)
    assert desk.json("case") == []
    assert [p for p in (desk.folder / "home/samples").rglob("*") if p.is_file()] == []


def test_export_is_locked_and_never_overwrites(desk: Desk) -> None:
    desk.run("scan", desk.file("note", "a"))
    sha = desk.json("tree", "1")[0]["sha256"]
    target = str(desk.folder / "out.zip")
    assert "infected" in desk.run("export", sha[:10], target)[1]
    code, text = desk.run("export", sha[:10], target)
    assert (code, "exists already" in text) == (1, True)


@pytest.mark.parametrize(
    "arguments", [("case", "7"), ("show", "F-7"), ("show", "abcdef0"), ("tree", "x"), ("iocs", "0")]
)
def test_things_that_do_not_exist(desk: Desk, arguments: tuple[str, ...]) -> None:
    code, text = desk.run(*arguments)
    assert (code, text.startswith("deadduck: there is no")) == (1, True)


def test_interruption_shows_what_is_known(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    real = Workspace.scan

    def scan(self: Workspace, case: Any, *, slow: bool, **more: Any) -> Any:
        if slow:
            raise KeyboardInterrupt
        return real(self, case, slow=slow, **more)

    monkeypatch.setattr(Workspace, "scan", scan)
    code, text = desk.run("scan", desk.file("note", "a"))
    assert code == 130
    assert "RESULT  ? Nothing stands out\n        But not everything was checked" in text


def test_a_program_is_taken_apart_only_when_asked(desk: Desk) -> None:
    desk.run("scan", desk.file("top.zip", "zip(a,b)"))
    before = desk.json("case", "1")
    [sha256] = [f["sha256"] for f in before["files"] if f["found"][0]["name"] == "a"]
    target = desk.folder / "code.c"
    code, text = desk.run("decompile", sha256[:12], str(target))
    assert (code, target.read_text()) == (0, "code of a")
    assert f"Wrote {target}" in text
    after = desk.json("case", "1")
    [made] = [f for f in after["files"] if f["found"][0]["name"] == "decompiled.c"]
    assert made["found"][0]["how"] == "decompiled"
    assert after["summary"] == before["summary"]
    code, text = desk.run("decompile", sha256[:12], str(target))
    assert code == 1
    assert "exists already" in text
    assert desk.json("decompile", sha256[:12])["code"] == made["sha256"]
    [top] = [f["sha256"] for f in before["files"] if f["found"][0]["name"] == "top.zip"]
    code, text = desk.run("decompile", top[:12])
    assert code == 1
    assert "only programs can be taken apart" in text


def test_a_program_that_cannot_be_taken_apart(desk: Desk) -> None:
    desk.outcomes["ghidra", "a"] = Outcome.TIMED_OUT
    code, text = desk.run("scan", desk.file("a", "a"))
    assert code == 0
    code, text = desk.run("decompile", desk.json("case", "1")["files"][0]["sha256"][:12])
    assert code == 1
    assert "There is no code to read" in text
    assert desk.json("case", "1")["summary"]["not_checked"] == []


def test_tree_with_a_file_inside_itself() -> None:
    loop = {
        "sha256": "a" * 64,
        "size": 1536,
        "type": None,
        "found": [
            {"name": "top", "parent": None, "how": None},
            {"name": "again", "parent": "a" * 64, "how": How.DECODED.value},
        ],
    }
    lines = list(show.tree({"files": [loop]}))
    assert lines == [
        "top  not identified  1.5 KB  aaaaaaaaaaaa",
        "└─ again  not identified  1.5 KB  aaaaaaaaaaaa decoded  (shown above)",
    ]


@pytest.mark.parametrize(
    ("kind", "value", "shown"),
    [
        ("url", "https://a.b.example/x.php?y=1", "hxxps://a[.]b[.]example/x.php?y=1"),
        ("domain", "a.example", "a[.]example"),
        ("ip", "192.0.2.1", "192[.]0[.]2[.]1"),
        ("email", "a@b.example", "a[@]b[.]example"),
        ("path", "C:\\a.exe", "C:\\a.exe"),
    ],
)
def test_addresses_cannot_be_clicked(kind: str, value: str, shown: str) -> None:
    assert defanged(kind, value) == shown


def test_reports_are_written_and_never_overwritten(desk: Desk) -> None:
    desk.run("scan", desk.file("note", "a"))
    page, data = str(desk.folder / "r.html"), desk.folder / "r.json"
    assert desk.run("report", "1", page) == (0, f"Wrote {page}\n")
    assert "Nothing stands out" in Path(page).read_text()
    assert "r.html exists already" in desk.run("report", "1", page)[1]
    assert desk.run("report", "1", str(data))[0] == 0
    everything = desk.json("case", "1")
    assert json.loads(data.read_text()) == {**everything, "notes": "", "left_out": 0}
    code, text = desk.run("report", "1", str(desk.folder / "r.txt"))
    assert (code, "must end in" in text) == (1, True)


def test_a_report_is_the_same_from_the_command_line_and_the_web_interface(desk: Desk) -> None:
    desk.run("scan", "--quick", desk.file("note", "a"))
    sha = desk.json("case", "1")["files"][0]["sha256"]
    desk.add_finding(Evidence(sha, EvidenceKind.LINE, 1), Severity.HIGH, "Seems to call home")
    with desk.open() as workspace:
        for claim in ("It steals passwords", "It is safe"):
            suggest(workspace.db, 1, claim, ["F-1"], "a test")
        workspace.db.decide_suggestion(1, Answer.ACCEPTED, "Ann")
        workspace.db.decide_suggestion(2, Answer.DISMISSED, "Ann")
        workspace.db.save_notes(1, Notes("Only a\ttest", (1,)))
    with Server(desk.open, 0) as server, desk.open() as workspace:
        for kind in ("html", "json"):
            target = desk.folder / f"r.{kind}"
            code, text = desk.run("report", "1", str(target))
            assert code == 0
            assert "It has your notes." in text
            assert "It leaves out 1 finding, as you chose in the web interface." in text
            saved = server.service.report(workspace, cast(Request, None), "1", kind)
            assert target.read_bytes() == saved.content
            content = target.read_text()
            assert ("It steals" in content, "Only a" in content) == (True, True)
            assert not [text for text in ("It is safe", "Seems to call") if text in content]
    told = desk.json("report", "1", str(desk.folder / "again.html"))
    assert (told["left_out"], told["notes"]) == (1, True)
    # What a script reads stays complete.
    assert len(desk.json("case", "1")["findings"]) == 1
    assert len(desk.json("case", "1")["suggestions"]) == 2


def test_a_new_workspace_is_announced_if_it_has_a_name(
    desk: Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = desk.folder / "misspelt"
    note = f"Made a new, empty workspace in {other}\n"
    none = "There is no case yet. To make one: deadduck scan FILE\n"
    code, text = desk.run("--home", str(other), "case")
    assert (code, sorted(text.splitlines(True))) == (0, sorted([note, none]))
    assert desk.run("--home", str(other), "case") == (0, none)
    assert desk.json("--home", str(other), "case") == []
    monkeypatch.delenv("DEADDUCK_HOME")
    monkeypatch.setenv("XDG_DATA_HOME", str(desk.folder / "data"))
    assert desk.run("case") == (0, none)  # the usual place needs no words


def ask_nobody(monkeypatch: pytest.MonkeyPatch) -> None:
    """A person at a terminal, who presses Ctrl-D."""

    def ends(*_: object) -> str:
        raise EOFError

    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stderr.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", ends)
    monkeypatch.setattr("getpass.getpass", ends)


def test_no_answer_is_never_a_yes(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    desk.run("scan", "--quick", desk.file("note", "a"))
    ask_nobody(monkeypatch)
    for command, answer in (
        ("purge", "Nothing was deleted."),
        ("share", "Nothing was shared."),
        ("add-password", "deadduck: no password was given"),
    ):
        code, text = desk.run(command, "1")
        assert (code, text.splitlines()[-1]) == (1, answer)
    assert len(desk.json("case")) == 1


def test_a_question_is_not_mixed_with_data(
    desk: Desk, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    desk.run("scan", "--quick", desk.file("note", "a"))
    ask_nobody(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda: "yes")
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    assert "only a person can share a case" in desk.run("share", "1")[1]
    assert desk.json("share", "1") == {"case": 1, "shared": True}
    assert desk.json("unshare", "1") == {"case": 1, "shared": False}
    assert cli.main(["purge", "1", "--json"]) == 0
    printed = capsys.readouterr()
    assert json.loads(printed.out) == {"case": 1, "samples_deleted": 1}
    assert "Type yes: " in printed.err


@pytest.mark.parametrize("number", ["0", "-1", "1000000", "x", "²"])
def test_a_wrong_number_is_explained(desk: Desk, number: str) -> None:
    with pytest.raises(SystemExit):
        desk.run("resume", "1", f"--depth={number}")


def test_a_reader_who_has_seen_enough(desk: Desk) -> None:
    desk.run("scan", "--quick", desk.file("note", "a"))
    code = "import sys; from deadduck.cli.main import main; sys.exit(main(['case']))"
    ends = os.pipe()
    os.close(ends[0])
    with os.fdopen(ends[1], "wb") as closed:
        done = subprocess.run(
            [sys.executable, "-c", code], stdout=closed, stderr=subprocess.PIPE, timeout=60
        )
    assert (done.returncode, done.stderr) == (0, b"")


def test_compare_names_the_earlier_case(desk: Desk) -> None:
    text = "a script that is long enough to count " * 40
    desk.run("scan", desk.file("first.txt", text))
    desk.run("scan", desk.file("second.txt", text))
    code, printed = desk.run("compare", "2")
    assert code == 0
    assert "Case 0001   first.txt" in printed
    assert "strong link" in printed
    assert "second.txt: the same file" in printed
    assert desk.json("compare", "2")[0]["case"] == 1
    desk.run("purge", "1", "--yes")
    assert "No other case has anything in common" in desk.run("compare", "2")[1]


def test_search_finds_pasted_addresses(desk: Desk) -> None:
    desk.run("scan", desk.file("a.txt", "text"))
    sha256 = desk.json("case", "1")["files"][0]["sha256"]
    place = Evidence(sha256, EvidenceKind.OFFSET, 0, 1)
    desk.add_finding(place, Severity.LOW, "Talks to somebody")
    code, printed = desk.run("search", "hxxp://bad[.]example")
    assert code == 0
    assert "Case 0001\n  url           hxxp://bad[.]example[.]com/a" in printed
    assert desk.json("search", "somebody")["found"][0]["kind"] == "finding"
    assert "Nothing found." in desk.run("search", "missing")[1]
    assert desk.run("search", "ab")[0] == 1


def test_links_in_words() -> None:
    names = {"a" * 64: "a.exe"}

    def said(kind: str, value: str) -> str:
        item = {"kind": kind, "value": value, "file": "a" * 64, "other_file": "b" * 64}
        return show.link(item, names)

    assert said("similar-file", "5") == "a.exe: nearly the same as bbbbbbbbbbbb (TLSH distance 5)"
    assert said("capability", "9 of 9").endswith("(9 of 9 abilities)")
    assert said("import-hash", "ab\x1b") == "a.exe: same import hash ab\\u{1b}, like bbbbbbbbbbbb"
    assert said("domain", "bad.example") == "domain bad[.]example"


def test_gui_on_a_port_that_is_taken(desk: Desk) -> None:
    with socket.create_server(("127.0.0.1", 0)) as other:
        code, printed = desk.run("gui", "--no-browser", "--port", str(other.getsockname()[1]))
    assert code == 1
    assert "in use" in printed
    assert "Traceback" not in printed


def test_gui_prints_its_address_and_stops(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []

    def stop(server: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(Server, "serve_forever", stop)
    monkeypatch.setattr(webbrowser, "open", opened.append)
    code, printed = desk.run("gui")
    assert code == 0
    assert "DeadDuck is open at http://127.0.0.1:" in printed
    assert "#token=" in printed
    assert "#code=" in opened[0]
    code, printed = desk.run("gui", "--no-browser", "--json")
    assert '{"address": "http://127.0.0.1:' in printed
    assert len(opened) == 1


def test_colour_is_only_an_addition(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    desk.run("scan", "--quick", desk.file("no\x1bte", "a harmless text"))
    sha = desk.json("case", "1")["files"][0]["sha256"]
    desk.add_finding(Evidence(sha, EvidenceKind.OFFSET, 2, 3), Severity.HIGH, "Bad\x1b[2J thing")
    plain = desk.run("show", "1")[1]
    monkeypatch.setattr(cli, "_colour", lambda: True)
    painted = desk.run("show", "1")[1]
    assert "\x1b[33;1m▲ 1 finding to check\x1b[0m" in painted
    assert "\x1b[2J" not in painted
    assert re.sub(r"\x1b\[[0-9;]+m", "", painted) == plain


def test_doctor_says_how_to_fix_what_is_wrong(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    checks = [
        Check("Linux", True, "6.1\x1b[2J", "Use Linux"),
        Check("Memory", False, "4 GB", "8 GB or more is better", required=False),
    ]
    monkeypatch.setattr(FakeAnalyser, "runner", None, raising=False)
    monkeypatch.setattr(cli, "examine", lambda *_: iter(checks))
    code, text = desk.run("doctor")
    assert (code, "\x1b" in text) == (0, False)
    assert "  ✓ Linux            6.1" in text
    assert "  ! Memory           4 GB\n                     8 GB or more is better\n" in text
    checks.append(Check("Docker", False, "not found", "Install Docker"))
    code, text = desk.run("doctor")
    assert (code, "  × Docker           not found\n" in text) == (1, True)
