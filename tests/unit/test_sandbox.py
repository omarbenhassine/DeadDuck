import hashlib
import io
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from deadduck.core.gate import Action, Gate, RefusedError
from deadduck.core.model import DetonationState, How, Request
from deadduck.core.workspace import Workspace
from deadduck.sandbox.cape import Cape, safe
from deadduck.sandbox.detonate import Detonator, plan
from deadduck.sandbox.settings import SandboxError, Settings, load, parse
from tests.fake_cape import TOKEN, FakeCape, fake_cape

from .test_cli import Desk, desk  # noqa: F401 - a fixture
from .test_schedule import ALL

SAMPLE = b"MZ" + bytes(range(256)) * 5000
REPORT = ("application/json", b'{"info": {}, "target": {}}')


@pytest.fixture
def fake() -> Iterator[FakeCape]:
    with fake_cape() as fake:
        fake.answers["/apiv2/tasks/get/report/7/json/"] = (200, *REPORT)
        yield fake


class Lab:
    def __init__(self, folder: Path, fake: FakeCape) -> None:
        self.workspace = Workspace(folder / "home", ALL)
        self.settings = parse({"cape": {"address": fake.address, "token": TOKEN}})
        self.gate = Gate(self.workspace.db)
        self.case = self.workspace.open_case([("C:\\x\\in voice;.exe", io.BytesIO(SAMPLE))])
        self.sha256 = hashlib.sha256(SAMPLE).hexdigest()
        self.detonator = Detonator(self.workspace, Cape(self.settings), self.gate, "test")

    def ask(self, *, approve: bool = True, network: str = "simulated") -> Request:
        made = plan(self.settings, network, 60)
        request = self.gate.ask(self.case.id, self.sha256, Action.DETONATE, made, "test")
        return self.gate.decide(request.id, approve=approve, who="Dana")

    def names(self) -> dict[str, tuple[How | None, bytes]]:
        db, store = self.workspace.db, self.workspace.store
        return {
            a.name: (a.how, b"".join(store.read(a.artefact)))
            for a in db.appearances(self.case.id)
            if a.parent == self.sha256
        }


@pytest.fixture
def lab(tmp_path: Path, fake: FakeCape) -> Iterator[Lab]:
    lab = Lab(tmp_path, fake)
    yield lab
    lab.workspace.db.close()


def quiet(_: object) -> None:
    pass


def test_a_file_goes_out_and_the_results_come_back(lab: Lab, fake: FakeCape) -> None:
    fake.answers["/apiv2/tasks/get/pcap/7/"] = (200, "application/vnd.tcpdump.pcap", b"PCAP" * 999)
    fake.answers["/apiv2/tasks/get/payloadfiles/7/"] = (200, "application/zip", b"PK")
    started = lab.detonator.start(lab.ask())
    assert fake.files == [("in voice_.exe", SAMPLE)]
    assert fake.fields == [{"route": "inetsim", "timeout": "60", "enforce_timeout": "1"}]
    seen: list[str] = []
    outcome = lab.detonator.wait(started, seen.append, quiet)
    assert seen[0] == "Sandbox task 7: pending"
    assert lab.names() == {
        "sandbox-report.json": (How.REPORTED, REPORT[1]),
        "network.pcap": (How.REPORTED, b"PCAP" * 999),
        "payloads.zip": (How.UNPACKED, b"PK"),
    }
    assert outcome.missing == ("dropped-files.zip",)
    [saved] = lab.workspace.db.detonations(lab.case.id)
    assert (saved.state, saved.tasks) == (DetonationState.FINISHED, (7,))


def test_nothing_is_sent_without_an_approval(lab: Lab, fake: FakeCape) -> None:
    waiting = lab.gate.ask(
        lab.case.id, lab.sha256, Action.DETONATE, plan(lab.settings, "off", 60), "test"
    )
    for request in (waiting, lab.ask(approve=False)):
        with pytest.raises(RefusedError):
            lab.detonator.start(request)
    used = lab.ask()
    lab.detonator.start(used)
    with pytest.raises(RefusedError):
        lab.detonator.start(used)
    assert len(fake.files) == 1


def test_another_sandbox_than_the_approved_one(lab: Lab) -> None:
    request = lab.ask()
    other = Cape(Settings("http://127.0.0.1:9", "", {}))
    permit = lab.gate.permit(request.id, lab.sha256, Action.DETONATE, request.plan, "test")
    with pytest.raises(SandboxError, match="something else"):
        other.send(permit, "a", 1, [b"x"])


def test_a_task_with_another_network_is_taken_back(lab: Lab, fake: FakeCape) -> None:
    fake.route = "internet"
    with pytest.raises(SandboxError, match=r'"internet" and not "inetsim"\. The task was deleted'):
        lab.detonator.start(lab.ask())
    assert fake.asked[-1] == "GET /apiv2/tasks/delete/7/"
    fake.answers["/apiv2/tasks/delete/"] = fake.say({"error": True, "error_value": "disabled"})
    with pytest.raises(SandboxError, match="STOP TASK 7 IN CAPE"):
        lab.detonator.start(lab.ask())


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        ((200, "application/json", b'{"error": true, "error_value": "Disabled"}'), "Disabled"),
        ((200, "text/html", b"<html>"), "does not answer like CAPE"),
        ((200, "application/json", b"[" * 100_000), "does not answer like CAPE"),
        ((200, "application/json", b'{"data": {"task_ids": ["../x"]}}'), "which task"),
        ((200, "application/json", b'{"data": {"task_ids": []}}'), "0 tasks"),
        ((200, "application/json", b'{"data": {"task_ids": [1,2,3,4,5,6]}}'), "6 tasks"),
        ((302, "text/html", b""), "answered with 302"),
        ((500, "text/html", b""), "answered with 500"),
    ],
)
def test_wrong_answers(lab: Lab, fake: FakeCape, answer: tuple[int, str, bytes], said: str) -> None:
    fake.answers["/apiv2/tasks/create/file/"] = answer
    with pytest.raises(SandboxError, match=said):
        lab.detonator.start(lab.ask())
    assert not any("elsewhere" in asked for asked in fake.asked)


def test_a_run_that_fails(lab: Lab, fake: FakeCape) -> None:
    fake.states = ["running", "failed_analysis"]
    outcome = lab.detonator.wait(lab.detonator.start(lab.ask()), quiet, quiet)
    assert outcome.detonation.state is DetonationState.FAILED
    assert lab.names() == {}


def test_a_run_that_never_ends_can_be_collected_later(lab: Lab, fake: FakeCape) -> None:
    fake.states = ["running"]
    times = iter(range(0, 100_000, 1000))
    started = lab.detonator.start(lab.ask())
    with pytest.raises(SandboxError, match="deadduck collect"):
        lab.detonator.wait(started, quiet, quiet, lambda: next(times))
    assert lab.workspace.db.detonations(lab.case.id) == [started]


def test_a_broken_line_is_no_result(lab: Lab, fake: FakeCape) -> None:
    started = lab.detonator.start(lab.ask())
    fake.answers["/apiv2/tasks/get/report/7/json/"] = (200, "application/json", b"x" * 300_000)
    fake.cut = True
    with pytest.raises(SandboxError, match="middle of a file"):
        lab.detonator.collect(started)
    assert lab.names() == {}


def test_a_task_whose_network_is_not_known_is_taken_back(lab: Lab, fake: FakeCape) -> None:
    fake.answers["/apiv2/tasks/create/file/"] = fake.say({"data": {"task_ids": [7, 8]}})
    fake.answers["/apiv2/tasks/view/"] = (500, "text/html", b"")
    fake.answers["/apiv2/tasks/delete/"] = fake.say({"data": "deleted"})
    with pytest.raises(SandboxError, match=r"500.*The task was deleted"):
        lab.detonator.start(lab.ask())
    assert [a for a in fake.asked if "delete" in a] == [
        "GET /apiv2/tasks/delete/7/",
        "GET /apiv2/tasks/delete/8/",
    ]


def test_a_line_that_breaks_later_loses_nothing(
    lab: Lab, fake: FakeCape, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = lab.detonator.start(lab.ask())
    fake.answers["/apiv2/tasks/get/pcap/7/"] = (200, "application/vnd.tcpdump.pcap", b"P" * 9999)
    whole = Cape.files

    def broken(cape: Cape, task: int, what: str) -> Any:
        fake.cut = True
        return whole(cape, task, what)

    monkeypatch.setattr(Cape, "files", broken)
    with pytest.raises(SandboxError, match="middle of a file"):
        lab.detonator.collect(started)
    assert lab.workspace.db.detonations(lab.case.id) == [started]  # still to be fetched
    fake.cut = False
    monkeypatch.setattr(Cape, "files", whole)
    lab.detonator.collect(started)
    assert set(lab.names()) == {"sandbox-report.json", "network.pcap"}


def test_a_full_disk_is_not_blamed_on_the_sandbox(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = lab.detonator.start(lab.ask())

    def full(*_: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(lab.workspace.store, "add", full)
    with pytest.raises(OSError, match="No space"):
        lab.detonator.collect(started)


def test_a_report_that_is_an_error(lab: Lab, fake: FakeCape) -> None:
    started = lab.detonator.start(lab.ask())
    del fake.answers["/apiv2/tasks/get/report/7/json/"]
    with pytest.raises(SandboxError, match="no report: Nothing here"):
        lab.detonator.collect(started)


def test_a_sandbox_on_the_internet_is_refused(
    lab: Lab, fake: FakeCape, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Line(socket.socket):
        def getpeername(self) -> Any:
            return ("8.8.8.8", 80)

    def connect(address: tuple[str, int], *_: object, **__: object) -> Line:
        line = Line()
        line.connect(address)
        return line

    monkeypatch.setattr("socket.create_connection", connect)
    with pytest.raises(SandboxError, match="on the internet"):
        lab.detonator.start(lab.ask())
    assert fake.asked == []


def test_a_wrong_token_and_nobody_there(fake: FakeCape) -> None:
    with pytest.raises(SandboxError, match="token is wrong"):
        Cape(Settings(fake.address, "x", {})).check()
    with pytest.raises(SandboxError, match="cannot be reached"):
        Cape(Settings("http://127.0.0.1:1", "x", {})).check()


@pytest.mark.parametrize(
    ("name", "sent"),
    [
        ('a"\r\nX: y.exe', "a___X_ y.exe"),
        ("../../etc/passwd", "passwd"),
        ("", "sample"),
        ("x" * 200 + ".docx", "x" * 95 + ".docx"),
        ("rech\u202enung.pdf", "rech_nung.pdf"),
    ],
)
def test_names_are_made_safe(name: str, sent: str) -> None:
    assert safe(name) == sent


# Settings


@pytest.mark.parametrize(
    "cape",
    [
        {},
        {"address": "192.168.1.1"},
        {"address": "ftp://192.168.1.1"},
        {"address": "http://a@192.168.1.1"},
        {"address": "http://192.168.1.1/x"},
        {"address": "http://192.168.1.1:99999"},
        {"address": "http://192.168.1.1", "token": "a\nb"},
        {"address": "http://192.168.1.1", "more": 1},
        {"address": "http://192.168.1.1", "routes": {"other": "x"}},
        {"address": "http://192.168.1.1", "routes": {"live": "x y"}},
        {"address": "http://192.168.1.1", "routes": {"simulated": "internet"}},
        {"address": "http://192.168.1.1", "routes": {"off": "vpn0", "live": "vpn0"}},
    ],
)
def test_bad_settings(cape: dict[str, Any]) -> None:
    with pytest.raises(SandboxError):
        parse({"cape": cape})


def test_a_live_network_has_to_be_set_up() -> None:
    settings = parse({"cape": {"address": "http://192.168.1.1"}})
    assert plan(settings, "off", 60)["route"] == "drop"
    with pytest.raises(SandboxError, match="not allowed"):
        plan(settings, "live", 60)
    with pytest.raises(SandboxError, match="seconds"):
        plan(settings, "off", 5)


def test_the_file_with_the_token_must_be_private(tmp_path: Path) -> None:
    with pytest.raises(SandboxError, match=r"docs/sandbox\.md"):
        load(tmp_path)
    path = tmp_path / "sandbox.toml"
    path.write_text('[cape]\naddress = "http://192.168.1.1"\n')
    path.chmod(0o644)
    with pytest.raises(SandboxError, match="chmod 600"):
        load(tmp_path)
    path.chmod(0o600)
    assert load(tmp_path).address == "http://192.168.1.1"
    assert "secret" not in repr(Settings("a", "secret", {}))


# The commands


def person(monkeypatch: pytest.MonkeyPatch, says: str) -> None:
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda: says)
    monkeypatch.setenv("NO_COLOR", "1")


def test_detonate_from_the_command_line(
    desk: Desk,  # noqa: F811
    fake: FakeCape,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    desk.run("scan", "--quick", desk.file("note", "a harmless text"))
    sha256 = desk.json("case", "1")["files"][0]["sha256"]
    assert "no sandbox is set up" in desk.run("detonate", sha256)[1]
    path = desk.folder / "home" / "sandbox.toml"
    path.touch(mode=0o600)
    path.write_text(f'[cape]\naddress = "{fake.address}"\ntoken = "{TOKEN}"\n')
    assert "only a person" in desk.run("detonate", sha256)[1]
    assert "not allowed" in desk.run("detonate", sha256, "--network", "live")[1]
    monkeypatch.setattr("deadduck.sandbox.detonate.time.sleep", quiet)
    person(monkeypatch, "no")
    assert "Nothing was sent" in desk.run("detonate", sha256)[1]
    assert fake.files == []

    person(monkeypatch, "yes")
    fake.states = ["failed_processing"]
    assert "failed in the sandbox" in desk.run("detonate", sha256)[1]
    fake.states = ["reported"]
    code, text = desk.run("detonate", sha256, "--quick", "--network", "off")
    assert code == 30
    assert "network off, finished" in text
    assert "gave no network.pcap" in text
    assert fake.fields[-1]["route"] == "drop"
    assert [item["state"] for item in desk.json("approvals")] == [
        "used",
        "used",
        "refused",
    ]
    assert "no sandbox run" in desk.run("collect", "1")[1]
    names = [file["found"][0]["name"] for file in desk.json("case", "1")["files"]]
    assert names == ["note", "sandbox-report.json"]


def test_a_program_asks_and_a_person_answers(
    desk: Desk,  # noqa: F811
    fake: FakeCape,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert desk.run("approvals") == (0, "Nobody has asked to run a file.\n")
    desk.run("scan", "--quick", desk.file("no\x1bte", "a harmless text"))
    sha256 = desk.json("case", "1")["files"][0]["sha256"]
    path = desk.folder / "home" / "sandbox.toml"
    path.touch(mode=0o600)
    routes = '[cape.routes]\nlive = "vpn0"\n'
    path.write_text(f'[cape]\naddress = "{fake.address}"\ntoken = "{TOKEN}"\n{routes}')
    with desk.open() as workspace:
        for network in ("live", "off"):
            made = plan(load(workspace.home), network, 60)
            Gate(workspace.db).ask(1, sha256, Action.DETONATE, made, "a program\x1b")
    assert "only a person" in desk.run("approve", "1")[1]
    person(monkeypatch, "yes")  # which is not enough for the internet
    code, text = desk.run("approve", "1")
    assert (code, fake.files, "\x1b" in text) == (1, [], False)
    for part in (sha256, "Nothing was sent", "attack others", "a program", "vpn0"):
        assert part in text
    assert "Request 1 still waits. To end it: deadduck refuse 1" in text
    person(monkeypatch, "live")
    fake.states = ["reported"]
    assert "network live, finished" in desk.run("approve", "1", "--quick")[1]
    assert [item["state"] for item in desk.json("approvals")] == ["waiting", "used"]
    assert "\x1b" not in desk.run("approvals")[1]
    assert "no longer waits" in desk.run("refuse", "1")[1]
