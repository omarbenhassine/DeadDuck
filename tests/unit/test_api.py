"""The local web server, with the stand-in analyser of test_schedule instead of Docker."""

import http.client
import io
import json
import socket
import threading
import time
from collections.abc import Iterator, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest
import pyzipper

from deadduck.api import server as module
from deadduck.api.server import HEADERS, Server, load_site
from deadduck.core.analyse import Analyser, Analysis
from deadduck.core.model import Case, Event, EventKind
from deadduck.core.workspace import Workspace

from .test_schedule import ALL, FakeAnalyser


class Desk:
    """A running server and a client for it."""

    def __init__(self, folder: Path) -> None:
        self.home = folder / "home"
        self.calls: list[tuple[str, str]] = []
        self.hold: threading.Event | None = None
        self.problem = ""
        self.server = Server(self.open)
        self.thread = threading.Thread(target=self.server.serve_forever, args=[0.01])
        self.thread.start()

    def open(self) -> Workspace:
        workspace = Workspace(self.home, ALL)
        analyser = FakeAnalyser(workspace.store)
        analyser.calls = self.calls

        def before(name: str, text: str) -> None:
            while self.hold and not self.hold.is_set() and not analyser.stopped.is_set():
                time.sleep(0.005)

        analyser.before = before
        workspace.analyser = cast(Analyser, analyser)
        if self.problem:
            workspace.missing_tool = lambda: self.problem  # type: ignore[method-assign]
        return workspace

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def raw(
        self, method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        try:
            token = {"Authorization": f"Bearer {self.server.token}"}
            connection.request(method, path, body, {**token, **(headers or {})})
            answer = connection.getresponse()
            return answer.status, dict(answer.getheaders()), answer.read()
        finally:
            connection.close()

    def ask(self, method: str, path: str, data: object = None) -> Any:
        body = b"" if data is None else json.dumps(data).encode()
        status, _, content = self.raw(method, "/api" + path, body)
        assert status == 200, content
        return json.loads(content)

    def refused(self, method: str, path: str, data: object = None) -> tuple[int, str]:
        body = b"" if data is None else json.dumps(data).encode()
        status, _, content = self.raw(method, "/api" + path, body)
        return status, json.loads(content)["error"]

    def upload(self, *files: tuple[str, bytes], **more: Any) -> Any:
        status, _, content = self.raw("POST", "/api/cases", packed(files, **more))
        assert status == 200, content
        return json.loads(content)

    def finished(self, case: int) -> Any:
        """The case once nothing works on it any more."""
        end = time.monotonic() + 10
        while time.monotonic() < end:
            view = self.ask("GET", f"/cases/{case}")
            if view["work"]["phase"] == "idle":
                return view
            time.sleep(0.01)
        raise AssertionError("the scan did not finish")


def packed(files: Sequence[tuple[str, bytes]], **more: Any) -> bytes:
    listed = [{"name": name, "size": len(data)} for name, data in files]
    head = json.dumps({"files": listed, **more}).encode()
    return head + b"\n" + b"".join(data for _, data in files)


@pytest.fixture
def desk(tmp_path: Path) -> Iterator[Desk]:
    desk = Desk(tmp_path)
    yield desk
    if desk.hold:
        desk.hold.set()
    desk.close()


# Who gets in


def test_only_this_computer_can_connect(desk: Desk) -> None:
    assert desk.server.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize("token", ["", "Bearer", "Bearer wrong", "Basic x", "Bearer \xe9"])
def test_data_needs_the_token(desk: Desk, token: str) -> None:
    for method, path in (("GET", "/api/cases"), ("POST", "/api/cases"), ("GET", "/api/nothing")):
        status, _, _ = desk.raw(method, path, headers={"Authorization": token})
        assert status == 401


@pytest.mark.parametrize(
    "headers",
    [
        {"Host": "evil.example"},
        {"Host": "127.0.0.1"},
        {"Origin": "http://evil.example"},
        {"Origin": "null"},
        {"Origin": "http://127.0.0.1:1"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
    ],
)
@pytest.mark.parametrize("path", ["/", "/api/cases"])
def test_other_websites_are_refused(desk: Desk, headers: dict[str, str], path: str) -> None:
    status, answered, content = desk.raw("GET", path, headers=headers)
    assert status == 403
    assert not any(name.lower().startswith("access-control") for name in answered)
    assert b"cases" not in content


def test_own_page_is_accepted(desk: Desk) -> None:
    port = desk.server.server_port
    for name in ("127.0.0.1", "localhost"):
        headers = {
            "Host": f"{name}:{port}",
            "Origin": f"http://{name}:{port}",
            "Sec-Fetch-Site": "same-origin",
        }
        assert desk.raw("GET", "/api/cases", headers=headers)[0] == 200


def test_the_first_link_works_once(desk: Desk) -> None:
    code = desk.server.first_address().partition("#code=")[2]
    assert desk.server.token not in desk.server.first_address()
    assert desk.refused("POST", "/session", {"code": "wrong"})[0] == 403
    assert desk.ask("POST", "/session", {"code": code}) == {"token": desk.server.token}
    for again in (code, "", None, 5):
        assert desk.refused("POST", "/session", {"code": again})[0] == 403


def test_the_first_link_ends_soon(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    desk.server._code_ends = time.monotonic() - 1
    code = desk.server.first_address().partition("#code=")[2]
    assert desk.refused("POST", "/session", {"code": code})[0] == 403


def test_every_answer_has_the_safety_headers(desk: Desk) -> None:
    for path in ("/", "/api/cases", "/api/nothing", "/missing"):
        _, headers, _ = desk.raw("GET", path)
        for name, value in HEADERS.items():
            assert headers[name] == value
    assert "unsafe" not in HEADERS["Content-Security-Policy"]


# Odd requests


@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        ("GET", "/api/nothing", 404),
        ("GET", "/api/cases/1", 404),
        ("DELETE", "/api/cases", 405),
        ("GET", "/api/cases/abc", 404),
        ("GET", f"/api/files/{'a' * 64}/bytes", 404),
        ("GET", f"/api/files/{'A' * 64}/bytes", 404),
        ("GET", "/api/search?text=ab", 400),
        ("GET", "/../key", 404),
        ("GET", "/%2e%2e/key", 404),
        ("POST", "/", 405),
        ("PATCH", "/api/cases", 501),
        ("OPTIONS", "/api/cases", 501),
    ],
)
def test_what_does_not_exist(desk: Desk, method: str, path: str, status: int) -> None:
    assert desk.raw(method, path)[0] == status


@pytest.mark.parametrize(
    "head",
    [
        "Content-Length: 5\r\nContent-Length: 6\r\n",
        "Content-Length: -5\r\n",
        "Content-Length: x\r\n",
        "Content-Length: 99999999999999\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Host: 127.0.0.1\r\n",
    ],
)
def test_unclear_lengths_are_refused(desk: Desk, head: str) -> None:
    port = desk.server.server_port
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(
            f"POST /api/cases HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {desk.server.token}\r\n{head}\r\n".encode()
        )
        answer = b"".join(iter(lambda: connection.recv(4096), b""))
    assert answer.split()[1] in (b"400", b"403", b"413")


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"no line break",
        b"[]\n",
        b"{\n",
        b"[" * 100_000 + b"\n",
        b'{"files": []}\n',
        b'{"files": [5]}\n',
        b'{"files": [{"name": "a", "size": -1}]}\n',
        b'{"files": [{"name": "a", "size": true}]}\nx',
        b'{"files": [{"name": "a", "size": 5}]}\nabc',
        b'{"files": [{"name": "a", "size": 1}], "title": 5}\nx',
        b'{"files": [{"name": "a", "size": 1}], "passwords": "x"}\nx',
        b'{"files": [{"name": "a", "size": 1}], "passwords": [""]}\nx',
    ],
)
def test_odd_uploads_leave_nothing(desk: Desk, body: bytes) -> None:
    assert desk.raw("POST", "/api/cases", body)[0] == 400
    assert desk.ask("GET", "/cases") == []
    assert not [item for item in (desk.home / "samples").rglob("*") if item.is_file()]


def test_a_connection_can_be_used_again(desk: Desk) -> None:
    connection = http.client.HTTPConnection("127.0.0.1", desk.server.server_port, timeout=5)
    token = {"Authorization": f"Bearer {desk.server.token}"}
    for _ in range(3):
        connection.request("GET", "/api/cases", headers=token)
        assert connection.getresponse().read() == b"[]"
    connection.close()


# Work on cases


def test_an_old_verdict_never_looks_final(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    """The scan ends while the case is being read."""
    overview = Workspace.overview

    def slow(workspace: Workspace, case: Case) -> dict[str, Any]:
        view = overview(workspace, case)
        while desk.ask("GET", f"/cases/{case.id}/state")["work"]["phase"] != "idle":
            time.sleep(0.01)
        return view

    monkeypatch.setattr(Workspace, "overview", slow)
    desk.upload(("top.zip", b"zip(a,b)"))
    view = desk.ask("GET", "/cases/1")
    assert view["verdict"]["result"] == "no-threat-found" or view["work"]["phase"] != "idle"


def test_a_dropped_file_gets_a_verdict(desk: Desk) -> None:
    case = desk.upload(("top.zip", b"zip(a,b)"))
    assert (case["id"], case["title"], case["files"]) == (1, "top.zip", 1)
    view = desk.finished(1)
    assert view["verdict"]["result"] == "no-threat-found"
    assert [file["found"][0]["name"] for file in view["files"]] == ["top.zip", "a", "b"]
    assert not view["unfinished"]
    assert "facts" not in view["runs"][0]
    assert "behaviour" not in view
    sha256 = view["files"][0]["sha256"]
    assert [run["plugin"] for run in desk.ask("GET", f"/cases/1/runs/{sha256}")] == [
        "identify",
        "unpack",
    ]
    [listed] = desk.ask("GET", "/cases")
    assert (listed["verdict"], listed["files"], listed["work"]["phase"]) == (
        "no-threat-found",
        3,
        "idle",
    )


def test_behaviour_is_asked_for_by_itself(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    plain = FakeAnalyser.run

    def run(self: FakeAnalyser, *asked: Any) -> Analysis:
        found = plain(self, *asked)
        event = Event(1, EventKind.FILE, "write", "C:\\x", 5)
        events = (event,) if found.run.plugin == "inspect" else ()
        return replace(found, run=replace(found.run, events=events))

    monkeypatch.setattr(FakeAnalyser, "run", run)
    desk.upload(("a.txt", b"first"))
    view = desk.finished(1)
    assert view["events"] == 1
    [recorded] = desk.ask("GET", "/cases/1/behaviour")
    assert (recorded["file"], recorded["plugin"]) == (view["files"][0]["sha256"], "inspect")
    assert recorded["events"][0]["target"] == "C:\\x"


def test_several_files_in_one_case(desk: Desk) -> None:
    desk.upload(("a.txt", b"first"), ("b.txt", b""), ("c.txt", b"third"), title="Mine")
    view = desk.finished(1)
    assert view["case"]["title"] == "Mine"
    assert [(f["found"][0]["name"], f["size"]) for f in view["files"]] == [
        ("a.txt", 5),
        ("b.txt", 0),
        ("c.txt", 5),
    ]


def test_quick_checks_of_every_case_come_first(desk: Desk) -> None:
    desk.hold = threading.Event()
    desk.upload(("a", b"one"))
    desk.upload(("b", b"two"))
    assert desk.ask("GET", "/cases/2/state")["work"]["phase"] == "waiting"
    desk.hold.set()
    desk.finished(1)
    desk.finished(2)
    assert desk.calls.index(("deep", "one")) > desk.calls.index(("inspect", "two"))


def test_the_checks_still_to_do_are_listed(desk: Desk) -> None:
    desk.hold = threading.Event()
    desk.upload(("a", b"one"))
    end = time.monotonic() + 10
    while not any(job["running"] for job in desk.ask("GET", "/cases/1")["to_do"]):
        assert time.monotonic() < end
        time.sleep(0.01)
    desk.hold.set()
    desk.finished(1)
    desk.upload(("b", b"two"), quick=True)
    view = desk.finished(2)
    [left] = view["to_do"]
    file = view["files"][0]["sha256"]
    assert left == {"file": file, "plugin": "deep", "running": False, "slow": True}
    assert not desk.finished(1)["to_do"]


def test_quick_scan_can_be_continued_with_a_password(desk: Desk) -> None:
    desk.upload(("a", b"one"), quick=True)
    assert desk.finished(1)["unfinished"]
    assert ("deep", "one") not in desk.calls
    desk.ask("POST", "/cases/1/scan", {"passwords": ["secret"]})
    assert not desk.finished(1)["unfinished"]
    assert ("deep", "one") in desk.calls


def test_a_scan_can_be_stopped_and_continued(desk: Desk) -> None:
    desk.hold = threading.Event()
    desk.upload(("a", b"one"))
    desk.upload(("b", b"two"))
    assert desk.refused("DELETE", "/cases/1")[0] == 409
    assert desk.refused("POST", "/cases/1/scan", {})[0] == 409
    desk.ask("POST", "/cases/2/stop")
    assert desk.ask("GET", "/cases/2/state") == {
        "work": {"phase": "idle", "done": 0, "left": 0, "plugin": "", "error": ""},
        "unfinished": True,
    }
    desk.ask("POST", "/cases/1/stop")
    view = desk.finished(1)
    assert view["unfinished"]
    assert view["work"]["error"].startswith("Stopped")
    desk.hold.set()
    desk.ask("POST", "/cases/1/scan", {})
    view = desk.finished(1)
    assert (view["unfinished"], view["work"]["error"]) == (False, "")


def test_a_program_is_taken_apart_when_asked(desk: Desk) -> None:
    desk.upload(("top.zip", b"zip(a,b)"))
    files = {file["found"][0]["name"]: file["sha256"] for file in desk.finished(1)["files"]}
    assert not [name for name, _ in desk.calls if name == "ghidra"]
    assert desk.ask("GET", f"/cases/1/code/{files['a']}") == {"possible": True, "tool": "ghidra"}
    assert desk.ask("GET", f"/cases/1/code/{files['top.zip']}") == {"possible": False}
    desk.hold = threading.Event()
    assert desk.ask("POST", f"/cases/1/decompile/{files['a']}")["work"]["phase"] != "idle"
    assert desk.refused("POST", f"/cases/1/decompile/{files['b']}")[0] == 409
    desk.hold.set()
    view = desk.finished(1)
    assert view["files"][-1]["found"][0]["how"] == "decompiled"
    code = desk.ask("GET", f"/cases/1/code/{files['a']}")
    assert (code["file"], code["functions"]) == (view["files"][-1]["sha256"], [])
    assert not view["unfinished"]
    assert desk.refused("POST", f"/cases/1/decompile/{files['top.zip']}")[0] == 400
    assert desk.refused("POST", f"/cases/1/decompile/{'0' * 64}")[0] == 400


def test_missing_tools_are_named(desk: Desk) -> None:
    desk.problem = "the pdf plugin is not ready"
    assert desk.ask("GET", "/status")["problem"] == desk.problem
    desk.upload(("a", b"one"))
    assert desk.finished(1)["work"]["error"] == desk.problem


def test_closing_stops_the_work(desk: Desk) -> None:
    desk.hold = threading.Event()
    desk.upload(("a", b"one"))
    started = time.monotonic()
    desk.server.line.close()
    assert time.monotonic() - started < 5


def test_deleted_case_is_gone(desk: Desk) -> None:
    desk.upload(("a", b"one"))
    desk.finished(1)
    assert desk.ask("DELETE", "/cases/1") == {"case": 1, "samples_deleted": 1}
    assert desk.ask("GET", "/cases") == []


def test_related_cases_and_search(desk: Desk) -> None:
    content = b"x" * 2000
    desk.upload(("first.txt", content))
    desk.upload(("second.txt", content))
    desk.finished(1)
    desk.finished(2)
    [relation] = desk.ask("GET", "/cases/2/related")
    assert (relation["case"], relation["strength"]) == (1, "strong")
    found = desk.ask("GET", "/search?text=second")
    assert {row["case"] for row in found["found"]} == {2}
    assert found["cases"] == [{"id": 2, "title": "second.txt", "verdict": "no-threat-found"}]
    assert not found["more"]


# Files and reports


def test_bytes_of_a_file(desk: Desk) -> None:
    data = bytes(range(256)) * 10
    desk.upload(("a", b"x"), ("b", data))
    sha256 = desk.ask("GET", "/cases/1")["files"][1]["sha256"]
    status, headers, content = desk.raw("GET", f"/api/files/{sha256}/bytes?start=250&length=10")
    assert (status, content) == (200, data[250:260])
    # A browser that is led to this address must save it and not show it.
    assert headers["Content-Type"] == "application/octet-stream"
    assert headers["Content-Disposition"].startswith("attachment")
    assert desk.raw("GET", f"/api/files/{sha256}/bytes?start=99999")[2] == b""
    for query in ("start=-1", "start=x", "length=99999999"):
        assert desk.refused("GET", f"/files/{sha256}/bytes?{query}")[0] == 400


def test_finding_text_and_bytes_in_a_file(desk: Desk) -> None:
    data = b"..Hello.." + "Hello".encode("utf-16-le") + b"\x4d\x5a"
    desk.upload(("a", data))
    sha256 = desk.ask("GET", "/cases/1")["files"][0]["sha256"]

    def find(query: str) -> Any:
        return desk.ask("GET", f"/files/{sha256}/find?{query}")

    assert find("text=hello") == {"start": 2, "length": 5}
    assert find("text=hello&start=3") == {"start": 9, "length": 10}
    assert find("text=hex:4d+5A") == {"start": 19, "length": 2}
    assert find("text=hex:6d7a") == {"start": None}
    assert desk.refused("GET", f"/files/{sha256}/find?text=hex:zz")[0] == 400
    assert desk.refused("GET", f"/files/{sha256}/find?text=")[0] == 400


def test_sample_leaves_only_in_a_locked_zip(desk: Desk) -> None:
    desk.upload(("a.exe", b"content"))
    sha256 = desk.ask("GET", "/cases/1")["files"][0]["sha256"]
    status, headers, content = desk.raw("POST", f"/api/files/{sha256}/export")
    assert status == 200
    assert headers["Content-Disposition"] == f'attachment; filename="{sha256[:16]}.zip"'
    with pyzipper.AESZipFile(io.BytesIO(content)) as archive:
        archive.setpassword(b"infected")
        assert archive.read(sha256) == b"content"
    assert not list(desk.home.glob(".export-*"))


def test_reports_with_notes(desk: Desk) -> None:
    desk.upload(("a", b"one"))
    desk.finished(1)
    assert desk.ask("GET", "/cases/1/notes") == {"text": "", "left_out": []}
    saved = desk.ask("PUT", "/cases/1/notes", {"text": "Seen <b>before</b>", "left_out": [3, 3, 1]})
    assert saved == {"text": "Seen <b>before</b>", "left_out": [1, 3]}
    _, headers, content = desk.raw("GET", "/api/cases/1/report.html")
    assert b"Seen &lt;b&gt;before&lt;/b&gt;" in content
    assert headers["Content-Disposition"] == 'attachment; filename="deadduck-case-0001.html"'
    assert json.loads(desk.raw("GET", "/api/cases/1/report.json")[2])["notes"].startswith("Seen")
    assert json.loads(desk.raw("GET", "/api/cases/1/report.stix")[2])["type"] == "bundle"
    for odd in ({"text": 5}, {"left_out": ["x"]}, {"left_out": [True]}, {"text": "x" * 50_001}):
        assert desk.refused("PUT", "/cases/1/notes", odd)[0] == 400


def test_suggestions_are_judged_and_only_accepted_ones_reported(desk: Desk) -> None:
    desk.upload(("a", b"one"))
    desk.finished(1)
    with desk.open() as workspace:
        for claim in ("It <b>steals</b>", "It is safe"):
            workspace.db.add_suggestion(1, claim, ["F-1"], "a model")
    assert b"steals" not in desk.raw("GET", "/api/cases/1/report.html")[2]
    before = desk.ask("GET", "/cases/1")["verdict"]
    path = "/cases/1/suggestions"
    first, second = desk.ask("PUT", f"{path}/1", {"state": "accepted"})
    assert (first["state"], second["state"]) == ("accepted", "waiting")
    assert first["decided_by"] == "the analyst (web interface)"
    content = desk.raw("GET", "/api/cases/1/report.html")[2]
    assert b"It &lt;b&gt;steals&lt;/b&gt;" in content
    assert b"accepted by the analyst" in content
    assert b"It is safe" not in content
    view = json.loads(desk.raw("GET", "/api/cases/1/report.json")[2])
    assert [item["id"] for item in view["suggestions"]] == [1]
    assert desk.ask("GET", "/cases/1")["verdict"] == before
    assert desk.refused("PUT", f"{path}/1", {"state": "true"})[0] == 400
    assert desk.refused("PUT", f"{path}/3", {"state": "accepted"})[0] == 404


def test_plugins_are_listed(desk: Desk) -> None:
    assert {plugin["name"] for plugin in desk.ask("GET", "/plugins")} == {p.name for p in ALL}


# The files of the interface


def test_only_known_files_are_served(tmp_path: Path) -> None:
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("page")
    (tmp_path / "assets" / "a.js").write_text("script")
    (tmp_path / "assets" / "b.woff2").write_text("font")
    (tmp_path / "duck.webp").write_text("picture")
    (tmp_path / "assets" / "notes.txt").write_text("private")
    site = load_site(tmp_path)
    assert site["/"] == ("text/html; charset=utf-8", b"page")
    assert site["/assets/a.js"][0].startswith("text/javascript")
    assert site["/assets/b.woff2"] == ("font/woff2", b"font")
    assert site["/duck.webp"] == ("image/webp", b"picture")
    assert set(site) == {"/", "/assets/a.js", "/assets/b.woff2", "/duck.webp"}


def test_missing_interface_says_how_to_build_it(tmp_path: Path) -> None:
    assert load_site(tmp_path / "none")["/"][1] == module.NOT_BUILT
