"""The optional AI: what it gets to see, and what becomes of what it says."""

import http.server
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from deadduck.ai.explain import SCHEMA, explain, read
from deadduck.ai.models import ModelError, Settings, ask, load, parse
from deadduck.core.model import EvidenceKind

from .test_mcp import ORDER, Office, office

__all__ = ["office"]
HERE = Settings("local", "small-model", "http://127.0.0.1:1/v1")
AWAY = Settings("claude", "claude-opus-5-6")


class Model:
    """Says what a test wants, and keeps what it was asked."""

    def __init__(self, *claims: tuple[str, list[str]]) -> None:
        self.answer = json.dumps({"claims": [{"claim": c, "cites": e} for c, e in claims]})
        self.asked: list[str] = []

    def __call__(self, settings: Settings, system: str, question: str, schema: Any) -> str:
        self.asked.append(question)
        return self.answer


def test_only_claims_with_real_evidence_are_kept(office: Office) -> None:
    case = office.case("a", shared=False)
    office.case("b")
    number = office.find(case, (EvidenceKind.EVENT, 31, None))
    with office.open() as workspace:
        [run] = [job.run_id for job in workspace.db.jobs(case.id) if job.plugin == "inspect"][-1:]
        model = Model(
            ("It writes a file.\u202e", [f"F-{number}", f"E-{run}-31"]),
            ("It steals passwords.", ["F-999"]),
            ("The file is safe.", []),
        )
        before = workspace.overview(case)["verdict"]
        made = explain(workspace, case, HERE, model)
        assert [item.claim for item in made.kept] == ["It writes a file.\\u{202e}"]
        assert made.kept[0].source == "small-model at 127.0.0.1:1"
        assert made.thrown_away[0] == "not in this case: F-999"
        assert len(made.thrown_away) == 2
        assert made.orders
        view = workspace.overview(case)
        assert [item["state"] for item in view["suggestions"]] == ["waiting"]
        assert view["verdict"] == before
        # The same answer again adds nothing.
        assert explain(workspace, case, HERE, model).kept == ()
    first, second = model.asked
    mark = first.split()[1]
    assert first.endswith(f"\nEND {mark}")
    assert mark not in second
    data = json.loads(first.splitlines()[1])
    assert data["findings"][0]["evidence"] == [f"E-{run}-31"]
    assert data["events"][0]["number"] == f"E-{run}-31"
    assert "\\u{202e}" in data["events"][0]["target"]
    assert ORDER not in first


def test_a_case_leaves_this_computer_only_if_it_is_shared(office: Office) -> None:
    case = office.case("a", shared=False)
    number = office.find(case, (EvidenceKind.OFFSET, 0, 1))
    model = Model(("Something.", [f"F-{number}"]))
    far = Settings("local", "m", "http://192.0.2.1/v1")
    with office.open() as workspace:
        for settings, where in ((AWAY, "Anthropic"), (far, "192.0.2.1")):
            with pytest.raises(ModelError, match=f"would send the case to {where}"):
                explain(workspace, case, settings, model)
        assert model.asked == []
        workspace.db.share(case.id, "me")
        assert explain(workspace, case, AWAY, model).kept


def test_nothing_to_explain(office: Office) -> None:
    case = office.case("a")
    with office.open() as workspace, pytest.raises(ModelError, match="no findings"):
        explain(workspace, case, HERE, Model())


@pytest.mark.parametrize(
    "answer",
    [
        *("", "It is malware.", "[]", "{}", '{"claims": 5}', '{"claims": ["a"]}', "[" * 100_000),
        '{"claims": [{"claim": 5, "cites": []}]}',
        '{"claims": [{"claim": "a", "cites": [1]}]}',
    ],
)
def test_answers_in_another_form(answer: str) -> None:
    with pytest.raises(ModelError, match="did not answer in the form"):
        read(answer)


def test_settings(tmp_path: Path) -> None:
    with pytest.raises(ModelError, match=r"docs/ai\.md"):
        load(tmp_path)
    (tmp_path / "ai.toml").write_text('[model]\nkind = "claude"\n')
    assert load(tmp_path) == AWAY
    assert not AWAY.stays_here
    for host, here in (
        ("127.0.0.1", True),
        ("localhost:11434", True),
        ("[::1]:80", True),
        ("192.168.1.5", False),
        ("localhost.evil.test", False),
        ("127.0.0.1.evil.test", False),
    ):
        table = {"model": {"kind": "local", "name": "m", "address": f"http://{host}/v1"}}
        assert parse(table).stays_here is here


@pytest.mark.parametrize(
    "model",
    [
        {},
        {"kind": "other"},
        {"kind": "local", "name": "m"},
        {"kind": "local", "name": "m", "address": "file:///etc/passwd"},
        {"kind": "local", "name": "m", "address": "http://a@b/v1"},
        {"kind": "local", "name": "m", "address": "http://a:x/v1"},
        {"kind": "claude", "address": "http://a/v1"},
        {"kind": "claude", "key": "secret"},
        {"kind": "claude", "name": 5},
    ],
)
def test_settings_that_make_no_sense(model: dict[str, Any]) -> None:
    with pytest.raises(ModelError):
        parse({"model": model})


# A server that answers like a local model


class Handler(http.server.BaseHTTPRequestHandler):
    status = 200
    answer: object = None
    asked: tuple[str, Any] = ("", None)

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).asked = self.path, json.loads(body)
        data = json.dumps(self.answer).encode()
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_: object) -> None:
        pass


@pytest.fixture
def local() -> Iterator[Settings]:
    Handler.status, Handler.answer = 200, {"choices": [{"message": {"content": "hello"}}]}
    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield Settings("local", "small", f"http://127.0.0.1:{server.server_port}/v1")
        server.shutdown()


def test_a_local_model_is_asked(local: Settings) -> None:
    assert ask(local, "rules", "case", SCHEMA) == "hello"
    path, asked = Handler.asked
    assert path == "/v1/chat/completions"
    assert [message["content"] for message in asked["messages"]] == ["rules", "case"]
    assert asked["response_format"]["json_schema"]["schema"] == SCHEMA


@pytest.mark.parametrize(
    ("status", "answer"),
    [(500, {}), (302, {}), (200, {}), (200, []), (200, {"choices": [{"message": {}}]})],
)
def test_a_local_model_that_is_broken(local: Settings, status: int, answer: object) -> None:
    Handler.status, Handler.answer = status, answer
    with pytest.raises(ModelError):
        ask(local, "rules", "case", SCHEMA)


def test_a_local_model_that_is_not_there() -> None:
    with pytest.raises(ModelError, match="does not answer"):
        ask(HERE, "rules", "case", SCHEMA)
