"""Follows docs/practice.md with the real plugins, and opens the practice case by the button too.

To write the output into the page after a change: DEADDUCK_WRITE_GUIDE=1 pytest -m isolation
tests/isolation/test_practice.py
"""

import http.client
import io
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from deadduck.api.server import Server
from deadduck.cli.main import main
from deadduck.core.workspace import Workspace

from .test_scan import ready  # noqa: F401 - a fixture

pytestmark = [pytest.mark.isolation, pytest.mark.usefixtures("ready")]
PAGE = Path(__file__).parents[2] / "docs" / "practice.md"
STEP = re.compile(r"```sh\ndeadduck ([^\n]+)\n```\n\n```text\n(.*?)```", re.S)
CHAIN = ["practice-case.eml", "invoice.zip", "practice-script.js", "decoded-1.txt"]
TO_CHECK = {
    "Starts PowerShell with an encoded command, which hides what it does",
    "The receiving server could not confirm the sender (DMARC, SPF failed)",
}


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def steady(text: str) -> str:
    """Without what is different on every run."""
    text = re.sub(r"\b\d+(\.\d+)? s\b", "N s", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def numbers(text: str) -> dict[str, str]:
    """The number of each finding, by what it says. Checks run side by side, so it can differ."""
    return dict(re.findall(r"^  [+-] (.+?) +(F-\d+) ", text, re.M))


def renumbered(text: str, numbers: dict[str, str]) -> str:
    return re.sub(r"F-\d+", lambda match: numbers.get(match[0], match[0]), text)


def fits(written: str, real: str) -> bool:
    """Whether the page shows the real output. A line with only ``...`` stands for any lines."""
    parts = [re.escape(steady(part)) for part in re.split(r"^\.\.\.$", written, flags=re.M)]
    return re.fullmatch(r".*?".join(parts), steady(real), re.S) is not None


def test_the_guide_shows_what_really_happens(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    steps = STEP.findall(PAGE.read_text("utf-8"))
    assert [command.split()[0] for command, _ in steps] == [
        *("practice", "tree", "show", "show", "show", "iocs", "report", "purge")
    ]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", Terminal("yes\n"))
    renamed: dict[str, str] = {}
    for command, written in steps:
        back = {there: here for here, there in renamed.items()}
        assert main([back.get(word, word) for word in command.split()]) == 0
        real = capsys.readouterr().out
        if command == "practice":
            theirs = numbers(written)
            renamed = {
                here: theirs[claim] for claim, here in numbers(real).items() if claim in theirs
            }
        real = renumbered(real, renamed)
        real = real.replace("Type yes: ", "Type yes: yes\n")
        if os.environ.get("DEADDUCK_WRITE_GUIDE") and not fits(written, real):
            start = f"deadduck {command}\n```\n\n```text\n"
            PAGE.write_text(PAGE.read_text("utf-8").replace(start + written, start + real), "utf-8")
            continue
        assert fits(written, real), f"deadduck {command} prints:\n{real}"
        if command == "practice":
            assert set(numbers(real)) == TO_CHECK
        if command.startswith("report"):
            [made] = tmp_path.glob("*.html")
            assert "This is DeadDuck&#x27;s practice case." in made.read_text("utf-8")


def test_the_button_leads_to_the_same_case(tmp_path: Path) -> None:
    with Server(lambda: Workspace(tmp_path / "home")) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def ask(method: str, path: str) -> Any:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=60)
            connection.request(method, path, headers={"Authorization": f"Bearer {server.token}"})
            answer = connection.getresponse()
            content = answer.read()
            connection.close()
            assert answer.status == 200, content
            return json.loads(content)

        case = ask("POST", "/api/practice")["id"]
        end = time.monotonic() + 300
        # Between a finished check and the checks that follow from it, no work is open for a moment.
        # So this looks at the phase too, as the web interface does.
        while (now := ask("GET", f"/api/cases/{case}/state"))["work"]["phase"] != "idle":
            assert time.monotonic() < end, "the scan did not end"
            time.sleep(0.2)
        assert not now["unfinished"]
        assert not now["work"]["error"]
        view = ask("GET", f"/api/cases/{case}")
        names = {file["sha256"]: file["found"][0] for file in view["files"]}
        [last] = [sha for sha, place in names.items() if place["name"] == CHAIN[-1]]
        chain = [names[last]]
        while chain[0]["parent"]:
            chain.insert(0, names[chain[0]["parent"]])
        assert [place["name"] for place in chain] == CHAIN
        claims = {item["id"]: item["claim"].split(" [")[0] for item in view["findings"]}
        assert {claims[number] for number in view["summary"]["to_check"]} == TO_CHECK
        assert view["summary"]["not_checked"] == []
        assert "Everything in it is invented" in view["practice"]
        assert ask("POST", "/api/practice")["id"] == case
        server.shutdown()
