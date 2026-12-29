"""Starts the web interface for its browser tests, with stand-ins for the analysis plugins.

Usage: python -m tests.gui_server FOLDER PORT [team]. The token is always "test". With "team" it
is the team server, with the people below.
"""

import hashlib
import io
import sys
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any, cast

from deadduck.api.server import Server
from deadduck.api.team import TeamServer
from deadduck.api.work import Opener
from deadduck.core.analyse import Analyser, Analysis
from deadduck.core.model import (
    Artefact,
    Case,
    Child,
    Confidence,
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    How,
    Indicator,
    Outcome,
    PassKind,
    Role,
    Run,
    Severity,
    now,
)
from deadduck.core.plugin import Manifest
from deadduck.core.suggest import SuggestError, suggest
from deadduck.core.team import Team
from deadduck.core.verdict import Assessment
from deadduck.core.workspace import Workspace
from tests.unit.test_schedule import ALL, FakeAnalyser, plugin

JADX = plugin("jadx", "android/apk", produces="artefact", slow=True, on_request=True)
EMAIL = plugin("email", "email/*")
START, FILE, NETWORK = EventKind.PROCESS, EventKind.FILE, EventKind.NETWORK
PEOPLE = {"alice": Role.ANALYST, "bob": Role.ANALYST, "rita": Role.READER}
PASSWORD = "correct horse battery"  # noqa: S105 - only for the browser tests
HOSTILE = "<img src=x onerror=alert(1)>\u202e"
MESSAGE = {
    "from": {"name": f"Your bank {HOSTILE}", "address": "help@bad.example"},
    "reply_to": "other@bad.example",
    "to": ["ann@good.example"],
    "subject": f"Pay now {HOSTILE}",
    "date": "Tue, 29 Dec 2026 10:00:00 +0000",
    "sender_checks": {"spf": "pass", "dmarc": "fail"},
    "links": [
        {"text": "www.bank.example", "target": "https://bad.example/a", "other": True},
        {"text": HOSTILE, "target": "https://good.example/", "other": False},
    ],
    "links_found": 2,
}


class Pretender(FakeAnalyser):
    """Finds the word "evil" in a text, and reports it with a hostile claim."""

    def run(
        self, manifest: Manifest, artefact: Artefact, options: Mapping[str, Any] | None = None
    ) -> Analysis:
        data = b"".join(self.store.read(artefact.sha256))
        at = data.find(b"evil")
        if manifest.name == "inspect" and data.startswith(b"recorded"):
            return self.recorded(manifest, artefact)
        if manifest.name == "identify" and data.startswith(b"app"):
            return Analysis(self.finished(manifest, artefact), "android/apk")
        if manifest.name == "identify" and data.startswith(b"From: "):
            return Analysis(self.finished(manifest, artefact), "email/eml")
        if manifest.name == "email":
            return Analysis(self.finished(manifest, artefact, facts=MESSAGE))
        if manifest.name == "jadx":
            return self.classes(manifest, artefact)
        if manifest.name == "ghidra":
            return self.taken_apart(manifest, artefact)
        if manifest.name == "inspect" and data.startswith(b"program"):
            return self.capable(manifest, artefact)
        if manifest.name != "inspect" or at < 0:
            return super().run(manifest, artefact, options)
        place = Evidence(artefact.sha256, EvidenceKind.OFFSET, at, 4)
        run = Run(
            artefact.sha256,
            manifest.name,
            manifest.version,
            self.settings(manifest, options),
            Outcome.OK,
            0.1,
            findings=(
                Finding(f"Says evil {HOSTILE}", Severity.HIGH, Confidence.HIGH, (place,)),
                Finding("Is short", Severity.LOW, Confidence.LOW, (place,)),
            ),
            indicators=(Indicator("url", "http://bad.example/a", "in the text"),),
        )
        return Analysis(run)

    def capable(self, manifest: Manifest, artefact: Artefact) -> Analysis:
        """A program with a function that does something, as capa would report it."""
        place = Evidence(artefact.sha256, EvidenceKind.FUNCTION, 0x401100)
        found = Finding("Injects a thread", Severity.HIGH, Confidence.HIGH, (place,))
        return Analysis(self.finished(manifest, artefact, findings=(found,)))

    def taken_apart(self, manifest: Manifest, artefact: Artefact) -> Analysis:
        names = [f"FUN_{number}" for number in range(400)]
        names[1] = f"inject {HOSTILE}"
        parts = [f"// {name}\nvoid f(void)\n\n{{\n  return;\n}}\n\n".encode() for name in names]
        listed, start = [], 0
        for number, (name, part) in enumerate(zip(names, parts, strict=True)):
            listed.append([0x401000 + number * 256, 64, start, len(part), name])
            start += len(part)
        code = self.store.add(io.BytesIO(b"".join(parts)), 10**6)
        facts = {"functions": listed, "found": len(listed), "base": 0x400000}
        run = self.finished(manifest, artefact, facts=facts)
        return Analysis(run, children=(Child(code, "decompiled.c", How.DECOMPILED),))

    def classes(self, manifest: Manifest, artefact: Artefact) -> Analysis:
        parts = [f"// a.C{number}\nclass C{number} {{}}\n\n".encode() for number in range(9)]
        listed = [[n + 1, 3, n * len(part), len(part), f"a.C{n}"] for n, part in enumerate(parts)]
        code = self.store.add(io.BytesIO(b"".join(parts)), 10**6)
        run = self.finished(manifest, artefact, facts={"functions": listed, "found": 9})
        return Analysis(run, children=(Child(code, "decompiled.java", How.DECOMPILED),))

    def finished(self, manifest: Manifest, artefact: Artefact, **more: Any) -> Run:
        settings = self.settings(manifest, None)
        name, version = manifest.name, manifest.version
        return Run(artefact.sha256, name, version, settings, Outcome.OK, 0.1, **more)

    def recorded(self, manifest: Manifest, artefact: Artefact) -> Analysis:
        """A sample that ran, as a sandbox would report it."""
        events = [
            Event(1, START, "start", f"a.exe {HOSTILE}", 0, 1, detail={"name": "a.exe"}),
            Event(2, START, "start", "cmd /c b", 1500, 2, 1, {"name": "cmd.exe"}),
            Event(3, NETWORK, "connect", "bad.example:443", detail={"url": "http://bad.example/"}),
            *(Event(n, FILE, "write", f"C:\\{n}.txt", n * 100, 1) for n in range(4, 1000)),
        ]
        place = Evidence(artefact.sha256, EvidenceKind.EVENT, 900)
        claim = Finding("Writes a lot", Severity.HIGH, Confidence.HIGH, (place,))
        run = self.finished(manifest, artefact, findings=(claim,), events=tuple(events))
        return Analysis(run)


class Talkative(Workspace):
    """Pretends that an AI has an opinion on every file with the word "suggested"."""

    def scan(self, case: Case, **more: Any) -> Assessment:
        assessment = super().scan(case, **more)
        for item in self.overview(case)["findings"][:1]:
            if b"suggested" in b"".join(self.store.read(item["file"])):
                with suppress(SuggestError):  # it was said before
                    suggest(self.db, case.id, f"Evil {HOSTILE}", [f"F-{item['id']}"], "a model")
        return assessment


def serve_team(opener: Opener, port: int) -> None:
    """The browser comes without encryption, as a proxy would, so it may name that origin."""
    with opener() as workspace:
        team = Team(workspace.db)
        for name, role in PEOPLE.items():
            team.join(team.add(name, role)[1], PASSWORD, "here")
        user, _ = team.add("newcomer", Role.ANALYST)
        code = hashlib.sha256(b"test-code").hexdigest()
        workspace.db.add_pass(code, user.id, PassKind.CODE, now())
    address = f"127.0.0.1:{port}"
    with TeamServer(opener, address, "127.0.0.1", port, None) as server:
        server.origins = {f"http://{address}"}
        server.serve_forever()


def main() -> None:
    home = Path(sys.argv[1])

    def opener() -> Workspace:
        workspace = Talkative(home, [*ALL, JADX, EMAIL])
        workspace.analyser = cast(Analyser, Pretender(workspace.store))
        return workspace

    if sys.argv[3:] == ["team"]:
        serve_team(opener, int(sys.argv[2]))
        return
    with Server(opener, int(sys.argv[2])) as server:
        server.token = "test"  # noqa: S105 - only for the browser tests
        server.serve_forever()


if __name__ == "__main__":
    main()
