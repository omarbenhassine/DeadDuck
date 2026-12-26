"""Starts the web interface for its browser tests, with stand-ins for the analysis plugins.

Usage: python -m tests.gui_server FOLDER PORT. The token is always "test".
"""

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from deadduck.api.server import Server
from deadduck.core.analyse import Analyser, Analysis
from deadduck.core.model import (
    Artefact,
    Confidence,
    Event,
    EventKind,
    Evidence,
    EvidenceKind,
    Finding,
    Indicator,
    Outcome,
    Run,
    Severity,
)
from deadduck.core.plugin import Manifest
from deadduck.core.workspace import Workspace
from tests.unit.test_schedule import ALL, FakeAnalyser

START, FILE, NETWORK = EventKind.PROCESS, EventKind.FILE, EventKind.NETWORK
HOSTILE = "<img src=x onerror=alert(1)>\u202e"


class Pretender(FakeAnalyser):
    """Finds the word "evil" in a text, and reports it with a hostile claim."""

    def run(
        self, manifest: Manifest, artefact: Artefact, options: Mapping[str, Any] | None = None
    ) -> Analysis:
        data = b"".join(self.store.read(artefact.sha256))
        at = data.find(b"evil")
        if manifest.name == "inspect" and data.startswith(b"recorded"):
            return self.recorded(manifest, artefact)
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
        settings = self.settings(manifest, None)
        run = Run(
            artefact.sha256,
            manifest.name,
            manifest.version,
            settings,
            Outcome.OK,
            0.1,
            findings=(claim,),
            events=tuple(events),
        )
        return Analysis(run)


def main() -> None:
    home = Path(sys.argv[1])

    def opener() -> Workspace:
        workspace = Workspace(home, ALL)
        workspace.analyser = cast(Analyser, Pretender(workspace.store))
        return workspace

    with Server(opener, int(sys.argv[2])) as server:
        server.token = "test"  # noqa: S105 - only for the browser tests
        server.serve_forever()


if __name__ == "__main__":
    main()
