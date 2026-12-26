"""Runs a plugin on a file without a container, for quick tests of what it reports."""

import importlib
import json
import random
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest


@dataclass
class Report:
    raw: dict[str, Any]
    files: dict[str, bytes] = field(default_factory=dict)

    @property
    def findings(self) -> dict[str, str]:
        return {finding["claim"]: finding["severity"] for finding in self.raw["findings"]}

    @property
    def missed(self) -> str:
        return str(self.raw["incomplete"] or "")

    @property
    def indicators(self) -> set[str]:
        return {item["value"] for item in self.raw["indicators"]}

    @property
    def facts(self) -> dict[str, Any]:
        return dict(self.raw["facts"])


class Bench:
    def __init__(self, folder: Path, patch: pytest.MonkeyPatch, plugin: str) -> None:
        self._folder = folder
        self._patch = patch
        self._main = importlib.import_module(f"deadduck.plugins.{plugin}.main")
        self._prefix = f"deadduck.plugins.{plugin}."

    def run(self, data: bytes, kind: str, options: Mapping[str, Any] | None = None) -> Report:
        sample, files, answer = (self._folder / name for name in ("sample", "files", "answer"))
        sample.write_bytes(data)
        asked = {
            "type": kind,
            "options": dict(options or {}),
            "limits": {"seconds": 60, "output_mb": 50, "files": 200},
        }
        self._patch.setattr("deadduck_plugin.FILES", files)
        self._patch.setattr("deadduck_plugin.RESULT", answer)
        for name, module in list(sys.modules.items()):
            if name.startswith(self._prefix) and hasattr(module, "SAMPLE"):
                self._patch.setattr(module, "SAMPLE", sample)
        self._patch.setattr(sys, "argv", ["plugin", json.dumps(asked)])
        self._main.main()
        raw = json.loads(answer.read_text())
        report = Report(raw)
        for finding in raw["findings"]:
            assert finding["evidence"], finding
            for place in finding["evidence"]:
                assert place["kind"] != "offset" or (
                    place["length"] > 0 <= place["start"]
                    and place["start"] + place["length"] <= len(data)
                ), finding
        for item in raw["files"]:
            report.files[item["name"]] = (files / item["path"]).read_bytes()
        return report

    def damage(self, kinds: Sequence[tuple[bytes, str]], times: int = 60) -> None:
        """Run on damaged and cut copies. The plugin must answer every time."""
        noise = random.Random(7)  # noqa: S311 - repeatable, not secret
        for good, kind in kinds:
            self.run(b"", kind)
            for _ in range(times):
                bad = bytearray(good)
                for _ in range(noise.randint(1, 12)):
                    bad[noise.randrange(len(bad))] = noise.randrange(256)
                self.run(bytes(bad), kind)
                self.run(good[: noise.randrange(len(good))], kind)
