import io
import os
import shlex
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import deadduck.plugins
import deadduck.worker_image
from deadduck.core.analyse import Analyser, Analysis
from deadduck.core.plugin import Manifest, load_manifest
from deadduck.core.store import Store
from deadduck.core.worker import Limits, Runner
from deadduck.plugin_kit import check_plugin

IMAGE = "deadduck-worker:test"
PLUGINS = Path(next(iter(deadduck.plugins.__path__)))


def build(tag: str, folder: Path, *arguments: str) -> None:
    # Lets the build work behind a proxy, for example: --network=host --build-arg=https_proxy=...
    extra = shlex.split(os.environ.get("DEADDUCK_BUILD_OPTIONS", ""))
    extra += [f"--build-arg={argument}" for argument in arguments]
    subprocess.run(["docker", "build", "--quiet", "--tag", tag, *extra, str(folder)], check=True)


@pytest.fixture(scope="session")
def image() -> str:
    build(IMAGE, Path(next(iter(deadduck.worker_image.__path__))))
    return IMAGE


class Workshop:
    """Runs DeadDuck's own plugins, building each image the first time it is needed."""

    def __init__(self, base: str, folder: Path) -> None:
        self._base = base
        self.store = Store(folder / "samples", bytes(32))
        self._analyser = Analyser(Runner(), self.store, Limits(seconds=600, memory_mb=4096))
        self._manifests: dict[str, Manifest] = {}

    def manifest(self, name: str) -> Manifest:
        if name not in self._manifests:
            folder = PLUGINS / name
            manifest = load_manifest(folder / "plugin.toml")
            build(manifest.image, folder, f"WORKER={self._base}")
            self._manifests[name] = manifest
        return self._manifests[name]

    def run(self, name: str, data: bytes, kind: str | None, **options: Any) -> Analysis:
        artefact = replace(self.store.add(io.BytesIO(data), len(data)), type=kind)
        return self._analyser.run(self.manifest(name), artefact, options)

    def check(self, name: str, sample: bytes, kind: str | None) -> Analysis:
        """Run the test kit, and return the analysis of the undamaged sample."""
        analysis, problems = check_plugin(
            self._analyser, self.store, self.manifest(name), sample, kind
        )
        assert problems == []
        return analysis


@pytest.fixture(scope="module")
def workshop(image: str, tmp_path_factory: pytest.TempPathFactory) -> Workshop:
    return Workshop(image, tmp_path_factory.mktemp("workshop"))
