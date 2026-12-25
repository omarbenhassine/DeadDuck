"""The whole path from a stored file to checked records, with a real plugin. Needs Docker."""

import io
from dataclasses import replace
from pathlib import Path

import pytest

from deadduck.core.analyse import Analyser, Analysis
from deadduck.core.model import Outcome
from deadduck.core.plugin import Manifest, ManifestError, load_manifest
from deadduck.core.store import Store
from deadduck.core.worker import Limits, Runner
from deadduck.plugin_kit import check_plugin

from .conftest import build

pytestmark = pytest.mark.isolation
FOLDER = Path(__file__).with_name("example_plugin")
SAMPLE = b"nothing here, but a secret message, hidden"


@pytest.fixture(scope="module")
def manifest(image: str) -> Manifest:
    manifest = load_manifest(FOLDER / "plugin.toml")
    build(manifest.image, FOLDER, f"WORKER={image}")
    return manifest


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "samples", bytes(32))


@pytest.fixture
def analyser(store: Store) -> Analyser:
    return Analyser(Runner(), store, Limits())


def analyse(analyser: Analyser, store: Store, manifest: Manifest, **options: bool) -> Analysis:
    return analyser.run(manifest, store.add(io.BytesIO(SAMPLE), 1000), options)


def test_example_keeps_the_contract(analyser: Analyser, store: Store, manifest: Manifest) -> None:
    analysis, problems = check_plugin(analyser, store, manifest, SAMPLE, "text/plain")
    assert problems == []
    assert analysis.run.facts == {"first_byte": ord("n")}
    [finding] = analysis.run.findings
    [evidence] = finding.evidence
    assert SAMPLE[evidence.start :][: evidence.length] == b"secret"
    [child] = analysis.children
    assert child.appearance.name == "../../after\x00"
    assert child.appearance.parent == analysis.run.artefact
    assert b"".join(store.read(child.artefact.sha256)) == b" message, "


def test_false_evidence_is_dropped(analyser: Analyser, store: Store, manifest: Manifest) -> None:
    run = analyse(analyser, store, manifest, lie=True).run
    assert (run.outcome, run.findings) == (Outcome.INCOMPLETE, ())
    assert "evidence points outside the file" in run.message


def test_garbage_is_refused(analyser: Analyser, store: Store, manifest: Manifest) -> None:
    analysis = analyse(analyser, store, manifest, garbage=True)
    assert (analysis.run.outcome, analysis.children) == (Outcome.FAILED, ())
    assert "not valid JSON" in analysis.run.message


def test_crash_keeps_extracted_files(analyser: Analyser, store: Store, manifest: Manifest) -> None:
    analysis = analyse(analyser, store, manifest, crash=True)
    assert (analysis.run.outcome, analysis.run.findings) == (Outcome.FAILED, ())
    assert len(analysis.children) == 1


def test_slow_plugin_is_stopped(analyser: Analyser, store: Store, manifest: Manifest) -> None:
    impatient = replace(manifest, limits=Limits(seconds=4))
    assert analyse(analyser, store, impatient, sleep=True).run.outcome is Outcome.TIMED_OUT


def test_greedy_plugin_is_refused(store: Store, manifest: Manifest) -> None:
    analyser = Analyser(Runner(), store, Limits(memory_mb=128))
    with pytest.raises(ManifestError, match="memory_mb = 256, but the settings allow 128"):
        analyse(analyser, store, manifest)
