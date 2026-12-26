"""Android apps in the container. Needs Docker."""

import pytest

from deadduck.core.model import How
from tests.apps import app, code

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_android_keeps_the_contract(workshop: Workshop) -> None:
    analysis = workshop.check("android", app(more={"assets/logo.png": code()}), "android/apk")
    [finding] = analysis.run.findings
    assert "Hides code" in finding.claim
    assert [(child.name, child.how) for child in analysis.children] == [
        ("AndroidManifest.txt", How.DECOMPILED),
        ("classes.dex", How.EXTRACTED),
        ("assets/logo.png", How.EXTRACTED),
    ]
    analysis = workshop.check("android", code(texts=["http://bad.example.com/a"]), "android/dex")
    assert [indicator.value for indicator in analysis.run.indicators] == [
        "http://bad.example.com/a"
    ]


@pytest.mark.parametrize(("sample", "kind"), [(app(), "android/apk"), (code(), "android/dex")])
def test_an_app_becomes_code(workshop: Workshop, sample: bytes, kind: str) -> None:
    analysis = workshop.check("jadx", sample, kind)
    [child] = analysis.children
    assert (child.name, child.how) == ("decompiled.java", How.DECOMPILED)
    [[number, _, start, length, name]] = analysis.run.facts["functions"]
    assert (number, start, name) == (1, 0, "com.example.app.Main")
    made = b"".join(workshop.store.read(child.artefact.sha256))
    assert length == len(made)
    assert b"public class Main" in made
