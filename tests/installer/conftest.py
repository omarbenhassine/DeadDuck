import os
from pathlib import Path

import pytest

from make_bundle import ROOT

from .variant import unpack


@pytest.fixture(scope="session")
def full(tmp_path_factory: pytest.TempPathFactory) -> Path:
    bundles = sorted((ROOT / "dist").glob("deadduck-*-linux-x86_64.tar"))
    chosen = os.environ.get("DEADDUCK_BUNDLE")
    assert chosen or len(bundles) == 1, "build one installer first: tools/make_bundle.py"
    return unpack(Path(chosen) if chosen else bundles[0], tmp_path_factory.mktemp("full"))
