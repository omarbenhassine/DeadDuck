import os
import shlex
import subprocess
from pathlib import Path

import pytest

import deadduck.worker_image

IMAGE = "deadduck-worker:test"


@pytest.fixture(scope="session")
def image() -> str:
    folder = Path(next(iter(deadduck.worker_image.__path__)))
    # Lets the build work behind a proxy, for example: --network=host --build-arg=https_proxy=...
    extra = shlex.split(os.environ.get("DEADDUCK_BUILD_OPTIONS", ""))
    subprocess.run(["docker", "build", "--quiet", "--tag", IMAGE, *extra, str(folder)], check=True)
    return IMAGE
