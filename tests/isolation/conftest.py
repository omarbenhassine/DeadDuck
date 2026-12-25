import os
import shlex
import subprocess
from pathlib import Path

import pytest

import deadduck.worker_image

IMAGE = "deadduck-worker:test"


def build(tag: str, folder: Path, *arguments: str) -> None:
    # Lets the build work behind a proxy, for example: --network=host --build-arg=https_proxy=...
    extra = shlex.split(os.environ.get("DEADDUCK_BUILD_OPTIONS", ""))
    extra += [f"--build-arg={argument}" for argument in arguments]
    subprocess.run(["docker", "build", "--quiet", "--tag", tag, *extra, str(folder)], check=True)


@pytest.fixture(scope="session")
def image() -> str:
    build(IMAGE, Path(next(iter(deadduck.worker_image.__path__))))
    return IMAGE
