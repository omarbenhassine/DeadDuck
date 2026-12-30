"""Makes other installers out of a real one, for the tests only.

A small one has only some of the plugins, so that it installs in seconds. A newer one has another
version, one more step in the layout of the database, changed images and a changed security profile.
"""

import gzip
import shutil
import subprocess
import tarfile
from collections.abc import Collection
from pathlib import Path

from make_bundle import write_sums

SITE = "python/lib/python3.13/site-packages/deadduck"
MIGRATION = "CREATE TABLE only_in_the_test (id INTEGER PRIMARY KEY) STRICT;\n"


def docker(*arguments: str, stdin: bytes | None = None) -> str:
    done = subprocess.run(["docker", *arguments], input=stdin, capture_output=True, check=False)
    assert done.returncode == 0, done.stderr.decode()
    return done.stdout.decode().strip()


def unpack(bundle: Path, folder: Path) -> Path:
    with tarfile.open(bundle) as archive:
        archive.extractall(folder, filter="tar")
    [made] = folder.iterdir()
    return made


def make_variant(
    source: Path, target: Path, *, only: Collection[str] = (), newer: str = ""
) -> Path:
    """Copy an unpacked installer, with some plugins only, or changed as an update would be."""
    shutil.copytree(source, target, symlinks=True)
    lines = [line.split() for line in (target / "images.txt").read_text().splitlines()]
    loaded = [name for _, name in lines]
    docker("load", "--quiet", "--input", str(target / "images.tar.gz"))
    kept = []
    for image, name in lines:
        plugin = image.split(":")[0].removeprefix("deadduck-")
        if only and plugin not in only:
            shutil.rmtree(target / SITE / "plugins" / plugin.replace("-", "_"))
            continue
        if newer:
            changed = f"{name}-{newer}"
            docker(
                "build", "-q", "-t", changed, "-", stdin=f"FROM {name}\nLABEL a={newer}".encode()
            )
            loaded.append(changed)
            name = changed
        kept.append((image, name))
    with gzip.open(target / "images.tar.gz", "wb", compresslevel=1) as file:
        with subprocess.Popen(
            ["docker", "save", *(name for _, name in kept)], stdout=subprocess.PIPE
        ) as saving:
            assert saving.stdout is not None
            shutil.copyfileobj(saving.stdout, file)
        assert saving.returncode == 0
    docker("image", "rm", *loaded)
    (target / "images.txt").write_text("".join(f"{image} {name}\n" for image, name in kept))
    if newer:
        layout = int((target / "layout").read_text()) + 1
        (target / "layout").write_text(f"{layout}\n")
        (target / SITE / f"core/migrations/{layout:04}_test.sql").write_text(MIGRATION)
        (target / "VERSION").write_text(f"{newer}\n")
        (target / SITE / "__init__.py").write_text(f'__version__ = "{newer}"\n')
        with (target / "apparmor.profile").open("a") as profile:
            profile.write("# A change that only the test makes.\n")
    write_sums(target)
    return target


def stop_at(folder: Path, script: str, mark: str) -> None:
    """Let a script of an unpacked installer, or of an installed version, die at this step."""
    path = folder / script
    text = path.read_text()
    if script.endswith(".py"):
        old, new = f'step("{mark}")', "os.kill(os.getppid(), 9); os.kill(os.getpid(), 9)"
    else:
        old, new = f'step "{mark}"', "kill -9 $$"
    assert text.count(old) == 1, mark
    path.write_text(text.replace(old, new))
