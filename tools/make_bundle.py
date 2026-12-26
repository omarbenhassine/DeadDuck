"""Builds the offline installer: one file to carry to a computer without a network.

    uv run python tools/make_bundle.py

It downloads the analysis tools from their own sites and packs them for your own use. Some of them,
such as 7-Zip, have licences with conditions for passing them on, so read docs/licences.md before
you give the file to someone outside your organisation.
"""

import argparse
import gzip
import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import deadduck.worker_image
from deadduck import __version__
from deadduck.core.plugin import built_in

PYTHON = "3.13.14"
ROOT = Path(__file__).resolve().parent.parent
WORKER = Path(next(iter(deadduck.worker_image.__path__)))
CHUNK = 1024 * 1024
PAGES = [
    "LICENSE",
    "docs/quick-start.md",
    "docs/file-types.md",
    "docs/licences.md",
    "docs/safe-handling.md",
]


def run(*command: str) -> None:
    subprocess.run(command, check=True, cwd=ROOT)


def build_image(tag: str, folder: Path, *arguments: str) -> None:
    # For a build behind a proxy, for example: --network=host --build-arg=https_proxy=...
    extra = shlex.split(os.environ.get("DEADDUCK_BUILD_OPTIONS", ""))
    extra += [f"--build-arg={argument}" for argument in arguments]
    run("docker", "build", "--quiet", "--tag", tag, *extra, str(folder))


def build_images() -> list[str]:
    worker = "deadduck-worker:latest"
    build_image(worker, WORKER)
    for plugin, folder in built_in():
        build_image(plugin.image, folder, f"WORKER={worker}")
    return [plugin.image for plugin, _ in built_in()]


def save_images(images: list[str], target: Path) -> None:
    process = subprocess.Popen(["docker", "save", *images], stdout=subprocess.PIPE)
    assert process.stdout is not None  # noqa: S101 - set by stdout=PIPE
    with gzip.open(target, "wb", compresslevel=1) as file:
        shutil.copyfileobj(process.stdout, file, CHUNK)
    if process.wait() != 0:
        raise SystemExit("docker save failed")


def build_interface() -> None:
    if shutil.which("npm") is None:
        raise SystemExit("Node.js 22 or newer is needed to build the web interface: nodejs.org")
    # Packages get no chance to run anything of their own while they are installed.
    run("npm", "--prefix", "gui", "ci", "--ignore-scripts", "--no-fund", "--loglevel=error")
    run("npm", "--prefix", "gui", "run", "--silent", "build", "--", "--logLevel=error")


def add_program(folder: Path) -> None:
    """A complete Python with DeadDuck in it, so the other computer needs neither."""
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        run("uv", "python", "install", "--no-bin", "--install-dir", str(work / "python"), PYTHON)
        [python] = (path for path in (work / "python").glob("cpython-*") if not path.is_symlink())
        shutil.move(python, folder / "python")
        needed = work / "requirements.txt"
        run("uv", "export", "-q", "--no-dev", "--no-emit-project", "--output-file", str(needed))
        run("uv", "build", "--quiet", "--wheel", "--out-dir", str(work))
        [wheel] = work.glob("*.whl")
        install = ["uv", "pip", "install", "--quiet", "--break-system-packages", "--no-deps"]
        install += ["--link-mode=copy", "--python", str(folder / "python/bin/python3")]
        run(*install, "--require-hashes", "--requirement", str(needed))
        run(*install, str(wheel))


def write_sums(folder: Path) -> None:
    lines = []
    for path in sorted(folder.rglob("*")):
        if path.is_file() and not path.is_symlink():
            with path.open("rb") as file:
                digest = hashlib.file_digest(file, "sha256").hexdigest()
            lines.append(f"{digest}  {path.relative_to(folder)}\n")
    (folder / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build DeadDuck's offline installer.")
    parser.add_argument("--output", type=Path, default=ROOT / "dist", help="folder for the file")
    asked = parser.parse_args()
    name = f"deadduck-{__version__}-linux-x86_64"
    asked.output.mkdir(parents=True, exist_ok=True)
    target = asked.output / f"{name}.tar"
    with tempfile.TemporaryDirectory(dir=asked.output) as temporary:
        folder = Path(temporary) / name
        folder.mkdir()
        print("Building the analysis tools. The first time takes several minutes.", flush=True)
        save_images(build_images(), folder / "images.tar.gz")
        print("Packing the program.", flush=True)
        build_interface()
        add_program(folder)
        shutil.copy(WORKER / "apparmor.profile", folder)
        shutil.copy(ROOT / "tools/installer/install.sh", folder)
        for page in PAGES:
            shutil.copy(ROOT / page, folder)
        (folder / "VERSION").write_text(__version__ + "\n", encoding="utf-8")
        write_sums(folder)
        with tarfile.open(target, "w") as archive:
            archive.add(folder, name)
    with target.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    print(f"{target}  {target.stat().st_size // CHUNK} MB\nSHA-256  {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
