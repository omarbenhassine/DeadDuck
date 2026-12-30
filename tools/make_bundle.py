"""Builds the offline installer: one file to carry to a computer without a network.

    uv run python tools/make_bundle.py

It downloads the analysis tools from their own sites and packs them. Whoever passes the file on to
others must offer the source code of some parts next to it: tools/make_sources.py collects it, and
docs/licences.md tells more. Optional plugins, such as firmware, are only in it if you ask:

    uv run python tools/make_bundle.py --with firmware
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
import time
import urllib.error
import urllib.request
import zlib
from collections.abc import Collection
from pathlib import Path
from typing import Any

import deadduck.worker_image
from deadduck import __version__
from deadduck.core.connection import load_migrations
from deadduck.core.plugin import Manifest, built_in

PYTHON = "3.13.14"
ROOT = Path(__file__).resolve().parent.parent
WORKER = Path(next(iter(deadduck.worker_image.__path__)))
CHUNK = 1024 * 1024
SCRIPTS = ("install.sh", "go-back.sh", "remove.sh", "common.sh", "cases.py")
LONGEST_WAIT = 300  # seconds
# The licences of what is built into that Python. Its own one is already in it.
PYTHON_LICENCES = (
    "https://raw.githubusercontent.com/astral-sh/python-build-standalone/20260718/LICENSE.{}.txt"
)
LIBRARIES = {
    "bzip2": "1f38bbc7caacafd65169276d759c0d88c991b753b643ce35d0e45ea1971dd441",
    "expat": "122f2c27000472a201d337b9b31f7eb2b52d091b02857061a8880371612d9534",
    "libedit": "29cea33c32bbc9785142386377915612a2fa786482c46843383384aded2e09b1",
    "libffi": "deaf3a42effb551a5b140fa9afefed183a27f1341c6d1bf430d106a5e6931fc0",
    "liblzma": "9a4062de0a2c388a98cf35a35d348b62fa97c838a71c3c28ee1a2d7d0a565b02",
    "libuuid": "122ee1f7e258f2c3c0e538a75c037684f420454bf3850ddc74ce750bbf5fe86b",
    "mpdecimal": "669512af7219f58be03a398766d7c9da11a3b3df9d3f05cb74c5ceca25c8da3b",
    "ncurses": "87a4c4442337b8968ef956031c406b74f9cb7149b7ba87311bdaba534816201c",
    "openssl-3": "7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a",
    "sqlite": "38bef3d28b24f145ea293bd3b6eb4b20396982abc8303128fb493986ea5bc719",
    "zlib": "818922b2620f12801a12bf78e399644a30990e66824abd8ca8ec24d451d6f92c",
}
# Parts of that Python that DeadDuck does not use: windows, and a database whose licence asks for
# the source code of everything around it.
UNUSED = [
    "lib/itcl*",
    "lib/libtcl*",
    "lib/tcl*",
    "lib/thread*",
    "lib/tk*",
    "lib/python3.13/idlelib",
    "lib/python3.13/lib-dynload/_dbm.*",
    "lib/python3.13/lib-dynload/_tkinter.*",
    "lib/python3.13/tkinter",
    "lib/python3.13/turtledemo",
]
# These keep their folders, so that every link between them works without a network.
PAGES = [
    "LICENSE",
    "CHANGELOG.md",
    "SECURITY.md",
    "docs/README.md",
    "docs/ai.md",
    "docs/backup.md",
    "docs/cli.md",
    "docs/decisions/0002-gvisor-inside-an-ordinary-container.md",
    "docs/decisions/0004-launch-goals.md",
    "docs/decisions/0007-signed-releases-and-one-way-back.md",
    "docs/draft-rules.md",
    "docs/file-types.md",
    "docs/images/design/case-file.webp",
    "docs/images/design/case-to-check.webp",
    "docs/images/design/cases.webp",
    "docs/known-problems.md",
    "docs/lab.md",
    "docs/licences.md",
    "docs/memory.md",
    "docs/practice.md",
    "docs/privacy.md",
    "docs/quick-start.md",
    "docs/reviews/phase-1.md",
    "docs/reviews/phase-2.md",
    "docs/reviews/phase-3.md",
    "docs/reviews/phase-4.md",
    "docs/reviews/phase-5.md",
    "docs/rule-bundles.md",
    "docs/safe-handling.md",
    "docs/sandbox.md",
    "docs/team.md",
    "docs/testing.md",
    "docs/threat-model.md",
    "docs/trials/2026-12-isolation.md",
    "docs/troubleshooting.md",
    "docs/verdicts.md",
    "docs/verify.md",
    "docs/web-interface.md",
    "tools/lab/firewall.nft",
    "tools/lab/guest_check.py",
    "tools/lab/linux_guest.py",
]


def run(*command: str) -> None:
    subprocess.run(command, check=True, cwd=ROOT)


def opened(address: str) -> Any:
    """Open an address. A site that is busy, or finds this too much, gets the time it asks for."""
    for wait in (10, 30, 90, 0):
        try:
            return urllib.request.urlopen(address, timeout=60)  # noqa: S310 - only addresses from this folder
        except urllib.error.HTTPError as error:
            if error.code not in (429, 503) or not wait:
                raise SystemExit(f"{address} answered: {error}") from error
            asked = error.headers.get("Retry-After") or ""
            wait = max(wait, int(asked) if asked.isdecimal() else 0)
            if wait > LONGEST_WAIT:
                raise SystemExit(f"{address} asks to come back in {wait} seconds") from error
            print(f"{address} is busy, trying again in {wait} seconds", flush=True)
            time.sleep(wait)
    raise AssertionError


def fetch(address: str, sha256: str, target: Path) -> None:
    """Download exactly the file that is meant, or stop."""
    digest = hashlib.sha256()
    with opened(address) as source, target.open("wb") as file:
        while chunk := source.read(CHUNK):
            digest.update(chunk)
            file.write(chunk)
    if digest.hexdigest() != sha256:
        target.unlink()
        raise SystemExit(f"{address} is not the file that was expected")


def build_image(tag: str, folder: Path, *arguments: str) -> None:
    # For a build behind a proxy, for example: --network=host --build-arg=https_proxy=...
    extra = shlex.split(os.environ.get("DEADDUCK_BUILD_OPTIONS", ""))
    extra += [f"--build-arg={argument}" for argument in arguments]
    run("docker", "build", "--quiet", "--tag", tag, *extra, str(folder))


def packed(optional: Collection[str] = ()) -> list[tuple[Manifest, Path]]:
    """The plugins that belong in an installer."""
    if unknown := set(optional) - {plugin.name for plugin, _ in built_in() if plugin.optional}:
        raise SystemExit(f"not an optional plugin: {', '.join(sorted(unknown))}")
    return [pair for pair in built_in() if not pair[0].optional or pair[0].name in optional]


def build_images(plugins: list[tuple[Manifest, Path]]) -> list[str]:
    worker = "deadduck-worker:latest"
    build_image(worker, WORKER)
    for plugin, folder in plugins:
        build_image(plugin.image, folder, f"WORKER={worker}")
    return [plugin.image for plugin, _ in plugins]


def save_images(images: list[str], folder: Path) -> None:
    """Pack the images, and list them.

    They travel under names that nothing else has. So loading them never takes a name away from an
    image that is on the other computer already.
    """
    names = {}
    for image in images:
        ask = ["docker", "image", "inspect", "--format", "{{.Id}}", image]
        exact = subprocess.run(ask, check=True, capture_output=True, text=True).stdout.strip()
        names[image] = f"{image.split(':')[0]}:release-{exact.removeprefix('sha256:')[:16]}"
        run("docker", "tag", image, names[image])
    try:
        process = subprocess.Popen(["docker", "save", *names.values()], stdout=subprocess.PIPE)
        assert process.stdout is not None  # noqa: S101 - set by stdout=PIPE
        with gzip.open(folder / "images.tar.gz", "wb", compresslevel=1) as file:
            shutil.copyfileobj(process.stdout, file, CHUNK)
        if process.wait() != 0:
            raise SystemExit("docker save failed")
    finally:
        subprocess.run(["docker", "image", "rm", *names.values()], stdout=subprocess.DEVNULL)
    lines = [f"{image} {name}\n" for image, name in names.items()]
    (folder / "images.txt").write_text("".join(lines), encoding="utf-8")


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
        slim(folder / "python")
        needed = work / "requirements.txt"
        run("uv", "export", "-q", "--no-dev", "--no-emit-project", "--output-file", str(needed))
        run("uv", "build", "--quiet", "--wheel", "--out-dir", str(work))
        [wheel] = work.glob("*.whl")
        install = ["uv", "pip", "install", "--quiet", "--break-system-packages", "--no-deps"]
        install += ["--link-mode=copy", "--python", str(folder / "python/bin/python3")]
        run(*install, "--require-hashes", "--requirement", str(needed))
        run(*install, str(wheel))


def slim(python: Path) -> None:
    """Leave out what is not used, and add the licences of what is."""
    for pattern in UNUSED:
        found = list(python.glob(pattern))
        if not found:
            raise SystemExit(f"this Python has no {pattern}, so check its parts and licences again")
        for path in found:
            shutil.rmtree(path) if path.is_dir() else path.unlink()
    (python / "licences").mkdir()
    for name, sha256 in LIBRARIES.items():
        fetch(PYTHON_LICENCES.format(name), sha256, python / "licences" / f"{name}.txt")


def images_size(packed_images: Path) -> int:
    """How many bytes the images take in Docker, which can keep each layer packed and unpacked."""
    size = 0
    with tarfile.open(packed_images, "r|gz") as archive:
        for member in archive:
            layer = archive.extractfile(member)
            if layer is None:
                continue
            start = layer.read(2)
            size += member.size
            if start == b"\x1f\x8b":
                unpack = zlib.decompressobj(wbits=31)
                size += len(unpack.decompress(start))
                while chunk := layer.read(CHUNK):
                    size += len(unpack.decompress(chunk))
    return size


def write_needs(folder: Path) -> None:
    """How many MB the program and the images take. The installer looks for that much room."""
    program = sum(path.lstat().st_size for path in (folder / "python").rglob("*"))
    sizes = (program, images_size(folder / "images.tar.gz"))
    text = " ".join(str(round(size * 1.1 / CHUNK)) for size in sizes)
    (folder / "needs").write_text(text + "\n", encoding="utf-8")


def write_sums(folder: Path) -> None:
    (folder / "SHA256SUMS").unlink(missing_ok=True)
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
    parser.add_argument("--with", dest="optional", action="append", default=[], metavar="PLUGIN")
    asked = parser.parse_args()
    plugins = packed(asked.optional)
    name = f"deadduck-{__version__}-linux-x86_64"
    asked.output.mkdir(parents=True, exist_ok=True)
    target = asked.output / f"{name}.tar"
    with tempfile.TemporaryDirectory(dir=asked.output) as temporary:
        folder = Path(temporary) / name
        folder.mkdir()
        print("Building the analysis tools. The first time takes several minutes.", flush=True)
        save_images(build_images(plugins), folder)
        print("Packing the program.", flush=True)
        build_interface()
        add_program(folder)
        shutil.copy(WORKER / "apparmor.profile", folder)
        for script in SCRIPTS:
            shutil.copy(ROOT / "tools/installer" / script, folder)
        for page in PAGES:
            (folder / page).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / page, folder / page)
        (folder / "VERSION").write_text(__version__ + "\n", encoding="utf-8")
        (folder / "layout").write_text(f"{len(load_migrations())}\n", encoding="utf-8")
        write_needs(folder)
        write_sums(folder)
        with tarfile.open(target, "w") as archive:
            archive.add(folder, name)
    with target.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    print(f"{target}  {target.stat().st_size // CHUNK} MB\nSHA-256  {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
