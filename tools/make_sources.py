"""Collects the source code that has to be offered next to a published installer, in one file.

    uv run python tools/make_bundle.py
    uv run python tools/make_sources.py

Run it right after the installer was built, on the same computer: it asks the images themselves
which Debian packages they hold. Debian keeps every version it ever published on
snapshot.debian.org, so the file has exactly the versions that are in the images.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, NamedTuple

from deadduck import __version__
from make_bundle import CHUNK, ROOT, fetch, opened, packed

SNAPSHOT = "https://snapshot.debian.org"
LIST = "dpkg-query --show --showformat '${source:Package} ${source:Version}\\n'"
MAVEN = "https://repo1.maven.org/maven2"
JAVA = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2"


class Source(NamedTuple):
    part: str
    plugins: tuple[str, ...]
    address: str
    sha256: str


# What the images hold besides Debian, under licences that ask for the source code. When a
# Dockerfile gets a new version of one of these, this list has to follow.
OTHERS = [
    Source(
        "7-Zip 26.06",
        ("archive", "firmware", "installer"),
        "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-src.tar.xz",
        "a4e374c8f864f51df48c2cfd0e1413ec3b2ea030deae852d6a655402ebb61ac4",
    ),
    Source(
        "Java 21.0.13.1+2 (Temurin)",
        ("ghidra", "jadx"),
        f"{JAVA}/OpenJDK21U-jdk-sources_21.0.13.1_2.tar.gz",
        "427e3eaec042f61c93258b5a42c86f3ddbad45a2ba95132dd4a3e3c07414bc8c",
    ),
    Source(
        "JavaHelp 2.0.05",
        ("ghidra",),
        f"{MAVEN}/javax/help/javahelp/2.0.05/javahelp-2.0.05-sources.jar",
        "a6c4fd6d86d2002609c5d1753378304255f2bbcf0c5055efd5025b4ead3184f9",
    ),
    Source(
        "JGraphT 1.5.1",
        ("ghidra",),
        f"{MAVEN}/org/jgrapht/jgrapht-core/1.5.1/jgrapht-core-1.5.1-sources.jar",
        "7b1c8f4c86322927f288c073f2f7f8574a8c8a962fd1307822b931b3d7c69ba0",
    ),
    Source(
        "JGraphT 1.5.1",
        ("ghidra",),
        f"{MAVEN}/org/jgrapht/jgrapht-io/1.5.1/jgrapht-io-1.5.1-sources.jar",
        "3ecb644fa495c9823c4c8b893546c8081b7f6305abc512b47a106a82d6b153d7",
    ),
    Source(
        "Logback 1.5.38",
        ("jadx",),
        f"{MAVEN}/ch/qos/logback/logback-core/1.5.38/logback-core-1.5.38-sources.jar",
        "682355ce7b96b8c6350ae20df86fe13ea262ef6b5d863833f26da1f700d6800a",
    ),
    Source(
        "Logback 1.5.38",
        ("jadx",),
        f"{MAVEN}/ch/qos/logback/logback-classic/1.5.38/logback-classic-1.5.38-sources.jar",
        "7f0a30657cb7b63379686419924e73851fa7e5159e0c3d7c653646030a142643",
    ),
    Source(
        "directories-jvm 0.1.4",
        ("jadx",),
        f"{MAVEN}/io/get-coursier/util/directories/0.1.4/directories-0.1.4-sources.jar",
        "7071b767148a7757441ed2caa3f4f9e089399e193eef55bbd9c7b405bcdef50b",
    ),
    Source(
        "directories-jvm 0.1.4",
        ("jadx",),
        f"{MAVEN}/io/get-coursier/util/directories-jni/0.1.4/directories-jni-0.1.4-sources.jar",
        "db419443ddc9badd3bbb1fb4de6fe0f4f7f530c7c4b9294f6876de19fd490ee2",
    ),
    Source(
        "Eigen 5.0.1, built into onnxruntime",
        ("identify",),
        "https://github.com/eigen-mirror/eigen/archive/bc3b39870ecb690a623a3f49149a358b95c5781d.zip",
        "851549d5c28971ba2ed322e764f3c05929235d37187caa252f0019e9755c6b89",
    ),
]


def debian_packages(images: list[str]) -> set[tuple[str, str]]:
    """Name and version of every Debian source package behind these images."""
    found = set()
    for image in images:
        command = ["docker", "run", "--rm", "--network=none", "--entrypoint=sh", image, "-c", LIST]
        listed = subprocess.run(command, check=True, capture_output=True, text=True).stdout
        for line in listed.splitlines():
            name, version = line.split()
            found.add((name, version))
    return found


def ask(path: str) -> Any:
    with opened(SNAPSHOT + path) as answer:
        return json.load(answer)


def sha256_sums(description: str) -> dict[str, str]:
    """The files that a Debian source package consists of, from its .dsc file."""
    block = re.search(r"^Checksums-Sha256:\s*\n((?: .*\n?)+)", description, re.MULTILINE)
    if block is None:
        raise SystemExit("a Debian source package names no SHA-256 sums")
    rows = (line.split() for line in block[1].splitlines())
    return {name: digest for digest, _, name in rows}


def fetch_debian(name: str, version: str, folder: Path) -> None:
    quoted = f"{urllib.parse.quote(name)}/{urllib.parse.quote(version)}"
    listed = ask(f"/mr/package/{quoted}/srcfiles?fileinfo=1")["fileinfo"]
    # Debian names its files by their SHA-1. Only the .dsc is trusted by that, and it names the
    # SHA-256 of the others.
    where = {entry["name"]: sha1 for sha1, entries in listed.items() for entry in entries}
    [description] = [file for file in where if file.endswith(".dsc")]
    with opened(f"{SNAPSHOT}/file/{where[description]}") as answer:
        content = answer.read()
    if hashlib.sha1(content, usedforsecurity=False).hexdigest() != where[description]:
        raise SystemExit(f"{description} is not the file that was expected")
    (folder / description).write_bytes(content)
    for file, digest in sha256_sums(content.decode()).items():
        if not re.fullmatch(r"[\w.+~:-]+", file):
            raise SystemExit(f"{description} names a strange file")
        fetch(f"{SNAPSHOT}/file/{where[file]}", digest, folder / file)


def page(debian: list[tuple[str, str]], others: list[Source]) -> str:
    return "\n".join(
        [
            f"# Source code for DeadDuck {__version__}",
            "",
            "The analysis tools in the installer hold programs under the GPL, the LGPL, the EPL and"
            " the MPL. This file has their source code, in the versions that are in the installer.",
            "",
            "## Other parts",
            "",
            *(f"- {s.part}, in: {', '.join(s.plugins)}. From <{s.address}>" for s in others),
            "",
            "## Debian packages, in every analysis tool",
            "",
            *(f"- {name} {version}" for name, version in debian),
            "",
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect the source code for an installer.")
    parser.add_argument("--output", type=Path, default=ROOT / "dist", help="folder for the file")
    parser.add_argument("--with", dest="optional", action="append", default=[], metavar="PLUGIN")
    asked = parser.parse_args()
    plugins = [plugin for plugin, _ in packed(asked.optional)]
    names = {plugin.name for plugin in plugins}
    others = [
        source._replace(plugins=tuple(name for name in source.plugins if name in names))
        for source in OTHERS
        if names & set(source.plugins)
    ]
    debian = sorted(debian_packages([plugin.image for plugin in plugins]))
    name = f"deadduck-{__version__}-sources"
    asked.output.mkdir(parents=True, exist_ok=True)
    target = asked.output / f"{name}.tar"
    with tempfile.TemporaryDirectory(dir=asked.output) as temporary:
        folder = Path(temporary) / name
        for part in ("debian", "others"):
            (folder / part).mkdir(parents=True)
        for source in others:
            fetch(source.address, source.sha256, folder / "others" / Path(source.address).name)
        for number, (package, version) in enumerate(debian, 1):
            print(f"{number}/{len(debian)}  {package} {version}", flush=True)
            fetch_debian(package, version, folder / "debian")
        (folder / "README.md").write_text(page(debian, others), encoding="utf-8")
        with tarfile.open(target, "w") as archive:
            archive.add(folder, name)
    with target.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    print(f"{target}  {target.stat().st_size // CHUNK} MB\nSHA-256  {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
