"""Lists everything that an installer holds, with versions and licences, as a CycloneDX file.

    uv run python tools/make_bundle.py
    uv run python tools/make_components.py

Run it right after the installer was built, on the same computer. It reads the installer itself and
follows every file in it to the part that the file belongs to. It stops if a file belongs to no
part, if a licence is not known, or if a part asks for its source code and tools/make_sources.py
does not collect that.

Google's OSV-Scanner finds the Go and Java parts. It knows neither Debian's licences nor what is
built into other parts, so the rest comes from the parts themselves, components.toml and
tools/licences.toml.
"""

import argparse
import csv
import json
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from email.parser import HeaderParser
from pathlib import Path
from typing import IO, Any, NamedTuple

from deadduck import __version__
from make_bundle import ROOT, WORKER, fetch
from make_sources import OTHERS, Source
from scan_images import SCANNER, SHA256, scan

PLUGINS = ROOT / "src/deadduck/plugins"
PROGRAM = "the program"  # stands beside the images, in the same column
COPYLEFT = re.compile(r"\b(?:A?GPL|LGPL|MPL|EPL|CDDL|EUPL)\b")
IMAGE_PYTHON = "usr/local/lib/python3.12/site-packages/"
PROGRAM_PYTHON = "python/lib/python3.13/site-packages/"
# What the tool reads in full while it passes by. Of all other files it only notes the name.
READ = re.compile(
    r"var/lib/dpkg/(?:status$|info/.*\.list$)|usr/share/doc/[^/]+/copyright$"
    r"|.*\.dist-info/(?:RECORD|METADATA|sboms/[^/]+)$|.*/pip/_vendor/vendor\.txt$"
    r"|opt/ghidra/.*Module\.manifest$|opt/ilspy/ilspycmd\.deps\.json$|images\.txt$"
    r"|.*/include/python3\.\d+/patchlevel\.h$"
)


class Folder(NamedTuple):
    """Files that belong to a tool that no package manager knows."""

    part: str
    files: str  # a pattern for the path, from its start


# In the images. The first one that fits counts.
FOLDERS = [
    Folder("gvisor", r"usr/bin/(?:runsc$|gvisor-bin/)|usr/share/licenses/gvisor/"),
    Folder("7-zip", r"usr/local/bin/7zz$|usr/share/doc/7zip/|usr/share/licenses/7-?zip/"),
    Folder("temurin", r"opt/java/"),
    Folder("ghidra", r"opt/ghidra/(?!Ghidra/patch/takeapart\.jar)"),
    Folder("jadx", r"opt/jadx/"),
    # The folders with licences that no other tool has are those of the .NET packages in it.
    Folder("ilspycmd", r"opt/ilspy/|usr/share/licenses/(?!gvisor/|7|yara-x/|magika/|lief/)"),
    Folder("dotnet-runtime", r"usr/share/dotnet/|usr/bin/dotnet$"),
    Folder("capa-rules", r"opt/capa-rules/"),
    Folder("flare-capa", r"opt/capa-sigs/"),
    Folder("yara-x", r"usr/share/licenses/yara-x/"),
    Folder("magika", r"usr/share/licenses/magika/"),
    Folder("lief", r"usr/share/licenses/lief/"),
    Folder(
        "deadduck",
        r"deadduck/|rules|in/sample$|opt/ghidra/Ghidra/patch/takeapart\.jar$"
        rf"|{IMAGE_PYTHON}(?:deadduck|halo\.py$|binary2strings\.py$)",
    ),
    Folder(
        "cpython",
        r"usr/local/(?:bin/(?:python|pydoc|idle|2to3)|include/python|share/man/man1/python"
        rf"|lib/(?:libpython|pkgconfig/python|python3\.12/(?!site-packages/))|{IMAGE_PYTHON[10:]}README)",
    ),
]
# Files that are nobody's work: they were made on the way, by the tools named here.
EXCEPTIONS = {
    r"etc/(?!ssl/)|root/\.|usr/share/keyrings/$": "settings that Debian writes during the install",
    r"etc/ssl/certs/": "links and one file that ca-certificates makes of its certificates",
    r"var/": "notes that Debian's own tools keep about the installed packages",
    r"usr/(?:bin/(?:awk|nawk|pager|which)|sbin/rmt)$": "links that Debian makes",
    r"usr/(?:share/|local/)man": "links that Debian makes",
    r"usr/s?bin/policy-rc\.d$": "one line that Debian's base image adds",
    r"tmp/requirements\.txt$": "DeadDuck's list of Python packages for this tool",
    r"(?:bin|sbin|lib|lib64)$": "links to the same folders below /usr",
    r".*\.pyc$": "made by Python from the file of the same name",
}


@dataclass
class Part:
    name: str
    version: str
    licences: list[str]
    kind: str = "generic"  # the kind of package, as in a package address (purl)
    inside: str = ""
    where: set[str] = field(default_factory=set)
    files: int = 0

    @property
    def key(self) -> tuple[str, str, str, str]:
        return self.kind, self.name, self.version, self.inside

    @property
    def address(self) -> str:
        name = self.name.replace(":", "/")
        return f"pkg:{self.kind}/{name}" + (f"@{self.version}" if self.version else "")


@dataclass
class Tree:
    """The files of one image, or of the program."""

    files: set[str] = field(default_factory=set)
    read: dict[str, bytes] = field(default_factory=dict)

    def add(self, other: "Tree") -> None:
        self.files |= other.files
        self.read |= other.read


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def tree(archive: tarfile.TarFile, members: Iterable[tarfile.TarInfo], start: str = "") -> Tree:
    found = Tree()
    for member in members:
        name = posixpath.normpath(member.name).lstrip("/").removeprefix(start)
        # A layer marks what it takes away from the layers below. That is not a file.
        if member.isdir() or posixpath.basename(name).startswith(".wh."):
            continue
        found.files.add(name)
        if member.isfile() and READ.match(name):
            content = archive.extractfile(member)
            assert content is not None  # noqa: S101 - it is a file
            found.read[name] = content.read()
    return found


def images(packed: IO[bytes]) -> dict[str, Tree]:
    """All files in every layer of every image, those that a later layer hides included."""
    layers: dict[str, Tree] = {}
    listed: list[dict[str, Any]] = []
    with tarfile.open(fileobj=packed, mode="r|gz") as archive:
        for member in archive:
            content = archive.extractfile(member)
            if content is None:
                continue
            if member.name == "manifest.json":
                listed = json.load(content)
                continue
            try:
                with tarfile.open(fileobj=content, mode="r|*") as layer:
                    layers[member.name] = tree(layer, layer)
            except tarfile.ReadError:
                continue  # A description of an image, not a layer.
    if not listed:
        raise SystemExit("images.tar.gz names no images")
    found = {}
    for image in listed:
        whole = Tree()
        for layer_name in image["Layers"]:
            whole.add(layers[layer_name])
        found[image["RepoTags"][0]] = whole
    return found


def read_installer(installer: Path) -> tuple[Tree, dict[str, Tree]]:
    with tarfile.open(installer) as archive:
        members = archive.getmembers()
        start = members[0].name.split("/")[0] + "/"
        packed = archive.extractfile(start + "images.tar.gz")
        assert packed is not None  # noqa: S101 - it is a file
        return tree(archive, members, start), images(packed)


def real(path: str) -> str:
    """Debian keeps /bin and /lib in /usr, but its lists use the short names."""
    return re.sub(r"^(bin|sbin|lib|lib64)/", r"usr/\1/", posixpath.normpath(path).lstrip("/"))


class Licences:
    def __init__(self, by_hand: str, components: str) -> None:
        self.hand: dict[str, Any] = tomllib.loads(by_hand)
        self.registered: dict[str, str] = {
            normalise(entry["name"]): entry["licence"]
            for entry in tomllib.loads(components)["component"]
        }

    def python(self, name: str) -> list[str]:
        name = normalise(name)
        found = self.registered.get(name) or self.hand["python"].get(name)
        return [found] if found else []

    def tool(self, name: str) -> list[str]:
        own = {"deadduck": "MIT", "cpython": "PSF-2.0"}
        found = self.registered.get(name) or own.get(name)
        return [found] if found else []

    def go(self, name: str) -> list[str]:
        found = self.hand["go"].get(re.sub(r"/v\d+$", "", name))
        return [found] if found else []

    def nuget(self, name: str) -> list[str]:
        table: dict[str, str] = self.hand["nuget"]
        return [licence for start, licence in table.items() if name.startswith(start)][:1]

    def debian(self, package: str, copyright_file: str) -> list[str]:
        if package in self.hand["debian"]:
            return list(self.hand["debian"][package])
        if copyright_file.startswith("Format:"):
            names = re.findall(r"^License:[ \t]*(\S.*)$", copyright_file, re.MULTILINE)
        else:
            names = re.findall(r"/usr/share/common-licenses/([\w.-]*\w)", copyright_file)
        return sorted({name.strip().rstrip(".,") for name in names})

    def inside(self, part: Part) -> Iterator[Part]:
        """What is known to be built into a part."""
        for entry in self.hand["inside"]:
            if normalise(entry["of"]) != normalise(part.name):
                continue
            if entry["version"] not in ("", part.version):
                raise SystemExit(
                    f"{part.name} is now {part.version}. tools/licences.toml describes what was"
                    f" built into {entry['version']}, so look it up again at {entry['source']}"
                )
            kind = "maven" if part.name == "jadx" else "generic"
            for name, version, licence in entry["parts"]:
                yield Part(name, version, [licence], kind, f"{part.name} {part.version}")


def debian_parts(files: Tree, licences: Licences) -> Iterator[tuple[Part, set[str]]]:
    status = files.read.get("var/lib/dpkg/status", b"").decode()
    for block in status.strip().split("\n\n") if status else []:
        about = HeaderParser().parsestr(block)
        name = about["Package"]
        text = files.read.get(f"usr/share/doc/{name}/copyright")
        if text is None:  # The folder is a link to that of the package it was built with.
            source = re.sub(r"\s.*", "", about["Source"] or name)
            near = (
                file for file in sorted(files.read) if re.match(rf"usr/share/doc/{source}", file)
            )
            text = files.read[next(near)] if name != source else b""
        owned = set()
        for listed in (name, f"{name}:{about['Architecture']}"):
            lines = files.read.get(f"var/lib/dpkg/info/{listed}.list", b"").decode().splitlines()
            owned |= {real(line) for line in lines}
        part = Part(f"debian/{name}", about["Version"], licences.debian(name, text.decode()), "deb")
        yield part, owned


def python_parts(files: Tree, folder: str, licences: Licences) -> Iterator[tuple[Part, set[str]]]:
    for path, content in files.read.items():
        if not path.startswith(folder) or not path.endswith(".dist-info/METADATA"):
            continue
        info = posixpath.dirname(path)
        about = HeaderParser().parsestr(content.decode())
        name = normalise(about["Name"])
        licence = licences.tool(name) if name == "deadduck" else licences.python(name)
        record = files.read[f"{info}/RECORD"].decode().splitlines()
        owned = {posixpath.normpath(folder + row[0]) for row in csv.reader(record)}
        part = Part(name, about["Version"], licence, "generic" if name == "deadduck" else "pypi")
        yield part, owned
        native = any(re.search(r"\.so(\.|$)", file) for file in owned)
        boms = [file for file in files.read if file.startswith(f"{info}/sboms/")]
        described = {normalise(entry["of"]) for entry in licences.hand["inside"]}
        if native and not boms and name not in described:
            raise SystemExit(f"nobody looked up yet what is built into {name}")
        # The package of Magika also names what is in its command line program, which is left out.
        for bom in boms if name != "magika" else []:
            for entry in json.loads(files.read[bom])["components"]:
                yield bom_part(entry, f"{name} {about['Version']}"), set()
        if name == "pip":
            carried = files.read[f"{folder}pip/_vendor/vendor.txt"].decode()
            for vendored, version in re.findall(r"^\s*([\w-]+)==(\S+)", carried, re.MULTILINE):
                inside = f"pip {about['Version']}"
                yield Part(vendored, version, licences.python(vendored), "pypi", inside), set()


def bom_part(entry: dict[str, Any], inside: str) -> Part:
    stated = [item.get("expression") or item["license"]["id"] for item in entry.get("licenses", [])]
    if entry["name"] == "openssl":
        stated = ["Apache-2.0"]
    kind = entry["purl"].removeprefix("pkg:").partition("/")[0]
    return Part(entry["name"], entry["version"], stated, kind, inside)


def ghidra_parts(files: Tree, version: str, licences: Licences) -> Iterator[Part]:
    """Every Java library in Ghidra, with the licence that Ghidra's own lists give."""
    for path, content in files.read.items():
        if not path.endswith("/Module.manifest"):
            continue
        for file, words in re.findall(
            r"^MODULE FILE LICENSE: (\S+) (.+?)\s*$", content.decode(), re.MULTILINE
        ):
            if f"{posixpath.dirname(path)}/{file}" not in files.files:
                continue  # Left out by prepare.sh.
            name = posixpath.basename(file).removesuffix(".jar")
            known = re.fullmatch(r"(.+?)-(\d[\w.-]*)", name)
            licence = licences.hand["means"].get(words)
            yield Part(
                known[1] if known else name,
                known[2] if known else "",
                [licence] if licence else [],
                "maven" if file.endswith(".jar") else "generic",
                f"ghidra {version}",
            )


def nuget_parts(files: Tree, version: str, licences: Licences) -> Iterator[Part]:
    listed = json.loads(files.read["opt/ilspy/ilspycmd.deps.json"])["libraries"]
    for name, number in (entry.split("/") for entry in listed):
        if name != "ilspycmd":
            yield Part(name, number, licences.nuget(name), "nuget", f"ilspycmd {version}")


def versions() -> dict[str, str]:
    """The versions of the tools, from the places where they are downloaded."""
    texts = {folder.name: folder / "Dockerfile" for folder in PLUGINS.iterdir() if folder.is_dir()}
    worker = (WORKER / "Dockerfile").read_text(encoding="utf-8")
    everything = worker + "".join(
        file.read_text(encoding="utf-8") for file in texts.values() if file.exists()
    )
    patterns = {
        "gvisor": r"gvisor/releases/pool/([\d.]+)/",
        "7-zip": r"7zip/releases/download/([\d.]+)/",
        "ghidra": r"Ghidra_([\d.]+)_build/",
        "jadx": r"jadx/releases/download/v([\d.]+)/",
        "ilspycmd": r"flatcontainer/ilspycmd/([\d.]+)/",
        "capa-rules": r"capa-rules\.git#(\w+)",
    }
    found = {"deadduck": __version__}
    for name, pattern in patterns.items():
        numbers = set(re.findall(pattern, everything))
        if len(numbers) != 1:
            raise SystemExit(f"the Dockerfiles name {len(numbers)} versions of {name}")
        found[name] = numbers.pop()
    [found["temurin"]] = {s.part.split()[1] for s in OTHERS if s.part.startswith("Java ")}
    return found


def owners(files: Tree, parts: list[tuple[Part, set[str]]], where: str) -> dict[str, int]:
    """Give every file to a part. Counts the exceptions, and stops at a file that fits nowhere."""
    owner = {file: part for part, owned in parts for file in owned}
    named = {part.name: part for part, _ in parts if not part.inside}
    exceptions: dict[str, int] = {}
    lost = []
    for file in sorted(files.files):
        folder = next((f for f in FOLDERS if re.match(f.files, file)), None)
        if part := owner.get(real(file)) or owner.get(file) or (folder and named[folder.part]):
            part.files += 1
        elif why := next((why for path, why in EXCEPTIONS.items() if re.match(path, file)), None):
            exceptions[why] = exceptions.get(why, 0) + 1
        else:
            lost.append(file)
    if lost:
        shown = "\n  ".join(lost[:20])
        raise SystemExit(f"{len(lost)} files in {where} belong to no part:\n  {shown}")
    return exceptions


def python_version(files: Tree) -> str:
    [header] = (text for path, text in files.read.items() if path.endswith("/patchlevel.h"))
    found = re.search(rb'#define PY_VERSION\s+"([\d.]+)', header)
    assert found is not None  # noqa: S101 - Python would not build without it
    return found[1].decode()


def image_parts(files: Tree, known: dict[str, str], licences: Licences) -> list[Any]:
    parts = [*debian_parts(files, licences), *python_parts(files, IMAGE_PYTHON, licences)]
    have = {part.name for part, _ in parts}
    known = known | {"cpython": python_version(files)}
    for path in files.files:
        if dotnet := re.match(r"usr/share/dotnet/shared/Microsoft\.NETCore\.App/([\d.]+)/", path):
            known["dotnet-runtime"] = dotnet[1]
    for folder in FOLDERS:
        if folder.part in have or not any(re.match(folder.files, file) for file in files.files):
            continue
        part = Part(folder.part, known[folder.part], licences.tool(folder.part))
        parts.append((part, set()))
        if part.name == "ghidra":
            parts += [(inner, set()) for inner in ghidra_parts(files, part.version, licences)]
        if part.name == "ilspycmd":
            parts += [(inner, set()) for inner in nuget_parts(files, part.version, licences)]
    return parts


def program_parts(files: Tree, licences: Licences, lock: str) -> list[Any]:
    """The packed Python, what is installed in it, and the web interface."""
    parts = [*python_parts(files, PROGRAM_PYTHON, licences)]
    python = {file for file in files.files if file.startswith("python/")}
    base = Part("python-build-standalone", python_version(files), ["PSF-2.0"])
    taken = {file for _, owned in parts for file in owned}
    parts.append((base, python - taken))
    [own] = (part for part, _ in parts if part.name == "deadduck")
    parts.append((own, files.files - python))
    for path, entry in json.loads(lock)["packages"].items():
        if path and not entry.get("dev"):
            name = path.removeprefix("node_modules/").replace("@", "%40")
            inside = f"deadduck {__version__}"
            parts.append((Part(name, entry["version"], [entry["license"]], "npm", inside), set()))
    return parts


def scanned(answer: dict[str, Any], parts: list[Any], licences: Licences) -> Iterator[Part]:
    """The Go parts that the scanner found. Whatever else it found has to be in the list already."""
    names = {normalise(re.sub(r".*[:/]", "", part.name)) for part, _ in parts}
    gvisor = next(part for part, _ in parts if part.name == "gvisor")
    for result in answer["results"]:
        for entry in result["packages"]:
            package = entry["package"]
            name, version = package["name"], package["version"]
            if package["ecosystem"] == "Go":
                inside = f"gvisor {gvisor.version}"
                yield Part(name, version, licences.go(name), "golang", inside)
            elif package["ecosystem"].startswith("Debian") or name.startswith(
                ("ghidra:", "unknown:")
            ):
                continue
            elif normalise(re.sub(r".*[:/]", "", name)) not in names:
                raise SystemExit(f"the scanner found {name} {version}, and the list does not")


def together(found: Iterable[tuple[str, Part]]) -> list[Part]:
    """Each part once, with every place that has it."""
    known: dict[tuple[str, str, str, str], Part] = {}
    for where, part in found:
        kept = known.setdefault(part.key, part)
        kept.where.add(where)
        kept.files = max(kept.files, part.files)
    return sorted(known.values(), key=lambda part: part.key)


def needs_source(licence: str) -> bool:
    """Whether every way to use this part comes with the duty to offer its source code."""
    if "GCC-exception" in licence:  # Made for exactly this: a program that a compiler finished.
        return False
    return all(COPYLEFT.search(choice) for choice in licence.split(" OR "))


def problems(parts: list[Part], sources: list[Source], own_source: Iterable[str]) -> list[str]:
    result = []
    collected = [f"{source.part} {source.address}".lower() for source in sources]
    for part in parts:
        label = f"{part.name} {part.version}" + (f" in {part.inside}" if part.inside else "")
        if not part.licences:
            result.append(f"{label}: its licence is not known")
        if part.kind == "deb" or part.name in own_source:
            continue  # make_sources.py asks the images for their Debian packages.
        name = part.name.rpartition(":")[2]
        exact = re.compile(rf"(?<![\w.]){re.escape(part.version)}(?!\w|\.\d)")
        if any(needs_source(licence) for licence in part.licences) and not any(
            part.version and name in text and exact.search(text) for text in collected
        ):
            result.append(
                f"{label}: under {part.licences[0]}, and make_sources.py does not have it"
            )
    return result


def document(parts: list[Part], images: int, exceptions: dict[str, int]) -> dict[str, Any]:
    """The list in the form of CycloneDX 1.6."""
    listed = []
    for number, part in enumerate(parts, 1):
        if part.kind == "deb":  # In Debian's own words, which are close to SPDX but not the same.
            licences: list[Any] = [{"license": {"name": name}} for name in part.licences]
        else:
            licences = [{"expression": " AND ".join(part.licences)}]
        places = sorted(part.where)
        notes = {"deadduck:in": "all images" if len(places) == images else ", ".join(places)}
        if part.inside:
            notes["deadduck:built-into"] = part.inside
        elif part.files:
            notes["deadduck:files"] = str(part.files)
        listed.append(
            {
                "type": "library",
                "bom-ref": f"{number}-{part.name}",
                "name": part.name,
                **({"version": part.version} if part.version else {}),
                "licenses": licences,
                "purl": part.address,
                "properties": [{"name": name, "value": value} for name, value in notes.items()],
            }
        )
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "installer",
                "name": f"deadduck-{__version__}-linux-x86_64.tar",
                "version": __version__,
            },
            "properties": [
                {"name": "deadduck:files-of-no-part", "value": f"{count}: {why}"}
                for why, count in sorted(exceptions.items())
            ],
        },
        "components": listed,
    }


def scan_all(names: dict[str, str]) -> dict[str, dict[str, Any]]:
    """What the scanner says about every image. They have to be the ones in the installer."""
    for short, packed in names.items():
        ask = ["docker", "image", "inspect", "--format", "{{.Id}}", short]
        done = subprocess.run(ask, capture_output=True, text=True, check=False)
        if packed.rpartition("release-")[2] not in done.stdout:
            raise SystemExit(f"{short} on this computer is not the one in the installer")
    with tempfile.TemporaryDirectory() as name:
        scanner = Path(name) / "osv-scanner"
        fetch(SCANNER, SHA256, scanner)
        scanner.chmod(0o700)

        def one(image: str) -> dict[str, Any]:
            folder = Path(name) / image.partition(":")[0]
            folder.mkdir()
            return scan(scanner, image, folder)

        first, *others = names  # The first scan downloads the lists of flaws for the others.
        answers = {first: one(first)}
        with ThreadPoolExecutor(4) as pool:
            return answers | dict(zip(others, pool.map(one, others), strict=True))


def main() -> int:
    parser = argparse.ArgumentParser(description="List everything that an installer holds.")
    parser.add_argument("--folder", type=Path, default=ROOT / "dist", help="where the installer is")
    asked = parser.parse_args()
    installer = asked.folder / f"deadduck-{__version__}-linux-x86_64.tar"
    licences = Licences(
        (ROOT / "tools/licences.toml").read_text(encoding="utf-8"),
        (ROOT / "components.toml").read_text(encoding="utf-8"),
    )
    program, trees = read_installer(installer)
    names = dict(line.split() for line in program.read["images.txt"].decode().splitlines())
    answers = scan_all(names)
    known = versions()
    found: list[tuple[str, Part]] = []
    exceptions: dict[str, int] = {}

    def take(where: str, files: Tree, parts: list[Any]) -> None:
        for why, count in owners(files, parts, where).items():
            exceptions[why] = exceptions.get(why, 0) + count
        for part, _ in parts:
            found.append((where, part))
            if not part.inside:
                found.extend((where, inner) for inner in licences.inside(part))

    lock = (ROOT / "gui/package-lock.json").read_text(encoding="utf-8")
    take(PROGRAM, program, program_parts(program, licences, lock))
    for short, packed in names.items():
        parts = image_parts(trees[packed], known, licences)
        plugin = short.partition(":")[0].removeprefix("deadduck-")
        take(plugin, trees[packed], parts)
        everything = [pair for pair in found if pair[0] == plugin]
        go = scanned(answers[short], [(part, None) for _, part in everything], licences)
        found.extend((plugin, part) for part in go)
    listed = together(found)
    if wrong := problems(listed, OTHERS, licences.hand["own_source"]):
        raise SystemExit("\n".join(wrong))
    target = asked.folder / f"deadduck-{__version__}-components.cdx.json"
    content = document(listed, len(names), exceptions)
    target.write_text(json.dumps(content, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    files = len(program.files) + sum(len(files.files) for files in trees.values())
    print(f"{target}  {len(listed)} parts. Every one of {files} files belongs to a part,")
    print(f"except {sum(exceptions.values())} that are named in the list with the reason.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
