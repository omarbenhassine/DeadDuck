import gzip
import io
import json
import re
import tarfile
from pathlib import Path

import pytest

import make_components as tool
from make_bundle import PYTHON
from make_components import Licences, Part, Tree
from make_sources import OTHERS

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def licences() -> Licences:
    return Licences(
        (ROOT / "tools/licences.toml").read_text(encoding="utf-8"),
        (ROOT / "components.toml").read_text(encoding="utf-8"),
    )


def packed(files: dict[str, bytes], mode: str = "w") -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode=mode) as archive:  # type: ignore[call-overload]
        for name, content in files.items():
            about = tarfile.TarInfo(name)
            about.size = len(content)
            archive.addfile(about, io.BytesIO(content))
    return output.getvalue()


def installer(folder: Path, layers: list[dict[str, bytes]]) -> Path:
    names = [f"blobs/sha256/{number}" for number in range(len(layers))]
    images = dict(zip(names, map(packed, layers), strict=True))
    images["blobs/sha256/about"] = b'{"config": {}}'
    listed = [{"RepoTags": ["deadduck-a:release-1"], "Layers": names}]
    images["manifest.json"] = json.dumps(listed).encode()
    whole = {
        "deadduck-1/VERSION": b"1\n",
        "deadduck-1/images.tar.gz": gzip.compress(packed(images)),
        "deadduck-1/python/bin/python3": b"",
    }
    target = folder / "installer.tar"
    target.write_bytes(packed(whole))
    return target


def test_reads_every_layer(tmp_path: Path) -> None:
    lower = {"usr/bin/hidden": b"", "./usr/bin/kept": b""}
    upper = {"usr/bin/.wh.hidden": b"", "usr/include/python3.12/patchlevel.h": b"text"}
    program, images = tool.read_installer(installer(tmp_path, [lower, upper]))
    assert program.files == {"VERSION", "images.tar.gz", "python/bin/python3"}
    # What a later layer hides is still in the file that people download.
    [image] = images.values()
    assert image.files == {
        "usr/bin/hidden",
        "usr/bin/kept",
        "usr/include/python3.12/patchlevel.h",
    }
    assert image.read == {"usr/include/python3.12/patchlevel.h": b"text"}


def test_a_file_of_no_part_stops_it() -> None:
    parts = [(Part("debian/bash", "5", ["GPL-3+"], "deb"), {"usr/bin/bash"})]
    known = Tree({"bin/bash", "var/log/apt/history.log"})
    assert sum(tool.owners(known, parts, "here").values()) == 1
    assert parts[0][0].files == 1
    with pytest.raises(SystemExit, match="1 files in here belong to no part:\n  usr/bin/new"):
        tool.owners(Tree({"usr/bin/new"}), parts, "here")


def test_debian_packages_with_their_licences(licences: Licences) -> None:
    status = (
        b"Package: bash\nVersion: 5.2\nArchitecture: amd64\n\n"
        b"Package: libgcc-s1\nSource: gcc-14 (14.2)\nVersion: 14.2\nArchitecture: amd64\n"
    )
    files = Tree(
        read={
            "var/lib/dpkg/status": status,
            "var/lib/dpkg/info/bash.list": b"/.\n/bin/bash\n",
            "var/lib/dpkg/info/libgcc-s1:amd64.list": b"/usr/lib/libgcc_s.so.1\n",
            "usr/share/doc/bash/copyright": b"Format: x\nLicense: GPL-3+\n text\nLicense: MIT\n",
            "usr/share/doc/gcc-14-base/copyright": b"see /usr/share/common-licenses/GPL-3.",
        }
    )
    bash, gcc = tool.debian_parts(files, licences)
    assert (bash[0].licences, bash[1]) == (["GPL-3+", "MIT"], {"", "usr/bin/bash"})
    assert (gcc[0].licences, gcc[1]) == (["GPL-3"], {"usr/lib/libgcc_s.so.1"})


def test_a_compiled_package_has_to_be_looked_up(licences: Licences) -> None:
    folder = "lib/"
    files = Tree(
        read={
            "lib/new-1.dist-info/METADATA": b"Name: new\nVersion: 1\n",
            "lib/new-1.dist-info/RECORD": b"new/core.abi3.so,,\n",
        }
    )
    with pytest.raises(SystemExit, match="what is built into new"):
        list(tool.python_parts(files, folder, licences))


@pytest.mark.parametrize(
    ("licence", "needed"),
    [
        ("MIT", False),
        ("MPL-2.0", True),
        ("Apache-2.0 OR GPL-2.0-only", False),
        ("EPL-2.0 OR LGPL-2.1-only", True),
        ("GPL-2.0-only WITH Classpath-exception-2.0", True),
        ("GPL-3.0-or-later WITH GCC-exception-3.1", False),
    ],
)
def test_who_asks_for_source_code(licence: str, needed: bool) -> None:
    assert tool.needs_source(licence) is needed


def test_open_questions_stop_it() -> None:
    parts = [
        Part("eigen", "5.0.1", ["MPL-2.0"], inside="onnxruntime 1"),
        Part("eigen", "6", ["MPL-2.0"]),
        Part("certifi", "1", ["MPL-2.0"], "pypi"),
        Part("mystery", "1", []),
    ]
    assert tool.problems(parts, OTHERS, {"certifi"}) == [
        "eigen 6: under MPL-2.0, and make_sources.py does not have it",
        "mystery 1: its licence is not known",
    ]


def test_the_scanner_may_not_know_more(licences: Licences) -> None:
    gvisor = Part("gvisor", "2026", ["Apache-2.0"])
    parts = [(gvisor, None), (Part("com.example:one", "1", ["MIT"], "maven", "jadx 1"), None)]

    def answer(name: str, ecosystem: str) -> dict[str, object]:
        package = {"name": name, "version": "1", "ecosystem": ecosystem}
        return {"results": [{"packages": [{"package": package}]}]}

    [found] = tool.scanned(answer("github.com/godbus/dbus/v5", "Go"), parts, licences)
    assert (found.licences, found.inside) == (["BSD-2-Clause"], "gvisor 2026")
    assert not list(tool.scanned(answer("com.example:one", "Maven"), parts, licences))
    with pytest.raises(SystemExit, match=r"found com.example:two 1"):
        list(tool.scanned(answer("com.example:two", "Maven"), parts, licences))


def test_built_in_parts_were_looked_up_for_these_versions(licences: Licences) -> None:
    """A new version of a part fails here, long before somebody builds a release."""
    pins: dict[str, str] = {}
    for file in [*ROOT.glob("src/deadduck/plugins/*/requirements.txt"), ROOT / "uv.lock"]:
        text = file.read_text(encoding="utf-8")
        pins |= dict(re.findall(r"^([\w.-]+)==([\w.]+)", text, re.MULTILINE))
        pins |= dict(re.findall(r'^name = "([\w.-]+)"\nversion = "([\w.]+)"', text, re.MULTILINE))
    known = {tool.normalise(name): version for name, version in (pins | tool.versions()).items()}
    known["python-build-standalone"] = PYTHON
    for entry in licences.hand["inside"]:
        if entry["version"]:
            assert entry["version"] == known[tool.normalise(entry["of"])], entry["of"]
    with pytest.raises(SystemExit, match=r"numpy is now 99\. .* look it up again"):
        list(licences.inside(Part("numpy", "99", ["MIT"])))


def test_the_document_names_each_part_once() -> None:
    parts = tool.together(
        [
            ("yara", Part("bash", "5", ["GPL-3+"], "deb")),
            ("pdf", Part("bash", "5", ["GPL-3+"], "deb")),
            ("pdf", Part("org:zlib", "", ["Zlib"], "maven", "ghidra 1")),
        ]
    )
    content = tool.document(parts, 2, {"a reason": 3})
    bash, zlib = content["components"]
    assert bash["licenses"] == [{"license": {"name": "GPL-3+"}}]
    assert {"name": "deadduck:in", "value": "all images"} in bash["properties"]
    assert (zlib["purl"], zlib["licenses"]) == ("pkg:maven/org/zlib", [{"expression": "Zlib"}])
    assert content["metadata"]["properties"][0]["value"] == "3: a reason"
