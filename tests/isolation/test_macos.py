"""Files for macOS in their containers. Needs Docker."""

import io
import plistlib
import tarfile

import pytest

from deadduck.core.model import How, Outcome
from tests.macos import cpio, for_two, package, program, signing
from tests.packages import rpm

from .conftest import Workshop

pytestmark = pytest.mark.isolation


def test_macos_program_keeps_the_contract(workshop: Workshop) -> None:
    text = b'display dialog "Your password" default answer "" with hidden answer\x00'
    analysis = workshop.check("macos_program", for_two(program(), program(text)), "macos/macho")
    assert (analysis.run.outcome, analysis.run.message) == (Outcome.OK, "")
    assert [finding.claim for finding in analysis.run.findings] == [
        "Has a signature that names nobody",
        "Shows a window that asks for the user's password",
    ]
    signed = program(signed=signing("Developer ID Application: Example", team="ABC"))
    analysis = workshop.check("macos_program", signed, "macos/macho")
    assert analysis.run.findings == ()


def test_macos_settings_keep_the_contract(workshop: Workshop) -> None:
    entry = {"Label": "com.example.a", "ProgramArguments": ["/bin/sh", "-c", "curl a.example"]}
    for form in (plistlib.FMT_XML, plistlib.FMT_BINARY):
        data = plistlib.dumps(entry, fmt=form)
        analysis = workshop.check("macos_settings", data, "macos/plist")
        [finding] = analysis.run.findings
        assert finding.claim == "Starts a program by itself: /bin/sh"
        [child] = analysis.children
        assert (child.name, child.how) == ("command.sh", How.DECODED)


def test_the_script_of_an_installer_comes_out(workshop: Workshop) -> None:
    """7-Zip alone opens only the largest part, and leaves out what runs as administrator."""
    script = "#!/bin/sh\necho hello\n"
    content = package(script, {"./Applications/tool": program()})
    given = unpacked(workshop, content, "macos/pkg")
    assert {"PackageInfo", "Scripts", "Payload"} <= given.keys()
    [scripts] = unpacked(workshop, given["Scripts"], "archive/gzip").values()
    assert unpacked(workshop, scripts, "archive/cpio") == {"postinstall": script.encode()}
    files = unpacked(workshop, given["Payload"], "archive/pbzx")
    assert files == {"contents.cpio": cpio({"./Applications/tool": program()})}


def test_the_scripts_of_linux_packages_come_out(workshop: Workshop) -> None:
    script = b"#!/bin/sh\necho hello\n"
    parts = {"control.tar": tar({"./postinst": script}), "data.tar": tar({"./a": bytes(5000)})}
    content = b"!<arch>\n"
    for name, data in {"debian-binary": b"2.0\n", **parts}.items():
        content += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode()
        content += data + b"\n" * (len(data) % 2)
    given = unpacked(workshop, content, "linux/deb")
    assert parts.items() <= given.items()
    assert unpacked(workshop, given["control.tar"], "archive/tar") == {"postinst": script}
    # This one installs no files, so 7-Zip finds nothing in it, and the plugin says so.
    analysis = workshop.run("archive", rpm({1024: ["echo hello"]}), "linux/rpm")
    [child] = analysis.children
    assert child.name == "after-install.sh"
    assert b"".join(workshop.store.read(child.artefact.sha256)) == b"echo hello"


def unpacked(workshop: Workshop, data: bytes, kind: str) -> dict[str, bytes]:
    found = workshop.check("archive", data, kind).children
    return {child.name: b"".join(workshop.store.read(child.artefact.sha256)) for child in found}


def tar(files: dict[str, bytes]) -> bytes:
    made = io.BytesIO()
    with tarfile.open(fileobj=made, mode="w") as target:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            target.addfile(entry, io.BytesIO(data))
    return made.getvalue()
