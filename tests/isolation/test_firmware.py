"""Firmware in its container. Needs Docker."""

import gzip

import pytest

from deadduck.core.model import How
from tests.devices import jffs2, ramdisk, ubi, ubifs, uimage

from .conftest import Workshop

pytestmark = pytest.mark.isolation
FILES = {
    "etc/init.d/rcS": b"#!/bin/sh\ntelnetd -l /bin/sh\n",
    "usr/share/words": b"some words " * 900,
}


def test_firmware_keeps_the_contract(workshop: Workshop) -> None:
    kernel = b"Linux version 6.6.1 (someone@example)\x00" + bytes(1000) + ramdisk(FILES)
    image = uimage(gzip.compress(kernel, mtime=0)) + jffs2(FILES) + b"\xff" * 99
    analysis = workshop.check("firmware", image, "firmware/image")
    [first, second] = analysis.run.findings
    assert first.claim.startswith("Opens a command line to anybody on the network")
    assert second.claim.startswith("Opens a command line to anybody on the network")
    assert analysis.run.facts["kernel"] == "Linux version 6.6.1 (someone@example)"
    names = [child.name for child in analysis.children]
    for name in FILES:
        assert sum(given.endswith(f"/{name}") for given in names) >= 1
    assert "0x40-gzip.unpacked" in names
    assert {child.how for child in analysis.children} == {How.EXTRACTED}


def test_the_files_of_a_flash_memory(workshop: Workshop) -> None:
    analysis = workshop.check("firmware", ubi({"rootfs": ubifs(FILES)}), "firmware/image")
    given = {
        child.name.removeprefix("0x0-ubi/rootfs/0x0-ubifs/"): b"".join(
            workshop.store.read(child.artefact.sha256)
        )
        for child in analysis.children
    }
    assert given == FILES
