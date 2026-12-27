"""What every client is told about a case."""

import re

from deadduck.core.model import Outcome, Run
from deadduck.core.overview import EXPERIMENTAL_PLUGINS, NO_VERDICT, _experimental
from deadduck.core.plugin import built_in

from .test_cli import Desk, desk

__all__ = ["desk"]
SHA = "a" * 64


def run(plugin: str, **facts: object) -> Run:
    return Run(SHA, plugin, "1.0.0", "{}", Outcome.OK, 1.0, facts=facts)


def test_experimental_kinds_are_named() -> None:
    files = [{"type": kind} for kind in ("windows/lnk", "android/apk", "android/dex", None)]
    assert _experimental(files, []) == ["Android apps", "Windows shortcuts"]
    runs = [run("dotnet", runtime="v4.0"), run("installer", kind="NSIS"), run("capa", rules=1)]
    assert _experimental([{"type": "windows/exe"}], runs) == [".NET programs", "Installers"]
    # These plugins also run on ordinary programs, and then have nothing to say.
    assert _experimental([{"type": "windows/exe"}], [run("dotnet"), run("installer")]) == []


def test_experimental_plugins_exist() -> None:
    assert EXPERIMENTAL_PLUGINS.keys() <= {plugin.name for plugin, _ in built_in()}


def test_no_client_is_given_a_verdict(desk: Desk) -> None:
    desk.run("scan", desk.file("note", "a"))
    desk.run("scan", desk.file("top.zip", "zip(b,c)"))
    told = [desk.run(*command)[1] for command in (["case"], ["case", "1"], ["case", "1", "--json"])]
    for ending in ("html", "json"):
        target = desk.folder / f"report.{ending}"
        assert desk.run("report", "1", str(target))[0] == 0
        told.append(target.read_text())
    for text in told:
        assert not re.search(r"\b(malicious|suspicious|no.threat.found)\b", text, re.IGNORECASE)
    assert all(NO_VERDICT in text for text in told[1:])
