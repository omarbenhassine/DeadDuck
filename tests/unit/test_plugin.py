from pathlib import Path

import pytest

from deadduck.core.plugin import (
    ManifestError,
    built_in,
    chosen_extras,
    load_manifest,
    parse_manifest,
    switched_on,
)
from deadduck.core.worker import CEILING, Limits

GOOD = """
name = "lnk-inspect"
version = "1.0.0"
contract = 1
accepts = ["windows/lnk", "text/*"]
level = "L2"
licence = "MIT"
produces = ["finding", "artefact"]
network = "none"
command = ["python", "-I", "/plugin/inspect.py"]
limits = { memory_mb = 512, seconds = 30, output_mb = 50 }
"""


def test_good_manifest() -> None:
    manifest = parse_manifest(GOOD)
    assert manifest.image == "deadduck-lnk-inspect:1.0.0"
    assert manifest.limits == Limits(seconds=30, memory_mb=512, output_mb=50)
    assert manifest.accepts_type("windows/lnk")
    assert manifest.accepts_type("text/html")
    assert not manifest.accepts_type("windows/exe")
    assert not manifest.slow


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('"lnk-inspect"', '"../evil"', "badly formed"),
        ('"lnk-inspect"', '"--privileged"', "badly formed"),
        ('"1.0.0"', '"1.0"', "badly formed"),
        ('"1.0.0"', "1.0", "must be a str"),
        ("contract = 1", "contract = 2", "not supported"),
        ("contract = 1", "contract = true", "must be a int"),
        ('"none"', '"internet"', 'must be "none"'),
        ('"L2"', '"L9"', "level must be"),
        ('"finding"', '"verdict"', "cannot produce verdict"),
        ('["windows/lnk", "text/*"]', "[]", "list of texts"),
        ('"text/*"', '"Text Files"', "not a type name"),
        ("seconds = 30", "seconds = -1", "out of range"),
        ("seconds = 30", "seconds = nan", "out of range"),
        ("seconds = 30", 'seconds = "30"', "must be a number"),
        ("seconds = 30", "privileged = 1", "unknown limit"),
        ('licence = "MIT"', "", "missing setting: licence"),
        ("contract = 1", "contract = 1\nmounts = 1", "unknown setting: mounts"),
        ("contract = 1", "contract = ", "not valid TOML"),
    ],
)
def test_bad_manifest_is_rejected(old: str, new: str, message: str) -> None:
    assert old in GOOD
    with pytest.raises(ManifestError, match=message):
        parse_manifest(GOOD.replace(old, new, 1))


def test_errors_name_the_file(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match=r"absent\.toml"):
        load_manifest(tmp_path / "absent.toml")


def test_settings_cap_the_limits() -> None:
    manifest = parse_manifest(GOOD)
    manifest.check_limits(Limits())
    with pytest.raises(ManifestError, match="asks for seconds = 30, but the settings allow 10"):
        manifest.check_limits(Limits(seconds=10))


def test_every_built_in_plugin_stays_within_the_settings() -> None:
    for plugin, _ in built_in():
        plugin.check_limits(CEILING)


def test_an_optional_plugin_is_off_until_it_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    everything = {plugin.name for plugin, _ in built_in()}
    monkeypatch.delenv("DEADDUCK_OPTIONAL", raising=False)
    assert everything - {plugin.name for plugin in switched_on()} == {"firmware"}
    monkeypatch.setenv("DEADDUCK_OPTIONAL", "team, firmware")
    assert {plugin.name for plugin in switched_on()} == everything
    assert chosen_extras() == {"team"}
    monkeypatch.setenv("DEADDUCK_OPTIONAL", "Team")
    with pytest.raises(ManifestError, match="names Team, but there is only: firmware, team"):
        switched_on()
