from pathlib import Path

import pytest

from deadduck.plugins.yara.bundles import BundleError, describe, mistakes, read_bundle

GOOD = 'name = "mine"\nversion = "1"\nlicence = "MIT"\nsource = "here"\n'


def bundle(folder: Path, text: str) -> Path:
    path = folder / "mine"
    path.mkdir()
    (path / "bundle.toml").write_text(text)
    (path / "a.yar").write_text("rule a { condition: true }")
    return path


def test_good_bundle(tmp_path: Path) -> None:
    assert read_bundle(bundle(tmp_path, GOOD))["licence"] == "MIT"


@pytest.mark.parametrize(
    "text",
    [
        "",
        GOOD.replace("mine", "other"),
        GOOD.replace('"MIT"', '""'),
        GOOD.replace('"1"', "1"),
        GOOD + "extra = 'x'\n",
        "name = ",
    ],
)
def test_bad_bundle_is_refused(tmp_path: Path, text: str) -> None:
    with pytest.raises(BundleError):
        read_bundle(bundle(tmp_path, text))


def test_bundle_without_rules_is_refused(tmp_path: Path) -> None:
    folder = bundle(tmp_path, GOOD)
    (folder / "a.yar").unlink()
    with pytest.raises(BundleError, match=r"no \.yar files"):
        read_bundle(folder)


def test_rule_from_another_tool_gets_careful_defaults() -> None:
    assert describe("APT_Loader_1", [("author", "someone"), ("severity", 80)]) == {
        "claim": "APT Loader 1",
        "severity": "medium",
        "confidence": "low",
        "attack": [],
    }


def test_mistakes_are_named() -> None:
    assert mistakes("a", [("severity", "high"), ("attack", "T1059.001, T1105")]) == []
    assert len(mistakes("a", [("severity", "huge"), ("confidence", 1), ("attack", "T1")])) == 3
