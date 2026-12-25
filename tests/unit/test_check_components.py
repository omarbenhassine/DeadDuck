from pathlib import Path
from typing import Any

import pytest

from check_components import image_dependencies, problems, runtime_dependencies


def component(**changes: str) -> dict[str, Any]:
    entry = {
        "name": "Example_Tool",
        "kind": "python",
        "licence": "MIT",
        "use": "integrate",
        "source": "https://example.com",
    }
    return entry | changes


def test_registered_dependency_passes() -> None:
    assert problems([component()], {"example-tool"}) == []


def test_unlisted_dependency_fails() -> None:
    assert problems([], {"surprise"}) == ["surprise: runtime dependency is not in components.toml"]


def test_copyleft_cannot_be_integrated() -> None:
    assert problems([component(licence="GPL-3.0-only")], set()) == [
        "Example_Tool: licence GPL-3.0-only is not approved for integration"
    ]


def test_copyleft_tool_can_be_a_separate_download() -> None:
    entry = component(kind="tool", licence="GPL-3.0-only", use="separate-download")
    assert problems([entry], set()) == []


def test_separate_download_does_not_excuse_a_python_dependency() -> None:
    entry = component(licence="GPL-3.0-only", use="separate-download")
    assert problems([entry], {"example-tool"}) != []


@pytest.mark.parametrize("field", ["kind", "licence", "use", "source"])
def test_incomplete_entry_fails(field: str) -> None:
    assert problems([component(**{field: ""})], set()) == [f"Example_Tool: missing {field}"]


def test_dependencies_are_followed_indirectly() -> None:
    # pytest is installed for these tests and itself depends on pluggy.
    assert "pluggy" in runtime_dependencies("pytest")


def test_packages_in_plugin_images_are_found(tmp_path: Path) -> None:
    (tmp_path / "example").mkdir()
    (tmp_path / "example" / "requirements.txt").write_text(
        "Some_Package==1.0 \\\n    --hash=sha256:00\nother==2\n"
    )
    assert image_dependencies(tmp_path) == {"some-package", "other"}


def test_every_part_of_a_combined_licence_must_be_approved() -> None:
    entry = {"name": "x", "kind": "python", "use": "integrate", "source": "https://example.test"}
    assert problems([{**entry, "licence": "MIT AND Zlib"}], set()) == []
    assert problems([{**entry, "licence": "MIT AND GPL-3.0-only"}], set())
