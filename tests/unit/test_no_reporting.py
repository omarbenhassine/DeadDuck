import ast
from pathlib import Path

import deadduck


def test_the_engine_of_magika_is_told_not_to_report() -> None:
    """It asks only once, when it starts. So this has to come before every import of Magika."""
    plugins = Path(deadduck.__file__).parent / "plugins"
    users = [file for file in plugins.rglob("*.py") if "from magika" in file.read_text("utf-8")]
    assert [file.parent.name for file in users] == ["identify"]
    lines = [ast.unparse(line) for line in ast.parse(users[0].read_text("utf-8")).body]
    switch = lines.index("os.environ['ORT_DISABLE_TELEMETRY'] = '1'")
    assert switch < lines.index("from magika import Magika")
