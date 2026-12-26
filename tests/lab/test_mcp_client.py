"""DeadDuck's MCP server with the official client library, in the new and in the old way.

uv run --with mcp==2.4.1 pytest -m lab tests/lab/test_mcp_client.py
"""

import asyncio
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from deadduck.core.workspace import Workspace

pytestmark = pytest.mark.lab


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy", "auto"])
def test_the_official_client_can_use_it(tmp_path: Path, mode: str) -> None:
    mcp: Any = pytest.importorskip("mcp")
    stdio_client = pytest.importorskip("mcp.client.stdio").stdio_client

    home = tmp_path / "home"
    with Workspace(home) as workspace, Path(__file__).open("rb") as file:
        case = workspace.open_case([("a.py", file)], "shared")
        workspace.db.share(case.id, "test")
    started = mcp.StdioServerParameters(
        command=sys.executable,
        args=["-m", "deadduck.cli.main", "mcp"],
        env={**os.environ, "DEADDUCK_HOME": str(home)},
    )

    async def use() -> None:
        async with mcp.Client(stdio_client(started), mode=mode) as client:
            tools = (await client.list_tools()).tools
            assert len(tools) == 11
            listed = await client.call_tool("list_cases", {})
            assert listed.structured_content["cases"][0]["title"] == "shared"
            refused = await client.call_tool("get_case", {"case": 99})
            assert refused.is_error

    asyncio.run(asyncio.wait_for(use(), 60))
