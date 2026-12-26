"""The request to Claude, made by the official package and sent to a server of this test.

uv run --extra claude pytest -m lab tests/lab/test_claude_client.py
"""

import http.server
import threading

import pytest

from deadduck.ai.explain import SCHEMA
from deadduck.ai.models import ModelError, Settings, ask
from tests.unit.test_ai import Handler

pytestmark = pytest.mark.lab


def test_claude_is_asked_as_documented(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("anthropic")
    settings = Settings("claude", "claude-opus-5-6")
    message = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-6",
        "content": [
            {"type": "thinking", "thinking": "", "signature": "x"},
            {"type": "text", "text": "hello"},
        ],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }
    Handler.status, Handler.answer = 200, message
    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
        monkeypatch.setenv("NO_PROXY", "127.0.0.1")
        assert ask(settings, "rules", "case", SCHEMA) == "hello"
        path, asked = Handler.asked
        assert path.startswith("/v1/messages")
        assert asked["system"] == "rules"
        assert asked["fallbacks"] == "default"
        assert asked["output_config"]["format"] == {"type": "json_schema", "schema": SCHEMA}
        assert "tools" not in asked
        Handler.answer = {**message, "stop_reason": "refusal"}
        with pytest.raises(ModelError, match="declined"):
            ask(settings, "rules", "case", SCHEMA)
        Handler.status, Handler.answer = (
            401,
            {
                "type": "error",
                "error": {"type": "authentication_error", "message": "no"},
            },
        )
        with pytest.raises(ModelError, match="refused the API key"):
            ask(settings, "rules", "case", SCHEMA)
        server.shutdown()
