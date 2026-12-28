"""The AI models that DeadDuck can ask, if the analyst sets one up in ``ai.toml``.

[model]
kind = "local"                          # a server that speaks the chat completions format
address = "http://127.0.0.1:11434/v1"
name = "the model's name"

[model]
kind = "claude"                         # needs the "anthropic" package and an API key
name = "claude-opus-5-6"
"""

import http.client
import ipaddress
import json
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

FILE = "ai.toml"
GUIDE = "docs/ai.md"
CLAUDE = "claude-opus-5-6"
MAX_TOKENS = 16_000
MAX_ANSWER = 4 * 1024 * 1024
WAIT = 600  # seconds. A model on an ordinary computer is slow.


class ModelError(Exception):
    """The model cannot be used, or gave no answer."""


@dataclass(frozen=True)
class Settings:
    kind: str
    name: str
    address: str = ""

    @property
    def stays_here(self) -> bool:
        """Whether the model runs on this computer, so that nothing leaves it."""
        host = urlsplit(self.address).hostname or ""
        if self.kind != "local":
            return False
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return host == "localhost"

    @property
    def where(self) -> str:
        return "Anthropic" if self.kind == "claude" else urlsplit(self.address).netloc


def load(home: Path) -> Settings:
    path = home / FILE
    try:
        return parse(tomllib.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError:
        raise ModelError(f"no AI model is set up. {GUIDE} says how to write {path}") from None
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, ModelError) as error:
        raise ModelError(f"{path}: {error}") from None


def parse(table: dict[str, Any]) -> Settings:
    model = table.get("model")
    if not isinstance(model, dict) or set(table) != {"model"}:
        raise ModelError("it must have one part, [model]")
    if unknown := set(model) - {"kind", "name", "address"}:
        raise ModelError(f"unknown setting {sorted(unknown)[0]!r}")
    if not all(isinstance(value, str) and value for value in model.values()):
        raise ModelError("every setting must be a text")
    kind = model.get("kind")
    if kind == "claude":
        if "address" in model:
            raise ModelError("address is only for a local model")
        return Settings(kind, model.get("name", CLAUDE))
    if kind != "local":
        raise ModelError('kind must be "local" or "claude"')
    if "name" not in model or "address" not in model:
        raise ModelError("a local model needs a name and an address")
    address = model["address"].rstrip("/")
    try:
        parts = urlsplit(address)
        good = parts.scheme in ("http", "https") and parts.hostname and (parts.port or 1)
    except ValueError:
        good = False
    if not good or parts.query or parts.fragment or "@" in parts.netloc:
        raise ModelError("the address must look like http://127.0.0.1:11434/v1")
    return Settings(kind, model["name"], address)


def ask(settings: Settings, system: str, question: str, schema: dict[str, Any]) -> str:
    """One question, and an answer that should be JSON in the form of ``schema``."""
    call = _claude if settings.kind == "claude" else _local
    return call(settings, system, question, schema)


def _claude(settings: Settings, system: str, question: str, schema: dict[str, Any]) -> str:
    try:
        import anthropic
    except ImportError:
        raise ModelError(
            "Claude needs one more package, which is not in the installer. In the source"
            " folder, run: uv run --extra claude deadduck explain"
        ) from None
    try:
        # Malware can set off the safeguards of a model. The API then tries another one.
        answer = anthropic.Anthropic(timeout=WAIT).beta.messages.create(
            model=settings.name,
            max_tokens=MAX_TOKENS,
            system=system,
            messages=[{"role": "user", "content": question}],
            output_config={
                "effort": "medium",
                "format": {"type": "json_schema", "schema": schema},
            },
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
    except anthropic.AuthenticationError:
        raise ModelError("Claude refused the API key") from None
    except anthropic.APIStatusError as error:
        raise ModelError(f"Claude answered with an error ({error.status_code})") from None
    except anthropic.APIConnectionError:
        raise ModelError("Claude cannot be reached") from None
    except anthropic.AnthropicError as error:
        raise ModelError(f"Claude cannot be used: {str(error)[:200]}") from None
    if answer.stop_reason != "end_turn":
        why = {"refusal": "declined to look at this case", "max_tokens": "ran out of space"}
        raise ModelError(f"Claude {why.get(str(answer.stop_reason), 'gave no usable answer')}")
    return "".join(block.text for block in answer.content if block.type == "text")


def _local(settings: Settings, system: str, question: str, schema: dict[str, Any]) -> str:
    asked = {
        "model": settings.name,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": question},
        ],
        "max_tokens": MAX_TOKENS,
        "stream": False,
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "claims", "strict": True, "schema": schema},
        },
    }
    parts = urlsplit(settings.address)
    kind = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    # Straight to the model. A proxy or a redirect could take the case somewhere else.
    line = kind(parts.hostname or "", parts.port, timeout=WAIT)
    try:
        line.request(
            "POST",
            f"{parts.path}/chat/completions",
            json.dumps(asked),
            {"Content-Type": "application/json"},
        )
        answer = line.getresponse()
        data = answer.read(MAX_ANSWER + 1)
    except (OSError, http.client.HTTPException) as error:
        raise ModelError(f"the model at {settings.where} does not answer ({error})") from None
    finally:
        line.close()
    if answer.status != 200:
        raise ModelError(f"the model at {settings.where} answered with error {answer.status}")
    try:
        text = json.loads(data)["choices"][0]["message"]["content"]
    except (ValueError, LookupError, TypeError, RecursionError):
        text = None
    if len(data) > MAX_ANSWER or not isinstance(text, str):
        raise ModelError("the model's answer makes no sense")
    return text
