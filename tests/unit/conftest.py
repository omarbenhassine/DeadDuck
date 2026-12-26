"""Lets the unit tests use PostgreSQL instead of SQLite: pytest --postgres ADDRESS."""

import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest

from deadduck.core import database
from deadduck.core import postgres as module
from deadduck.core.connection import Connection
from deadduck.core.postgres import connector


@pytest.fixture(autouse=True)
def postgres(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    address = request.config.getoption("--postgres")
    if not address:
        yield
        return
    import psycopg

    def connect(path: Path, migrations: list[str] | None = None) -> Connection:
        """Each file that a test would have becomes a schema of its own."""
        assert migrations is None, "this test needs the mark sqlite"
        schema = "t" + hashlib.sha256(str(path).encode()).hexdigest()[:20]
        with psycopg.connect(address, autocommit=True) as db:
            db.execute(f"SELECT pg_advisory_lock(1); CREATE SCHEMA IF NOT EXISTS {schema}")
        joined = psycopg.conninfo.make_conninfo(address, options=f"-csearch_path={schema}")
        return connector(joined, "the tests")(path, None)

    monkeypatch.setattr(database, "connect_sqlite", connect)
    yield
    for waiting in module._ready.values():
        while waiting:
            waiting.pop().close()
