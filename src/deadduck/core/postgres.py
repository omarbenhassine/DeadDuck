"""PostgreSQL as the case database of a team, instead of one SQLite file.

The samples stay in DeadDuck's folder. So one database belongs to one folder, which is checked.
"""

import hashlib
import os
import re
import sqlite3
import threading
import tomllib
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from enum import Enum
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from deadduck.core.connection import Connection, DatabaseError, Rows, load_migrations, upgrades

SETTINGS = "database.toml"
KEPT = 8  # connections that wait for the next request
LOCK = "hashtext('deadduck ' || current_schema())"  # several folders may share one server
_ready: dict[str, list[Any]] = {}
_ready_lock = threading.Lock()


def address_in(home: Path) -> str | None:
    """The database that this folder uses, or None for its own SQLite file."""
    path = home / SETTINGS
    try:
        if path.stat().st_mode & 0o077:
            raise DatabaseError(f"others can read {path}. Run: chmod 600 {path}")
        address = tomllib.loads(path.read_text(encoding="utf-8"))["postgres"]["address"]
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise DatabaseError(f"{path} cannot be used: {type(error).__name__} {error}") from None
    if not isinstance(address, str) or not address:
        raise DatabaseError(f"{path} must have an address in [postgres]")
    return address


def owner_of(key: bytes) -> str:
    """Tells the folder with this key from others, and nothing about the key."""
    return hashlib.sha256(b"deadduck folder" + key).hexdigest()[:32]


def _local(host: str) -> bool:
    if not host or host.startswith(("/", "@")) or host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _stays_here(wanted: dict[str, Any]) -> bool:
    """Whether the connection never leaves this computer. libpq reads these variables as well."""
    if wanted.get("service") or os.environ.get("PGSERVICE"):
        return False  # what that means is in a file that only libpq reads
    hosts = [
        host
        for name in ("host", "hostaddr")
        for host in str(wanted.get(name) or os.environ.get(f"PG{name.upper()}", "")).split(",")
    ]
    return all(map(_local, hosts))


class _Record:
    """A row whose values can be asked for by name or by place."""

    __slots__ = ("_names", "_values")

    def __init__(self, names: dict[str, int], values: Sequence[Any]) -> None:
        self._names, self._values = names, values

    def __getitem__(self, key: str | int) -> Any:
        return self._values[key if isinstance(key, int) else self._names[key]]


def _records(cursor: Any) -> Callable[[Sequence[Any]], _Record]:
    names = {column.name: place for place, column in enumerate(cursor.description or ())}
    return lambda values: _Record(names, values)


@lru_cache(maxsize=1000)
def _translated(sql: str) -> str:
    return sql.replace("%", "%%").replace("?", "%s")


def _fitting(value: Any) -> Any:
    if isinstance(value, Enum):
        value = value.value
    if isinstance(value, bool):
        return int(value)
    # PostgreSQL has no texts with a zero character, and samples do.
    return value.replace("\0", "\u2400") if isinstance(value, str) else value


class Postgres:
    like = "ILIKE"

    def __init__(self, address: str, owner: str, migrations: list[str]) -> None:
        self._address = address
        try:
            import psycopg
        except ImportError:
            raise DatabaseError(
                "PostgreSQL needs one more package, which is not in the installer. In the source"
                " folder, start DeadDuck with: uv run --extra postgres deadduck"
            ) from None
        self._error: type[Exception] = psycopg.Error
        self._db = self._open(psycopg)
        try:
            self._upgrade(migrations, owner)
        except BaseException:
            self._db.close()
            raise

    def _open(self, psycopg: Any) -> Any:
        with _ready_lock:
            waiting = _ready.get(self._address, [])
            while waiting:
                db = waiting.pop()
                try:
                    db.execute("SELECT 1")
                    return db
                except psycopg.Error:  # the server was started again meanwhile
                    db.close()
        try:
            wanted = psycopg.conninfo.conninfo_to_dict(self._address)
            if not _stays_here(wanted):
                wanted.setdefault("sslmode", "verify-full")
            wanted.setdefault("connect_timeout", 10)
            return psycopg.connect(**wanted, autocommit=True, row_factory=_records)
        except psycopg.Error as error:
            raise DatabaseError(f"PostgreSQL does not let DeadDuck in: {error}") from None

    def close(self) -> None:
        idle = not self._db.closed and self._db.info.transaction_status == 0
        with _ready_lock:
            waiting = _ready.setdefault(self._address, [])
            if idle and len(waiting) < KEPT:
                waiting.append(self._db)
                return
        self._db.close()

    def execute(self, sql: str, values: Sequence[Any] = (), /) -> Rows:
        try:
            made: Rows = self._db.execute(_translated(sql), [_fitting(value) for value in values])
        except self._error as error:
            raise DatabaseError(f"PostgreSQL refused something: {error}") from error
        return made

    def executemany(self, sql: str, values: Iterable[Sequence[Any]], /) -> None:
        try:
            with self._db.cursor() as cursor:
                rows = ([_fitting(value) for value in row] for row in values)
                cursor.executemany(_translated(sql), rows)
        except self._error as error:
            raise DatabaseError(f"PostgreSQL refused something: {error}") from error

    def begin(self) -> None:
        # One writer at a time, as with SQLite. Whoever checks something first and then writes can
        # rely on it.
        self.execute("BEGIN")
        self.execute(f"SELECT pg_advisory_xact_lock({LOCK})")

    def check_links_last(self) -> None:
        self.execute("SET CONSTRAINTS ALL DEFERRED")

    def clean(self) -> None:
        """PostgreSQL overwrites what was deleted only when it needs the space."""

    @contextmanager
    def hold(self, case_id: int) -> Iterator[bool]:
        place = (case_id % 2**31,)
        mine = self.execute(f"SELECT pg_try_advisory_lock({LOCK}, ?::int)", place).fetchone()[0]
        try:
            yield mine
        finally:
            if mine and not self._db.closed:
                self.execute(f"SELECT pg_advisory_unlock({LOCK}, ?::int)", place)

    @property
    def version(self) -> int:
        return int(self.execute("SELECT version FROM layout").fetchone()[0])

    def _upgrade(self, migrations: list[str], owner: str) -> None:
        found = self.execute("SELECT to_regclass('layout')").fetchone()[0]
        if found and self._known(owner) == len(migrations):
            return
        self.begin()
        try:
            self.execute(
                "CREATE TABLE IF NOT EXISTS layout (version BIGINT NOT NULL, owner TEXT NOT NULL)"
            )
            if self.execute("SELECT 1 FROM layout").fetchone() is None:
                self.execute("INSERT INTO layout VALUES (0, ?)", (owner,))
            for number, script in upgrades(self._known(owner), migrations, "the database"):
                try:
                    self._db.execute(script)
                except self._error as error:
                    raise DatabaseError(f"Upgrade to layout {number} failed: {error}") from error
                self.execute("UPDATE layout SET version = ?", (number,))
        except BaseException:
            self.execute("ROLLBACK")
            raise
        self.execute("COMMIT")

    def _known(self, owner: str) -> int:
        row = self.execute("SELECT version, owner FROM layout").fetchone()
        if row["owner"] != owner:
            raise DatabaseError("this database belongs to another DeadDuck folder")
        return int(row["version"])


def connector(address: str, owner: str) -> Callable[[Path, list[str] | None], Connection]:
    """What the case database needs to use PostgreSQL. ``owner`` tells folders apart."""

    def connect(path: Path, migrations: list[str] | None = None) -> Connection:
        scripts = load_migrations("migrations_postgres") if migrations is None else migrations
        return Postgres(address, owner, scripts)

    return connect


def move(home: Path, address: str, owner: str) -> int:
    """Copy the SQLite file into an empty database, and use that from now on.

    Returns the number of cases. The file stays, under another name.
    """
    path, settings, new = home / "cases.db", home / SETTINGS, home / f"{SETTINGS}.new"
    target = connector(address, owner)(path, None)
    source = sqlite3.connect(path, isolation_level=None)
    try:
        source.execute("BEGIN IMMEDIATE")  # nobody may change anything meanwhile
        if target.execute("SELECT 1 FROM cases LIMIT 1").fetchone():
            raise DatabaseError("that database has cases already")
        quoted = re.sub(r'(["\\])', r"\\\1", address)
        new.unlink(missing_ok=True)
        new.touch(mode=0o600)
        new.write_text(f'[postgres]\naddress = "{quoted}"\n', encoding="utf-8")
        target.begin()
        try:
            target.check_links_last()
            _copy(source, target)
        except BaseException:
            target.execute("ROLLBACK")
            new.unlink()
            raise
        target.execute("COMMIT")
        new.rename(settings)  # from here on, and not a moment earlier, PostgreSQL is in use
        cases = int(source.execute("SELECT count(*) FROM cases").fetchone()[0])
        source.execute("COMMIT")
        source.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        source.close()
        target.close()
    path.rename(home / "cases-before-postgres.db")
    return cases


def _copy(source: sqlite3.Connection, target: Connection) -> None:
    # Only names of our own tables and columns are put into the statements.
    tables = [
        name
        for (name,) in source.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
    ]
    for table in tables:
        rows = source.execute(f"SELECT * FROM {table}")  # noqa: S608
        names = [column[0] for column in rows.description]
        marks = ", ".join("?" * len(names))
        into = f"INSERT INTO {table} ({', '.join(names)}) VALUES ({marks})"  # noqa: S608
        while some := rows.fetchmany(10_000):
            target.executemany(into, some)
        if "id" in names:
            used = source.execute("SELECT max(seq) FROM sqlite_sequence WHERE name = ?", (table,))
            last = max(
                used.fetchone()[0] or 0,
                source.execute(f"SELECT max(id) FROM {table}").fetchone()[0] or 0,  # noqa: S608
            )
            # A number is never used twice, not even that of a case that is gone.
            target.execute(
                "SELECT setval(pg_get_serial_sequence(?, 'id'), ?, false)", (table, last + 1)
            )
