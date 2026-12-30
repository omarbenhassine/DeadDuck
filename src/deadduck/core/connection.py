"""What the case database needs from a database program, and SQLite as the usual one."""

import fcntl
import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path
from typing import Any, Protocol


class DatabaseError(Exception):
    pass


class Row(Protocol):
    def __getitem__(self, key: Any, /) -> Any: ...


class Rows(Protocol):
    """The answer to a statement."""

    @property
    def rowcount(self) -> int: ...
    def fetchone(self) -> Any: ...
    def fetchall(self) -> list[Any]: ...
    def __iter__(self) -> Iterator[Any]: ...


class Connection(Protocol):
    like: str  # compares texts with a pattern, in capitals or not

    @property
    def version(self) -> int: ...
    def execute(self, sql: str, values: Sequence[Any] = (), /) -> Rows: ...
    def executemany(self, sql: str, values: Iterable[Sequence[Any]], /) -> None: ...
    def begin(self) -> None: ...
    def check_links_last(self) -> None: ...
    def clean(self) -> None: ...
    @contextmanager
    def hold(self, case_id: int) -> Iterator[bool]: ...
    def close(self) -> None: ...


def load_migrations(folder: str = "migrations") -> list[str]:
    """SQL scripts in order. Script N upgrades version N-1. Never edit a released one."""
    place = files("deadduck.core") / folder
    scripts = sorted((item for item in place.iterdir() if item.name.endswith(".sql")), key=str)
    return [script.read_text(encoding="utf-8") for script in scripts]


def upgrades(current: int, migrations: list[str], name: object) -> list[tuple[int, str]]:
    """What is left to do for the newest layout. Raises DatabaseError if it is even newer."""
    if current > len(migrations):
        raise DatabaseError(
            f"{name} was made by a newer DeadDuck (layout {current}, this one knows "
            f"{len(migrations)}). Update DeadDuck to open it."
        )
    return list(enumerate(migrations, 1))[current:]


class Sqlite:
    """One file."""

    like = "LIKE"

    def __init__(self, path: Path, migrations: list[str]) -> None:
        self._path = path
        # One at a time, because two that create or upgrade it at once get in each other's way. The
        # file is opened only then, because going back to an earlier version replaces it.
        with path.with_name(f"{path.name}.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            path.touch(mode=0o600, exist_ok=True)
            self._db = sqlite3.connect(path, isolation_level=None)
            self._db.row_factory = sqlite3.Row
            try:
                self.execute("PRAGMA foreign_keys = ON")
                self.execute("PRAGMA secure_delete = ON")  # a purged case leaves no traces
                self.execute("PRAGMA journal_mode = WAL")
                self._upgrade(migrations)
            except BaseException:
                self.close()
                raise

    def execute(self, sql: str, values: Sequence[Any] = (), /) -> Rows:
        return self._db.execute(sql, values)

    def executemany(self, sql: str, values: Iterable[Sequence[Any]], /) -> None:
        self._db.executemany(sql, values)

    def close(self) -> None:
        self._db.close()

    def begin(self) -> None:
        self.execute("BEGIN IMMEDIATE")

    def check_links_last(self) -> None:
        self.execute("PRAGMA defer_foreign_keys = ON")

    def clean(self) -> None:
        """Remove what was deleted from the disk as well."""
        self.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    @contextmanager
    def hold(self, case_id: int) -> Iterator[bool]:
        with self._path.with_name(f"case-{case_id}.lock").open("w") as file:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
            yield True

    @property
    def version(self) -> int:
        return int(self.execute("PRAGMA user_version").fetchone()[0])

    def _upgrade(self, migrations: list[str]) -> None:
        current = self.version
        missing = upgrades(current, migrations, self._path)
        if missing and current:
            self._back_up(current)
        for number, script in missing:
            try:
                self._db.executescript(
                    f"BEGIN IMMEDIATE;\n{script}\nPRAGMA user_version = {number};\nCOMMIT;"
                )
            except sqlite3.Error as error:
                if self._db.in_transaction:
                    self.execute("ROLLBACK")
                raise DatabaseError(f"Upgrade to layout {number} failed: {error}") from error
        if missing and current:
            self._drop_older_copies(current)

    def _back_up(self, version: int) -> None:
        target = self._path.with_name(f"{self._path.name}.v{version}.bak")
        target.unlink(missing_ok=True)
        target.touch(mode=0o600)
        copy = sqlite3.connect(target)
        try:
            self._db.backup(copy)
        finally:
            copy.close()

    def _drop_older_copies(self, version: int) -> None:
        """Keep the copy from this update only. Going back further is not possible anyway."""
        for copy in self._path.parent.glob(f"{self._path.name}.v*.bak"):
            number = copy.name.removeprefix(f"{self._path.name}.v").removesuffix(".bak")
            if number.isdecimal() and int(number) < version:
                copy.unlink(missing_ok=True)


def connect_sqlite(path: Path, migrations: list[str] | None = None) -> Connection:
    return Sqlite(path, load_migrations() if migrations is None else migrations)
